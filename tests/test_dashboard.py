from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import os
import shlex
import tempfile
import threading
import unittest
from pathlib import Path
from types import MappingProxyType
from unittest import mock

from resurgam._json import strict_json_loads
from resurgam.cli.app import build_parser
from resurgam.cli.dashboard import run as run_dashboard
from resurgam.dashboard.repository import (
    MAX_INVESTIGATION_ACTIONS,
    MAX_INVESTIGATION_ANSWERED,
    MAX_INVESTIGATION_BLOCKED,
    MAX_INVESTIGATION_FAILED,
    MAX_INVESTIGATION_GAPS,
    MAX_INVESTIGATION_OPEN,
    MAX_INVESTIGATION_UNAVAILABLE,
    MAX_INVESTIGATION_UNROUTED,
    MAX_INVESTIGATION_UNSUPPORTED,
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)
from resurgam.dashboard.server import create_dashboard_server
from resurgam.intelligence import (
    CaseStore,
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)

TOKEN = "A" * 43


class DashboardRepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name) / "custom workspace"
        self.records = _create_case(self.workspace)
        self.repository = DashboardRepository(
            self.workspace,
            "demo",
            cursor_secret=b"c" * 32,
        )

    def test_case_and_pages_are_versioned_and_project_sensitive_fields(self) -> None:
        summary = self.repository.case()
        self.assertEqual(summary["schema_version"], "resurgam.dashboard.case.v1")
        self.assertEqual(summary["case"]["case_slug"], "demo")

        artifacts = self.repository.artifacts(PageRequest())
        self.assertEqual(
            artifacts["schema_version"],
            "resurgam.dashboard.artifacts-page.v1",
        )
        artifact = artifacts["items"][0]
        self.assertEqual(artifact["sha256"], "1" * 64)
        self.assertEqual(
            artifact["infrastructure"],
            {
                "leads": [],
                "omitted": 0,
                "truncated": False,
                "source_state": "unsupported",
                "gaps": [],
                "planned_command": None,
            },
        )
        self.assertNotIn("stored_path", artifact)
        self.assertNotIn("properties", artifact)

        observations = self.repository.observations(PageRequest())
        observation = observations["items"][0]
        self.assertEqual(observation["source_uri"], "https://example.test/path")
        self.assertNotIn("token=secret", canonical(observations))

    def test_code_evidence_context_joins_exact_function_to_case_evidence(self) -> None:
        source = {
            "schema_version": "resurgam.native-graph-source.v1",
            "tool_name": "ghidra.headless",
            "path": "functions.json",
            "size": 123,
            "sha256": "8" * 64,
            "manifest_sha256": "3" * 64,
        }
        provenance = {
            "schema_version": "resurgam.native-graph-provenance.v1",
            "artifact_sha256": "1" * 64,
            "tool": {
                "name": "ghidra.headless",
                "version": "12.1.2",
                "sha256": "7" * 64,
            },
            "configuration_sha256": "6" * 64,
            "run_receipt_sha256": "5" * 64,
            "output_manifest_sha256": "3" * 64,
            "analysis_result_sha256": "2" * 64,
            "normaliser": {
                "schema_version": "resurgam.native-analysis-graph.v1",
                "limits_sha256": "4" * 64,
            },
            "source": source,
        }
        function = Entity(
            kind="native-function",
            key="urn:resurgam:native-function:fixture",
            label="owned_function",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "0x1000",
                "names": ["owned_function"],
                "records": [
                    {
                        "source": "ghidra",
                        "id": "function_ram_0x1000",
                        "name": "owned_function",
                        "entry": "0x1000",
                    }
                ],
                "provenance": [provenance],
            },
        )
        observation = Observation(
            collector="fixture.code-review",
            version="1",
            mode="derived",
            source_uri="urn:resurgam:test:code-evidence",
            retrieved_at="2026-08-13T00:00:00Z",
            raw_sha256="9" * 64,
        )
        finding = Finding(
            title="Function requires review",
            category="code-review",
            status="candidate",
            severity="medium",
            entity_ids=(function.id,),
            evidence_ids=(observation.id,),
            details="Exact function-scoped fixture.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(function)
            case.add_observation(observation)
            case.add_relationship(
                Relationship(
                    self.records["analysis"].id,
                    "reports-function",
                    function.id,
                )
            )
            case.add_finding(finding)

        response = self.repository.code_evidence_context(
            {
                "analysis_id": self.records["analysis"].id,
                "result_sha256": "2" * 64,
                "artifact_sha256": "1" * 64,
                "output_sha256": "3" * 64,
                "function": {
                    "id": "function_ram_0x1000",
                    "name": "owned_function",
                    "entry": "ram:0x1000",
                },
                "sources": [
                    {"path": "ghidra/functions.json", "size": 123, "sha256": "8" * 64}
                ],
            }
        )

        self.assertEqual(response["entity"]["id"], function.id)
        self.assertEqual(response["findings"][0]["id"], finding.id)
        self.assertEqual(response["evidence"][0]["id"], observation.id)
        self.assertEqual(response["provenance"][0]["tool"]["name"], "ghidra.headless")
        self.assertNotIn("normaliser", canonical(response))

    def test_code_evidence_context_does_not_cross_link_analysis_results(self) -> None:
        function = Entity(
            kind="native-function",
            key="urn:resurgam:native-function:other-result",
            label="other_result",
            properties={
                "artifact_sha256": "1" * 64,
                "records": [
                    {
                        "source": "ghidra",
                        "id": "function_ram_0x1000",
                        "name": "other_result",
                        "entry": "0x1000",
                    }
                ],
                "provenance": [
                    {
                        "analysis_result_sha256": "a" * 64,
                        "tool": {"name": "ghidra.headless"},
                    }
                ],
            },
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(function)
        response = self.repository.code_evidence_context(
            {
                "analysis_id": self.records["analysis"].id,
                "result_sha256": "2" * 64,
                "artifact_sha256": "1" * 64,
                "output_sha256": "3" * 64,
                "function": {
                    "id": "function_ram_0x1000",
                    "name": "owned_function",
                    "entry": "ram:0x1000",
                },
                "sources": [],
            }
        )
        self.assertIsNone(response["entity"])
        self.assertEqual(response["findings"], [])

    def test_investigation_projects_questions_unknowns_and_ordered_actions(self) -> None:
        response = self.repository.investigation()

        self.assertEqual(
            response["schema_version"],
            "resurgam.dashboard.investigation.v1",
        )
        self.assertEqual(response["target"]["label"], "demo")
        self.assertEqual(response["target"]["scope"], "case")
        self.assertTrue(response["goal"])
        self.assertEqual(response["policy"]["network_policy"], "propose")
        self.assertGreaterEqual(response["summary"]["open_capabilities"], 1)
        self.assertEqual(
            [step["ordinal"] for step in response["next_actions"]["steps"]],
            list(range(1, len(response["next_actions"]["steps"]) + 1)),
        )
        self.assertTrue(
            all(
                isinstance(step["network_required"], bool)
                and step["provider_kind"] in {"collector", "analyzer", "unknown"}
                and len(step["execution_sha256"] or "") == 64
                for step in response["next_actions"]["steps"]
            )
        )
        self.assertRegex(response["provenance"]["plan_digest"], r"^[0-9a-f]{64}$")
        self.assertRegex(
            response["provenance"]["coverage_sha256"], r"^[0-9a-f]{64}$"
        )

    def test_snapshot_limit_counts_graph_evidence_and_finding_links(self) -> None:
        with CaseStore.open(self.workspace, "demo") as case:
            counts = case.summary()["counts"]
        graph_records = sum(
            int(counts[key])
            for key in ("entities", "relationships", "observations", "findings")
        )
        graph_links = sum(
            int(counts[key])
            for key in (
                "entity_evidence_links",
                "relationship_evidence_links",
                "finding_entity_links",
                "finding_evidence_links",
            )
        )
        self.assertGreater(graph_links, 0)

        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_SNAPSHOT_RECORDS",
                graph_records,
            ),
            self.assertRaises(DashboardQueryError) as raised,
        ):
            self.repository.entities(PageRequest())

        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(raised.exception.code, "case_too_large")

    def test_subject_dossier_limit_counts_claim_evidence_links(self) -> None:
        with CaseStore.open(self.workspace, "demo") as case:
            counts = case.summary()["counts"]
        loaded_records_without_claim_evidence = sum(
            int(counts[key])
            for key in (
                "entities",
                "relationships",
                "observations",
                "findings",
                "entity_evidence_links",
                "relationship_evidence_links",
                "finding_entity_links",
                "finding_evidence_links",
                "claims",
                "coverage",
                "coverage_evidence_links",
            )
        )
        self.assertGreater(int(counts["claim_evidence_links"]), 0)

        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_SNAPSHOT_RECORDS",
                loaded_records_without_claim_evidence,
            ),
            self.assertRaises(DashboardQueryError) as raised,
        ):
            self.repository.subject_dossier(self.records["artifact"].id)

        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(raised.exception.code, "case_too_large")

    def test_subject_dossier_reads_have_one_outer_transaction(self) -> None:
        transaction_depths: list[int] = []
        original_subject_for_entity = CaseStore.subject_for_entity

        def observed_subject_for_entity(
            case: CaseStore,
            entity_id: str,
        ) -> Subject | None:
            transaction_depths.append(case._transaction_depth)
            return original_subject_for_entity(case, entity_id)

        with mock.patch.object(
            CaseStore,
            "subject_for_entity",
            observed_subject_for_entity,
        ):
            self.repository.subject_dossier(self.records["artifact"].id)

        self.assertEqual(len(transaction_depths), 1)
        self.assertGreater(transaction_depths[0], 0)

    def test_investigation_limit_counts_coverage_and_coverage_evidence(self) -> None:
        observation = Observation(
            collector="fixture.coverage",
            version="1",
            mode="passive",
            source_uri="https://example.test/coverage",
            retrieved_at="2026-08-07T00:00:00Z",
            raw_sha256="9" * 64,
        )
        coverage = Coverage(
            subject_id=Subject("domain", "example.test").id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at="2026-08-07T00:00:00Z",
            finished_at="2026-08-07T00:00:00Z",
            evidence_ids=(observation.id,),
            scope={"domain": "example.test", "record_types": ["A", "AAAA"]},
            gaps=(),
            details="A bounded fixture lookup completed.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_observation(observation)
            case.add_coverage(coverage)
            counts = case.summary()["counts"]
        graph_records = sum(
            int(counts[key])
            for key in (
                "entities",
                "relationships",
                "observations",
                "findings",
                "entity_evidence_links",
                "relationship_evidence_links",
                "finding_entity_links",
                "finding_evidence_links",
            )
        )
        self.assertGreater(int(counts["coverage"]), 0)
        self.assertGreater(int(counts["coverage_evidence_links"]), 0)

        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_SNAPSHOT_RECORDS",
                graph_records,
            ),
            mock.patch(
                "resurgam.dashboard.repository.report_case_investigation"
            ) as report,
            self.assertRaises(DashboardQueryError) as raised,
        ):
            self.repository.investigation()

        report.assert_not_called()
        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(raised.exception.code, "case_too_large")

    def test_snapshot_and_investigation_reads_have_an_outer_transaction(self) -> None:
        from resurgam.intelligence.investigation_operations import (
            report_case_investigation as original_report,
        )

        summary_depths: list[int] = []
        report_depths: list[int] = []
        original_summary = CaseStore.summary

        def observed_summary(case: CaseStore) -> dict[str, object]:
            summary_depths.append(case._transaction_depth)
            return original_summary(case)

        def observed_report(case: CaseStore, **kwargs: object) -> dict[str, object]:
            report_depths.append(case._transaction_depth)
            return original_report(case, **kwargs)

        with mock.patch.object(CaseStore, "summary", observed_summary):
            self.repository.entities(PageRequest())
        with mock.patch(
            "resurgam.dashboard.repository.report_case_investigation",
            side_effect=observed_report,
        ):
            self.repository.investigation()

        self.assertTrue(summary_depths)
        self.assertTrue(report_depths)
        self.assertGreater(summary_depths[0], 0)
        self.assertGreater(report_depths[0], 0)

    def test_artifact_coverage_bound_counts_coverage_evidence_links(self) -> None:
        observation = Observation(
            collector="fixture.coverage",
            version="1",
            mode="passive",
            source_uri="https://example.test/artifact-coverage",
            retrieved_at="2026-08-07T01:00:00Z",
            raw_sha256="a" * 64,
        )
        coverage = Coverage(
            subject_id=Subject("domain", "example.test").id,
            capability="web.https-root",
            status="complete",
            started_at="2026-08-07T01:00:00Z",
            finished_at="2026-08-07T01:00:00Z",
            evidence_ids=(observation.id,),
            scope={"url": "https://example.test/", "crawl_depth": 0},
            gaps=(),
            details="A bounded fixture request completed.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_observation(observation)
            case.add_coverage(coverage)
            counts = case.summary()["counts"]
        graph_records = sum(
            int(counts[key])
            for key in (
                "entities",
                "relationships",
                "observations",
                "findings",
                "entity_evidence_links",
                "relationship_evidence_links",
                "finding_entity_links",
                "finding_evidence_links",
            )
        )

        with (
            mock.patch(
                "resurgam.dashboard.repository."
                "MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_RECORDS",
                1,
            ),
            mock.patch.object(
                CaseStore,
                "list_coverage",
                side_effect=AssertionError("coverage should remain bounded"),
            ) as list_coverage,
        ):
            response = self.repository.artifacts(PageRequest())

        list_coverage.assert_not_called()
        self.assertEqual(response["page"]["returned"], 1)
        self.assertTrue(response["items"][0]["infrastructure"]["truncated"])

        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_SNAPSHOT_RECORDS",
                graph_records + 1,
            ),
            mock.patch.object(
                CaseStore,
                "list_coverage",
                side_effect=AssertionError("combined snapshot should remain bounded"),
            ) as combined_list_coverage,
        ):
            combined_response = self.repository.artifacts(PageRequest())

        combined_list_coverage.assert_not_called()
        self.assertEqual(combined_response["page"]["returned"], 1)
        self.assertTrue(
            combined_response["items"][0]["infrastructure"]["truncated"]
        )

    def test_investigation_projection_is_bounded_before_the_http_ceiling(self) -> None:
        oversized = "\0" * 8_192
        capability = {
            "subject_id": oversized,
            "subject_kind": oversized,
            "subject_key": oversized,
            "capability": oversized,
            "status": "partial",
            "coverage_ids": [oversized] * 32,
            "gaps": [oversized] * 32,
            "provider": oversized,
            "provider_kind": "collector",
            "network_required": True,
            "command": oversized,
        }
        report = {
            "known": {
                "subjects": [
                    {
                        "subject_id": oversized,
                        "subject_kind": oversized,
                        "subject_key": oversized,
                        "complete_capabilities": [
                            {
                                "capability": oversized,
                                "coverage_ids": [oversized] * 32,
                            }
                        ],
                    }
                    for _ in range(MAX_INVESTIGATION_ANSWERED + 20)
                ],
                "entity_counts": {
                    f"kind-{index}": index for index in range(100)
                },
                "counts": {
                    "subjects": 5_000,
                    "subjects_fully_covered": 100,
                    "coverage_records": 10_000,
                },
            },
            "unknown": {
                "open_capabilities": [
                    {**capability, "status": "partial"}
                    for _ in range(MAX_INVESTIGATION_OPEN + 20)
                ]
                + [
                    {**capability, "status": "failed"}
                    for _ in range(MAX_INVESTIGATION_FAILED + 20)
                ],
                "unavailable_capabilities": [
                    {**capability, "status": "unavailable", "note": oversized}
                    for _ in range(MAX_INVESTIGATION_UNAVAILABLE + 20)
                ],
                "blocked_capabilities": [
                    {
                        **capability,
                        "status": "partial",
                        "disposition": "blocked",
                        "blocked_reason": oversized,
                        "note": oversized,
                    }
                    for _ in range(MAX_INVESTIGATION_BLOCKED + 20)
                ],
                "unsupported_capabilities": [
                    {
                        **capability,
                        "status": "not-applicable",
                        "disposition": "unsupported",
                    }
                    for _ in range(MAX_INVESTIGATION_UNSUPPORTED + 20)
                ],
                "unrouted_kinds": [
                    {
                        "kind": f"kind-{index}",
                        "entity_count": 1,
                        "subject_count": 1,
                        "note": oversized,
                    }
                    for index in range(MAX_INVESTIGATION_UNROUTED + 20)
                ],
                "recorded_gaps": [
                    {
                        "subject_id": oversized,
                        "capability": oversized,
                        "status": "partial",
                        "coverage_ids": [oversized] * 32,
                        "gap": oversized,
                    }
                    for _ in range(MAX_INVESTIGATION_GAPS + 20)
                ],
            },
            "next_actions": {
                "planner": oversized,
                "planner_version": oversized,
                "request": {
                    "goal": oversized,
                    "target_kind": "domain",
                    "target_key": oversized,
                    "target_subject_id": oversized,
                    "network_policy": "deny",
                    "allow_active": False,
                    "max_steps": 64,
                    "max_network_steps": 0,
                    "allowed_capabilities": [oversized] * 100,
                    "allowed_providers": [oversized] * 100,
                    "allowed_provider_kinds": ["collector"],
                    "allowed_risk_classes": [oversized] * 100,
                },
                "request_digest": "4" * 64,
                "omitted_by_policy": 3,
                "omitted_by_planner": 2,
                "omitted_by_budget": 1,
                "truncated": True,
                "steps": [
                    {
                        **capability,
                        "reason": "failed",
                        "risk_class": oversized,
                        "tool_name": oversized,
                        "tool_version": oversized,
                        "mode": oversized,
                        "approval_required": True,
                        "execution_sha256": "5" * 64,
                        "limits": {oversized: oversized},
                        "scope": {oversized: oversized},
                    }
                    for _ in range(MAX_INVESTIGATION_ACTIONS + 20)
                ],
            },
            "provenance": {
                "graph_sha256": "1" * 64,
                "ledger_digest": "2" * 64,
                "coverage_sha256": "4" * 64,
                "plan_digest": "3" * 64,
            },
        }
        report["known"]["subjects"] = tuple(report["known"]["subjects"])
        for key in (
            "open_capabilities",
            "unavailable_capabilities",
            "blocked_capabilities",
            "unsupported_capabilities",
            "unrouted_kinds",
            "recorded_gaps",
        ):
            report["unknown"][key] = tuple(report["unknown"][key])
        report["next_actions"]["steps"] = tuple(report["next_actions"]["steps"])
        projected_report = MappingProxyType(report)
        with mock.patch(
            "resurgam.dashboard.repository.report_case_investigation",
            return_value=projected_report,
        ):
            response = self.repository.investigation()

        self.assertEqual(
            len(response["questions"]["answered"]),
            MAX_INVESTIGATION_ANSWERED,
        )
        self.assertEqual(len(response["questions"]["open"]), MAX_INVESTIGATION_OPEN)
        self.assertEqual(
            len(response["questions"]["failed"]),
            MAX_INVESTIGATION_FAILED,
        )
        self.assertEqual(
            len(response["questions"]["unavailable"]),
            MAX_INVESTIGATION_UNAVAILABLE,
        )
        self.assertEqual(
            len(response["questions"]["blocked"]),
            MAX_INVESTIGATION_BLOCKED,
        )
        self.assertEqual(
            len(response["questions"]["unsupported"]),
            MAX_INVESTIGATION_UNSUPPORTED,
        )
        self.assertEqual(
            len(response["questions"]["unrouted"]),
            MAX_INVESTIGATION_UNROUTED,
        )
        self.assertEqual(
            len(response["questions"]["recorded_gaps"]),
            MAX_INVESTIGATION_GAPS,
        )
        self.assertEqual(
            len(response["next_actions"]["steps"]),
            MAX_INVESTIGATION_ACTIONS,
        )
        self.assertTrue(all(response["truncated"].values()))
        self.assertLess(
            len((canonical(response) + "\n").encode("utf-8")),
            2 * 1024 * 1024,
        )

    def test_artifacts_distinguish_ingest_only_from_unsupported_analysis_source(
        self,
    ) -> None:
        ingest_only = Entity(
            kind="artifact",
            key="urn:sha256:" + "9" * 64,
            label="ingest-only fixture",
            properties={
                "sha256": "9" * 64,
                "format": "pe",
                "architecture": "x86-64",
                "size": 456,
                "stored_path": "objects/sha256/99/" + "9" * 64,
            },
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(ingest_only)

        artifacts = self.repository.artifacts(PageRequest())["items"]
        by_digest = {item["sha256"]: item for item in artifacts}
        analyzed = by_digest["1" * 64]["infrastructure"]
        not_analyzed = by_digest["9" * 64]["infrastructure"]

        self.assertEqual(analyzed["source_state"], "unsupported")
        self.assertEqual(not_analyzed["source_state"], "not-analyzed")
        self.assertEqual(not_analyzed["leads"], [])
        self.assertFalse(not_analyzed["truncated"])
        self.assertIsNone(not_analyzed["planned_command"])

    def test_artifacts_project_bounded_recovered_infrastructure(self) -> None:
        native_strings = Entity(
            kind="native-string",
            key="urn:resurgam:native-string:fixture",
            label="fixture strings",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "file-offset:4812",
                "records": [
                    {
                        "source": "static",
                        "truncated": False,
                        "value": (
                            "https://api.example.dev/v1/session?token=must-not-leak"
                        ),
                    },
                    {
                        "source": "static",
                        "truncated": False,
                        "value": "candidate.example.dev",
                    },
                ],
            },
        )
        dns_domain = Entity(
            "domain",
            "api.example.dev",
            "api.example.dev (DNS observation)",
            {"provider": "fixture-resolver"},
        )
        web_domain = Entity(
            "domain",
            "api.example.dev",
            "api.example.dev (web observation)",
            {"provider": "fixture-web"},
        )
        address = Entity(
            "ip",
            "203.0.113.20",
            "203.0.113.20",
            {"secret": "must-not-project"},
        )
        service = Entity(
            "web-service",
            "https://api.example.dev:443",
            "api.example.dev:443",
            {"response": "must-not-project"},
        )
        certificate = Entity(
            "tls-certificate",
            "sha256:" + "a" * 64,
            "api.example.dev certificate",
            {"private_key": "must-not-project"},
        )
        decoy = Entity("repository", "fixture/decoy", "decoy", {})
        dns_observation = Observation(
            collector="dns",
            version="1",
            mode="passive",
            source_uri="dns://api.example.dev?token=must-not-leak",
            retrieved_at="2026-08-06T08:30:00Z",
            raw_sha256="7" * 64,
            properties={"answer_count": 1},
        )
        dns_coverage = Coverage(
            subject_id=Subject("domain", "api.example.dev").id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at="2026-08-06T08:29:59Z",
            finished_at="2026-08-06T08:30:00Z",
            evidence_ids=(dns_observation.id,),
            scope={"domain": "api.example.dev", "record_types": ["A", "AAAA"]},
            gaps=("CNAME chains were not collected.",),
            details="One bounded lookup completed.",
        )
        relationships = (
            Relationship(
                self.records["artifact"].id,
                "contains-native-string",
                native_strings.id,
                {},
            ),
            Relationship(dns_domain.id, "resolves-to", address.id, {}),
            Relationship(web_domain.id, "exposes", service.id, {"secret": "hidden"}),
            Relationship(
                service.id,
                "presents-certificate",
                certificate.id,
                {"secret": "hidden"},
            ),
            Relationship(dns_domain.id, "resolves-to", decoy.id, {}),
            Relationship(web_domain.id, "unrelated", decoy.id, {}),
        )
        with CaseStore.open(self.workspace, "demo") as case:
            for entity in (
                native_strings,
                dns_domain,
                web_domain,
                address,
                service,
                certificate,
                decoy,
            ):
                case.add_entity(entity)
            for relationship in relationships:
                case.add_relationship(relationship)
            case.add_observation(dns_observation)
            case.add_coverage(dns_coverage)

        item = self.repository.artifacts(PageRequest())["items"][0]
        infrastructure = item["infrastructure"]
        self.assertEqual(infrastructure["omitted"], 0)
        self.assertEqual(infrastructure["source_state"], "available")
        self.assertEqual(len(infrastructure["leads"]), 2)
        by_value = {lead["value"]: lead for lead in infrastructure["leads"]}

        recovered = by_value["https://api.example.dev/v1/session"]
        self.assertEqual(recovered["status"], "candidate")
        self.assertEqual(recovered["collection"]["state"], "recorded")
        self.assertEqual(recovered["collection"]["records_omitted"], 0)
        self.assertFalse(recovered["collection"]["truncated"])
        self.assertEqual(
            recovered["collection"]["records"],
            [
                {
                    "id": dns_coverage.id,
                    "capability": "dns.resolve-addresses",
                    "status": "complete",
                    "started_at": "2026-08-06T08:29:59Z",
                    "finished_at": "2026-08-06T08:30:00Z",
                    "evidence_count": 1,
                    "gaps": ["CNAME chains were not collected."],
                    "gaps_omitted": 0,
                }
            ],
        )
        self.assertEqual(
            recovered["source"],
            {"label": "Static string", "location": "file-offset:4812"},
        )
        self.assertEqual(
            [(link["predicate"], link["kind"]) for link in recovered["links"]],
            [
                ("exposes", "web-service"),
                ("presents-certificate", "tls-certificate"),
                ("resolves-to", "ip"),
            ],
        )
        self.assertEqual(recovered["links_omitted"], 0)
        self.assertEqual(
            shlex.split(infrastructure["planned_command"]),
            [
                "resurgam",
                "artifact",
                "pivot-plan",
                "sha256:" + "1" * 64,
                "--case",
                "demo",
                "--collector",
                "dns",
                "--workspace",
                str(self.workspace),
            ],
        )
        self.assertNotIn("planned_command", recovered)

        candidate = by_value["candidate.example.dev"]
        self.assertEqual(candidate["status"], "candidate")
        self.assertEqual(candidate["collection"]["state"], "not-recorded")
        self.assertEqual(candidate["collection"]["records"], [])
        self.assertEqual(candidate["links"], [])
        self.assertEqual(candidate["links_omitted"], 0)

        rendered = canonical(infrastructure)
        self.assertNotIn("must-not-leak", rendered)
        self.assertNotIn("must-not-project", rendered)
        self.assertNotIn("private_key", rendered)
        self.assertNotIn("repository", rendered)
        self.assertNotIn("token=must-not-leak", rendered)

    def test_artifact_infrastructure_uses_coverage_even_without_linked_results(
        self,
    ) -> None:
        hostname = "zero-answer.example.dev"
        native_strings = Entity(
            kind="native-string",
            key="urn:resurgam:native-string:zero-answer",
            label="zero-answer fixture",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "file-offset:6000",
                "records": [
                    {"source": "static", "truncated": False, "value": hostname}
                ],
            },
        )
        domain = Entity("domain", hostname, hostname, {})
        observation = Observation(
            collector="dns",
            version="1",
            mode="passive",
            source_uri=f"dns://{hostname}",
            retrieved_at="2026-08-06T09:00:00Z",
            raw_sha256="8" * 64,
            properties={"answer_count": 0},
        )
        coverage = Coverage(
            subject_id=Subject("domain", hostname).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at="2026-08-06T08:59:59Z",
            finished_at="2026-08-06T09:00:00Z",
            evidence_ids=(observation.id,),
            scope={"domain": hostname, "record_types": ["A", "AAAA"]},
            gaps=("CNAME chains were not collected.",),
            details="The bounded lookup completed with zero A/AAAA answers.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(native_strings)
            case.add_entity(domain)
            case.add_relationship(
                Relationship(
                    self.records["artifact"].id,
                    "contains-native-string",
                    native_strings.id,
                    {},
                )
            )
            case.add_observation(observation)
            case.add_coverage(coverage)

        infrastructure = self.repository.artifacts(PageRequest())["items"][0][
            "infrastructure"
        ]
        lead = infrastructure["leads"][0]
        self.assertEqual(lead["value"], hostname)
        self.assertEqual(lead["status"], "candidate")
        self.assertEqual(lead["collection"]["state"], "recorded")
        self.assertEqual(lead["links"], [])
        self.assertEqual(lead["links_omitted"], 0)
        self.assertEqual(lead["collection"]["records"][0]["status"], "complete")
        self.assertEqual(
            lead["collection"]["records"][0]["finished_at"],
            "2026-08-06T09:00:00Z",
        )

        with mock.patch(
            "resurgam.dashboard.repository.MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_RECORDS",
            0,
        ):
            bounded = self.repository.artifacts(PageRequest())["items"][0][
                "infrastructure"
            ]
        self.assertTrue(bounded["truncated"])
        self.assertTrue(bounded["gaps"])
        self.assertEqual(bounded["leads"][0]["status"], "candidate")
        self.assertEqual(bounded["leads"][0]["collection"]["state"], "unknown")
        self.assertTrue(bounded["leads"][0]["collection"]["truncated"])

    def test_artifact_infrastructure_never_reports_clean_empty_when_source_is_truncated(
        self,
    ) -> None:
        native_strings = Entity(
            kind="native-string",
            key="urn:resurgam:native-string:truncated-empty",
            label="truncated empty fixture",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "file-offset:7000",
                "records": [
                    {
                        "source": "static",
                        "truncated": False,
                        "value": f"not an endpoint {index}",
                    }
                    for index in range(33)
                ],
            },
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(native_strings)
            case.add_relationship(
                Relationship(
                    self.records["artifact"].id,
                    "contains-native-string",
                    native_strings.id,
                    {},
                )
            )

        infrastructure = self.repository.artifacts(PageRequest())["items"][0][
            "infrastructure"
        ]
        self.assertEqual(infrastructure["leads"], [])
        self.assertTrue(infrastructure["truncated"])
        self.assertIn("additional leads may exist", infrastructure["gaps"][0])
        self.assertIsNone(infrastructure["planned_command"])

    def test_artifact_infrastructure_caps_leads_and_reports_omissions(self) -> None:
        native_strings = Entity(
            kind="native-string",
            key="urn:resurgam:native-string:many-fixtures",
            label="many fixture strings",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "file-offset:9000",
                "records": [
                    {
                        "source": "static",
                        "truncated": False,
                        "value": f"lead{index:02d}.example.dev",
                    }
                    for index in range(18)
                ],
            },
        )
        relationship = Relationship(
            self.records["artifact"].id,
            "contains-native-string",
            native_strings.id,
            {},
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(native_strings)
            case.add_relationship(relationship)

        infrastructure = self.repository.artifacts(PageRequest())["items"][0][
            "infrastructure"
        ]

        self.assertEqual(len(infrastructure["leads"]), 16)
        self.assertEqual(infrastructure["omitted"], 2)
        self.assertTrue(infrastructure["truncated"])
        self.assertTrue(infrastructure["gaps"])
        self.assertEqual(
            [lead["value"] for lead in infrastructure["leads"]],
            [f"lead{index:02d}.example.dev" for index in range(16)],
        )

    def test_artifact_infrastructure_caps_allowlisted_links_per_lead(self) -> None:
        hostname = "links.example.dev"
        native_strings = Entity(
            kind="native-string",
            key="urn:resurgam:native-string:many-links",
            label="many linked records",
            properties={
                "artifact_sha256": "1" * 64,
                "coordinate": "file-offset:12000",
                "records": [
                    {
                        "source": "static",
                        "truncated": False,
                        "value": hostname,
                    }
                ],
            },
        )
        domain = Entity("domain", hostname, hostname, {})
        addresses = tuple(
            Entity(
                "ip",
                f"198.51.100.{index}",
                f"198.51.100.{index}",
                {"private": "must-not-project"},
            )
            for index in range(1, 21)
        )
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(native_strings)
            case.add_entity(domain)
            for address in addresses:
                case.add_entity(address)
            case.add_relationship(
                Relationship(
                    self.records["artifact"].id,
                    "contains-native-string",
                    native_strings.id,
                    {},
                )
            )
            for address in addresses:
                case.add_relationship(
                    Relationship(domain.id, "resolves-to", address.id, {})
                )

        first = self.repository.artifacts(PageRequest())["items"][0]["infrastructure"]
        second = self.repository.artifacts(PageRequest())["items"][0]["infrastructure"]

        self.assertEqual(first, second)
        self.assertEqual(first["leads"][0]["status"], "candidate")
        self.assertEqual(first["leads"][0]["collection"]["state"], "not-recorded")
        self.assertEqual(len(first["leads"][0]["links"]), 16)
        self.assertEqual(first["leads"][0]["links_omitted"], 4)
        self.assertEqual(first["leads"][0]["links"][0]["predicate"], "resolves-to")
        self.assertNotIn("must-not-project", canonical(first))

    def test_cursor_is_bound_to_case_endpoint_and_filters(self) -> None:
        first = self.repository.entities(PageRequest(limit=1))
        cursor = first["page"]["next_cursor"]
        self.assertIsInstance(cursor, str)
        second = self.repository.entities(PageRequest(limit=1, cursor=cursor))
        self.assertNotEqual(first["items"], second["items"])

        with self.assertRaisesRegex(DashboardQueryError, "does not match"):
            self.repository.artifacts(PageRequest(limit=1, cursor=cursor))
        with self.assertRaisesRegex(DashboardQueryError, "does not match"):
            self.repository.entities(
                PageRequest(limit=1, cursor=cursor),
                kind="artifact",
            )

    def test_graph_is_bounded_to_overview_or_one_hop(self) -> None:
        overview = self.repository.graph(PageRequest(limit=2))
        self.assertEqual(overview["depth"], 0)
        self.assertLessEqual(len(overview["nodes"]), 2)

        focused = self.repository.graph(
            PageRequest(limit=10),
            focus=self.records["artifact"].id,
            depth=1,
        )
        self.assertEqual(focused["focus"], self.records["artifact"].id)
        self.assertTrue(focused["edges"])
        self.assertIn(
            self.records["artifact"].id,
            {node["id"] for node in focused["nodes"]},
        )
        with self.assertRaisesRegex(DashboardQueryError, "zero or one"):
            self.repository.graph(PageRequest(), depth=2)

    def test_subject_dossier_groups_snapshots_changes_coverage_and_evidence(
        self,
    ) -> None:
        earlier = Entity(
            "domain",
            "example.test",
            "Earlier label",
            {"provider": "system-resolver", "secret": "must-not-project"},
        )
        later = Entity(
            "domain",
            "example.test",
            "Latest label",
            {"provider": "registry", "secret": "still-private"},
        )
        first_evidence = Observation(
            "fixture.first",
            "1",
            "passive",
            "https://example.test/first",
            "2026-08-04T10:00:00+08:00",
            "7" * 64,
        )
        second_evidence = Observation(
            "fixture.second",
            "1",
            "passive",
            "https://example.test/second",
            "2026-08-04T03:00:00Z",
            "8" * 64,
        )
        subject = Subject("domain", "example.test")
        coverage = Coverage(
            subject_id=subject.id,
            capability="web.https-root",
            status="partial",
            started_at="2026-08-04T02:59:59Z",
            finished_at="2026-08-04T03:00:00Z",
            evidence_ids=(second_evidence.id,),
            scope={"url": "https://example.test/", "crawl_depth": 0},
            gaps=("Referenced resources were not fetched.",),
            details="One bounded root request completed.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            for entity, evidence in (
                (earlier, first_evidence),
                (later, second_evidence),
            ):
                case.add_entity(entity)
                case.add_observation(evidence)
                case.link_entity_evidence(entity.id, evidence.id)
            case.add_coverage(coverage)

        dossier = self.repository.subject_dossier(earlier.id)

        self.assertEqual(
            dossier["schema_version"],
            "resurgam.dashboard.subject-dossier.v1",
        )
        self.assertEqual(dossier["subject"]["id"], subject.id)
        self.assertEqual(dossier["subject"]["snapshot_count"], 3)
        self.assertEqual(dossier["latest_observed_at"], "2026-08-04T03:00:00Z")
        provider = next(
            claim
            for claim in dossier["claims"]
            if claim["predicate"] == "property · provider"
        )
        self.assertEqual(provider["value"], "registry")
        self.assertTrue(provider["changed"])
        self.assertEqual(dossier["counts"]["changed_claims"], 2)
        self.assertGreaterEqual(dossier["counts"]["redacted_claims"], 2)
        self.assertEqual(dossier["coverage"][0]["status"], "partial")
        self.assertEqual(
            dossier["coverage"][0]["scope"],
            {"url": "https://example.test/", "crawl_depth": 0},
        )
        self.assertEqual(
            dossier["coverage"][0]["evidence_ids"],
            [second_evidence.id],
        )
        rendered = canonical(dossier)
        self.assertNotIn("must-not-project", rendered)
        self.assertNotIn("still-private", rendered)

    def test_subject_dossier_rejects_unknown_or_malformed_entities(self) -> None:
        for entity_id in ("bad", "entity_" + "f" * 64):
            with (
                self.subTest(entity_id=entity_id),
                self.assertRaises(DashboardQueryError) as raised,
            ):
                self.repository.subject_dossier(entity_id)
            self.assertEqual(raised.exception.status, 404)

    def test_subject_dossier_enforces_selected_subject_source_bounds(self) -> None:
        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_DOSSIER_SOURCE_CLAIMS",
                0,
            ),
            self.assertRaises(DashboardQueryError) as raised,
        ):
            self.repository.subject_dossier(self.records["artifact"].id)

        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(raised.exception.code, "subject_too_large")

    def test_analysis_and_tool_run_are_whitelisted_summaries(self) -> None:
        analyses = self.repository.analyses(PageRequest())
        analysis = analyses["items"][0]
        self.assertEqual(analysis["status"], "complete")
        self.assertEqual(analysis["artifact_id"], self.records["artifact"].id)
        ecosystem = analysis["ecosystem"]
        self.assertTrue(ecosystem["applicable"])
        self.assertEqual(ecosystem["packages"][0]["name"], "owned-ui")
        self.assertEqual(ecosystem["dependencies"][0]["scope"], "runtime")
        self.assertEqual(
            ecosystem["technologies"][0]["basis"],
            "declared-dependency",
        )
        container = analysis["container"]
        self.assertEqual(container["images"][0]["layout"], "docker-save")
        self.assertEqual(container["images"][0]["volumes"], ["/data"])
        self.assertEqual(container["images"][0]["platform_basis"], "configuration")
        self.assertEqual(
            container["diagnostics"][0]["code"],
            "command-secret-redacted",
        )
        mobile = analysis["mobile"]
        self.assertEqual(mobile["application"]["bundle_id"], "dev.example.demo")
        self.assertEqual(mobile["limits_hit"], ["reported-path-limit"])
        self.assertEqual(mobile["skipped_records_omitted"], 2)
        self.assertNotIn("output_path", canonical(analysis))
        self.assertNotIn("private-image", canonical(analysis))
        self.assertNotIn("must-not-leak", canonical(analysis))

        tool_runs = self.repository.tool_runs(PageRequest())
        tool = tool_runs["items"][0]
        self.assertEqual(tool["tool"], "resurgam.static")
        self.assertEqual(tool["status"], "complete")
        self.assertTrue(tool["receipt_available"])
        self.assertNotIn("prefix", canonical(tool))
        self.assertNotIn("private-image", canonical(tool))

    def test_comparisons_project_a_bounded_decision_record(self) -> None:
        comparison = _comparison_entity(self.records)
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(comparison)

        response = self.repository.comparisons(PageRequest())

        self.assertEqual(
            response["schema_version"],
            "resurgam.dashboard.comparisons-page.v1",
        )
        item = response["items"][0]
        self.assertEqual(item["id"], comparison.id)
        self.assertEqual(item["report_sha256"], "0" * 64)
        self.assertEqual(
            item["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertEqual(item["question_status"], "context-only")
        self.assertEqual(item["dimensions"][1]["change_status"], "not-compared")
        methodology = item["dimensions"][0]["methodology"]
        self.assertEqual(methodology["status"], "comparable")
        self.assertEqual(
            methodology["baseline"]["analyzers"][0],
            {
                "name": "resurgam.ecosystem-manifest",
                "version": "2",
                "tool_sha256": "5" * 64,
                "limits_sha256": "6" * 64,
            },
        )
        self.assertFalse(methodology["baseline"]["truncated"])
        self.assertEqual(item["changes"][0]["before"], {"version": "1.0.0"})
        self.assertEqual(
            item["change_counts"],
            {
                "observed": 3,
                "retained": 1,
                "retained_serialized_bytes": 512,
            },
        )
        self.assertTrue(item["truncated"]["changes"])
        self.assertIsNone(item["verification"])
        self.assertNotIn("must-not-project", canonical(response))

    def test_comparisons_normalize_legacy_v1_outcomes(self) -> None:
        comparison = _comparison_entity(self.records)
        for suffix, legacy_status in (
            ("changed", "material-change-observed"),
            ("matched", "no-material-change-observed"),
        ):
            properties = dict(comparison.properties)
            properties["schema_version"] = "resurgam.artifact-comparison.v1"
            properties.pop("question_status", None)
            properties.pop("change_counts", None)
            properties["dimensions"] = [
                {key: value for key, value in dimension.items() if key != "methodology"}
                for dimension in properties["dimensions"]
            ]
            properties["disposition"] = {
                **properties["disposition"],
                "status": legacy_status,
            }
            with CaseStore.open(self.workspace, "demo") as case:
                case.add_entity(
                    Entity(
                        kind="artifact-comparison",
                        key=f"urn:resurgam:artifact-comparison:legacy:{suffix}",
                        label=f"legacy comparison {suffix}",
                        properties=properties,
                    )
                )

        response = self.repository.comparisons(PageRequest())
        projected = {item["label"]: item for item in response["items"]}

        self.assertEqual(
            projected["legacy comparison changed"]["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertEqual(
            projected["legacy comparison matched"]["disposition"]["status"],
            "no-observed-field-delta",
        )
        self.assertEqual(
            projected["legacy comparison changed"]["question_status"],
            "context-only",
        )
        self.assertEqual(
            projected["legacy comparison matched"]["question_status"],
            "context-only",
        )
        self.assertEqual(
            projected["legacy comparison changed"]["change_counts"],
            {
                "observed": 1,
                "retained": 1,
                "retained_serialized_bytes": None,
            },
        )
        self.assertEqual(
            projected["legacy comparison changed"]["dimensions"][0]["methodology"][
                "status"
            ],
            "unavailable",
        )

    def test_comparison_methodology_analyzers_are_bounded(self) -> None:
        comparison = _comparison_entity(self.records)
        properties = dict(comparison.properties)
        dimensions = [dict(dimension) for dimension in properties["dimensions"]]
        methodology = dict(dimensions[0]["methodology"])
        baseline = dict(methodology["baseline"])
        baseline["analyzers"] = [
            {
                "name": f"owned-analyzer-{index}",
                "version": "1",
                "tool_sha256": f"{index:064x}",
                "limits_sha256": "8" * 64,
                "private": "must-not-project",
            }
            for index in range(20)
        ]
        methodology["baseline"] = baseline
        dimensions[0]["methodology"] = methodology
        properties["dimensions"] = dimensions
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(
                Entity(
                    kind="artifact-comparison",
                    key="urn:resurgam:artifact-comparison:bounded-methodology",
                    label="bounded methodology comparison",
                    properties=properties,
                )
            )

        response = self.repository.comparisons(PageRequest())
        item = response["items"][0]
        analyzers = item["dimensions"][0]["methodology"]["baseline"]["analyzers"]

        self.assertEqual(len(analyzers), 8)
        self.assertEqual(analyzers[-1]["name"], "owned-analyzer-7")
        self.assertTrue(item["dimensions"][0]["methodology"]["baseline"]["truncated"])
        self.assertNotIn("must-not-project", canonical(response))

    def test_comparison_change_projection_balances_dimensions(self) -> None:
        comparison = _comparison_entity(self.records)
        properties = dict(comparison.properties)
        changes = []
        for dimension, count in (
            ("artifact", 2),
            ("shipped-files", 18),
            ("composition", 1),
        ):
            for index in range(count):
                changes.append(
                    {
                        "id": f"change-{dimension}-{index}",
                        "dimension": dimension,
                        "kind": "modified",
                        "subject": {
                            "kind": "artifact-member",
                            "key": f"{dimension}:{index}",
                            "label": f"{dimension} {index}",
                        },
                        "before": {"sha256": "1" * 64},
                        "after": {"sha256": "2" * 64},
                        "evidence_ids": [],
                    }
                )
        properties["changes"] = changes
        properties["change_counts"] = {
            "observed": 21,
            "retained": 21,
            "retained_serialized_bytes": 8_192,
        }
        properties["truncated"] = {"changes": False}
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(
                Entity(
                    kind="artifact-comparison",
                    key="urn:resurgam:artifact-comparison:balanced",
                    label="balanced comparison",
                    properties=properties,
                )
            )

        response = self.repository.comparisons(PageRequest())
        projected = response["items"][0]
        projected_dimensions = [change["dimension"] for change in projected["changes"]]

        self.assertEqual(len(projected_dimensions), 12)
        self.assertEqual(
            projected_dimensions[:5],
            ["artifact", "shipped-files", "composition", "artifact", "shipped-files"],
        )
        self.assertEqual(projected_dimensions.count("composition"), 1)
        self.assertEqual(projected_dimensions.count("artifact"), 2)
        self.assertEqual(projected_dimensions.count("shipped-files"), 9)
        self.assertTrue(projected["truncated"]["changes"])

    def test_comparison_pages_stay_below_the_api_response_ceiling(self) -> None:
        comparison = _comparison_entity(self.records)
        escape_heavy_gap = "\0" * 512
        oversized_dimensions = [
            {
                "id": f"dimension-{index}",
                "label": "bounded dimension",
                "change_status": "not-compared",
                "coverage_status": "unavailable",
                "counts": {"added": 0, "removed": 0, "modified": 0},
                "evidence_ids": [f"observation-{item}" for item in range(8)],
                "gaps": [escape_heavy_gap for _ in range(8)],
            }
            for index in range(16)
        ]
        with CaseStore.open(self.workspace, "demo") as case:
            for index in range(11):
                properties = dict(comparison.properties)
                properties["dimensions"] = oversized_dimensions
                case.add_entity(
                    Entity(
                        kind="artifact-comparison",
                        key=f"urn:resurgam:artifact-comparison:bounded:{index}",
                        label=f"bounded comparison {index}",
                        properties=properties,
                    )
                )

        response = self.repository.comparisons(PageRequest(limit=500))

        self.assertEqual(response["page"]["limit"], 10)
        self.assertEqual(response["page"]["returned"], 10)
        self.assertIsNotNone(response["page"]["next_cursor"])
        self.assertLess(
            len((canonical(response) + "\n").encode("utf-8")), 2 * 1024 * 1024
        )
        for item in response["items"]:
            self.assertEqual(item["dimensions"], [])
            self.assertTrue(item["truncated"]["dimensions"])

    def test_page_limits_fail_closed(self) -> None:
        for limit in (0, 501, True, 1.5, "1"):
            with self.subTest(limit=limit):
                with self.assertRaises(DashboardQueryError):
                    PageRequest(limit=limit)  # type: ignore[arg-type]
        for cursor in (False, 1, b"cursor"):
            with self.subTest(cursor=cursor):
                with self.assertRaises(DashboardQueryError):
                    PageRequest(cursor=cursor)  # type: ignore[arg-type]


class DashboardServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.workspace = root / "workspace"
        self.records = _create_case(self.workspace)
        self.assets = root / "assets"
        (self.assets / "assets").mkdir(parents=True)
        (self.assets / "index.html").write_text(
            '<!doctype html><div id="root"></div><script src="./assets/app.js"></script>',
            encoding="utf-8",
        )
        (self.assets / "assets" / "app.js").write_text(
            "document.body.dataset.ready = 'yes';",
            encoding="utf-8",
        )
        self.server = create_dashboard_server(
            self.workspace,
            "demo",
            token=TOKEN,
            assets_root=self.assets,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_static_assets_are_local_hardened_and_do_not_contain_token(self) -> None:
        status, headers, payload = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(TOKEN.encode("ascii"), payload)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["server"], "ResurgamDashboard/1")
        self.assertNotIn("access-control-allow-origin", headers)

        status, _, javascript = self._request("GET", "/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn(b"dataset.ready", javascript)

    def test_api_requires_token_exact_host_and_same_origin(self) -> None:
        path = "/api/v1/cases/demo"
        status, _, body = self._request("GET", path)
        self.assertEqual(status, 401)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "unauthorized")

        status, _, _ = self._request(
            "GET",
            path,
            headers={"Authorization": f"Bearer {TOKEN}", "Origin": "https://evil.test"},
        )
        self.assertEqual(status, 403)

        status, _, _ = self._request_with_host(
            "GET",
            path,
            host="evil.test",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        self.assertEqual(status, 421)

        status, _, body = self._request(
            "GET",
            path,
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Origin": self.server.origin,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(strict_json_loads(body)["case"]["case_slug"], "demo")

    def test_api_rejects_other_cases_mutation_and_invalid_queries(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        status, _, body = self._request("GET", "/api/v1/cases/sibling", headers=headers)
        self.assertEqual(status, 404)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "case_not_found")

        status, response_headers, _ = self._request(
            "POST", "/api/v1/cases/demo", headers=headers
        )
        self.assertEqual(status, 405)
        self.assertEqual(response_headers["allow"], "GET, HEAD")

        for query in ("limit=0", "limit=501", "unknown=x", "limit=2&limit=3"):
            with self.subTest(query=query):
                status, _, _ = self._request(
                    "GET",
                    f"/api/v1/cases/demo/entities?{query}",
                    headers=headers,
                )
                self.assertEqual(status, 400)

    def test_investigation_api_is_authenticated_get_only_and_query_free(self) -> None:
        path = "/api/v1/cases/demo/investigation"
        status, _, body = self._request("GET", path)
        self.assertEqual(status, 401)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "unauthorized")

        headers = {"Authorization": f"Bearer {TOKEN}"}
        database = self.workspace / "cases" / "demo" / "case.sqlite3"
        before = _sha256(database)
        status, _, body = self._request("GET", path, headers=headers)
        self.assertEqual(status, 200)
        response = strict_json_loads(body)
        self.assertEqual(
            response["schema_version"],
            "resurgam.dashboard.investigation.v1",
        )
        self.assertEqual(response["target"]["label"], "demo")
        self.assertLess(len(body), 2 * 1024 * 1024)
        self.assertEqual(_sha256(database), before)

        status, response_headers, _ = self._request("POST", path, headers=headers)
        self.assertEqual(status, 405)
        self.assertEqual(response_headers["allow"], "GET, HEAD")

        status, _, body = self._request("GET", f"{path}?limit=1", headers=headers)
        self.assertEqual(status, 400)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "unexpected_query",
        )

    def test_api_exposes_only_semantic_case_bound_ghidra_routes(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        analysis_id = self.records["analysis"].id
        reader = mock.Mock()
        reader.function_summaries.return_value = {
            "schema_version": "resurgam.dashboard.ghidra-functions.v1",
            "analysis_id": analysis_id,
            "result_sha256": "2" * 64,
            "items": [],
            "page": {
                "offset": 4,
                "limit": 2,
                "returned": 0,
                "total": 4,
                "next_offset": None,
            },
        }
        with mock.patch(
            "resurgam.dashboard.server.GhidraDocuments.for_analysis",
            return_value=reader,
        ):
            status, _, body = self._request(
                "GET",
                (
                    f"/api/v1/cases/demo/analyses/{analysis_id}"
                    "/ghidra/functions?offset=4&limit=2"
                ),
                headers=headers,
            )
        self.assertEqual(status, 200)
        self.assertEqual(
            strict_json_loads(body)["schema_version"],
            "resurgam.dashboard.ghidra-functions.v1",
        )
        reader.function_summaries.assert_called_once_with(offset=4, limit=2)
        self.server.ghidra_readers.clear()

        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/analyses/{analysis_id}/ghidra/functions",
            headers=headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "ghidra_document_unavailable",
        )

        status, _, _ = self._request(
            "GET",
            f"/api/v1/cases/demo/analyses/{analysis_id}/ghidra/files/private",
            headers=headers,
        )
        self.assertEqual(status, 404)

    def test_api_exposes_a_bounded_subject_dossier(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        entity_id = self.records["artifact"].id
        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/entities/{entity_id}/dossier",
            headers=headers,
        )
        self.assertEqual(status, 200)
        dossier = strict_json_loads(body)
        self.assertEqual(
            dossier["schema_version"],
            "resurgam.dashboard.subject-dossier.v1",
        )
        self.assertEqual(dossier["subject"]["kind"], "artifact")
        rendered = canonical(dossier)
        self.assertNotIn("/private/secret/artifact", rendered)

        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/entities/{entity_id}/dossier?unexpected=1",
            headers=headers,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "unexpected_query",
        )

    def test_api_requests_do_not_modify_case_database(self) -> None:
        database = self.workspace / "cases" / "demo" / "case.sqlite3"
        before = _sha256(database)
        headers = {"Authorization": f"Bearer {TOKEN}"}
        for endpoint in (
            "",
            "/entities?limit=1",
            "/graph?limit=10",
            "/artifacts",
            "/analyses",
            "/comparisons",
            "/investigation",
            "/findings",
            "/observations",
            "/tool-runs",
            f"/entities/{self.records['artifact'].id}/dossier",
        ):
            status, _, _ = self._request(
                "GET", f"/api/v1/cases/demo{endpoint}", headers=headers
            )
            self.assertEqual(status, 200, endpoint)
        self.assertEqual(_sha256(database), before)

    def test_contextual_assistant_is_authenticated_bounded_and_non_mutating(self) -> None:
        assistant = mock.Mock()
        assistant.status.return_value = {
            "schema_version": "resurgam.assistant.status.v1",
            "available": True,
            "configured": True,
            "provider": "openai",
            "model": "fixture-model",
            "keyring": "fixture-keyring",
            "setup": [
                "resurgam ai configure --provider openai",
                "resurgam ai status",
            ],
            "privacy": "No case data is sent until a question is submitted.",
        }
        assistant.chat.return_value = {
            "schema_version": "resurgam.assistant.answer.v1",
            "authoritative": False,
            "answer": "The finding remains an analyst-assessed candidate.",
            "citations": [
                {
                    "id": "S2",
                    "kind": "findings",
                    "label": "Assessed findings",
                    "locator": {"view": "findings"},
                }
            ],
            "follow_up_questions": ["Which evidence supports it?"],
            "model": "fixture-model",
        }
        self.server.assistant_service = assistant
        headers = {
            "Authorization": f"Bearer {TOKEN}",
            "Origin": self.server.origin,
        }
        database = self.workspace / "cases" / "demo" / "case.sqlite3"
        before = _sha256(database)

        status, _, body = self._request(
            "GET",
            "/api/v1/cases/demo/assistant/status",
            headers=headers,
        )
        self.assertEqual(status, 200)
        self.assertTrue(strict_json_loads(body)["configured"])
        assistant.chat.assert_not_called()

        status, _, body = self._request(
            "GET",
            "/api/v1/cases/demo/assistant/context?view=findings",
            headers=headers,
        )
        self.assertEqual(status, 200)
        context = strict_json_loads(body)
        self.assertEqual(context["schema_version"], "resurgam.assistant.context.v1")
        self.assertEqual(context["context_label"], "Findings")
        self.assertEqual([source["id"] for source in context["sources"]], ["S1", "S2", "S3"])
        assistant.chat.assert_not_called()

        request = canonical(
            {
                "context": {"view": "findings"},
                "history": [],
                "question": "What is actually established?",
            }
        ).encode("utf-8")
        status, _, body = self._request(
            "POST",
            "/api/v1/cases/demo/assistant/chat",
            headers={**headers, "Content-Type": "application/json"},
            body=request,
        )
        self.assertEqual(status, 200)
        answer = strict_json_loads(body)
        self.assertFalse(answer["authoritative"])
        self.assertEqual(answer["context_label"], "Findings")
        call = assistant.chat.call_args.kwargs
        self.assertEqual(call["question"], "What is actually established?")
        self.assertEqual(call["history"], [])
        self.assertEqual([source.identifier for source in call["sources"]], ["S1", "S2", "S3"])
        transmitted = canonical([source.prompt_record() for source in call["sources"]])
        self.assertNotIn("/private/secret", transmitted)
        self.assertNotIn("token=secret", transmitted)
        self.assertEqual(_sha256(database), before)

    def test_assistant_chat_rejects_ambiguous_or_unbounded_input_before_provider(self) -> None:
        assistant = mock.Mock()
        self.server.assistant_service = assistant
        path = "/api/v1/cases/demo/assistant/chat"
        headers = {
            "Authorization": f"Bearer {TOKEN}",
            "Origin": self.server.origin,
            "Content-Type": "application/json",
        }
        duplicate = (
            b'{"context":{"view":"review"},"history":[],"question":"one",'
            b'"question":"two"}'
        )
        status, _, body = self._request(
            "POST",
            path,
            headers=headers,
            body=duplicate,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "invalid_assistant_request",
        )

        invalid_context = canonical(
            {
                "context": {"view": "review", "browser_content": "send everything"},
                "history": [],
                "question": "Explain",
            }
        ).encode("utf-8")
        status, _, body = self._request(
            "POST",
            path,
            headers=headers,
            body=invalid_context,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "invalid_assistant_context",
        )

        valid = canonical(
            {
                "context": {"view": "review"},
                "history": [],
                "question": "Explain",
            }
        ).encode("utf-8")
        status, _, body = self._request_with_raw_headers(
            "POST",
            path,
            headers=[
                ("Host", f"127.0.0.1:{self.server.server_address[1]}"),
                ("Authorization", f"Bearer {TOKEN}"),
                ("Authorization", f"Bearer {TOKEN}"),
                ("Origin", self.server.origin),
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(valid))),
            ],
            body=valid,
        )
        self.assertEqual(status, 401)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "unauthorized")
        assistant.chat.assert_not_called()

    def test_head_and_asset_path_attacks_are_bounded(self) -> None:
        status, headers, body = self._request("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["content-length"]), 0)

        status, _, _ = self._request("GET", "/assets/%2e%2e/index.html")
        self.assertEqual(status, 404)

        outside = Path(self.temporary.name) / "outside"
        outside.write_text("secret", encoding="utf-8")
        link = self.assets / "assets" / "link.js"
        link.symlink_to(outside)
        status, _, body = self._request("GET", "/assets/link.js")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        hardlink = self.assets / "assets" / "hard.js"
        os.link(outside, hardlink)
        status, _, body = self._request("GET", "/assets/hard.js")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        nested = self.assets / "assets" / "nested"
        nested.symlink_to(Path(self.temporary.name))
        status, _, body = self._request("GET", "/assets/nested/outside")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        status, _, _ = self._request("GET", "/assets/missing.js")
        self.assertEqual(status, 404)

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return (
                response.status,
                {name.lower(): value for name, value in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()

    def _request_with_host(
        self,
        method: str,
        path: str,
        *,
        host: str,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        try:
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host)
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            return (
                response.status,
                {name.lower(): value for name, value in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()

    def _request_with_raw_headers(
        self,
        method: str,
        path: str,
        *,
        headers: list[tuple[str, str]],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        try:
            connection.putrequest(method, path, skip_host=True)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            return (
                response.status,
                {name.lower(): value for name, value in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()


class DashboardCliTests(unittest.TestCase):
    def test_parser_exposes_dashboard_command(self) -> None:
        arguments = build_parser().parse_args(
            ["dashboard", "--case", "demo", "--no-open"]
        )
        self.assertEqual(arguments.case, "demo")
        self.assertTrue(arguments.no_open)

    def test_cli_prints_launch_url_and_closes_server(self) -> None:
        fake = mock.Mock()
        fake.launch_url = f"http://127.0.0.1:1234/?case=demo#token={TOKEN}"
        arguments = build_parser().parse_args(
            ["dashboard", "--case", "demo", "--no-open"]
        )
        output = io.StringIO()
        with (
            mock.patch(
                "resurgam.cli.dashboard.create_dashboard_server",
                return_value=fake,
            ),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(run_dashboard(arguments), 0)
        fake.serve_forever.assert_called_once_with(poll_interval=0.25)
        fake.server_close.assert_called_once_with()
        self.assertIn("local intake, inspection, and review", output.getvalue())


def _create_case(workspace: Path) -> dict[str, Entity]:
    artifact = Entity(
        kind="artifact",
        key="urn:sha256:" + "1" * 64,
        label="owned fixture",
        properties={
            "sha256": "1" * 64,
            "format": "elf",
            "architecture": "x86-64",
            "size": 123,
            "stored_path": "/private/secret/artifact",
        },
    )
    analysis = Entity(
        kind="analysis",
        key="urn:resurgam:analysis:" + "2" * 64,
        label="owned analysis",
        properties={
            "artifact_sha256": "1" * 64,
            "result_sha256": "2" * 64,
            "output_sha256": "3" * 64,
            "output_path": "/private/secret/output",
            "analyzer_results": [
                {
                    "analyzer_name": "resurgam.static",
                    "analyzer_version": "1",
                    "status": "complete",
                    "requested_capabilities": ["artifact.static-inventory"],
                    "completed_capabilities": ["artifact.static-inventory"],
                    "warnings": [],
                }
            ],
            "ghidra": {"selected": False, "available": False},
            "ecosystem": {
                "selected": True,
                "applicable": True,
                "status": "complete",
                "counts": {
                    "manifests_emitted": 1,
                    "valid_manifests": 1,
                    "invalid_manifests": 0,
                    "packages": 1,
                    "dependency_declarations": 1,
                    "locked_packages": 0,
                    "scripts": 1,
                    "entry_points": 0,
                    "technology_signals": 1,
                    "members_skipped": 0,
                },
                "manifests": [
                    {
                        "id": "6" * 64,
                        "path": "package/package.json",
                        "kind": "npm-package-json",
                        "status": "valid",
                        "sha256": "7" * 64,
                        "diagnostics": [],
                        "unreviewed": "must-not-leak",
                    }
                ],
                "packages": [
                    {
                        "manifest_id": "6" * 64,
                        "ecosystem": "npm",
                        "canonical_name": "owned-ui",
                        "purl": "pkg:npm/owned-ui",
                        "version": "1.0.0",
                        "requires_runtime": ">=22",
                        "private": True,
                    }
                ],
                "dependencies": [
                    {
                        "manifest_id": "6" * 64,
                        "ecosystem": "npm",
                        "canonical_name": "next",
                        "purl": "pkg:npm/next",
                        "scope": "runtime",
                        "declaration": "^15",
                        "optional": False,
                    }
                ],
                "locked_packages": [],
                "scripts": [
                    {
                        "manifest_id": "6" * 64,
                        "name": "build",
                        "target": "next build",
                    }
                ],
                "entry_points": [],
                "technologies": [
                    {
                        "technology": "Next.js",
                        "category": "frontend-framework",
                        "basis": "declared-dependency",
                        "scope": "runtime",
                        "declaration": "^15",
                    }
                ],
                "truncated": {},
                "warnings": [],
                "stop_reason": None,
                "private_field": "must-not-leak",
            },
            "container": {
                "selected": True,
                "status": "complete",
                "counts": {
                    "images": 1,
                    "references": 1,
                    "layers": 1,
                    "environment_keys": 1,
                },
                "images": [
                    {
                        "id": "container-image-1",
                        "layout": "docker-save",
                        "references": ["example/demo:1.0"],
                        "image_digest": None,
                        "digest_basis": "configuration-diff-ids",
                        "config_digest": "sha256:" + "8" * 64,
                        "created": "2026-08-03T00:00:00Z",
                        "platform": {
                            "architecture": "amd64",
                            "os": "linux",
                            "variant": None,
                            "basis": "configuration",
                        },
                        "runtime": {
                            "entrypoint": ["python3"],
                            "cmd": ["-m", "demo"],
                            "env_keys": ["API_TOKEN"],
                            "working_dir": "/app",
                            "user": "65532",
                            "ports": ["8000/tcp"],
                            "volumes": ["/data"],
                            "secret": "must-not-leak",
                        },
                        "layers": [],
                    }
                ],
                "gaps": ["rootfs-filesystem-not-projected"],
                "diagnostics": [
                    {
                        "code": "command-secret-redacted",
                        "location": "config.Cmd[1]",
                        "message": "recognised command value was redacted",
                    }
                ],
                "limits_hit": [],
                "warnings": [],
                "stop_reason": None,
            },
            "mobile": {
                "selected": True,
                "status": "partial",
                "platform": "ios",
                "packaging": "ipa",
                "counts": {
                    "metadata_documents": 1,
                    "extensions": 0,
                    "frameworks": 1,
                    "native_libraries": 0,
                    "dex_files": 0,
                    "android_modules": 0,
                    "members_skipped": 1,
                },
                "application": {
                    "bundle_id": "dev.example.demo",
                    "display_name": "Demo",
                    "version": "2.1.0",
                    "build_version": "42",
                    "minimum_os": "17.0",
                    "executable": "DemoBin",
                    "url_schemes": ["demo"],
                    "permissions": {
                        "usage_description_keys": ["NSCameraUsageDescription"],
                        "values": "must-not-leak",
                    },
                    "ats": {"status": "declared"},
                    "background_modes": [],
                },
                "security": {
                    "signing": {
                        "status": "evidence-present",
                        "validation": "not-performed",
                    },
                    "main_executable_encryption": {"status": "unknown"},
                },
                "frameworks": [{"path": "Payload/Demo.app/Frameworks/Demo.framework"}],
                "native_libraries": [],
                "dex_files": [],
                "extensions": [],
                "gaps": ["signature-validity-not-verified"],
                "limits_hit": ["reported-path-limit"],
                "skipped_records_omitted": 2,
                "warnings": [],
                "stop_reason": "reported-path-limit",
            },
            "tool_runs": [
                {
                    "analyzer": "resurgam.static",
                    "execution_kind": "in-process",
                    "receipt_sha256": "4" * 64,
                    "analyzer_metadata": {"version": "1"},
                    "receipt": {
                        "status": "complete",
                        "image": "private-image:latest",
                        "isolation": {
                            "backend": "in-process",
                            "isolated": False,
                            "network_disabled": False,
                            "read_only_root": False,
                        },
                        "stdout": {
                            "sha256": "5" * 64,
                            "total_bytes": 9,
                            "captured_bytes": 9,
                            "prefix": "sensitive output",
                            "truncated": False,
                        },
                    },
                }
            ],
        },
    )
    domain = Entity(
        kind="domain",
        key="example.test",
        label="example.test",
        properties={},
    )
    observation = Observation(
        collector="fixture",
        version="1",
        mode="supplied",
        source_uri="https://example.test/path?token=secret",
        retrieved_at="2026-08-02T00:00:00Z",
        raw_sha256="6" * 64,
        properties={"secret": "do not project"},
    )
    relation = Relationship(
        source_id=artifact.id,
        predicate="analysed-by",
        target_id=analysis.id,
        properties={"output_path": "/secret"},
    )
    finding = Finding(
        title="Owned test finding",
        category="test",
        status="candidate",
        severity="informational",
        entity_ids=(artifact.id,),
        evidence_ids=(observation.id,),
        details="Evidence-backed fixture only.",
    )
    with CaseStore.create(workspace, "demo") as case:
        case.add_entity(artifact)
        case.add_entity(analysis)
        case.add_entity(domain)
        case.add_observation(observation)
        case.add_relationship(relation)
        case.link_entity_evidence(artifact.id, observation.id)
        case.link_relationship_evidence(relation.id, observation.id)
        case.add_finding(finding)
    return {"artifact": artifact, "analysis": analysis, "domain": domain}


def _comparison_entity(records: dict[str, Entity]) -> Entity:
    artifact = records["artifact"]
    analysis = records["analysis"]
    return Entity(
        kind="artifact-comparison",
        key="urn:resurgam:artifact-comparison:" + "9" * 64,
        label="owned release comparison",
        properties={
            "schema_version": "resurgam.artifact-comparison.v2",
            "report_sha256": "0" * 64,
            "question": "What changed in the owned release?",
            "question_status": "context-only",
            "created_at": "2026-08-04T08:00:00Z",
            "status": "partial",
            "baseline": {
                "artifact_id": artifact.id,
                "analysis_id": analysis.id,
                "label": "owned 1.0.0",
                "sha256": "1" * 64,
                "result_sha256": "2" * 64,
                "evidence_ids": [],
                "observed_at": "2026-08-02T00:00:00Z",
            },
            "candidate": {
                "artifact_id": artifact.id,
                "analysis_id": analysis.id,
                "label": "owned 1.1.0",
                "sha256": "3" * 64,
                "result_sha256": "4" * 64,
                "evidence_ids": [],
                "observed_at": "2026-08-03T00:00:00Z",
            },
            "disposition": {
                "status": "observed-field-delta",
                "summary": "One declared package version changed.",
                "caveat": "Runtime behavior was not compared.",
            },
            "dimensions": [
                {
                    "id": "composition",
                    "label": "Declared composition",
                    "change_status": "changed",
                    "coverage_status": "complete",
                    "counts": {"added": 0, "removed": 0, "modified": 1},
                    "evidence_ids": [],
                    "methodology": {
                        "status": "comparable",
                        "baseline": {
                            "sha256": "7" * 64,
                            "analyzers": [
                                {
                                    "name": "resurgam.ecosystem-manifest",
                                    "version": "2",
                                    "tool_sha256": "5" * 64,
                                    "limits_sha256": "6" * 64,
                                    "private": "must-not-project",
                                }
                            ],
                            "private": "must-not-project",
                        },
                        "candidate": {
                            "sha256": "7" * 64,
                            "analyzers": [
                                {
                                    "name": "resurgam.ecosystem-manifest",
                                    "version": "2",
                                    "tool_sha256": "5" * 64,
                                    "limits_sha256": "6" * 64,
                                }
                            ],
                        },
                    },
                    "gaps": [],
                },
                {
                    "id": "behavior",
                    "label": "Runtime behavior",
                    "change_status": "not-compared",
                    "coverage_status": "unavailable",
                    "counts": {"added": 0, "removed": 0, "modified": 0},
                    "evidence_ids": [],
                    "methodology": {
                        "status": "not-run",
                        "baseline": None,
                        "candidate": None,
                    },
                    "gaps": ["No execution corpus was run."],
                },
            ],
            "changes": [
                {
                    "id": "change_" + "a" * 64,
                    "dimension": "package",
                    "kind": "modified",
                    "subject": {
                        "kind": "package",
                        "key": "pkg:pypi/owned",
                        "label": "owned",
                    },
                    "before": {"version": "1.0.0"},
                    "after": {"version": "1.1.0"},
                    "evidence_ids": [],
                    "private": "must-not-project",
                }
            ],
            "change_counts": {
                "observed": 3,
                "retained": 1,
                "retained_serialized_bytes": 512,
            },
            "verification": None,
            "next_steps": [
                {
                    "capability": "behavior.differential",
                    "reason": "Run an owned corpus.",
                    "command": (
                        "resurgam verify BASELINE CANDIDATE --cases CASES.json"
                    ),
                }
            ],
            "truncated": {"changes": False},
            "private": "must-not-project",
        },
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(64 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value: object) -> str:
    from resurgam._json import canonical_json

    return canonical_json(value)


if __name__ == "__main__":
    unittest.main()
