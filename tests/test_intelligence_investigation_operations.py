from __future__ import annotations

import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from resurgam._json import canonical_json
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.investigation import build_coverage_ledger
from resurgam.intelligence.investigation_operations import (
    INVESTIGATION_CAPABILITY,
    INVESTIGATION_SUBJECT_KIND,
    plan_case_investigation,
    report_case_investigation,
    run_case_investigation,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)

FIXED_TIME = datetime(2026, 8, 7, 9, 0, tzinfo=timezone.utc)
FIXED_TIMESTAMP = "2026-08-07T09:00:00Z"
DOMAIN = "example.test"
ARTIFACT_SHA256 = "sha256:" + ("c" * 64)
ADDRESS = "192.0.2.10"
PACKAGE_PURL = "pkg:npm/next"
VULNERABILITY = "CVE-2026-12345"


def _clock() -> datetime:
    return FIXED_TIME


class _FakeDNSCollector:
    """A deterministic stand-in that never touches a resolver."""

    metadata = CollectorMetadata(
        name="dns.system-resolver",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="Deterministic no-network DNS fixture.",
    )

    def __init__(self, *, during_collect: Any = None) -> None:
        self.during_collect = during_collect
        self.selector_calls: list[tuple[str, tuple[str, ...], str | None]] = []
        self.collected_seeds: list[Entity] = []

    def select(
        self,
        seed_kind: str,
        requested: tuple[str, ...],
        github_token: str | None,
    ) -> tuple[Collector, ...]:
        self.selector_calls.append((seed_kind, tuple(requested), github_token))
        return (self,)  # type: ignore[return-value]

    def collect(self, seed: Entity) -> CollectionBatch:
        self.collected_seeds.append(seed)
        if self.during_collect is not None:
            self.during_collect()
        payload = (
            canonical_json({"addresses": [ADDRESS], "domain": seed.key}) + "\n"
        ).encode("utf-8")
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=f"urn:test:dns:{seed.key}",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(payload).hexdigest(),
            properties={"answer_count": 1},
        )
        address = Entity("ip", ADDRESS, ADDRESS, {"version": 4})
        coverage = Coverage(
            subject_id=Subject(seed.kind, seed.key).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"record_types": ["A"], "resolver": "fixture"},
            gaps=("CNAME chains and DNS TTLs were not collected.",),
            details="Resolved one fixture domain without network access.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            entities=(address,),
            relationships=(
                Relationship(seed.id, "resolves-to", address.id, {}),
            ),
            coverage=(coverage,),
            raw_payload=payload,
            raw_media_type="application/json",
        )


class _FailingDNSCollector(_FakeDNSCollector):
    def collect(self, seed: Entity) -> CollectionBatch:
        self.collected_seeds.append(seed)
        raise ValueError("fixture resolver refused the query")


class _CertificateTransparencyFixture:
    metadata = CollectorMetadata(
        name="certificate.transparency-crtsh",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="Deterministic no-network certificate-log fixture.",
    )

    def collect(self, seed: Entity) -> CollectionBatch:
        payload = (canonical_json({"names": [seed.key]}) + "\n").encode("utf-8")
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=f"urn:test:crtsh:{seed.key}",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(payload).hexdigest(),
            properties={"certificate_count": 1},
        )
        coverage = Coverage(
            subject_id=Subject(seed.kind, seed.key).id,
            capability="certificate.transparency-enumeration",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"provider": "fixture"},
            gaps=("Certificate issuance is not current existence.",),
            details="Enumerated one fixture certificate-log name.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            coverage=(coverage,),
            raw_payload=payload,
            raw_media_type="application/json",
        )


class _OSVPackageFixture:
    """A deterministic stand-in for the OSV package query; never network."""

    metadata = CollectorMetadata(
        name="vulnerability.osv-package",
        version="3",
        seed_kinds=("package", "package-version"),
        mode="passive",
        network_required=True,
        description="Deterministic no-network OSV package-query fixture.",
    )

    def collect(self, seed: Entity) -> CollectionBatch:
        payload = (canonical_json({"vulns": [VULNERABILITY]}) + "\n").encode("utf-8")
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri="https://api.osv.dev/v1/query",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(payload).hexdigest(),
            properties={"advisory_count": 1},
        )
        package = Entity("package", seed.key, "next", {"ecosystem": "npm"})
        vulnerability = Entity("vulnerability", VULNERABILITY, VULNERABILITY, {})
        coverage = Coverage(
            subject_id=Subject(package.kind, package.key).id,
            capability="vulnerability.osv-package-query",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"provider": "fixture", "queried_version": None},
            gaps=(
                "Advisories were matched by package identity only; the "
                "installed version was not supplied.",
            ),
            details="Queried one fixture package identity without network access.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=package,
            observation=observation,
            entities=(vulnerability,),
            relationships=(
                Relationship(vulnerability.id, "affects", package.id, {}),
            ),
            coverage=(coverage,),
            raw_payload=payload,
            raw_media_type="application/json",
        )


class _RoutingSelector:
    """Return the fixture collector the plan asked for, by provider name."""

    def __init__(self, providers: dict[str, Any]) -> None:
        self.providers = providers
        self.calls: list[tuple[str, tuple[str, ...], str | None]] = []

    def select(
        self,
        seed_kind: str,
        requested: tuple[str, ...],
        github_token: str | None,
    ) -> tuple[Collector, ...]:
        self.calls.append((seed_kind, tuple(requested), github_token))
        collector = self.providers.get(requested[0])
        if collector is None:
            raise ValueError(f"unknown fixture collector: {requested[0]!r}")
        return (collector,)


class CaseInvestigationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)
        self.case = CaseStore.create(self.workspace, "gap driven fixture")
        with self.case.transaction():
            self.case.add_entity(Entity("domain", DOMAIN, DOMAIN, {}))

    def tearDown(self) -> None:
        self.case.close()
        self.temporary.cleanup()

    def _add_artifact(self) -> Entity:
        artifact = Entity(
            "artifact",
            ARTIFACT_SHA256,
            "fixture.bin",
            {"sha256": ARTIFACT_SHA256.removeprefix("sha256:")},
        )
        with self.case.transaction():
            self.case.add_entity(artifact)
        return artifact

    def test_plan_reports_absent_capabilities_without_mutating_the_case(
        self,
    ) -> None:
        before = self.case.export_graph()

        planned = plan_case_investigation(self.case)

        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())
        self.assertEqual(planned["case_slug"], self.case.slug)
        self.assertEqual(
            [step["capability"] for step in planned["plan"]["steps"]],
            [
                "certificate.transparency-enumeration",
                "dns.resolve-addresses",
            ],
        )
        self.assertEqual(
            {step["reason"] for step in planned["plan"]["steps"]},
            {"absent"},
        )
        self.assertEqual(len(planned["plan_digest"]), 64)

    def test_stale_plan_digest_is_rejected_before_any_collector_runs(
        self,
    ) -> None:
        planned = plan_case_investigation(self.case)
        digest = str(planned["plan_digest"])
        fake = _FakeDNSCollector()
        with self.case.transaction():
            self.case.add_entity(Entity("domain", "later.example.test", "later", {}))
        before = self.case.export_graph()

        with self.assertRaisesRegex(
            ValueError,
            "case changed since the approved plan was produced",
        ):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                allow_network=True,
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(fake.selector_calls, [])
        self.assertEqual(fake.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

    def test_every_collector_is_preflighted_before_the_first_network_call(self) -> None:
        certificate_collector = _CertificateTransparencyFixture()
        collect = mock.Mock(wraps=certificate_collector.collect)
        certificate_collector.collect = collect  # type: ignore[method-assign]
        selector = _RoutingSelector(
            {"certificate-transparency": certificate_collector}
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        with self.assertRaisesRegex(ValueError, "unknown fixture collector: 'dns'"):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                allow_network=True,
                collector_selector=selector.select,
                clock=_clock,
            )

        collect.assert_not_called()
        self.assertEqual(self.case.list_coverage(), ())

    def test_network_steps_are_refused_until_they_are_allowed(self) -> None:
        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        refused = run_case_investigation(
            self.case,
            plan_digest=digest,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(refused["executed"], [])
        self.assertEqual(selector.calls, [])
        self.assertEqual(
            sorted(record["capability"] for record in refused["refused"]),
            [
                "certificate.transparency-enumeration",
                "dns.resolve-addresses",
            ],
        )
        self.assertEqual(refused["coverage"][0]["status"], "partial")
        self.assertTrue(
            all(
                gap.startswith("Refused: ")
                for gap in refused["coverage"][0]["gaps"]
            )
        )

        allowed_digest = str(plan_case_investigation(self.case)["plan_digest"])
        allowed = run_case_investigation(
            self.case,
            plan_digest=allowed_digest,
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(
            sorted(record["capability"] for record in allowed["executed"]),
            [
                "certificate.transparency-enumeration",
                "dns.resolve-addresses",
            ],
        )
        self.assertEqual(allowed["refused"], [])
        self.assertEqual(allowed["failed"], [])
        self.assertTrue(
            all(
                record["outcome"]["status"] == "executed"
                and len(record["outcome"]["call_sha256"]) == 64
                for record in allowed["executed"]
            )
        )
        self.assertEqual(
            sorted(call[1][0] for call in selector.calls),
            ["certificate-transparency", "dns"],
        )
        self.assertEqual(
            {call[0] for call in selector.calls},
            {"domain"},
        )
        after = {
            subject.subject_key: {
                state.capability: state.status for state in subject.capabilities
            }
            for subject in build_coverage_ledger(
                self.case.export_graph(),
                self.case.list_coverage(),
            ).subjects
        }
        self.assertEqual(
            after[DOMAIN],
            {
                "certificate.transparency-enumeration": "complete",
                "dns.resolve-addresses": "complete",
            },
        )
        for record in self.case.list_coverage():
            if record.capability not in {
                "certificate.transparency-enumeration",
                "dns.resolve-addresses",
            }:
                continue
            self.assertTrue(
                {
                    "capability_definition_sha256",
                    "capability_call_sha256",
                    "capability_execution_sha256",
                }
                <= set(record.scope)
            )

    def test_analyzer_steps_are_deferred_and_disclosed_as_a_gap(self) -> None:
        self._add_artifact()
        selector = _RoutingSelector({"dns": _FakeDNSCollector()})
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        result = run_case_investigation(
            self.case,
            plan_digest=digest,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(len(result["deferred"]), 1)
        deferred = result["deferred"][0]
        self.assertEqual(deferred["capability"], "analysis.resurgam.static")
        self.assertEqual(deferred["provider_kind"], "analyzer")
        self.assertEqual(
            deferred["command"],
            f"resurgam artifact analyse {ARTIFACT_SHA256} --case {self.case.slug}",
        )
        self.assertIn("not executed by the investigation harness", deferred["detail"])
        self.assertEqual(deferred["reason"], "absent")
        coverage = result["coverage"][0]
        self.assertEqual(coverage["capability"], INVESTIGATION_CAPABILITY)
        self.assertEqual(coverage["status"], "partial")
        self.assertTrue(
            any(
                gap.startswith("Deferred: analysis.resurgam.static")
                and deferred["command"] in gap
                for gap in coverage["gaps"]
            )
        )
        stored = {
            record.capability: record for record in self.case.list_coverage()
        }
        self.assertIn(INVESTIGATION_CAPABILITY, stored)
        self.assertEqual(
            stored[INVESTIGATION_CAPABILITY].subject_id,
            Subject(INVESTIGATION_SUBJECT_KIND, self.case.slug).id,
        )

    def test_a_failing_collector_does_not_abort_the_successful_batches(
        self,
    ) -> None:
        failing = _FailingDNSCollector()
        selector = _RoutingSelector(
            {
                "dns": failing,
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        result = run_case_investigation(
            self.case,
            plan_digest=digest,
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(
            [record["capability"] for record in result["executed"]],
            ["certificate.transparency-enumeration"],
        )
        self.assertEqual(
            [record["capability"] for record in result["failed"]],
            ["dns.resolve-addresses"],
        )
        self.assertIn(
            "fixture resolver refused the query",
            result["failed"][0]["detail"],
        )
        self.assertTrue(
            result["failed"][0]["detail"].startswith("ValueError: ")
        )
        self.assertEqual(result["failed"][0]["reason"], "absent")
        self.assertEqual(len(failing.collected_seeds), 1)
        stored = {record.capability for record in self.case.list_coverage()}
        self.assertEqual(
            stored,
            {
                "certificate.transparency-enumeration",
                "dns.resolve-addresses",
                INVESTIGATION_CAPABILITY,
            },
        )
        harness = next(
            record
            for record in self.case.list_coverage()
            if record.capability == INVESTIGATION_CAPABILITY
        )
        self.assertEqual(harness.status, "partial")
        self.assertTrue(
            any(gap.startswith("Failed: dns.resolve-addresses") for gap in harness.gaps)
        )

    def test_identical_failures_are_bounded_and_fingerprinted(self) -> None:
        selector = _RoutingSelector(
            {
                "dns": _FailingDNSCollector(),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        first_plan = plan_case_investigation(self.case)
        run_case_investigation(
            self.case,
            plan_digest=str(first_plan["plan_digest"]),
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )

        first_retry = plan_case_investigation(self.case)
        dns = next(
            step
            for step in first_retry["plan"]["steps"]
            if step["capability"] == "dns.resolve-addresses"
        )
        self.assertEqual(dns["reason"], "failed")
        failed_coverage = next(
            record
            for record in self.case.list_coverage()
            if record.capability == "dns.resolve-addresses"
        )
        self.assertEqual(
            set(failed_coverage.scope)
            & {
                "capability_definition_sha256",
                "capability_call_sha256",
                "capability_execution_sha256",
            },
            {
                "capability_definition_sha256",
                "capability_call_sha256",
                "capability_execution_sha256",
            },
        )

        run_case_investigation(
            self.case,
            plan_digest=str(first_retry["plan_digest"]),
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )
        blocked = plan_case_investigation(self.case)
        dns_state = next(
            state
            for subject in blocked["ledger"]["subjects"]
            if subject["subject_kind"] == "domain"
            for state in subject["capabilities"]
            if state["capability"] == "dns.resolve-addresses"
        )
        self.assertEqual(dns_state["disposition"], "blocked")
        self.assertEqual(dns_state["attempts"], 2)
        self.assertNotIn(
            "dns.resolve-addresses",
            {step["capability"] for step in blocked["plan"]["steps"]},
        )

    def test_a_concurrent_modification_prevents_the_commit(self) -> None:
        def mutate() -> None:
            with self.case.transaction():
                self.case.add_entity(
                    Entity("case-marker", "concurrent", "concurrent", {})
                )

        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(during_collect=mutate),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        with self.assertRaisesRegex(
            ValueError,
            "case graph changed before the approved collection commit",
        ):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                allow_network=True,
                collector_selector=selector.select,
                clock=_clock,
            )

        self.assertEqual(self.case.list_coverage(), ())

    def test_coverage_only_change_prevents_the_approved_commit(self) -> None:
        payload = b"concurrency anchor\n"
        anchor = Observation(
            collector="fixture.anchor",
            version="1",
            mode="supplied",
            source_uri="urn:test:coverage-anchor",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(payload).hexdigest(),
            properties={},
        )
        with self.case.transaction():
            self.case.add_observation(anchor)

        concurrent = Coverage(
            subject_id=Subject("domain", DOMAIN).id,
            capability="fixture.concurrent-coverage",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(anchor.id,),
            scope={"fixture": "coverage-only"},
            gaps=(),
            details="Concurrent coverage-only fixture.",
        )

        def mutate_coverage_only() -> None:
            with self.case.transaction():
                self.case.add_coverage(concurrent)

        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(during_collect=mutate_coverage_only),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        planned = plan_case_investigation(self.case)
        before_graph = self.case.export_graph()

        with self.assertRaisesRegex(
            ValueError,
            "case coverage changed before the approved collection commit",
        ):
            run_case_investigation(
                self.case,
                plan_digest=str(planned["plan_digest"]),
                allow_network=True,
                collector_selector=selector.select,
                clock=_clock,
            )

        self.assertEqual(self.case.export_graph(), before_graph)
        self.assertEqual(self.case.list_coverage(), (concurrent,))

    def test_executed_capabilities_leave_nothing_to_replan(self) -> None:
        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])
        run_case_investigation(
            self.case,
            plan_digest=digest,
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )

        replanned = plan_case_investigation(self.case)

        self.assertEqual(replanned["plan"]["steps"], [])
        self.assertEqual(replanned["ledger"]["counts"]["open_capabilities"], 0)
        self.assertEqual(replanned["ledger"]["counts"]["complete"], 2)
        report = report_case_investigation(self.case)
        self.assertEqual(report["unknown"]["counts"]["open_capabilities"], 0)
        self.assertEqual(
            sorted(
                record["gap"]
                for record in report["unknown"]["recorded_gaps"]
            ),
            [
                "CNAME chains and DNS TTLs were not collected.",
                "Certificate issuance is not current existence.",
            ],
        )

    def test_the_executed_step_bound_defers_the_remainder(self) -> None:
        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(),
                "certificate-transparency": _CertificateTransparencyFixture(),
            }
        )
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        result = run_case_investigation(
            self.case,
            plan_digest=digest,
            allow_network=True,
            max_steps=1,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(len(result["executed"]), 1)
        self.assertEqual(len(result["skipped"]), 1)
        self.assertEqual(
            result["skipped"][0]["capability"],
            "dns.resolve-addresses",
        )
        self.assertEqual(result["coverage"][0]["status"], "partial")
        self.assertTrue(
            any(
                gap.startswith("Skipped: dns.resolve-addresses")
                for gap in result["coverage"][0]["gaps"]
            )
        )
        self.assertNotEqual(
            result["ledger_digest_before"],
            result["ledger_digest_after"],
        )

    def test_a_package_surface_is_planned_and_closed_by_the_osv_query(
        self,
    ) -> None:
        package = Entity(
            "package",
            PACKAGE_PURL,
            "next",
            {"ecosystem": "npm", "purl": PACKAGE_PURL},
        )
        with self.case.transaction():
            self.case.add_entity(package)
        selector = _RoutingSelector(
            {
                "dns": _FakeDNSCollector(),
                "certificate-transparency": _CertificateTransparencyFixture(),
                "osv-package": _OSVPackageFixture(),
            }
        )

        planned = plan_case_investigation(self.case)

        package_states = [
            state
            for subject in planned["ledger"]["subjects"]
            if subject["subject_kind"] == "package"
            for state in subject["capabilities"]
        ]
        self.assertEqual(
            [(state["capability"], state["status"]) for state in package_states],
            [("vulnerability.osv-package-query", "absent")],
        )
        step = next(
            item
            for item in planned["plan"]["steps"]
            if item["capability"] == "vulnerability.osv-package-query"
        )
        self.assertEqual(step["provider"], "osv-package")
        self.assertEqual(step["subject_key"], PACKAGE_PURL)
        self.assertTrue(step["network_required"])
        self.assertEqual(
            step["command"],
            f"resurgam collect package {PACKAGE_PURL} --case {self.case.slug} "
            "--collector osv-package",
        )

        result = run_case_investigation(
            self.case,
            plan_digest=str(planned["plan_digest"]),
            allow_network=True,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertIn(
            "vulnerability.osv-package-query",
            {record["capability"] for record in result["executed"]},
        )
        replanned = plan_case_investigation(self.case)
        closed = [
            state
            for subject in replanned["ledger"]["subjects"]
            if subject["subject_kind"] == "package"
            for state in subject["capabilities"]
        ]
        self.assertEqual(
            [(state["capability"], state["status"]) for state in closed],
            [("vulnerability.osv-package-query", "complete")],
        )
        self.assertNotIn(
            "vulnerability.osv-package-query",
            {step["capability"] for step in replanned["plan"]["steps"]},
        )

    def test_a_package_step_is_refused_without_network_permission(self) -> None:
        with self.case.transaction():
            self.case.add_entity(
                Entity("package", PACKAGE_PURL, "next", {"ecosystem": "npm"})
            )
        selector = _RoutingSelector({"osv-package": _OSVPackageFixture()})
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        result = run_case_investigation(
            self.case,
            plan_digest=digest,
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertIn(
            "vulnerability.osv-package-query",
            {record["capability"] for record in result["refused"]},
        )
        self.assertEqual(selector.calls, [])

    def test_run_arguments_are_type_strict(self) -> None:
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        with self.assertRaisesRegex(ValueError, "lowercase SHA-256"):
            run_case_investigation(self.case, plan_digest="not-a-digest")
        with self.assertRaises(TypeError):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                max_steps=True,
            )
        with self.assertRaises(ValueError):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                max_steps=0,
            )
        with self.assertRaises(TypeError):
            run_case_investigation(
                self.case,
                plan_digest=digest,
                allow_network="yes",  # type: ignore[arg-type]
            )
        self.assertEqual(self.case.list_coverage(), ())

    def test_a_prefixed_digest_is_accepted(self) -> None:
        selector = _RoutingSelector({"dns": _FakeDNSCollector()})
        digest = str(plan_case_investigation(self.case)["plan_digest"])

        result = run_case_investigation(
            self.case,
            plan_digest=f"sha256:{digest}",
            collector_selector=selector.select,
            clock=_clock,
        )

        self.assertEqual(result["plan_digest"], digest)


if __name__ == "__main__":
    unittest.main()
