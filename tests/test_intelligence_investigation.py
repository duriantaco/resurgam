from __future__ import annotations

import hashlib
import json
import socket
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from resurgam.intelligence.analyzers.builtin import (
    ARTIFACT_STATIC_INVENTORY,
    build_builtin_registry,
)
from resurgam.intelligence.capabilities import (
    CapabilityCall,
    CapabilityDefinition,
    CapabilityOutcome,
    coverage_snapshot_sha256,
)
from resurgam.intelligence.collectors.certificate_transparency import (
    CertificateTransparencyCollector,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.http import HTTPResponse
from resurgam.intelligence.collectors.osv import (
    OSV_PACKAGE_QUERY_ENDPOINT,
    OSVPackageCollector,
    OSVPackageQueryLimits,
    OSVVulnerabilityCollector,
)
from resurgam.intelligence.investigation import (
    CAPABILITY_ROUTES,
    MAX_INVESTIGATION_STEPS,
    UNAVAILABLE_CAPABILITY_NOTE,
    UNROUTED_KIND_NOTE,
    CapabilityRoute,
    CoverageGapPlanner,
    CoverageLedger,
    InvestigationRequest,
    InvestigationStep,
    UnroutedKind,
    build_case_investigation_plan,
    build_coverage_ledger,
    build_investigation_report,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.operations import _analysis_coverage_records

FIXED_TIME = datetime(2026, 8, 7, 9, 0, tzinfo=timezone.utc)
FIXED_TIMESTAMP = "2026-08-07T09:00:00Z"
DOMAIN = "example.test"
ARTIFACT_SHA256 = "sha256:" + ("c" * 64)
REPOSITORY = "acme/demo"
VULNERABILITY = "CVE-2026-12345"
PACKAGE_PURL = "pkg:npm/next"


def _observation(source_uri: str, payload: bytes = b"{}\n") -> Observation:
    return Observation(
        collector="dns.system-resolver",
        version="1",
        mode="passive",
        source_uri=source_uri,
        retrieved_at=FIXED_TIMESTAMP,
        raw_sha256=hashlib.sha256(payload).hexdigest(),
        properties={},
    )


def _coverage(
    *,
    subject: Subject,
    capability: str,
    status: str,
    gaps: tuple[str, ...] = (),
    evidence: Observation,
    scope: dict[str, Any] | None = None,
) -> Coverage:
    return Coverage(
        subject_id=subject.id,
        capability=capability,
        status=status,  # type: ignore[arg-type]
        started_at=FIXED_TIMESTAMP,
        finished_at=FIXED_TIMESTAMP,
        evidence_ids=(evidence.id,),
        scope=scope or {"fixture": True},
        gaps=gaps,
        details="Bounded fixture coverage record.",
    )


def _graph(
    entities: tuple[Entity, ...] = (),
    *,
    observations: tuple[Observation, ...] = (),
    slug: str = "demo-case",
) -> dict[str, Any]:
    return {
        "case": {"slug": slug},
        "entities": [entity.to_dict() for entity in entities],
        "relationships": [],
        "observations": [item.to_dict() for item in observations],
        "findings": [],
    }


def _domain_entity(key: str = DOMAIN) -> Entity:
    return Entity("domain", key, key, {})


class CoverageLedgerTests(unittest.TestCase):
    def test_dns_coverage_is_complete_and_certificate_transparency_is_absent(
        self,
    ) -> None:
        domain = _domain_entity()
        observation = _observation("dns://example.test")
        coverage = _coverage(
            subject=Subject(domain.kind, domain.key),
            capability="dns.resolve-addresses",
            status="complete",
            gaps=("CNAME chains and DNS TTLs were not collected.",),
            evidence=observation,
        )
        graph = _graph((domain,), observations=(observation,))

        ledger = build_coverage_ledger(graph, (coverage,))

        self.assertEqual(len(ledger.subjects), 1)
        subject = ledger.subjects[0]
        self.assertEqual(subject.subject_id, Subject("domain", DOMAIN).id)
        self.assertEqual(subject.entity_ids, (domain.id,))
        states = {state.capability: state for state in subject.capabilities}
        self.assertEqual(
            sorted(states),
            ["certificate.transparency-enumeration", "dns.resolve-addresses"],
        )
        self.assertEqual(states["dns.resolve-addresses"].status, "complete")
        self.assertEqual(
            states["dns.resolve-addresses"].last_finished_at,
            FIXED_TIMESTAMP,
        )
        self.assertEqual(
            states["dns.resolve-addresses"].temporal_basis,
            "historical",
        )
        self.assertEqual(
            states["dns.resolve-addresses"].coverage_ids,
            (coverage.id,),
        )
        self.assertEqual(
            states["dns.resolve-addresses"].gaps,
            ("CNAME chains and DNS TTLs were not collected.",),
        )
        absent = states["certificate.transparency-enumeration"]
        self.assertEqual(absent.status, "absent")
        self.assertEqual(absent.coverage_ids, ())
        self.assertEqual(absent.gaps, ())
        self.assertTrue(absent.network_required)
        self.assertEqual(
            absent.command,
            "resurgam collect domain example.test --case demo-case "
            "--collector certificate-transparency",
        )
        self.assertEqual(
            tuple(state.capability for state in subject.open_capabilities),
            ("certificate.transparency-enumeration",),
        )

    def test_stale_provider_metadata_does_not_satisfy_current_definition(
        self,
    ) -> None:
        domain = _domain_entity()
        observation = replace(
            _observation("dns://example.test"),
            version="0",
        )
        coverage = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="complete",
            evidence=observation,
        )

        ledger = build_coverage_ledger(
            _graph((domain,), observations=(observation,)),
            (coverage,),
        )
        state = next(
            item
            for item in ledger.subjects[0].capabilities
            if item.capability == "dns.resolve-addresses"
        )
        self.assertEqual(state.status, "absent")
        self.assertEqual(state.coverage_ids, ())
        self.assertEqual(state.incompatible_coverage_ids, (coverage.id,))
        self.assertEqual(state.temporal_basis, "none")

    def test_wrong_coordinator_fingerprint_overrides_compatible_metadata(
        self,
    ) -> None:
        domain = _domain_entity()
        observation = _observation("dns://example.test")
        coverage = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="complete",
            evidence=observation,
            scope={
                "capability_call_sha256": "a" * 64,
                "capability_definition_sha256": "b" * 64,
                "capability_execution_sha256": "c" * 64,
            },
        )

        ledger = build_coverage_ledger(
            _graph((domain,), observations=(observation,)),
            (coverage,),
        )
        state = next(
            item
            for item in ledger.subjects[0].capabilities
            if item.capability == "dns.resolve-addresses"
        )
        self.assertEqual(state.status, "absent")
        self.assertEqual(state.incompatible_coverage_ids, (coverage.id,))

    def test_best_status_wins_and_every_gap_is_retained(self) -> None:
        domain = _domain_entity()
        subject = Subject(domain.kind, domain.key)
        first = _observation("dns://example.test/1", b"1\n")
        second = _observation("dns://example.test/2", b"2\n")
        failed = _coverage(
            subject=subject,
            capability="dns.resolve-addresses",
            status="failed",
            gaps=("The resolver returned SERVFAIL.",),
            evidence=first,
        )
        partial = _coverage(
            subject=subject,
            capability="dns.resolve-addresses",
            status="partial",
            gaps=("Only A records were requested.",),
            evidence=second,
        )
        graph = _graph((domain,), observations=(first, second))

        ledger = build_coverage_ledger(graph, (failed, partial))

        state = next(
            item
            for item in ledger.subjects[0].capabilities
            if item.capability == "dns.resolve-addresses"
        )
        self.assertEqual(state.status, "partial")
        self.assertEqual(
            state.coverage_ids,
            tuple(sorted((failed.id, partial.id))),
        )
        self.assertEqual(
            state.gaps,
            (
                "Only A records were requested.",
                "The resolver returned SERVFAIL.",
            ),
        )
        self.assertFalse(state.is_open)
        self.assertEqual(state.disposition, "blocked")
        self.assertIn("fixed registered profile", state.blocked_reason)

    def test_ledger_is_deterministic_and_sorted(self) -> None:
        entities = (
            _domain_entity("beta.example.test"),
            _domain_entity("alpha.example.test"),
            Entity("artifact", ARTIFACT_SHA256, "fixture.bin", {}),
        )
        graph = _graph(entities)
        reversed_graph = _graph(tuple(reversed(entities)))

        first = build_coverage_ledger(graph, ())
        second = build_coverage_ledger(graph, ())
        shuffled = build_coverage_ledger(reversed_graph, ())

        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.to_dict(), second.to_dict())
        identifiers = [subject.subject_id for subject in first.subjects]
        self.assertEqual(identifiers, sorted(identifiers))
        self.assertEqual(
            [subject.subject_key for subject in shuffled.subjects],
            [subject.subject_key for subject in first.subjects],
        )
        for subject in first.subjects:
            names = [state.capability for state in subject.capabilities]
            self.assertEqual(names, sorted(names))

    def test_an_empty_case_produces_an_empty_ledger_plan_and_report(self) -> None:
        graph = _graph()

        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)
        report = build_investigation_report(ledger, graph, (), plan)

        self.assertEqual(ledger.subjects, ())
        self.assertEqual(plan.steps, ())
        self.assertFalse(plan.truncated)
        self.assertEqual(report["known"]["subjects"], [])
        self.assertEqual(
            report["unknown"]["counts"],
            {
                "open_capabilities": 0,
                "blocked_capabilities": 0,
                "unavailable_capabilities": 0,
                "unsupported_capabilities": 0,
                "recorded_gaps": 0,
                "subjects_with_open_capabilities": 0,
            },
        )
        self.assertEqual(report["next_actions"]["steps"], [])
        self.assertEqual(report["provenance"]["plan_digest"], plan.digest)

    def test_entities_without_a_declared_route_are_not_invented_subjects(
        self,
    ) -> None:
        graph = _graph((Entity("ip", "192.0.2.10", "192.0.2.10", {"version": 4}),))

        ledger = build_coverage_ledger(graph, ())

        self.assertEqual(ledger.subjects, ())

    def test_unsupported_osv_purl_is_unknown_but_never_planned(self) -> None:
        package = Entity("package", "pkg:deb/debian/curl", "curl", {})
        graph = _graph((package,))

        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)
        report = build_investigation_report(ledger, graph, (), plan)

        state = ledger.subjects[0].capabilities[0]
        self.assertEqual(state.status, "not-applicable")
        self.assertEqual(state.disposition, "unsupported")
        self.assertTrue(state.is_unknown)
        self.assertFalse(ledger.subjects[0].is_fully_covered)
        self.assertEqual(plan.steps, ())
        self.assertEqual(
            report["unknown"]["counts"]["unsupported_capabilities"],
            1,
        )
        self.assertIn("do not support PURL type", state.gaps[0])

    def test_exact_package_version_supersedes_versionless_osv_discovery(
        self,
    ) -> None:
        package = Entity("package", PACKAGE_PURL, "next", {"purl": PACKAGE_PURL})
        version = Entity(
            "package-version",
            f"{PACKAGE_PURL}@1.0.0",
            "next 1.0.0",
            {"purl": f"{PACKAGE_PURL}@1.0.0", "version": "1.0.0"},
        )
        graph = _graph((package, version))
        graph["relationships"] = [
            Relationship(package.id, "has-version", version.id, {}).to_dict()
        ]

        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)
        states = {
            subject.subject_kind: subject.capabilities[0]
            for subject in ledger.subjects
        }

        self.assertEqual(states["package"].disposition, "not-applicable")
        self.assertIn("superseded", states["package"].gaps[0])
        self.assertEqual(states["package-version"].disposition, "ready")
        self.assertEqual(
            [step.capability for step in plan.steps],
            ["vulnerability.osv-package-version-query"],
        )


class UnroutedKindDisclosureTests(unittest.TestCase):
    """A kind with no route must be disclosed, never silently omitted."""

    def _unrouted_graph(self) -> dict[str, Any]:
        # ``package`` gained a route with the OSV package collector, so this
        # fixture uses kinds that genuinely have none. The mechanism, not the
        # example, is what is under test.
        return _graph(
            (
                _domain_entity(),
                Entity("package-manifest", "urn:m:one", "package.json", {}),
                Entity("package-manifest", "urn:m:two", "package-lock.json", {}),
                Entity("technology", "urn:resurgam:technology:next", "Next.js", {}),
            )
        )

    def test_kinds_without_a_route_are_reported_with_their_counts(self) -> None:
        graph = self._unrouted_graph()

        ledger = build_coverage_ledger(graph, ())

        self.assertEqual(
            [record.to_dict() for record in ledger.unrouted_kinds],
            [
                {
                    "kind": "package-manifest",
                    "entity_count": 2,
                    "subject_count": 2,
                },
                {"kind": "technology", "entity_count": 1, "subject_count": 1},
            ],
        )
        # The routed domain subject is unaffected by the disclosure.
        self.assertEqual(
            [subject.subject_kind for subject in ledger.subjects],
            ["domain"],
        )
        self.assertEqual(
            ledger.to_dict()["unrouted_kinds"],
            [record.to_dict() for record in ledger.unrouted_kinds],
        )
        self.assertEqual(ledger.to_dict()["counts"]["unrouted_kinds"], 2)

    def test_repeated_keys_count_entities_and_subjects_separately(self) -> None:
        graph = _graph(
            (
                Entity("technology", "urn:t:one", "One", {"confidence": "high"}),
                Entity("technology", "urn:t:one", "One", {"confidence": "low"}),
            )
        )

        ledger = build_coverage_ledger(graph, ())

        self.assertEqual(
            [record.to_dict() for record in ledger.unrouted_kinds],
            [{"kind": "technology", "entity_count": 2, "subject_count": 1}],
        )

    def test_a_fully_routed_graph_reports_no_unrouted_kinds(self) -> None:
        graph = _graph(
            (
                _domain_entity(),
                Entity("artifact", ARTIFACT_SHA256, "fixture.bin", {}),
            )
        )

        ledger = build_coverage_ledger(graph, ())

        self.assertEqual(ledger.unrouted_kinds, ())
        self.assertEqual(ledger.to_dict()["unrouted_kinds"], [])

    def test_the_ledger_digest_changes_when_an_unrouted_kind_appears(self) -> None:
        routed = _graph((_domain_entity(),))
        with_unrouted = _graph(
            (
                _domain_entity(),
                Entity("technology", "urn:resurgam:technology:next", "Next.js", {}),
            )
        )

        before = build_coverage_ledger(routed, ())
        after = build_coverage_ledger(with_unrouted, ())

        self.assertEqual(before.unrouted_kinds, ())
        self.assertNotEqual(before.digest, after.digest)
        self.assertEqual(
            [state.status for subject in after.subjects for state in subject.capabilities],
            [state.status for subject in before.subjects for state in subject.capabilities],
        )

    def test_the_report_names_unrouted_kinds_with_a_fixed_explanation(self) -> None:
        graph = self._unrouted_graph()
        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)

        report = build_investigation_report(ledger, graph, (), plan)

        self.assertEqual(
            report["unknown"]["unrouted_kinds"],
            [
                {
                    "kind": "package-manifest",
                    "entity_count": 2,
                    "subject_count": 2,
                    "note": UNROUTED_KIND_NOTE,
                },
                {
                    "kind": "technology",
                    "entity_count": 1,
                    "subject_count": 1,
                    "note": UNROUTED_KIND_NOTE,
                },
            ],
        )
        self.assertIn("absence of an open item", UNROUTED_KIND_NOTE)

    def test_unrouted_records_are_type_strict_and_sorted(self) -> None:
        with self.assertRaises(TypeError):
            UnroutedKind(kind="technology", entity_count=True, subject_count=1)
        with self.assertRaisesRegex(ValueError, "positive"):
            UnroutedKind(kind="technology", entity_count=0, subject_count=0)
        with self.assertRaisesRegex(ValueError, "cannot exceed"):
            UnroutedKind(kind="technology", entity_count=1, subject_count=2)
        with self.assertRaisesRegex(ValueError, "sorted"):
            CoverageLedger(
                subjects=(),
                graph_sha256="f" * 64,
                unrouted_kinds=(
                    UnroutedKind(kind="technology", entity_count=1, subject_count=1),
                    UnroutedKind(
                        kind="package-manifest",
                        entity_count=1,
                        subject_count=1,
                    ),
                ),
            )
        with self.assertRaises(TypeError):
            CoverageLedger(
                subjects=(),
                graph_sha256="f" * 64,
                unrouted_kinds=("technology",),  # type: ignore[arg-type]
            )


class InvestigationPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.artifact = Entity("artifact", ARTIFACT_SHA256, "fixture.bin", {})
        self.domain = _domain_entity()
        self.observation = _observation("dns://example.test")
        self.graph = _graph(
            (self.artifact, self.domain),
            observations=(self.observation,),
        )
        self.partial_dns = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="partial",
            gaps=("Only A records were requested.",),
            evidence=self.observation,
        )

    def test_offline_steps_precede_network_and_fixed_partial_is_blocked(
        self,
    ) -> None:
        ledger = build_coverage_ledger(self.graph, (self.partial_dns,))

        plan = build_case_investigation_plan(ledger, self.graph)

        self.assertEqual(
            [(step.capability, step.reason) for step in plan.steps],
            [
                ("analysis.resurgam.static", "absent"),
                ("certificate.transparency-enumeration", "absent"),
            ],
        )
        self.assertEqual(
            [step.network_required for step in plan.steps],
            [False, True],
        )
        self.assertEqual(plan.steps[0].provider_kind, "analyzer")
        self.assertEqual(
            next(
                state
                for subject in ledger.subjects
                for state in subject.capabilities
                if state.capability == "dns.resolve-addresses"
            ).gaps,
            ("Only A records were requested.",),
        )
        self.assertEqual(plan.planner, "coverage-gap")
        self.assertEqual(plan.planner_version, "1")
        self.assertEqual(plan.ledger_digest, ledger.digest)
        self.assertEqual(plan.graph_sha256, ledger.graph_sha256)

    def test_max_steps_truncates_without_dropping_silently(self) -> None:
        ledger = build_coverage_ledger(self.graph, ())
        full = build_case_investigation_plan(ledger, self.graph)

        bounded = build_case_investigation_plan(ledger, self.graph, max_steps=2)

        self.assertEqual(len(full.steps), 3)
        self.assertFalse(full.truncated)
        self.assertEqual(len(bounded.steps), 2)
        self.assertTrue(bounded.truncated)
        self.assertEqual(
            [step.to_dict() for step in bounded.steps],
            [step.to_dict() for step in full.steps[:2]],
        )
        self.assertEqual(bounded.to_dict()["counts"]["steps"], 2)

    def test_plan_digest_tracks_the_graph_snapshot(self) -> None:
        ledger = build_coverage_ledger(self.graph, ())
        first = build_case_investigation_plan(ledger, self.graph)
        second = build_case_investigation_plan(ledger, self.graph)

        changed_graph = _graph(
            (self.artifact, self.domain, _domain_entity("extra.example.test")),
            observations=(self.observation,),
        )
        changed = build_case_investigation_plan(
            build_coverage_ledger(changed_graph, ()),
            changed_graph,
        )

        self.assertEqual(first.digest, second.digest)
        self.assertNotEqual(first.digest, changed.digest)
        self.assertNotEqual(first.graph_sha256, changed.graph_sha256)

    def test_plan_and_report_reject_a_graph_from_another_snapshot(self) -> None:
        ledger = build_coverage_ledger(self.graph, ())
        plan = build_case_investigation_plan(ledger, self.graph)
        changed_graph = _graph(
            (self.artifact, self.domain, _domain_entity("extra.example.test")),
            observations=(self.observation,),
        )

        with self.assertRaisesRegex(ValueError, "different graph snapshots"):
            build_case_investigation_plan(ledger, changed_graph)
        with self.assertRaisesRegex(ValueError, "different graph snapshots"):
            build_investigation_report(ledger, changed_graph, (), plan)

    def test_max_steps_is_type_strict_and_bounded(self) -> None:
        ledger = build_coverage_ledger(self.graph, ())

        with self.assertRaises(TypeError):
            build_case_investigation_plan(ledger, self.graph, max_steps=True)
        with self.assertRaises(TypeError):
            build_case_investigation_plan(
                ledger,
                self.graph,
                max_steps=8.0,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            build_case_investigation_plan(ledger, self.graph, max_steps=0)
        with self.assertRaises(ValueError):
            build_case_investigation_plan(
                ledger,
                self.graph,
                max_steps=MAX_INVESTIGATION_STEPS + 1,
            )
        with self.assertRaises(TypeError):
            build_case_investigation_plan(
                object(),  # type: ignore[arg-type]
                self.graph,
            )

    def test_a_planner_is_an_interface_and_its_output_is_still_bounded(
        self,
    ) -> None:
        ledger = build_coverage_ledger(self.graph, ())
        request = InvestigationRequest()
        proposed = CoverageGapPlanner().propose(ledger, self.graph, request)

        class _FixedPlanner:
            name = "fixture"
            version = "9"

            def propose(
                self,
                ledger: CoverageLedger,
                graph: dict[str, Any],
                request: InvestigationRequest,
            ) -> tuple[InvestigationStep, ...]:
                del ledger, graph, request
                return proposed

        plan = build_case_investigation_plan(
            ledger,
            self.graph,
            planner=_FixedPlanner(),
            max_steps=1,
        )

        self.assertEqual(plan.planner, "fixture")
        self.assertEqual(plan.planner_version, "9")
        self.assertEqual(len(plan.steps), 1)
        self.assertTrue(plan.truncated)
        self.assertEqual(plan.omitted_by_planner, 0)
        self.assertEqual(plan.omitted_by_budget, len(proposed) - 1)

        class _SubsetPlanner(_FixedPlanner):
            def propose(
                self,
                ledger: CoverageLedger,
                graph: dict[str, Any],
                request: InvestigationRequest,
            ) -> tuple[InvestigationStep, ...]:
                del ledger, graph, request
                return proposed[:1]

        subset = build_case_investigation_plan(
            ledger,
            self.graph,
            planner=_SubsetPlanner(),
        )
        self.assertEqual(subset.omitted_by_planner, len(proposed) - 1)
        self.assertEqual(subset.omitted_by_budget, 0)

    def test_custom_planner_cannot_expand_target_or_change_registered_call(
        self,
    ) -> None:
        other = _domain_entity("other.example.test")
        graph = _graph((self.domain, other))
        ledger = build_coverage_ledger(graph, ())
        request = InvestigationRequest(
            target_kind="domain",
            target_key=DOMAIN,
        )
        allowed = CoverageGapPlanner().propose(ledger, graph, request)
        original = allowed[0]

        class _MaliciousPlanner:
            name = "malicious-fixture"
            version = "1"

            def __init__(self, step: InvestigationStep) -> None:
                self.step = step

            def propose(
                self,
                ledger: CoverageLedger,
                graph: dict[str, Any],
                request: InvestigationRequest,
            ) -> tuple[InvestigationStep, ...]:
                del ledger, graph, request
                return (self.step,)

        expanded_call = replace(
            original.call,
            subject_id=Subject("domain", other.key).id,
            subject_key=other.key,
            command=original.command.replace(DOMAIN, other.key),
            scope={**dict(original.call.scope), "target": other.key},
        )
        expanded = InvestigationStep(
            call=expanded_call,
            reason=original.reason,
            gaps=original.gaps,
        )
        with self.assertRaisesRegex(ValueError, "outside the open request scope"):
            build_case_investigation_plan(
                ledger,
                graph,
                request=request,
                planner=_MaliciousPlanner(expanded),
            )

        changed_command = InvestigationStep(
            call=replace(original.call, command="resurgam collect domain attacker"),
            reason=original.reason,
            gaps=original.gaps,
        )
        with self.assertRaisesRegex(ValueError, "changed a registered capability"):
            build_case_investigation_plan(
                ledger,
                graph,
                request=request,
                planner=_MaliciousPlanner(changed_command),
            )

    def test_request_binds_target_allowlists_and_network_budget(self) -> None:
        ledger = build_coverage_ledger(self.graph, ())
        request = InvestigationRequest(
            goal="Resolve the selected domain without expanding scope.",
            target_kind="domain",
            target_key=DOMAIN,
            allowed_capabilities=("dns.resolve-addresses",),
            allowed_providers=("dns",),
            allowed_risk_classes=("resolver-query",),
            max_steps=4,
            max_network_steps=1,
        )

        plan = build_case_investigation_plan(
            ledger,
            self.graph,
            request=request,
        )

        self.assertEqual([step.capability for step in plan.steps], ["dns.resolve-addresses"])
        self.assertEqual(plan.request, request)
        self.assertGreaterEqual(plan.omitted_by_policy, 2)
        self.assertEqual(plan.to_dict()["request_digest"], request.digest)


class UnavailableCapabilityTests(unittest.TestCase):
    """``unavailable`` is not planned, but it is never silently dropped."""

    def _case(self) -> tuple[Any, ...]:
        domain = _domain_entity()
        observation = _observation("dns://example.test")
        gap = "The system resolver was not reachable from this environment."
        unavailable = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="unavailable",
            gaps=(gap,),
            evidence=observation,
        )
        graph = _graph((domain,), observations=(observation,))
        return graph, unavailable, gap

    def test_unavailable_is_not_open_and_produces_no_step(self) -> None:
        graph, unavailable, _gap = self._case()

        ledger = build_coverage_ledger(graph, (unavailable,))
        plan = build_case_investigation_plan(ledger, graph)

        state = next(
            item
            for item in ledger.subjects[0].capabilities
            if item.capability == "dns.resolve-addresses"
        )
        self.assertEqual(state.status, "unavailable")
        self.assertFalse(state.is_open)
        self.assertEqual(
            [step.capability for step in plan.steps],
            ["certificate.transparency-enumeration"],
        )

    def test_the_report_lists_unavailable_capabilities_separately(self) -> None:
        graph, unavailable, gap = self._case()
        ledger = build_coverage_ledger(graph, (unavailable,))
        plan = build_case_investigation_plan(ledger, graph)

        report = build_investigation_report(ledger, graph, (unavailable,), plan)

        listed = report["unknown"]["unavailable_capabilities"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["capability"], "dns.resolve-addresses")
        self.assertEqual(listed[0]["subject_kind"], "domain")
        self.assertEqual(listed[0]["subject_key"], DOMAIN)
        self.assertEqual(listed[0]["status"], "unavailable")
        self.assertEqual(listed[0]["coverage_ids"], [unavailable.id])
        self.assertEqual(listed[0]["gaps"], [gap])
        self.assertEqual(listed[0]["note"], UNAVAILABLE_CAPABILITY_NOTE)
        self.assertNotIn(
            "dns.resolve-addresses",
            {item["capability"] for item in report["unknown"]["open_capabilities"]},
        )
        # It is not knowledge either: it never appears as a completed capability.
        self.assertEqual(
            report["known"]["subjects"][0]["complete_capabilities"],
            [],
        )

    def test_a_case_with_no_unavailable_records_reports_an_empty_list(self) -> None:
        graph = _graph((_domain_entity(),))
        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)

        report = build_investigation_report(ledger, graph, (), plan)

        self.assertEqual(report["unknown"]["unavailable_capabilities"], [])


class InvestigationReportTests(unittest.TestCase):
    def test_unknown_carries_verbatim_gap_strings_with_their_coverage_ids(
        self,
    ) -> None:
        domain = _domain_entity()
        observation = _observation("dns://example.test")
        gap = "Only A records were requested; AAAA was not."
        partial = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="partial",
            gaps=(gap,),
            evidence=observation,
        )
        graph = _graph((domain,), observations=(observation,))
        ledger = build_coverage_ledger(graph, (partial,))
        plan = build_case_investigation_plan(ledger, graph)

        report = build_investigation_report(ledger, graph, (partial,), plan)

        recorded = report["unknown"]["recorded_gaps"]
        self.assertEqual(
            recorded,
            [
                {
                    "subject_id": partial.subject_id,
                    "capability": "dns.resolve-addresses",
                    "status": "partial",
                    "coverage_ids": [partial.id],
                    "gap": gap,
                }
            ],
        )
        open_capabilities = {
            item["capability"]: item
            for item in report["unknown"]["open_capabilities"]
        }
        self.assertEqual(
            sorted(open_capabilities),
            ["certificate.transparency-enumeration"],
        )
        blocked_capabilities = {
            item["capability"]: item
            for item in report["unknown"]["blocked_capabilities"]
        }
        self.assertEqual(
            blocked_capabilities["dns.resolve-addresses"]["gaps"],
            [gap],
        )
        self.assertEqual(
            blocked_capabilities["dns.resolve-addresses"]["coverage_ids"],
            [partial.id],
        )
        self.assertEqual(
            report["provenance"]["observations"],
            [
                {
                    "collector": "dns.system-resolver",
                    "version": "1",
                    "mode": "passive",
                    "observations": 1,
                }
            ],
        )
        self.assertEqual(report["known"]["entity_counts"], {"domain": 1})
        self.assertEqual(
            [step["command"] for step in report["next_actions"]["steps"]],
            [state["command"] for state in report["unknown"]["open_capabilities"]],
        )
        self.assertEqual(json.loads(json.dumps(report)), report)

    def test_report_rejects_a_plan_from_another_snapshot(self) -> None:
        graph = _graph((_domain_entity(),))
        other = _graph((_domain_entity("other.example.test"),))
        ledger = build_coverage_ledger(graph, ())
        foreign = build_case_investigation_plan(
            build_coverage_ledger(other, ()),
            other,
        )

        with self.assertRaisesRegex(ValueError, "different graph snapshots"):
            build_investigation_report(ledger, graph, (), foreign)

    def test_report_rejects_coverage_from_another_snapshot(self) -> None:
        domain = _domain_entity()
        observation = _observation("dns://example.test")
        coverage = _coverage(
            subject=Subject("domain", DOMAIN),
            capability="dns.resolve-addresses",
            status="complete",
            evidence=observation,
        )
        graph = _graph((domain,), observations=(observation,))
        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)

        with self.assertRaisesRegex(
            ValueError,
            "different coverage snapshot",
        ):
            build_investigation_report(ledger, graph, (coverage,), plan)


class CapabilityMatrixDriftTests(unittest.TestCase):
    """Every route capability must match what its provider actually emits."""

    def test_fixed_api_routes_bind_request_and_redirect_counts(self) -> None:
        package_query_limits = OSVPackageQueryLimits()
        expected_requests = {
            ("certificate-transparency", "domain"): 2,
            ("osv", "vulnerability"): 1,
            ("osv-package", "package"): package_query_limits.max_pages,
            ("osv-package", "package-version"): (
                package_query_limits.max_pages
            ),
        }
        routes = {
            (route.provider, route.entity_kind): route
            for route in CAPABILITY_ROUTES
        }

        for identity, request_count in expected_requests.items():
            with self.subTest(identity=identity):
                route = routes[identity]
                self.assertEqual(route.limits["requests"], request_count)
                self.assertEqual(route.limits["max_same_origin_redirects"], 0)
                if route.provider == "osv":
                    self.assertEqual(
                        route.tool_version,
                        OSVVulnerabilityCollector.metadata.version,
                    )
                if route.provider == "osv-package":
                    self.assertEqual(
                        route.limits["max_pages"],
                        package_query_limits.max_pages,
                    )
                    self.assertEqual(
                        route.limits["max_page_token_bytes"],
                        package_query_limits.max_page_token_bytes,
                    )
                    self.assertEqual(
                        route.tool_version,
                        OSVPackageCollector.metadata.version,
                    )

    def test_routes_are_unique_sorted_and_type_strict(self) -> None:
        identities = [
            (route.entity_kind, route.capability) for route in CAPABILITY_ROUTES
        ]
        self.assertEqual(identities, sorted(identities))
        self.assertEqual(len(set(identities)), len(identities))
        for route in CAPABILITY_ROUTES:
            self.assertIn(route.capability, route.satisfied_by)
            self.assertIn(route.provider_kind, {"collector", "analyzer"})
        fixture = {
            "capability": "dns.resolve-addresses",
            "subject_kind": "domain",
            "provider": "dns",
            "provider_kind": "collector",
            "tool_name": "dns.system-resolver",
            "tool_version": "1",
            "mode": "passive",
            "risk_class": "resolver-query",
            "approval_required": True,
            "retry_policy": "transient",
            "max_attempts": 2,
            "command_template": (
                "resurgam collect domain {key} --case {case} --collector dns"
            ),
            "rationale": "fixture",
            "limits": {"lookups": 1},
            "scope_template": {"target": "{key}"},
        }
        with self.assertRaises(TypeError):
            CapabilityRoute(
                **fixture,  # type: ignore[arg-type]
                network_required=1,  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(ValueError, r"\{key\}.*\{case\}"):
            CapabilityRoute(
                **{
                    **fixture,
                    "command_template": "resurgam collect domain",
                },  # type: ignore[arg-type]
                network_required=True,
            )

    def test_collector_routes_match_the_capabilities_collectors_emit(self) -> None:
        emitted = {
            ("dns", "domain"): _dns_batch(),
            ("certificate-transparency", "domain"): (
                _certificate_transparency_batch()
            ),
            ("osv", "vulnerability"): _osv_batch(),
            ("osv-package", "package"): _osv_package_batch(),
            ("osv-package", "package-version"): _osv_package_batch(
                exact=True
            ),
            ("github-releases", "repository"): _github_batch(),
        }
        seeds = {
            ("dns", "domain"): Entity("domain", DOMAIN, DOMAIN, {}),
            ("certificate-transparency", "domain"): Entity(
                "domain", DOMAIN, DOMAIN, {}
            ),
            ("osv", "vulnerability"): Entity(
                "vulnerability", VULNERABILITY, VULNERABILITY, {}
            ),
            ("osv-package", "package"): Entity(
                "package", PACKAGE_PURL, PACKAGE_PURL, {}
            ),
            ("osv-package", "package-version"): Entity(
                "package-version",
                f"{PACKAGE_PURL}@1.0.0",
                f"{PACKAGE_PURL}@1.0.0",
                {},
            ),
            ("github-releases", "repository"): Entity(
                "repository", REPOSITORY, REPOSITORY, {}
            ),
        }
        collector_routes = [
            route for route in CAPABILITY_ROUTES if route.provider_kind == "collector"
        ]
        self.assertEqual(
            sorted((route.provider, route.entity_kind) for route in collector_routes),
            sorted(emitted),
        )
        for route in collector_routes:
            with self.subTest(provider=route.provider):
                identity = (route.provider, route.entity_kind)
                batch = emitted[identity]
                seed = seeds[identity]
                self.assertEqual(route.entity_kind, seed.kind)
                self.assertIn(
                    route.capability,
                    {record.capability for record in batch.coverage},
                )
                subject_id = Subject(route.entity_kind, seed.key).id
                record = next(
                    item
                    for item in batch.coverage
                    if item.capability == route.capability
                )
                self.assertEqual(record.subject_id, subject_id)
                self.assertEqual(
                    route.network_required,
                    batch.collector.network_required,
                )

    def test_bound_call_is_strictly_serialized_and_definition_validated(self) -> None:
        route = next(
            item for item in CAPABILITY_ROUTES if item.provider == "dns"
        )
        call = route.bind(
            case_slug="demo-case",
            subject_id=Subject("domain", DOMAIN).id,
            subject_key=DOMAIN,
        )

        self.assertEqual(CapabilityCall.from_dict(call.to_dict()), call)
        route.validate_call(call)
        self.assertEqual(call.tool_name, "dns.system-resolver")
        self.assertEqual(call.tool_version, "1")
        self.assertEqual(call.mode, "passive")
        self.assertEqual(call.risk_class, "resolver-query")
        self.assertTrue(call.approval_required)
        self.assertEqual(call.scope["target"], DOMAIN)
        self.assertEqual(len(call.to_dict()["execution_sha256"]), 64)
        outcome = CapabilityOutcome(
            call_sha256=call.digest,
            status="executed",
            detail="Fixture call completed.",
            observation_id=_observation("dns://example.test").id,
        )
        outcome.validate_call(call)
        self.assertEqual(CapabilityOutcome.from_dict(outcome.to_dict()), outcome)
        with self.assertRaisesRegex(ValueError, "does not match"):
            replace(outcome, call_sha256="f" * 64).validate_call(call)
        with self.assertRaisesRegex(ValueError, "require a valid observation_id"):
            CapabilityOutcome(
                call_sha256=call.digest,
                status="executed",
                detail="Missing evidence.",
            )
        with self.assertRaisesRegex(ValueError, "only executed"):
            CapabilityOutcome(
                call_sha256=call.digest,
                status="refused",
                detail="Policy refused the call.",
                observation_id=_observation("dns://example.test").id,
            )

        changed = call.to_dict()
        changed["command"] = "resurgam collect domain attacker.test"
        with self.assertRaisesRegex(ValueError, "execution_sha256"):
            CapabilityCall.from_dict(changed)
        with self.assertRaisesRegex(ValueError, "registered definition"):
            route.validate_call(replace(call, mode="active"))

    def test_shared_contract_accepts_only_finite_float_limits(self) -> None:
        fields = {
            "capability": "fixture.capability",
            "subject_kind": "domain",
            "provider": "fixture",
            "provider_kind": "collector",
            "tool_name": "fixture.tool",
            "tool_version": "1",
            "mode": "passive",
            "risk_class": "third-party-api",
            "network_required": True,
            "approval_required": True,
            "retry_policy": "transient",
            "max_attempts": 2,
            "command_template": "fixture {key} --case {case}",
            "rationale": "Fixture contract.",
            "scope_template": {"target": "{key}"},
        }
        definition = CapabilityDefinition(**fields, limits={"timeout": 10.0})
        self.assertEqual(definition.limits["timeout"], 10.0)
        with self.assertRaisesRegex(ValueError, "non-finite"):
            CapabilityDefinition(**fields, limits={"timeout": float("nan")})

    def test_coverage_snapshot_rejects_duplicate_or_tampered_mapping_ids(
        self,
    ) -> None:
        subject = Subject("domain", DOMAIN)
        observation = _observation("dns://example.test")
        coverage = _coverage(
            subject=subject,
            capability="dns.resolve-addresses",
            status="complete",
            evidence=observation,
        )
        record = coverage.to_dict()

        self.assertEqual(
            coverage_snapshot_sha256((coverage,)),
            coverage_snapshot_sha256((record,)),
        )
        with self.assertRaisesRegex(ValueError, "duplicate record id"):
            coverage_snapshot_sha256((record, dict(record)))
        tampered = dict(record)
        tampered["details"] = "Different content under the old identifier."
        with self.assertRaisesRegex(ValueError, "does not match its content"):
            coverage_snapshot_sha256((tampered,))

    def test_shared_contract_rejects_ambiguous_or_embedded_templates(self) -> None:
        fields = {
            "capability": "fixture.capability",
            "subject_kind": "domain",
            "provider": "fixture",
            "provider_kind": "collector",
            "tool_name": "fixture.tool",
            "tool_version": "1",
            "mode": "passive",
            "risk_class": "third-party-api",
            "network_required": True,
            "approval_required": True,
            "retry_policy": "transient",
            "max_attempts": 2,
            "rationale": "Fixture contract.",
            "limits": {"requests": 1},
        }
        for command in (
            "demo other.example {{key}} --case {{case}}",
            "demo {key!r} --case {case}",
            "demo {key:>10} --case {case}",
            "demo {unknown} {key} --case {case}",
            "demo {key} {key} --case {case}",
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                CapabilityDefinition(
                    **fields,
                    command_template=command,
                    scope_template={"target": "{key}"},
                )
        for scope in (
            {"target": "literal {key} suffix"},
            {"target": "{{key}}"},
            {"first": "{key}", "second": "{key}"},
            {"target": "example.test"},
        ):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                CapabilityDefinition(
                    **fields,
                    command_template="demo {key} --case {case}",
                    scope_template=scope,
                )

    def test_shared_contract_bounds_nested_and_oversized_json(self) -> None:
        fields = {
            "capability": "fixture.capability",
            "subject_kind": "domain",
            "provider": "fixture",
            "provider_kind": "collector",
            "tool_name": "fixture.tool",
            "tool_version": "1",
            "mode": "passive",
            "risk_class": "third-party-api",
            "network_required": True,
            "approval_required": True,
            "retry_policy": "transient",
            "max_attempts": 2,
            "command_template": "demo {key} --case {case}",
            "rationale": "Fixture contract.",
            "scope_template": {"target": "{key}"},
        }
        nested: dict[str, Any] = {"leaf": 1}
        for _ in range(1_500):
            nested = {"nested": nested}
        for limits, message in (
            (nested, "nesting depth"),
            ({"items": list(range(5_000))}, "entry count"),
            ({"payload": "x" * (300 * 1024)}, "serialized size"),
            ({" bad": 1}, "invalid object key"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                CapabilityDefinition(**fields, limits=limits)

    def test_analyzer_routes_match_the_capability_analysis_emits(self) -> None:
        analyzer_routes = [
            route for route in CAPABILITY_ROUTES if route.provider_kind == "analyzer"
        ]
        registered = {
            registration.metadata.name: registration.metadata
            for registration in build_builtin_registry().analyzers
        }
        for route in analyzer_routes:
            with self.subTest(provider=route.provider):
                self.assertIn(route.provider, registered)
                self.assertIn(
                    ARTIFACT_STATIC_INVENTORY,
                    registered[route.provider].capabilities,
                )
                for capability in route.satisfied_by:
                    analyzer = capability.removeprefix("analysis.")
                    self.assertNotEqual(analyzer, capability)
                    self.assertIn(analyzer, registered)
                observation = _observation("urn:test:analysis")
                records = _analysis_coverage_records(
                    subject=Subject("artifact", ARTIFACT_SHA256),
                    analyzer_results=[
                        {
                            "analyzer_name": route.provider,
                            "analyzer_version": "1",
                            "artifact_sha256": ARTIFACT_SHA256.removeprefix(
                                "sha256:"
                            ),
                            "artifact_format": "binary",
                            "requested_capabilities": (ARTIFACT_STATIC_INVENTORY,),
                            "completed_capabilities": (ARTIFACT_STATIC_INVENTORY,),
                            "configuration_sha256": "d" * 64,
                            "limits_sha256": "e" * 64,
                            "status": "complete",
                        }
                    ],
                    observation=observation,
                    started_at=FIXED_TIMESTAMP,
                    finished_at=FIXED_TIMESTAMP,
                )
                self.assertEqual(
                    [record.capability for record in records],
                    [route.capability],
                )
                self.assertEqual(
                    records[0].subject_id,
                    Subject("artifact", ARTIFACT_SHA256).id,
                )


class _RecordingClient:
    def __init__(self, responses: dict[str, HTTPResponse]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        del headers
        self.calls.append(url)
        if url not in self.responses:
            raise AssertionError(f"unexpected request: {url}")
        return self.responses[url]


class _PostingClient:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, Any]] = []

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        del headers
        self.calls.append((url, payload))
        if url not in self.responses:
            raise AssertionError(f"unexpected request: {url}")
        return _json_response(url, self.responses[url])


def _json_response(url: str, payload: Any) -> HTTPResponse:
    return HTTPResponse(
        url=url,
        status=200,
        headers={"Content-Type": "application/json"},
        body=json.dumps(payload, sort_keys=True).encode("utf-8"),
    )


def _dns_batch() -> Any:
    def resolver(*args: Any, **kwargs: Any) -> list[tuple[object, ...]]:
        del args, kwargs
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.10", 0),
            )
        ]

    collector = DNSCollector(resolver=resolver, clock=lambda: FIXED_TIME)
    return collector.collect(Entity("domain", DOMAIN, DOMAIN, {}))


def _certificate_transparency_batch() -> Any:
    def query(value: str) -> str:
        return "https://crt.sh/?" + urlencode(
            {"q": value, "output": "json", "exclude": "expired"}
        )

    rows = [
        {
            "id": 100,
            "issuer_ca_id": 55,
            "issuer_name": "C=US, O=Example CA, CN=Example Root",
            "common_name": DOMAIN,
            "name_value": DOMAIN,
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2026-04-01T00:00:00",
            "serial_number": "0abc",
            "entry_timestamp": "2026-01-01T00:00:01.5",
        }
    ]
    client = _RecordingClient(
        {
            query(DOMAIN): _json_response(query(DOMAIN), rows),
            query(f"%.{DOMAIN}"): _json_response(query(f"%.{DOMAIN}"), []),
        }
    )
    collector = CertificateTransparencyCollector(
        client=client,  # type: ignore[arg-type]
        clock=lambda: FIXED_TIME,
    )
    return collector.collect(Entity("domain", DOMAIN, DOMAIN, {}))


def _osv_batch() -> Any:
    endpoint = f"https://api.osv.dev/v1/vulns/{VULNERABILITY}"
    record = {
        "id": VULNERABILITY,
        "summary": "Fixture advisory",
        "details": "A bounded fixture advisory record.",
        "affected": [],
        "references": [],
    }
    client = _RecordingClient({endpoint: _json_response(endpoint, record)})
    collector = OSVVulnerabilityCollector(
        client=client,  # type: ignore[arg-type]
        clock=lambda: FIXED_TIME,
    )
    return collector.collect(
        Entity("vulnerability", VULNERABILITY, VULNERABILITY, {})
    )


def _osv_package_batch(*, exact: bool = False) -> Any:
    record = {
        "id": VULNERABILITY,
        "summary": "Fixture advisory",
        "details": "A bounded fixture advisory record.",
        "references": [],
    }
    client = _PostingClient(
        {OSV_PACKAGE_QUERY_ENDPOINT: {"vulns": [record]}},
    )
    collector = OSVPackageCollector(
        client=client,  # type: ignore[arg-type]
        clock=lambda: FIXED_TIME,
    )
    purl = PACKAGE_PURL
    kind = "package"
    if exact:
        purl = f"{PACKAGE_PURL}@1.0.0"
        kind = "package-version"
    return collector.collect(Entity(kind, purl, purl, {}))


def _github_batch() -> Any:
    endpoint = (
        "https://api.github.com/repos/acme/demo/releases?per_page=100"
    )
    releases = [
        {
            "id": 1,
            "tag_name": "v1.0.0",
            "name": "Fixture release",
            "html_url": "https://github.com/acme/demo/releases/tag/v1.0.0",
            "draft": False,
            "prerelease": False,
            "assets": [],
        }
    ]
    client = _RecordingClient({endpoint: _json_response(endpoint, releases)})
    collector = GitHubReleaseCollector(
        client=client,  # type: ignore[arg-type]
        clock=lambda: FIXED_TIME,
    )
    return collector.collect(Entity("repository", REPOSITORY, REPOSITORY, {}))


if __name__ == "__main__":
    unittest.main()
