from __future__ import annotations

import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.investigation import (
    InvestigationRequest,
    build_case_investigation_plan,
    build_coverage_ledger,
)
from resurgam.intelligence.investigation_operations import (
    plan_case_investigation,
    run_case_investigation,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.pivot_operations import _pivot_coverage_posture
from resurgam.intelligence.pivots import ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS

FIXED_TIME = datetime(2026, 8, 9, 12, 0, tzinfo=timezone.utc)
FIXED_TIMESTAMP = "2026-08-09T12:00:00Z"


def _observation(source_uri: str) -> Observation:
    payload = b"{}\n"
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
    subject: Subject,
    observation: Observation,
    *,
    status: str,
    timestamp: str,
    scope: dict[str, Any],
) -> Coverage:
    gaps: tuple[str, ...] = ()
    if status != "complete":
        gaps = ("fixture did not complete",)
    return Coverage(
        subject_id=subject.id,
        capability="dns.resolve-addresses",
        status=status,  # type: ignore[arg-type]
        started_at=timestamp,
        finished_at=timestamp,
        evidence_ids=(observation.id,),
        scope=scope,
        gaps=gaps,
        details="Timestamp ordering fixture.",
    )


class _ExtraCoverageCollector:
    metadata = CollectorMetadata(
        name="dns.system-resolver",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="Fixture that attempts to smuggle unapproved coverage.",
    )

    def collect(self, seed: Entity) -> CollectionBatch:
        payload = b"{}\n"
        observation = _observation("urn:test:unapproved-coverage")
        extra = Entity("domain", "extra.example", "extra.example", {})
        approved = Coverage(
            subject_id=Subject(seed.kind, seed.key).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"resolver": "fixture"},
            gaps=(),
            details="Approved fixture target.",
        )
        unapproved = Coverage(
            subject_id=Subject(extra.kind, extra.key).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"resolver": "fixture"},
            gaps=(),
            details="Unapproved fixture target.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            entities=(extra,),
            coverage=(approved, unapproved),
            raw_payload=payload,
            raw_media_type="application/json",
        )


class InvestigationCompletenessTests(unittest.TestCase):
    def test_unversioned_use_keeps_broad_osv_route_open(self) -> None:
        consumer = Entity("package", "pkg:pypi/app", "app", {"purl": "pkg:pypi/app"})
        dependency = Entity(
            "package",
            "pkg:pypi/urllib3",
            "urllib3",
            {"purl": "pkg:pypi/urllib3"},
        )
        version = Entity(
            "package-version",
            "pkg:pypi/urllib3@2.2.2",
            "urllib3 2.2.2",
            {"purl": "pkg:pypi/urllib3@2.2.2", "version": "2.2.2"},
        )
        graph = {
            "case": {"slug": "mixed-package"},
            "entities": [
                consumer.to_dict(),
                dependency.to_dict(),
                version.to_dict(),
            ],
            "relationships": [
                Relationship(dependency.id, "has-version", version.id, {}).to_dict(),
                Relationship(consumer.id, "depends-on", dependency.id, {}).to_dict(),
            ],
            "observations": [],
            "findings": [],
        }

        ledger = build_coverage_ledger(graph, ())
        plan = build_case_investigation_plan(ledger, graph)

        planned_targets = {(step.subject_kind, step.subject_key) for step in plan.steps}
        self.assertIn(("package", "pkg:pypi/urllib3"), planned_targets)
        self.assertIn(
            ("package-version", "pkg:pypi/urllib3@2.2.2"),
            planned_targets,
        )

    def test_investigation_rejects_unapproved_extra_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            case = CaseStore.create(workspace, "approved coverage only")
            self.addCleanup(case.close)
            with case.transaction():
                case.add_entity(Entity("domain", "example.test", "example.test", {}))
            request = InvestigationRequest(
                target_kind="domain",
                target_key="example.test",
                allowed_capabilities=("dns.resolve-addresses",),
            )
            planned = plan_case_investigation(case, request=request)
            collector = _ExtraCoverageCollector()

            result = run_case_investigation(
                case,
                plan_digest=str(planned["plan_digest"]),
                request=request,
                allow_network=True,
                collector_selector=lambda *_args: (collector,),
                clock=lambda: FIXED_TIME,
            )

            self.assertEqual(result["executed"], [])
            self.assertEqual(len(result["failed"]), 1)
            self.assertIn("exactly one coverage record", result["failed"][0]["detail"])
            graph = case.export_graph()
            self.assertNotIn(
                "extra.example",
                {record["key"] for record in graph["entities"]},
            )
            extra_subject = Subject("domain", "extra.example").id
            self.assertNotIn(
                extra_subject,
                {record.subject_id for record in case.list_coverage()},
            )

    def test_ledger_orders_offset_timestamps_by_instant(self) -> None:
        domain = Entity("domain", "example.test", "example.test", {})
        earlier_observation = _observation("urn:test:earlier-offset")
        later_observation = _observation("urn:test:later-zulu")
        subject = Subject(domain.kind, domain.key)
        earlier = _coverage(
            subject,
            earlier_observation,
            status="complete",
            timestamp="2026-08-09T10:00:00+02:00",
            scope={"resolver": "fixture"},
        )
        later = _coverage(
            subject,
            later_observation,
            status="failed",
            timestamp="2026-08-09T09:00:00Z",
            scope={"resolver": "fixture"},
        )
        graph = {
            "case": {"slug": "timestamp-order"},
            "entities": [domain.to_dict()],
            "relationships": [],
            "observations": [
                earlier_observation.to_dict(),
                later_observation.to_dict(),
            ],
            "findings": [],
        }

        ledger = build_coverage_ledger(graph, (earlier, later))

        state = next(
            item
            for item in ledger.subjects[0].capabilities
            if item.capability == "dns.resolve-addresses"
        )
        self.assertEqual(state.status, "failed")
        self.assertEqual(state.last_finished_at, "2026-08-09T09:00:00Z")

    def test_pivot_posture_orders_offset_timestamps_by_instant(self) -> None:
        domain = Entity("domain", "example.test", "example.test", {})
        subject = Subject(domain.kind, domain.key)
        definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS["dns"]
        call = definition.bind(
            case_slug="timestamp-order",
            subject_id=subject.id,
            subject_key=domain.key,
        )
        scope = {
            "capability_definition_sha256": call.definition_sha256,
            "capability_call_sha256": call.digest,
            "capability_execution_sha256": call.to_dict()["execution_sha256"],
        }
        earlier_observation = _observation("urn:test:pivot-earlier-offset")
        later_observation = _observation("urn:test:pivot-later-zulu")
        earlier = _coverage(
            subject,
            earlier_observation,
            status="complete",
            timestamp="2026-08-09T10:00:00+02:00",
            scope=scope,
        )
        later = _coverage(
            subject,
            later_observation,
            status="failed",
            timestamp="2026-08-09T09:00:00Z",
            scope=scope,
        )
        graph = {
            "case": {"slug": "timestamp-order"},
            "entities": [domain.to_dict()],
            "relationships": [],
            "observations": [
                earlier_observation.to_dict(),
                later_observation.to_dict(),
            ],
            "findings": [],
            "evidence_links": {
                "entities": [
                    {"entity_id": domain.id, "evidence_id": earlier_observation.id},
                    {"entity_id": domain.id, "evidence_id": later_observation.id},
                ]
            },
        }

        posture, _non_actionable = _pivot_coverage_posture(
            graph,
            (earlier, later),
            candidate_domains=frozenset({domain.key}),
            selected_collectors=frozenset({"dns"}),
        )

        self.assertEqual(posture["counts"]["blocked"], 1)
        self.assertEqual(posture["blocked"][0]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
