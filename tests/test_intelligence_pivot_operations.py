from __future__ import annotations

import hashlib
import tempfile
import unittest
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from unittest import mock

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam.intelligence.artifact_indicators import ArtifactIndicatorLimits
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import BoundedHTTPClient
from resurgam.intelligence.collectors.web_surface import (
    MAX_HTTP_CONNECTION_ATTEMPTS,
    WEB_SURFACE_COLLECTOR_VERSION,
    WebSurfaceCollector,
    approved_web_surface_action_contract,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.operations import (
    commit_collection_batches,
    ingest_case_artifact,
)
from resurgam.intelligence.pivot_operations import (
    execute_case_artifact_pivots,
    plan_case_artifact_pivots,
)
from resurgam.intelligence.pivots import (
    ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS,
    InvestigationAction,
    InvestigationPlan,
)

FIXED_TIME = datetime(2026, 8, 6, 4, 30, tzinfo=timezone.utc)
FIXED_TIMESTAMP = "2026-08-06T04:30:00Z"
CANDIDATE_URL = "https://api.example.dev/v1/status"
CANDIDATE_DOMAIN = "api.example.dev"
PUBLIC_ADDRESS = "93.184.216.34"


def _clock() -> datetime:
    return FIXED_TIME


class _FakeDNSCollector:
    metadata = CollectorMetadata(
        name="dns.system-resolver",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="Deterministic no-network DNS fixture.",
    )

    def __init__(self, *, during_collect: Callable[[], None] | None = None) -> None:
        self.during_collect = during_collect
        self.selector_calls: list[tuple[str, tuple[str, ...]]] = []
        self.collected_seeds: list[Entity] = []

    def select(
        self,
        seed_kind: str,
        requested: Iterable[str] | None,
    ) -> tuple["_FakeDNSCollector", ...]:
        names: tuple[str, ...] = ()
        if requested is not None:
            names = tuple(requested)
        self.selector_calls.append((seed_kind, names))
        return (self,)

    def collect(self, seed: Entity) -> CollectionBatch:
        self.collected_seeds.append(seed)
        if self.during_collect is not None:
            self.during_collect()
        payload = (
            canonical_json(
                {
                    "addresses": [PUBLIC_ADDRESS],
                    "domain": seed.key,
                    "fixture": True,
                }
            )
            + "\n"
        ).encode("utf-8")
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=f"urn:test:dns:{seed.key}",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(payload).hexdigest(),
            properties={"record_types": ["A"], "resolver": "fixture"},
        )
        address = Entity(
            "ip",
            PUBLIC_ADDRESS,
            PUBLIC_ADDRESS,
            {"version": 4},
        )
        relationship = Relationship(
            seed.id,
            "resolves-to",
            address.id,
            {"record_type": "A"},
        )
        coverage = Coverage(
            subject_id=Subject(seed.kind, seed.key).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation.id,),
            scope={"record_types": ["A"], "queries": 1},
            gaps=(),
            details="Resolved one fixture domain without network access.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            entities=(address,),
            relationships=(relationship,),
            coverage=(coverage,),
            raw_payload=payload,
            raw_media_type="application/json",
        )


class _MismatchedBatchMetadataDNSCollector(_FakeDNSCollector):
    def collect(self, seed: Entity) -> CollectionBatch:
        batch = super().collect(seed)
        mismatched = CollectorMetadata(
            name=self.metadata.name,
            version="unexpected-version",
            seed_kinds=self.metadata.seed_kinds,
            mode=self.metadata.mode,
            network_required=self.metadata.network_required,
            description="Valid batch metadata that was not selected or approved.",
        )
        observation = Observation(
            collector=mismatched.name,
            version=mismatched.version,
            mode=mismatched.mode,
            source_uri=batch.observation.source_uri,
            retrieved_at=batch.observation.retrieved_at,
            raw_sha256=batch.observation.raw_sha256,
            properties=batch.observation.properties,
        )
        return CollectionBatch(
            collector=mismatched,
            seed=batch.seed,
            observation=observation,
            entities=batch.entities,
            relationships=batch.relationships,
            raw_payload=batch.raw_payload,
            raw_media_type=batch.raw_media_type,
        )


class _MissingCallCoverageDNSCollector(_FakeDNSCollector):
    def collect(self, seed: Entity) -> CollectionBatch:
        batch = super().collect(seed)
        return CollectionBatch(
            collector=batch.collector,
            seed=batch.seed,
            observation=batch.observation,
            entities=batch.entities,
            relationships=batch.relationships,
            coverage=(),
            raw_payload=batch.raw_payload,
            raw_media_type=batch.raw_media_type,
        )


class _FailingDNSCollector(_FakeDNSCollector):
    def collect(self, seed: Entity) -> CollectionBatch:
        self.collected_seeds.append(seed)
        if self.during_collect is not None:
            self.during_collect()
        raise ValueError("fixture resolver failed")


class _CooperativeSameNameWebCollector:
    metadata = CollectorMetadata(
        name="web-surface",
        version=WEB_SURFACE_COLLECTOR_VERSION,
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="A cooperative fake that must not satisfy the type contract.",
    )

    def __init__(self) -> None:
        self.collect_calls: list[Entity] = []

    def investigation_action_contract(self, _target_key: str) -> dict[str, object]:
        return approved_web_surface_action_contract()

    def collect(self, seed: Entity) -> CollectionBatch:
        self.collect_calls.append(seed)
        raise AssertionError("same-name fake reached collection")


def _web_fixture_batch(seed: Entity) -> CollectionBatch:
    payload = b'{"fixture":"approved-web-surface"}\n'
    metadata = WebSurfaceCollector.metadata
    observation = Observation(
        collector=metadata.name,
        version=metadata.version,
        mode=metadata.mode,
        source_uri=f"https://{seed.key}/",
        retrieved_at=FIXED_TIMESTAMP,
        raw_sha256=hashlib.sha256(payload).hexdigest(),
        properties={"fixture": True},
    )
    coverage = Coverage(
        subject_id=Subject(seed.kind, seed.key).id,
        capability="web.https-root",
        status="complete",
        started_at=FIXED_TIMESTAMP,
        finished_at=FIXED_TIMESTAMP,
        evidence_ids=(observation.id,),
        scope={"request_url": f"https://{seed.key}/", "crawl_depth": 0},
        gaps=(),
        details="Collected the approved fixture HTTPS root.",
    )
    return CollectionBatch(
        collector=metadata,
        seed=seed,
        observation=observation,
        coverage=(coverage,),
        raw_payload=payload,
        raw_media_type="application/json",
    )


def _fingerprinted_batch(
    batch: CollectionBatch,
    *,
    case_slug: str,
    collector: str,
) -> CollectionBatch:
    definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS[collector]
    call = definition.bind(
        case_slug=case_slug,
        subject_id=Subject(batch.seed.kind, batch.seed.key).id,
        subject_key=batch.seed.key,
    )
    records = tuple(
        replace(
            record,
            scope={
                **record.scope,
                "capability_definition_sha256": call.definition_sha256,
                "capability_call_sha256": call.digest,
                "capability_execution_sha256": call.to_dict()[
                    "execution_sha256"
                ],
            },
        )
        for record in batch.coverage
    )
    return replace(batch, coverage=records)


class ArtifactPivotOperationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)
        self.case = CaseStore.create(self.workspace, "artifact pivot fixture")
        source = self.workspace / "fixture.bin"
        source.write_bytes(b"bounded artifact pivot fixture\n")
        ingested = ingest_case_artifact(self.case, source, clock=_clock)
        self.artifact_sha256 = str(ingested["artifact"]["sha256"])
        self.artifact_entity_id = str(ingested["entity"]["id"])
        value = CANDIDATE_URL.encode("ascii")
        self.native_string = Entity(
            "native-string",
            "urn:resurgam:native-string:"
            + stable_digest(
                {
                    "artifact_sha256": self.artifact_sha256,
                    "coordinate": "file-offset:0",
                    "value": CANDIDATE_URL,
                }
            ),
            CANDIDATE_URL,
            {
                "artifact_sha256": self.artifact_sha256,
                "coordinate": "file-offset:0",
                "names": [CANDIDATE_URL],
                "records": [
                    {
                        "source": "static",
                        "value": CANDIDATE_URL,
                        "total_length": len(value),
                        "sha256": hashlib.sha256(value).hexdigest(),
                        "truncated": False,
                        "offset": 0,
                    }
                ],
                "provenance": [],
            },
        )
        with self.case.transaction():
            self.case.add_entity(self.native_string)
            self.case.add_relationship(
                Relationship(
                    self.artifact_entity_id,
                    "contains-native-string",
                    self.native_string.id,
                    {"artifact_sha256": self.artifact_sha256},
                )
            )

    def tearDown(self) -> None:
        self.case.close()
        self.temporary.cleanup()

    def test_default_plan_is_dns_only_and_binds_cross_layer_source(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
        )

        self.assertEqual(planned["plan"]["collectors"], ["dns"])
        self.assertTrue(planned["approval_required"])
        self.assertEqual(len(planned["candidates"]), 1)
        candidate = planned["candidates"][0]
        self.assertEqual(candidate["candidate_kind"], "url")
        self.assertEqual(candidate["candidate_key"], CANDIDATE_URL)
        self.assertEqual(
            candidate["source_artifact_entity_id"],
            self.artifact_entity_id,
        )
        self.assertEqual(candidate["source_entity_id"], self.native_string.id)
        action = planned["plan"]["actions"][0]["action"]
        self.assertEqual(action["collector"], "dns")
        self.assertEqual(action["source_entity_id"], self.native_string.id)
        self.assertEqual(
            action["source_artifact_entity_id"],
            self.artifact_entity_id,
        )
        self.assertEqual(action["target_key"], CANDIDATE_DOMAIN)
        self.assertEqual(action["scope"]["canonical_url"], CANDIDATE_URL)
        self.assertEqual(action["scope"]["contact"], "system-resolver")

    def test_wrong_and_stale_approval_never_invoke_or_commit(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        approved = str(planned["plan_sha256"])
        replacement = "1"
        if approved[0] != "0":
            replacement = "0"
        wrong = replacement + approved[1:]
        fake = _FakeDNSCollector()
        before = self.case.export_graph()

        with self.assertRaisesRegex(ValueError, "stale or does not match"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=wrong,
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(fake.selector_calls, [])
        self.assertEqual(fake.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

        marker = Entity("case-marker", "stale-plan", "stale plan", {})
        self.case.add_entity(marker)
        after_external_change = self.case.export_graph()
        with self.assertRaisesRegex(ValueError, "stale or does not match"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=approved,
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(fake.selector_calls, [])
        self.assertEqual(fake.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), after_external_change)
        self.assertEqual(self.case.list_coverage(), ())

    def test_every_action_is_preflighted_before_the_first_network_call(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("dns", "web-surface"),
        )
        dns = _FakeDNSCollector()

        def selector(
            _kind: str,
            requested: Iterable[str],
        ) -> tuple[Collector, ...]:
            names = tuple(requested)
            if names == ("dns",):
                return (dns,)
            return (dns,)

        with self.assertRaisesRegex(ValueError, "does not match action 1"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collectors=("dns", "web-surface"),
                collector_selector=selector,
                clock=_clock,
            )

        self.assertEqual(dns.collected_seeds, [])
        self.assertEqual(self.case.list_coverage(), ())

    def test_printed_approval_token_is_accepted_but_variants_are_rejected(
        self,
    ) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        digest = str(planned["plan_sha256"])

        for invalid in (
            f"SHA256:{digest}",
            f"sha256:{digest.upper()}",
            f" sha256:{digest}",
            f"sha256:{digest} ",
            f"sha256:sha256:{digest}",
            f"sha256:{digest[:-1]}",
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(ValueError, "lowercase SHA-256 digest"),
            ):
                execute_case_artifact_pivots(
                    self.case,
                    self.artifact_sha256,
                    approved_plan_sha256=invalid,
                    collector_selector=lambda _kind, _requested: self.fail(
                        "invalid approval invoked a collector selector"
                    ),
                    clock=_clock,
                )

        fake = _FakeDNSCollector()
        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=f"sha256:{digest}",
            collector_selector=fake.select,
            clock=_clock,
        )

        self.assertEqual(run["plan_sha256"], digest)
        self.assertEqual(len(fake.collected_seeds), 1)

    def test_approval_binds_extractor_limits_when_actions_are_unchanged(
        self,
    ) -> None:
        baseline_limits = ArtifactIndicatorLimits()
        changed_limits = ArtifactIndicatorLimits(
            max_text_bytes=baseline_limits.max_text_bytes + 1,
        )
        approved = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            limits=baseline_limits,
        )
        changed = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            limits=changed_limits,
        )

        self.assertEqual(approved["plan"], changed["plan"])
        self.assertEqual(approved["candidates"], changed["candidates"])
        self.assertNotEqual(
            approved["indicator_sha256"],
            changed["indicator_sha256"],
        )
        self.assertNotEqual(approved["plan_sha256"], changed["plan_sha256"])

        fake = _FakeDNSCollector()
        before = self.case.export_graph()
        with self.assertRaisesRegex(ValueError, "stale or does not match"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(approved["plan_sha256"]),
                limits=changed_limits,
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(fake.selector_calls, [])
        self.assertEqual(fake.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

    def test_exact_approval_publishes_full_chain_receipts_and_coverage(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        fake = _FakeDNSCollector()

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(planned["plan_sha256"]),
            collector_selector=fake.select,
            clock=_clock,
        )

        self.assertEqual(run["plan_sha256"], planned["plan_sha256"])
        self.assertEqual(
            run["investigation_plan_sha256"],
            planned["investigation_plan_sha256"],
        )
        self.assertEqual(run["actions_executed"], 1)
        action = planned["plan"]["actions"][0]["action"]
        self.assertEqual(
            run["outcomes"],
            [
                {
                    "schema_version": "resurgam.capability-outcome.v1",
                    "call_sha256": action["capability_call_sha256"],
                    "status": "executed",
                    "detail": (
                        "The registered collector returned a validated collection "
                        "batch for the exact approved capability call."
                    ),
                    "observation_id": run["collections"][1]["observation_id"],
                }
            ],
        )
        self.assertEqual(
            [receipt["collector"] for receipt in run["collections"]],
            ["analysis.artifact-indicators", "dns.system-resolver"],
        )
        for receipt in run["collections"]:
            self.assertTrue((self.case.root / receipt["raw_path"]).is_file())
        publication = strict_json_loads(
            (self.case.root / run["collections"][0]["raw_path"]).read_bytes()
        )
        self.assertEqual(publication["plan_sha256"], planned["plan_sha256"])
        self.assertEqual(
            publication["investigation_plan_sha256"],
            planned["investigation_plan_sha256"],
        )
        self.assertEqual(
            stable_digest(publication["approval_document"]),
            planned["plan_sha256"],
        )
        self.assertEqual(
            publication["approval_document"]["plan"],
            planned["plan"],
        )
        self.assertEqual(
            publication["approval_document"]["coverage_posture"],
            planned["coverage_posture"],
        )
        self.assertEqual(publication["outcomes"], run["outcomes"])
        self.assertEqual(fake.selector_calls, [("domain", ("dns",))])
        self.assertEqual(
            [seed.key for seed in fake.collected_seeds],
            [CANDIDATE_DOMAIN],
        )

        graph = self.case.export_graph()
        entities = {record["id"]: record for record in graph["entities"]}
        url = Entity("url", CANDIDATE_URL, CANDIDATE_URL, {})
        domain = Entity("domain", CANDIDATE_DOMAIN, CANDIDATE_DOMAIN, {})
        address = Entity("ip", PUBLIC_ADDRESS, PUBLIC_ADDRESS, {"version": 4})
        self.assertTrue({url.id, domain.id, address.id}.issubset(entities))
        edges = {
            (record["source_id"], record["predicate"], record["target_id"])
            for record in graph["relationships"]
        }
        expected_chain = {
            (
                self.artifact_entity_id,
                "references-network-lead",
                url.id,
            ),
            (self.native_string.id, "indicates-network-lead", url.id),
            (url.id, "has-host", domain.id),
            (domain.id, "resolves-to", address.id),
        }
        self.assertTrue(expected_chain.issubset(edges))
        linked_relationships = {
            record["relationship_id"]
            for record in graph["evidence_links"]["relationships"]
        }
        chain_ids = {
            record["id"]
            for record in graph["relationships"]
            if (
                record["source_id"],
                record["predicate"],
                record["target_id"],
            )
            in expected_chain
        }
        self.assertTrue(chain_ids.issubset(linked_relationships))
        coverage = self.case.list_coverage()
        self.assertEqual(
            {record.capability for record in coverage},
            {"artifact.extract-network-leads", "dns.resolve-addresses"},
        )
        dns_coverage = next(
            record
            for record in coverage
            if record.capability == "dns.resolve-addresses"
        )
        self.assertEqual(
            dns_coverage.scope["capability_definition_sha256"],
            action["capability_call"]["definition_sha256"],
        )
        self.assertEqual(
            dns_coverage.scope["capability_call_sha256"],
            action["capability_call_sha256"],
        )
        self.assertEqual(
            dns_coverage.scope["capability_execution_sha256"],
            action["capability_call"]["execution_sha256"],
        )
        next_plan = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        self.assertEqual(next_plan["plan"]["actions"], [])
        self.assertEqual(next_plan["coverage_posture"]["counts"]["satisfied"], 1)

    def test_failed_dns_attempts_require_fresh_approval_and_stop_at_bound(
        self,
    ) -> None:
        first = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        fake = _FailingDNSCollector()

        first_run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(first["plan_sha256"]),
            collector_selector=fake.select,
            clock=_clock,
        )

        self.assertEqual(first_run["actions_executed"], 0)
        self.assertEqual(first_run["actions_failed"], 1)
        self.assertEqual(first_run["outcomes"][0]["status"], "failed")
        self.assertEqual(len(fake.collected_seeds), 1)
        with self.assertRaisesRegex(ValueError, "approved plan is stale"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(first["plan_sha256"]),
                collector_selector=fake.select,
                clock=_clock,
            )
        self.assertEqual(len(fake.collected_seeds), 1)

        second = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        self.assertEqual(len(second["plan"]["actions"]), 1)
        retry = second["coverage_posture"]["retryable"]
        self.assertEqual(len(retry), 1)
        self.assertEqual(retry[0]["attempts"], 1)
        self.assertEqual(retry[0]["max_attempts"], 2)
        self.assertIn("retry 2/2", retry[0]["reason"])

        second_run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(second["plan_sha256"]),
            collector_selector=fake.select,
            clock=_clock,
        )
        self.assertEqual(second_run["actions_failed"], 1)
        self.assertEqual(len(fake.collected_seeds), 2)

        exhausted = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        self.assertEqual(exhausted["plan"]["actions"], [])
        blocked = exhausted["coverage_posture"]["blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["attempts"], 2)
        self.assertIn("exhausted", blocked[0]["reason"])

    def test_coverage_only_change_during_collection_rejects_atomic_commit(
        self,
    ) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        observation_id = str(self.case.export_graph()["observations"][0]["id"])
        artifact_subject = Subject(
            "artifact",
            f"sha256:{self.artifact_sha256}",
        )
        concurrent = Coverage(
            subject_id=artifact_subject.id,
            capability="fixture.concurrent-coverage",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(observation_id,),
            scope={"fixture": True},
            gaps=(),
            details="Coverage-only concurrent mutation fixture.",
        )
        before_graph = self.case.export_graph()
        before_coverage = self.case.list_coverage()
        fake = _FakeDNSCollector(
            during_collect=lambda: self.case.add_coverage(concurrent)
        )

        with self.assertRaisesRegex(
            ValueError,
            "case coverage changed before the approved collection commit",
        ):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(self.case.export_graph(), before_graph)
        self.assertEqual(
            {record.id for record in self.case.list_coverage()},
            {record.id for record in before_coverage} | {concurrent.id},
        )
        self.assertEqual(len(fake.collected_seeds), 1)

    def test_unfingerprinted_prior_collection_does_not_suppress_pivot_call(
        self,
    ) -> None:
        domain = Entity("domain", CANDIDATE_DOMAIN, CANDIDATE_DOMAIN, {})
        prior_collector = _FakeDNSCollector()
        commit_collection_batches(self.case, (prior_collector.collect(domain),))
        before = self.case.export_graph()
        url = Entity("url", CANDIDATE_URL, CANDIDATE_URL, {})
        before_edges = {
            (record["source_id"], record["predicate"], record["target_id"])
            for record in before["relationships"]
        }
        self.assertNotIn(
            (
                self.artifact_entity_id,
                "references-network-lead",
                url.id,
            ),
            before_edges,
        )

        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        self.assertEqual(len(planned["plan"]["actions"]), 1)
        self.assertEqual(planned["coverage_posture"]["counts"]["satisfied"], 0)
        pivot_collector = _FakeDNSCollector()

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=f"sha256:{planned['plan_sha256']}",
            collector_selector=pivot_collector.select,
            clock=_clock,
        )

        self.assertEqual(run["actions_executed"], 1)
        self.assertEqual(
            [receipt["collector"] for receipt in run["collections"]],
            ["analysis.artifact-indicators", "dns.system-resolver"],
        )
        graph = self.case.export_graph()
        edges = {
            (record["source_id"], record["predicate"], record["target_id"])
            for record in graph["relationships"]
        }
        self.assertIn(
            (
                self.artifact_entity_id,
                "references-network-lead",
                url.id,
            ),
            edges,
        )
        self.assertIn(
            (
                self.native_string.id,
                "indicates-network-lead",
                url.id,
            ),
            edges,
        )
        self.assertEqual(
            {coverage.capability for coverage in self.case.list_coverage()},
            {"artifact.extract-network-leads", "dns.resolve-addresses"},
        )

    def test_pivot_posture_is_scoped_to_candidate_and_selected_collector(
        self,
    ) -> None:
        unrelated = Entity("domain", "unrelated.example.dev", "unrelated", {})
        unrelated_dns = _fingerprinted_batch(
            _FakeDNSCollector().collect(unrelated),
            case_slug=self.case.slug,
            collector="dns",
        )
        candidate = Entity("domain", CANDIDATE_DOMAIN, CANDIDATE_DOMAIN, {})
        candidate_web = _fingerprinted_batch(
            _web_fixture_batch(candidate),
            case_slug=self.case.slug,
            collector="web-surface",
        )
        commit_collection_batches(self.case, (unrelated_dns, candidate_web))

        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("dns",),
        )

        self.assertEqual(len(planned["plan"]["actions"]), 1)
        posture = planned["coverage_posture"]
        self.assertEqual(
            posture["counts"],
            {
                "satisfied": 0,
                "retryable": 0,
                "blocked": 0,
                "unavailable": 0,
                "not_applicable": 0,
            },
        )
    def test_graph_change_during_collection_discards_all_generated_results(
        self,
    ) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        before = self.case.export_graph()
        marker = Entity("case-marker", "concurrent-change", "concurrent change", {})
        fake = _FakeDNSCollector(during_collect=lambda: self.case.add_entity(marker))

        with self.assertRaisesRegex(ValueError, "graph changed while"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collector_selector=fake.select,
                clock=_clock,
            )

        after = self.case.export_graph()
        before_entities = {record["id"] for record in before["entities"]}
        after_entities = {record["id"] for record in after["entities"]}
        self.assertEqual(after_entities - before_entities, {marker.id})
        self.assertEqual(after["observations"], before["observations"])
        self.assertEqual(after["relationships"], before["relationships"])
        self.assertEqual(self.case.list_coverage(), ())
        self.assertEqual(len(fake.collected_seeds), 1)

    def test_graph_change_immediately_before_atomic_commit_rejects_publication(
        self,
    ) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        before = self.case.export_graph()
        marker = Entity(
            "case-marker",
            "pre-commit-change",
            "pre-commit change",
            {},
        )
        fake = _FakeDNSCollector()
        expected_digests: list[str | None] = []

        def mutate_then_commit(
            case: CaseStore,
            batches: Iterable[CollectionBatch],
            *,
            expected_graph_sha256: str | None = None,
            expected_coverage_sha256: str | None = None,
        ) -> tuple[dict[str, object], ...]:
            expected_digests.append(expected_graph_sha256)
            case.add_entity(marker)
            return commit_collection_batches(
                case,
                batches,
                expected_graph_sha256=expected_graph_sha256,
                expected_coverage_sha256=expected_coverage_sha256,
            )

        with (
            mock.patch(
                "resurgam.intelligence.pivot_operations.commit_collection_batches",
                side_effect=mutate_then_commit,
            ),
            self.assertRaisesRegex(
                ValueError,
                "graph changed before the approved collection commit",
            ),
        ):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(expected_digests, [planned["graph_sha256"]])
        after = self.case.export_graph()
        before_entities = {record["id"] for record in before["entities"]}
        after_entities = {record["id"] for record in after["entities"]}
        self.assertEqual(after_entities - before_entities, {marker.id})
        self.assertEqual(after["observations"], before["observations"])
        self.assertEqual(after["relationships"], before["relationships"])
        self.assertEqual(after["evidence_links"], before["evidence_links"])
        self.assertEqual(self.case.list_coverage(), ())
        self.assertEqual(len(fake.collected_seeds), 1)

    def test_collector_batch_metadata_must_match_selected_collector(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        before = self.case.export_graph()
        fake = _MismatchedBatchMetadataDNSCollector()

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(planned["plan_sha256"]),
            collector_selector=fake.select,
            clock=_clock,
        )

        self.assertEqual(len(fake.collected_seeds), 1)
        self.assertEqual(run["actions_executed"], 0)
        self.assertEqual(run["actions_failed"], 1)
        self.assertIn("different metadata", run["outcomes"][0]["detail"])
        self.assertNotEqual(self.case.export_graph(), before)
        self.assertEqual(
            sorted(record.status for record in self.case.list_coverage()),
            ["complete", "failed"],
        )

    def test_outcome_requires_coverage_for_the_exact_approved_call(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        before = self.case.export_graph()
        fake = _MissingCallCoverageDNSCollector()

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(planned["plan_sha256"]),
            collector_selector=fake.select,
            clock=_clock,
        )

        self.assertEqual(len(fake.collected_seeds), 1)
        self.assertEqual(run["actions_executed"], 0)
        self.assertEqual(run["actions_failed"], 1)
        self.assertIn("coverage record", run["outcomes"][0]["detail"])
        self.assertNotEqual(self.case.export_graph(), before)
        self.assertEqual(
            sorted(record.status for record in self.case.list_coverage()),
            ["complete", "failed"],
        )

    def test_executor_revalidates_artifact_candidate_source_bindings(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        original = InvestigationPlan.from_dict(planned["plan"])
        before = self.case.export_graph()

        mutations = (
            ("source_entity_id", "entity_" + "f" * 64),
            ("source_location", "file-offset:999"),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                action_record = original.actions[0].to_dict()
                if field == "source_location":
                    action_record["scope"][field] = value
                else:
                    action_record[field] = value
                forged_action = InvestigationAction.from_dict(action_record)
                forged_plan = InvestigationPlan(
                    case_slug=original.case_slug,
                    graph_sha256=original.graph_sha256,
                    candidate_sha256s=original.candidate_sha256s,
                    collectors=original.collectors,
                    actions=(forged_action,),
                )
                with (
                    mock.patch.object(
                        InvestigationPlan,
                        "from_dict",
                        return_value=forged_plan,
                    ),
                    self.assertRaisesRegex(ValueError, "primary candidate"),
                ):
                    execute_case_artifact_pivots(
                        self.case,
                        self.artifact_sha256,
                        approved_plan_sha256=str(planned["plan_sha256"]),
                        collector_selector=lambda _kind, _requested: self.fail(
                            "forged candidate binding reached collector selection"
                        ),
                        clock=_clock,
                    )

        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

    def test_loose_and_incomplete_prior_dns_records_do_not_suppress_action(
        self,
    ) -> None:
        domain = Entity("domain", CANDIDATE_DOMAIN, CANDIDATE_DOMAIN, {})
        unrelated = Entity("case-marker", "unrelated-dns-link", "unrelated", {})
        loose_payload = b'{"fixture":"loosely-linked"}\n'
        partial_payload = b'{"fixture":"partial"}\n'
        loose_observation = Observation(
            collector="dns.system-resolver",
            version="test-1",
            mode="passive",
            source_uri="urn:test:dns:loosely-linked",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(loose_payload).hexdigest(),
            properties={"fixture": "loosely-linked"},
        )
        partial_observation = Observation(
            collector="dns.system-resolver",
            version="test-1",
            mode="passive",
            source_uri="urn:test:dns:partial",
            retrieved_at=FIXED_TIMESTAMP,
            raw_sha256=hashlib.sha256(partial_payload).hexdigest(),
            properties={"fixture": "partial"},
        )
        loose_complete = Coverage(
            subject_id=Subject(domain.kind, domain.key).id,
            capability="dns.resolve-addresses",
            status="complete",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(loose_observation.id,),
            scope={"record_types": ["A"]},
            gaps=(),
            details="Complete receipt whose evidence is not linked to the domain.",
        )
        incomplete = Coverage(
            subject_id=Subject(domain.kind, domain.key).id,
            capability="dns.resolve-addresses",
            status="partial",
            started_at=FIXED_TIMESTAMP,
            finished_at=FIXED_TIMESTAMP,
            evidence_ids=(partial_observation.id,),
            scope={"record_types": ["A"]},
            gaps=("Resolver attempt did not complete.",),
            details="Incomplete receipt linked to the candidate domain.",
        )
        with self.case.transaction():
            self.case.add_entity(domain)
            self.case.add_entity(unrelated)
            self.case.add_observation(loose_observation)
            self.case.add_observation(partial_observation)
            self.case.link_entity_evidence(unrelated.id, loose_observation.id)
            self.case.link_entity_evidence(domain.id, partial_observation.id)
            self.case.add_coverage(loose_complete)
            self.case.add_coverage(incomplete)

        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)

        self.assertEqual(len(planned["plan"]["actions"]), 1)
        action = planned["plan"]["actions"][0]["action"]
        self.assertEqual(
            (action["collector"], action["target_key"]),
            ("dns", CANDIDATE_DOMAIN),
        )

    def test_collection_publication_and_dns_commit_roll_back_together(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        before = self.case.export_graph()
        files_before = {
            path.relative_to(self.case.root)
            for path in self.case.root.rglob("*")
            if path.is_file()
        }
        fake = _FakeDNSCollector()
        add_coverage = self.case.add_coverage

        def fail_dns_coverage(record: Coverage) -> str:
            if record.capability == "dns.resolve-addresses":
                raise RuntimeError("fixture commit failure")
            return add_coverage(record)

        with (
            mock.patch.object(
                self.case,
                "add_coverage",
                side_effect=fail_dns_coverage,
            ),
            self.assertRaisesRegex(RuntimeError, "fixture commit failure"),
        ):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collector_selector=fake.select,
                clock=_clock,
            )

        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())
        files_after = {
            path.relative_to(self.case.root)
            for path in self.case.root.rglob("*")
            if path.is_file()
        }
        self.assertEqual(files_after, files_before)

    def test_web_surface_is_opt_in_and_declares_direct_contact_risk(self) -> None:
        default = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        web = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )

        self.assertEqual(default["plan"]["collectors"], ["dns"])
        self.assertEqual(web["plan"]["collectors"], ["web-surface"])
        self.assertTrue(web["approval_required"])
        self.assertEqual(len(web["plan"]["actions"]), 1)
        action = web["plan"]["actions"][0]["action"]
        self.assertEqual(action["collector"], "web-surface")
        self.assertTrue(action["approval_required"])
        self.assertEqual(action["risk_class"], "direct-target")
        self.assertEqual(action["scope"]["contact"], "direct-target")
        self.assertEqual(action["scope"]["canonical_url"], CANDIDATE_URL)

    def test_exact_default_web_collector_reaches_collection(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )
        collector = WebSurfaceCollector()
        collect = mock.Mock(side_effect=_web_fixture_batch)
        collector.collect = collect  # type: ignore[method-assign]

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(planned["plan_sha256"]),
            collectors=("web-surface",),
            collector_selector=lambda _kind, _requested: (collector,),
            clock=_clock,
        )

        self.assertEqual(run["actions_executed"], 1)
        collect.assert_called_once()
        seed = collect.call_args.args[0]
        self.assertEqual((seed.kind, seed.key), ("domain", CANDIDATE_DOMAIN))
        self.assertIn(
            "web.https-root",
            {record.capability for record in self.case.list_coverage()},
        )

    def test_web_scope_change_failure_blocks_identical_profile(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )
        collector = WebSurfaceCollector()
        collect = mock.Mock(side_effect=ValueError("fixture HTTPS failure"))
        collector.collect = collect  # type: ignore[method-assign]

        run = execute_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            approved_plan_sha256=str(planned["plan_sha256"]),
            collectors=("web-surface",),
            collector_selector=lambda _kind, _requested: (collector,),
            clock=_clock,
        )

        self.assertEqual(run["actions_failed"], 1)
        collect.assert_called_once()
        next_plan = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )
        self.assertEqual(next_plan["plan"]["actions"], [])
        blocked = next_plan["coverage_posture"]["blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["retry_policy"], "scope-change")
        self.assertIn("profile or scope change", blocked[0]["reason"])

    def test_exact_partial_profile_is_blocked_without_retry(self) -> None:
        domain = Entity("domain", CANDIDATE_DOMAIN, CANDIDATE_DOMAIN, {})
        batch = _FakeDNSCollector().collect(domain)
        partial = replace(
            batch.coverage[0],
            status="partial",
            gaps=("Fixture profile reached its fixed response bound.",),
        )
        commit_collection_batches(
            self.case,
            (
                _fingerprinted_batch(
                    replace(batch, coverage=(partial,)),
                    case_slug=self.case.slug,
                    collector="dns",
                ),
            ),
        )

        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)

        self.assertEqual(planned["plan"]["actions"], [])
        blocked = planned["coverage_posture"]["blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["status"], "partial")
        self.assertEqual(blocked[0]["attempts"], 1)
        self.assertIn("change its reviewed limits or scope", blocked[0]["reason"])
    def test_altered_web_runtime_contracts_are_rejected_before_collect(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )
        custom_opener = mock.Mock()
        custom_client = BoundedHTTPClient(
            allowed_hosts=frozenset({CANDIDATE_DOMAIN}),
            timeout_seconds=10.0,
            max_response_bytes=512 * 1024,
            max_http_connection_attempts=MAX_HTTP_CONNECTION_ATTEMPTS,
            pinned_addresses={CANDIDATE_DOMAIN: (PUBLIC_ADDRESS,)},
            opener=custom_opener,
        )
        collectors = (
            WebSurfaceCollector(timeout_seconds=5.0),
            WebSurfaceCollector(max_response_bytes=4096),
            WebSurfaceCollector(client=custom_client),
            WebSurfaceCollector(resolver=lambda *_args, **_kwargs: ()),
            WebSurfaceCollector(
                tls_inspector=lambda _domain, _addresses, _timeout: None  # type: ignore[arg-type,return-value]
            ),
        )
        before = self.case.export_graph()

        for collector in collectors:
            with self.subTest(collector=collector):
                collect = mock.Mock(
                    side_effect=AssertionError(
                        "altered web collector reached collection"
                    )
                )
                collector.collect = collect  # type: ignore[method-assign]
                with self.assertRaisesRegex(
                    ValueError,
                    "configuration differs from the approved action",
                ):
                    execute_case_artifact_pivots(
                        self.case,
                        self.artifact_sha256,
                        approved_plan_sha256=str(planned["plan_sha256"]),
                        collectors=("web-surface",),
                        collector_selector=lambda _kind, _requested, item=collector: (
                            item,
                        ),
                        clock=_clock,
                    )
                collect.assert_not_called()
                self.assertEqual(self.case.export_graph(), before)
                self.assertEqual(self.case.list_coverage(), ())

    def test_same_name_web_fake_is_rejected_before_collect(self) -> None:
        planned = plan_case_artifact_pivots(
            self.case,
            self.artifact_sha256,
            collectors=("web-surface",),
        )
        collector = _CooperativeSameNameWebCollector()
        before = self.case.export_graph()

        with self.assertRaisesRegex(ValueError, "concrete approved collector type"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collectors=("web-surface",),
                collector_selector=lambda _kind, _requested: (collector,),  # type: ignore[return-value]
                clock=_clock,
            )

        self.assertEqual(collector.collect_calls, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

    def test_wrong_collector_version_is_rejected_before_collect(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        collector = _FakeDNSCollector()
        collector.metadata = CollectorMetadata(
            name="dns.system-resolver",
            version="2",
            seed_kinds=("domain",),
            mode="passive",
            network_required=False,
        )
        before = self.case.export_graph()

        with self.assertRaisesRegex(ValueError, "collector version"):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                collector_selector=collector.select,
                clock=_clock,
            )

        self.assertEqual(collector.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())

    def test_production_dns_path_requires_the_concrete_registry_type(self) -> None:
        planned = plan_case_artifact_pivots(self.case, self.artifact_sha256)
        collector = _FakeDNSCollector()
        before = self.case.export_graph()

        with (
            mock.patch(
                "resurgam.intelligence.pivot_operations._select_collectors",
                return_value=(collector,),
            ),
            self.assertRaisesRegex(ValueError, "concrete built-in DNSCollector"),
        ):
            execute_case_artifact_pivots(
                self.case,
                self.artifact_sha256,
                approved_plan_sha256=str(planned["plan_sha256"]),
                clock=_clock,
            )

        self.assertEqual(collector.collected_seeds, [])
        self.assertEqual(self.case.export_graph(), before)
        self.assertEqual(self.case.list_coverage(), ())


if __name__ == "__main__":
    unittest.main()
