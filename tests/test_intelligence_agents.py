from __future__ import annotations

import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from resurgam.intelligence import CaseStore, Entity, Observation, Relationship
from resurgam.intelligence.agents import (
    AgentProposal,
    PublicNetworkSurfaceAgent,
    run_case_agent,
)
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.operations import commit_collection_batch


FIXED_TIME = datetime(2026, 7, 31, 8, 0, tzinfo=timezone.utc)


class IntelligenceAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_public_surface_agent_commits_provenance_and_is_idempotent(self) -> None:
        with CaseStore.create(self.workspace, "agent case") as case:
            commit_collection_batch(case, _dns_batch(public=True))

            first = run_case_agent(
                case,
                PublicNetworkSurfaceAgent(),
                clock=lambda: FIXED_TIME,
            )
            second = run_case_agent(
                case,
                PublicNetworkSurfaceAgent(),
                clock=lambda: FIXED_TIME,
            )
            graph = case.export_graph()

        self.assertEqual(first["status"], "committed")
        self.assertEqual(first["finding_count"], 1)
        self.assertEqual(second["status"], "no-change")
        agent_entities = [
            entity for entity in graph["entities"] if entity["kind"] == "agent"
        ]
        self.assertEqual(len(agent_entities), 1)
        agent_observations = [
            observation
            for observation in graph["observations"]
            if observation["collector"] == "agent.public-network-surface"
        ]
        self.assertEqual(len(agent_observations), 1)
        findings = [
            finding
            for finding in graph["findings"]
            if finding["category"] == "network.public-resolution"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "informational")
        self.assertIn(
            "not, by itself, a vulnerability",
            findings[0]["details"],
        )

    def test_private_or_non_global_address_produces_no_finding(self) -> None:
        with CaseStore.create(self.workspace, "private case") as case:
            commit_collection_batch(case, _dns_batch(public=False))
            result = run_case_agent(
                case,
                PublicNetworkSurfaceAgent(),
                clock=lambda: FIXED_TIME,
            )

        self.assertEqual(result["status"], "no-change")
        self.assertEqual(result["finding_count"], 0)

    def test_agent_cannot_reference_unknown_entities(self) -> None:
        class InvalidAgent:
            metadata = PublicNetworkSurfaceAgent.metadata

            def propose(self, graph: object) -> tuple[AgentProposal, ...]:
                del graph
                return (
                    AgentProposal(
                        title="Invalid",
                        category="invalid",
                        status="candidate",
                        severity="low",
                        entity_ids=("entity_" + "0" * 64,),
                        details="References a node outside the case.",
                    ),
                )

        with CaseStore.create(self.workspace, "invalid agent") as case:
            with self.assertRaisesRegex(ValueError, "unknown entities"):
                run_case_agent(
                    case,
                    InvalidAgent(),
                    clock=lambda: FIXED_TIME,
                )
            self.assertEqual(case.summary()["counts"]["findings"], 0)


def _dns_batch(*, public: bool) -> CollectionBatch:
    raw = b'{"addresses":["203.0.113.10"],"domain":"example.test"}\n'
    metadata = CollectorMetadata(
        name="dns.fixture",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=False,
    )
    domain = Entity("domain", "example.test", "example.test")
    address = Entity(
        "ip",
        "203.0.113.10",
        "203.0.113.10",
        {"public": public, "version": 4},
    )
    observation = Observation(
        collector=metadata.name,
        version=metadata.version,
        mode="passive",
        source_uri="dns://example.test",
        retrieved_at="2026-07-31T07:00:00Z",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
    )
    relationship = Relationship(
        domain.id,
        "resolves-to",
        address.id,
    )
    return CollectionBatch(
        collector=metadata,
        seed=domain,
        observation=observation,
        entities=(address,),
        relationships=(relationship,),
        raw_payload=raw,
        raw_media_type="application/json",
    )


if __name__ == "__main__":
    unittest.main()
