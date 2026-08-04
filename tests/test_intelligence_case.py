from __future__ import annotations

import hashlib
import stat
import tempfile
import unittest
from pathlib import Path

from resurgam.intelligence import (
    DATABASE_SCHEMA_VERSION,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    CaseStore,
    Entity,
    Finding,
    Observation,
    Relationship,
    safe_case_slug,
)
from resurgam.intelligence.case import CaseReferenceError


def observation(**overrides: object) -> Observation:
    values: dict[str, object] = {
        "collector": "test.http",
        "version": "1.0",
        "mode": "passive",
        "source_uri": "https://example.test/",
        "retrieved_at": "2026-07-31T12:00:00+08:00",
        "raw_sha256": hashlib.sha256(b"evidence").hexdigest(),
        "properties": {"status": 200},
    }
    values.update(overrides)
    return Observation(**values)  # type: ignore[arg-type]


class IntelligenceModelTests(unittest.TestCase):
    def test_ids_are_content_derived_and_mapping_order_independent(self) -> None:
        left = Entity(
            kind="domain",
            key="example.test",
            label="Example",
            properties={
                "network": {"asn": 64500, "addresses": ["192.0.2.1"]},
                "reachable": True,
            },
        )
        right = Entity(
            kind="domain",
            key="example.test",
            label="Example",
            properties={
                "reachable": True,
                "network": {"addresses": ["192.0.2.1"], "asn": 64500},
            },
        )
        changed = Entity(
            kind="domain",
            key="example.test",
            label="Changed label",
            properties=left.to_dict()["properties"],
        )

        self.assertEqual(left.id, right.id)
        self.assertRegex(left.id, r"\Aentity_[0-9a-f]{64}\Z")
        self.assertNotEqual(left.id, changed.id)

    def test_properties_are_recursively_immutable_and_detached(self) -> None:
        supplied = {"nested": {"items": [1, 2]}}
        entity = Entity("service", "web", "Web", supplied)
        supplied["nested"]["items"].append(3)  # type: ignore[index,union-attr]

        self.assertEqual(
            entity.to_dict()["properties"],
            {"nested": {"items": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            entity.properties["new"] = True  # type: ignore[index]
        nested = entity.properties["nested"]
        self.assertEqual(tuple(nested["items"]), (1, 2))  # type: ignore[index]

    def test_strict_model_validation(self) -> None:
        with self.assertRaises(ValueError):
            Entity("", "key", "label")
        with self.assertRaises(TypeError):
            Entity("domain", "key", "label", {"bad": b"bytes"})
        with self.assertRaises(ValueError):
            Entity("domain", "key", "label", {"bad": float("nan")})
        with self.assertRaises(TypeError):
            Entity("domain", "key", "label", {1: "not a JSON object"})

        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            Entity("domain", "key", "label", cyclic)

        with self.assertRaises(ValueError):
            Relationship("not-an-id", "resolves_to", "also-not-an-id")
        with self.assertRaises(ValueError):
            observation(mode="automatic")
        with self.assertRaises(ValueError):
            observation(raw_sha256="abc")
        with self.assertRaises(ValueError):
            observation(retrieved_at="2026-07-31T12:00:00")
        with self.assertRaises(ValueError):
            observation(source_uri="relative/path")

        entity = Entity("domain", "example.test", "Example")
        evidence = observation()
        with self.assertRaises(ValueError):
            Finding(
                "Finding",
                "exposure",
                "unknown",  # type: ignore[arg-type]
                "high",
                (entity.id,),
                (evidence.id,),
                "Details",
            )
        with self.assertRaises(ValueError):
            Finding(
                "Finding",
                "exposure",
                "candidate",
                "urgent",  # type: ignore[arg-type]
                (entity.id,),
                (evidence.id,),
                "Details",
            )
        with self.assertRaises(ValueError):
            Finding(
                "Finding",
                "exposure",
                "candidate",
                "high",
                (entity.id, entity.id),
                (evidence.id,),
                "Details",
            )


class CaseStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_create_close_and_reopen_validates_schema(self) -> None:
        with CaseStore.create(self.workspace, "Example Case") as store:
            self.assertEqual(store.slug, "example-case")
            self.assertEqual(
                store.schema_metadata,
                {
                    "case_slug": "example-case",
                    "database_schema_version": DATABASE_SCHEMA_VERSION,
                    "schema_name": SCHEMA_NAME,
                    "schema_version": SCHEMA_VERSION,
                },
            )
            self.assertEqual(
                stat.S_IMODE(store.root.stat().st_mode),
                0o700,
            )
            self.assertEqual(
                stat.S_IMODE(store.database_path.stat().st_mode),
                0o600,
            )

        with self.assertRaises(RuntimeError):
            store.summary()

        with CaseStore.open(self.workspace, "Example Case") as reopened:
            self.assertEqual(reopened.summary()["counts"]["entities"], 0)

    def test_add_and_upsert_are_idempotent(self) -> None:
        domain, address, edge, evidence, finding = self._records()
        with CaseStore.create(self.workspace, "idempotency") as store:
            for _ in range(2):
                self.assertEqual(store.add_entity(domain), domain.id)
                self.assertEqual(store.upsert_entity(address), address.id)
                self.assertEqual(
                    store.add_observation(evidence),
                    evidence.id,
                )
                self.assertEqual(
                    store.upsert_relationship(edge),
                    edge.id,
                )
                store.link_entity_evidence(domain.id, evidence.id)
                store.link_relationship_evidence(edge.id, evidence.id)
                self.assertEqual(store.add_finding(finding), finding.id)

            counts = store.summary()["counts"]
            self.assertEqual(counts["entities"], 2)
            self.assertEqual(counts["relationships"], 1)
            self.assertEqual(counts["observations"], 1)
            self.assertEqual(counts["findings"], 1)
            self.assertEqual(counts["entity_evidence_links"], 1)
            self.assertEqual(counts["relationship_evidence_links"], 1)
            self.assertEqual(counts["finding_entity_links"], 2)
            self.assertEqual(counts["finding_evidence_links"], 1)
            self.assertEqual(store.get_entity(domain.id), domain)
            self.assertEqual(store.get_relationship(edge.id), edge)
            self.assertEqual(store.get_observation(evidence.id), evidence)
            self.assertEqual(store.get_finding(finding.id), finding)

    def test_foreign_keys_protect_relationship_and_evidence_links(self) -> None:
        domain, address, edge, evidence, finding = self._records()
        with CaseStore.create(self.workspace, "foreign-keys") as store:
            with self.assertRaises(CaseReferenceError):
                store.add_relationship(edge)
            with self.assertRaises(CaseReferenceError):
                store.add_finding(finding)

            store.add_entity(domain)
            store.add_entity(address)
            store.add_relationship(edge)
            with self.assertRaises(CaseReferenceError):
                store.link_entity_evidence(domain.id, evidence.id)

            missing_evidence_finding = Finding(
                title=finding.title,
                category=finding.category,
                status=finding.status,
                severity=finding.severity,
                entity_ids=finding.entity_ids,
                evidence_ids=finding.evidence_ids,
                details="This insert must roll back.",
            )
            with self.assertRaises(CaseReferenceError):
                store.add_finding(missing_evidence_finding)
            self.assertEqual(store.summary()["counts"]["findings"], 0)

    def test_explicit_transaction_rolls_back_nested_adds(self) -> None:
        entity = Entity("domain", "example.test", "Example")
        with CaseStore.create(self.workspace, "rollback") as store:
            with self.assertRaisesRegex(RuntimeError, "abort"):
                with store.transaction():
                    store.add_entity(entity)
                    raise RuntimeError("abort")
            self.assertIsNone(store.get_entity(entity.id))

    def test_graph_export_is_deterministic_across_insertion_order(self) -> None:
        with tempfile.TemporaryDirectory() as other_directory:
            other_workspace = Path(other_directory)
            with CaseStore.create(self.workspace, "determinism") as left:
                self._populate(left, reverse=False)
                left_export = left.export_graph()
                left_json = left.export_json()
            with CaseStore.create(other_workspace, "determinism") as right:
                self._populate(right, reverse=True)
                right_export = right.export_graph()
                right_json = right.export_json()

        self.assertEqual(left_export, right_export)
        self.assertEqual(left_json, right_json)
        entity_ids = [item["id"] for item in left_export["entities"]]
        self.assertEqual(entity_ids, sorted(entity_ids))
        self.assertEqual(
            left_export["schema"],
            {"name": SCHEMA_NAME, "version": SCHEMA_VERSION},
        )

    def test_safe_slug_and_symlink_case_root_rejection(self) -> None:
        self.assertEqual(safe_case_slug("../../My Case!!"), "my-case")
        cases = self.workspace / "cases"
        cases.mkdir(mode=0o700)
        real = self.workspace / "elsewhere"
        real.mkdir()
        link = cases / "linked-case"
        link.symlink_to(real, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "symlink"):
            CaseStore.create(self.workspace, "linked case")
        with self.assertRaisesRegex(ValueError, "symlink"):
            CaseStore.open(self.workspace, "linked case")
        self.assertFalse((real / "case.sqlite3").exists())

    def _records(
        self,
    ) -> tuple[Entity, Entity, Relationship, Observation, Finding]:
        domain = Entity(
            "domain",
            "example.test",
            "Example",
            {"registrable": True},
        )
        address = Entity(
            "ip",
            "192.0.2.1",
            "Documentation address",
            {"version": 4},
        )
        edge = Relationship(
            domain.id,
            "resolves_to",
            address.id,
            {"record_type": "A"},
        )
        evidence = observation()
        finding = Finding(
            "Public address observed",
            "network.exposure",
            "confirmed",
            "informational",
            (address.id, domain.id),
            (evidence.id,),
            "The supplied DNS observation resolves the domain.",
        )
        return domain, address, edge, evidence, finding

    def _populate(self, store: CaseStore, *, reverse: bool) -> None:
        domain, address, edge, evidence, finding = self._records()
        entities = [domain, address]
        if reverse:
            entities.reverse()
        for entity in entities:
            store.add_entity(entity)
        store.add_observation(evidence)
        store.add_relationship(edge)
        store.link_entity_evidence(domain.id, evidence.id)
        store.link_relationship_evidence(edge.id, evidence.id)
        store.add_finding(finding)


if __name__ == "__main__":
    unittest.main()
