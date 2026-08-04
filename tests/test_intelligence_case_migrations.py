from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from resurgam.intelligence import (
    DATABASE_SCHEMA_VERSION,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    CaseStore,
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.case import CaseIntegrityError


def observation(name: str, retrieved_at: str) -> Observation:
    return Observation(
        collector="test.snapshot",
        version="1",
        mode="passive",
        source_uri=f"https://example.test/evidence/{name}",
        retrieved_at=retrieved_at,
        raw_sha256=hashlib.sha256(name.encode("utf-8")).hexdigest(),
        properties={"fixture": name},
    )


class KnowledgePersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_creation_dual_writes_subject_claims_and_coverage(self) -> None:
        entity = Entity(
            "web-service",
            "https://example.test/",
            "Example service",
            {"status": 200, "server": "fixture"},
        )
        evidence = observation("first", "2026-08-04T10:00:00+08:00")

        with CaseStore.create(self.workspace, "knowledge") as store:
            store.add_entity(entity)
            store.add_observation(evidence)
            store.link_entity_evidence(entity.id, evidence.id)

            subject = Subject(entity.kind, entity.key)
            self.assertEqual(store.get_subject(subject.id), subject)
            self.assertEqual(store.subject_for_entity(entity.id), subject)
            self.assertEqual(store.list_subjects(), (subject,))
            self.assertEqual(
                store.subject_knowledge_counts(subject.id),
                {"claims": 3, "coverage": 0, "entity_snapshots": 1},
            )

            claims = store.list_claims(subject_id=subject.id)
            self.assertEqual(len(claims), 3)
            self.assertEqual(
                {claim.predicate for claim in claims},
                {"resurgam.entity.label", "resurgam.entity.property"},
            )
            self.assertTrue(
                all(claim.evidence_ids == (evidence.id,) for claim in claims)
            )
            property_claims = {
                str(claim.qualifiers["name"]): claim.value
                for claim in claims
                if claim.predicate == "resurgam.entity.property"
            }
            self.assertEqual(
                property_claims,
                {"server": "fixture", "status": 200},
            )

            coverage = Coverage(
                subject_id=subject.id,
                capability="web.surface",
                status="partial",
                started_at="2026-08-04T10:00:00+08:00",
                finished_at="2026-08-04T10:00:01+08:00",
                evidence_ids=(evidence.id,),
                scope={"endpoint": entity.key, "requests": 1},
                gaps=("redirect-chain",),
                details="One bounded HTTPS response was inspected.",
            )
            self.assertEqual(store.add_coverage(coverage), coverage.id)
            self.assertEqual(store.add_coverage(coverage), coverage.id)
            self.assertEqual(store.get_coverage(coverage.id), coverage)
            self.assertEqual(store.list_coverage(subject_id=subject.id), (coverage,))
            self.assertEqual(
                store.subject_knowledge_counts(subject.id),
                {"claims": 3, "coverage": 1, "entity_snapshots": 1},
            )
            with self.assertRaises(ValueError):
                store.subject_knowledge_counts("subject_bad")

            legacy = store.export_graph()
            intelligence = store.export_intelligence()
            counts = store.summary()["counts"]

        self.assertNotIn("subjects", legacy)
        self.assertEqual(intelligence["subjects"], [subject.to_dict()])
        self.assertEqual(intelligence["coverage"], [coverage.to_dict()])
        self.assertEqual(counts["subjects"], 1)
        self.assertEqual(counts["claims"], 3)
        self.assertEqual(counts["coverage"], 1)
        self.assertEqual(counts["coverage_evidence_links"], 1)

    def test_same_kind_and_key_coalesce_while_snapshot_claims_remain(self) -> None:
        first = Entity("service", "api", "Old label", {"status": 200})
        second = Entity("service", "api", "New label", {"status": 503})
        first_evidence = observation("old", "2026-08-04T00:00:00Z")
        second_evidence = observation("new", "2026-08-04T01:00:00Z")

        with CaseStore.create(self.workspace, "changing") as store:
            for entity, evidence in (
                (first, first_evidence),
                (second, second_evidence),
            ):
                store.add_entity(entity)
                store.add_observation(evidence)
                store.link_entity_evidence(entity.id, evidence.id)

            subject = Subject("service", "api")
            claims = store.list_claims(subject_id=subject.id)
            subjects = store.list_subjects()
            aliases = store.export_intelligence()["links"]["subject_entities"]

        self.assertEqual(subjects, (subject,))
        self.assertEqual(len(aliases), 2)
        self.assertEqual({item["subject_id"] for item in aliases}, {subject.id})
        label_claims = [
            claim for claim in claims if claim.predicate == "resurgam.entity.label"
        ]
        self.assertEqual(
            {(claim.value, claim.evidence_ids[0]) for claim in label_claims},
            {
                ("Old label", first_evidence.id),
                ("New label", second_evidence.id),
            },
        )
        status_claims = [
            claim for claim in claims if claim.qualifiers.get("name") == "status"
        ]
        self.assertEqual({claim.value for claim in status_claims}, {200, 503})

    def test_relationship_evidence_becomes_topology_claim(self) -> None:
        source = Entity("domain", "example.test", "example.test")
        target = Entity("ip", "192.0.2.1", "192.0.2.1", {"version": 4})
        edge = Relationship(
            source.id,
            "resolves-to",
            target.id,
            {"record_type": "A"},
        )
        evidence = observation("dns", "2026-08-04T02:00:00Z")

        with CaseStore.create(self.workspace, "topology") as store:
            store.add_entity(source)
            store.add_entity(target)
            store.add_observation(evidence)
            store.add_relationship(edge)
            store.link_relationship_evidence(edge.id, evidence.id)
            source_subject = Subject(source.kind, source.key)
            target_subject = Subject(target.kind, target.key)
            claims = store.list_claims(subject_id=source_subject.id)

        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertEqual(claim.predicate, "relationship.resolves-to")
        self.assertEqual(
            claim.to_dict()["value"],
            {
                "target_subject_id": target_subject.id,
                "target_kind": "ip",
                "target_key": "192.0.2.1",
            },
        )
        self.assertEqual(claim.qualifiers["relationship_id"], edge.id)
        self.assertEqual(
            dict(claim.qualifiers["properties"]),
            {"record_type": "A"},
        )
        self.assertEqual(claim.evidence_ids, (evidence.id,))

    def test_v1_migration_preserves_legacy_export_and_is_idempotent(self) -> None:
        source, target, edge, evidence = self._populate_legacy_fixture("migration")
        database = self.workspace / "cases" / "migration" / "case.sqlite3"
        with CaseStore.open(self.workspace, "migration") as store:
            legacy_export = store.export_graph()
        _downgrade_database_to_v1(database)

        with CaseStore.open(self.workspace, "migration") as migrated:
            self.assertEqual(migrated.export_graph(), legacy_export)
            first = migrated.export_intelligence()
            self.assertEqual(len(first["subjects"]), 2)
            self.assertEqual(first["coverage"], [])
            self.assertIn(
                "relationship.resolves-to",
                {claim["predicate"] for claim in first["claims"]},
            )
            self.assertEqual(
                migrated.schema_metadata,
                {
                    "case_slug": "migration",
                    "database_schema_version": DATABASE_SCHEMA_VERSION,
                    "schema_name": SCHEMA_NAME,
                    "schema_version": SCHEMA_VERSION,
                },
            )
            self.assertEqual(
                migrated.subject_for_entity(source.id),
                Subject("domain", "example.test"),
            )
            self.assertEqual(
                migrated.subject_for_entity(target.id), Subject("ip", "192.0.2.1")
            )
            self.assertEqual(migrated.get_relationship(edge.id), edge)
            self.assertEqual(migrated.get_observation(evidence.id), evidence)

        with CaseStore.open(self.workspace, "migration") as reopened:
            self.assertEqual(reopened.export_graph(), legacy_export)
            self.assertEqual(reopened.export_intelligence(), first)

        with closing(sqlite3.connect(database)) as connection, connection:
            self.assertEqual(
                int(connection.execute("PRAGMA user_version").fetchone()[0]),
                DATABASE_SCHEMA_VERSION,
            )

    def test_failed_migration_rolls_back_schema_and_version(self) -> None:
        self._populate_legacy_fixture("rollback")
        database = self.workspace / "cases" / "rollback" / "case.sqlite3"
        _downgrade_database_to_v1(database)

        with (
            mock.patch.object(
                CaseStore,
                "_materialise_entity_snapshot_claims",
                side_effect=RuntimeError("forced migration failure"),
            ),
            self.assertRaisesRegex(RuntimeError, "forced migration failure"),
        ):
            CaseStore.open(self.workspace, "rollback")

        with closing(sqlite3.connect(database)) as connection, connection:
            self.assertEqual(
                int(connection.execute("PRAGMA user_version").fetchone()[0]),
                1,
            )
            metadata = dict(
                connection.execute("SELECT key, value_json FROM schema_metadata")
            )
            self.assertNotIn("database_schema_version", metadata)
            tables = {
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            self.assertNotIn("subjects", tables)

    def test_immutable_claim_collision_fails_closed(self) -> None:
        entity = Entity("service", "api", "API")
        evidence = observation("collision", "2026-08-04T03:00:00Z")
        with CaseStore.create(self.workspace, "collision") as store:
            store.add_entity(entity)
            store.add_observation(evidence)
            store.link_entity_evidence(entity.id, evidence.id)
            original = store.list_claims()[0]
            database = store.database_path

        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute(
                "UPDATE claims SET predicate = 'tampered' WHERE id = ?",
                (original.id,),
            )

        with CaseStore.open(self.workspace, "collision") as store:
            with self.assertRaises(CaseIntegrityError):
                store.add_claim(original)

    def _populate_legacy_fixture(
        self,
        case_name: str,
    ) -> tuple[Entity, Entity, Relationship, Observation]:
        source = Entity("domain", "example.test", "Example", {"zone": "test"})
        target = Entity("ip", "192.0.2.1", "Address", {"version": 4})
        edge = Relationship(
            source.id,
            "resolves-to",
            target.id,
            {"record_type": "A"},
        )
        evidence = observation("legacy", "2026-08-04T04:00:00Z")
        with CaseStore.create(self.workspace, case_name) as store:
            store.add_entity(source)
            store.add_entity(target)
            store.add_observation(evidence)
            store.add_relationship(edge)
            store.link_entity_evidence(source.id, evidence.id)
            store.link_entity_evidence(target.id, evidence.id)
            store.link_relationship_evidence(edge.id, evidence.id)
        return source, target, edge, evidence


def _downgrade_database_to_v1(database: Path) -> None:
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        for table in (
            "coverage_evidence",
            "claim_evidence",
            "coverage",
            "claims",
            "subject_entities",
            "subjects",
        ):
            connection.execute(f"DROP TABLE {table}")
        connection.execute(
            "DELETE FROM schema_metadata WHERE key = 'database_schema_version'"
        )
        connection.execute("PRAGMA user_version = 1")


if __name__ == "__main__":
    unittest.main()
