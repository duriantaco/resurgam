from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from unittest import mock

import resurgam.intelligence.model as intelligence_model
from resurgam.intelligence import (
    DATABASE_SCHEMA_VERSION,
    LEGACY_CONTENT_ID_SCHEMA_VERSION,
    SCHEMA_VERSION,
    Claim,
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)


def _observation(raw_character: str, retrieved_at: str) -> Observation:
    return Observation(
        collector="test.http",
        version="1.0",
        mode="passive",
        source_uri="https://example.test/",
        retrieved_at=retrieved_at,
        raw_sha256=raw_character * 64,
        properties={"status": 200},
    )


class LegacyIdentifierCompatibilityTests(unittest.TestCase):
    def test_database_version_is_separate_from_graph_and_id_versions(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(LEGACY_CONTENT_ID_SCHEMA_VERSION, 1)
        self.assertEqual(DATABASE_SCHEMA_VERSION, 2)

    def test_existing_record_identifiers_remain_exactly_compatible(self) -> None:
        source = Entity(
            "domain",
            "example.test",
            "Example",
            {"reachable": True},
        )
        target = Entity(
            "ip",
            "192.0.2.1",
            "192.0.2.1",
            {"version": 4},
        )
        relationship = Relationship(
            source.id,
            "resolves-to",
            target.id,
            {"verified": True},
        )
        observation = Observation(
            "test.http",
            "1.0",
            "passive",
            "https://example.test/",
            "2026-07-31T12:00:00+08:00",
            "ae1eb6fc259bd9c9a30a256f143ee9b1dc487bf017d4057b0d3e2c0b5efb3c27",
            {"status": 200},
        )
        finding = Finding(
            "Finding",
            "exposure",
            "candidate",
            "high",
            (source.id,),
            (observation.id,),
            "Details",
        )
        expected = {
            "entity": (
                source,
                "entity_f00bf1286f7b60aeb6b6ff013ac584d3e3f3827a556828885ca9a8d54beddf6c",
            ),
            "relationship": (
                relationship,
                "relationship_7b6826c6d5dcd8b36ffe348b9c16f6c9ca57a0035ccb02a5fef60ed14ed7c5e5",
            ),
            "observation": (
                observation,
                "observation_da896e20313f7282d809b25decf817c70efa06b9087865a5c122ed6d2ce5f314",
            ),
            "finding": (
                finding,
                "finding_1cf369b90cc6f0053b5227062bf5e1d6941fc42458f44ac1432fd1179b720748",
            ),
        }

        for description, (record, identifier) in expected.items():
            with self.subTest(record=description):
                self.assertEqual(record.id, identifier)

        with mock.patch.object(intelligence_model, "SCHEMA_VERSION", 999):
            for description, (record, identifier) in expected.items():
                with self.subTest(record=description, schema_version=999):
                    self.assertEqual(record.id, identifier)


class SubjectTests(unittest.TestCase):
    def test_identity_contains_only_kind_and_canonical_key(self) -> None:
        subject = Subject("domain", "example.test")
        same = Subject(kind="domain", key="example.test")

        self.assertEqual(subject.id, same.id)
        self.assertRegex(subject.id, r"\Asubject_[0-9a-f]{64}\Z")
        self.assertEqual(
            subject.to_dict(),
            {"id": subject.id, "kind": "domain", "key": "example.test"},
        )
        self.assertNotEqual(subject.id, Subject("ip", "example.test").id)
        self.assertNotEqual(subject.id, Subject("domain", "other.test").id)

        with mock.patch.object(intelligence_model, "SCHEMA_VERSION", 999):
            self.assertEqual(subject.id, same.id)

    def test_identity_is_immutable_and_strictly_validated(self) -> None:
        subject = Subject("domain", "example.test")
        with self.assertRaises(FrozenInstanceError):
            subject.key = "changed.test"  # type: ignore[misc]
        with self.assertRaises(ValueError):
            Subject("", "example.test")
        with self.assertRaises(ValueError):
            Subject("domain", " ")
        with self.assertRaises(ValueError):
            Subject("domain", "bad\x00key")


class ClaimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.subject = Subject("web-service", "https://example.test/")
        self.source_entity = Entity(
            "web-service",
            "https://example.test/",
            "example.test",
        )
        self.first_evidence = _observation(
            "a",
            "2026-08-04T08:00:00+00:00",
        )
        self.second_evidence = _observation(
            "b",
            "2026-08-04T08:01:00+00:00",
        )

    def test_claim_is_evidence_bound_canonical_and_detached(self) -> None:
        value = {"status": 200, "headers": ["content-type"]}
        qualifiers = {"transport": {"protocol": "https", "port": 443}}
        claim = Claim(
            subject_id=self.subject.id,
            predicate="http-response",
            value=value,
            observed_at="2026-08-04T08:02:00+00:00",
            evidence_ids=(self.second_evidence.id, self.first_evidence.id),
            basis="observed",
            source_entity_id=self.source_entity.id,
            qualifiers=qualifiers,
        )
        value["headers"].append("server")
        qualifiers["transport"]["port"] = 80

        self.assertEqual(
            claim.evidence_ids,
            tuple(sorted((self.first_evidence.id, self.second_evidence.id))),
        )
        self.assertEqual(
            claim.to_dict(),
            {
                "id": claim.id,
                "subject_id": self.subject.id,
                "predicate": "http-response",
                "value": {"headers": ["content-type"], "status": 200},
                "observed_at": "2026-08-04T08:02:00+00:00",
                "evidence_ids": list(claim.evidence_ids),
                "basis": "observed",
                "source_entity_id": self.source_entity.id,
                "qualifiers": {
                    "transport": {"port": 443, "protocol": "https"}
                },
            },
        )
        self.assertRegex(claim.id, r"\Aclaim_[0-9a-f]{64}\Z")
        with self.assertRaises(TypeError):
            claim.qualifiers["new"] = True  # type: ignore[index]
        with self.assertRaises(FrozenInstanceError):
            claim.predicate = "changed"  # type: ignore[misc]

    def test_claim_identity_preserves_conflicts_and_deduplicates_order(self) -> None:
        values = {
            "subject_id": self.subject.id,
            "predicate": "http-status",
            "observed_at": "2026-08-04T08:02:00+00:00",
            "evidence_ids": (self.first_evidence.id, self.second_evidence.id),
            "basis": "observed",
            "qualifiers": {"request": {"method": "GET", "headers": ["accept"]}},
        }
        first = Claim(value=200, **values)  # type: ignore[arg-type]
        reordered = Claim(
            value=200,
            **{
                **values,
                "evidence_ids": tuple(reversed(values["evidence_ids"])),
                "qualifiers": {
                    "request": {"headers": ["accept"], "method": "GET"}
                },
            },  # type: ignore[arg-type]
        )
        conflict = Claim(value=503, **values)  # type: ignore[arg-type]

        self.assertEqual(first.id, reordered.id)
        self.assertNotEqual(first.id, conflict.id)

    def test_claim_rejects_ungrounded_or_malformed_assertions(self) -> None:
        valid = {
            "subject_id": self.subject.id,
            "predicate": "http-status",
            "value": 200,
            "observed_at": "2026-08-04T08:02:00+00:00",
            "evidence_ids": (self.first_evidence.id,),
            "basis": "observed",
        }
        invalid_overrides = (
            {"subject_id": self.source_entity.id},
            {"predicate": ""},
            {"observed_at": "2026-08-04T08:02:00"},
            {"evidence_ids": ()},
            {"evidence_ids": (self.first_evidence.id, self.first_evidence.id)},
            {"evidence_ids": (self.subject.id,)},
            {"basis": "guessed"},
            {"source_entity_id": self.subject.id},
            {"value": float("nan")},
            {"qualifiers": {"bad": b"bytes"}},
        )
        for override in invalid_overrides:
            with self.subTest(override=override), self.assertRaises(
                (TypeError, ValueError)
            ):
                Claim(**{**valid, **override})  # type: ignore[arg-type]


class CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.subject = Subject("web-service", "https://example.test/")
        self.evidence = _observation("c", "2026-08-04T09:00:00+00:00")

    def _coverage(self, **overrides: object) -> Coverage:
        values: dict[str, object] = {
            "subject_id": self.subject.id,
            "capability": "web-surface",
            "status": "complete",
            "started_at": "2026-08-04T09:00:00+00:00",
            "finished_at": "2026-08-04T09:00:05+00:00",
            "evidence_ids": (self.evidence.id,),
            "scope": {"root": "https://example.test/", "max_depth": 0},
            "gaps": (),
            "details": "Fetched the declared root endpoint.",
        }
        values.update(overrides)
        return Coverage(**values)  # type: ignore[arg-type]

    def test_coverage_serializes_bounded_scope_and_explicit_exclusions(self) -> None:
        scope = {"ports": [443], "target": "example.test"}
        coverage = self._coverage(
            scope=scope,
            gaps=("linked resources not fetched", "port range not scanned"),
        )
        scope["ports"].append(8443)

        self.assertEqual(
            coverage.to_dict(),
            {
                "id": coverage.id,
                "subject_id": self.subject.id,
                "capability": "web-surface",
                "status": "complete",
                "started_at": "2026-08-04T09:00:00+00:00",
                "finished_at": "2026-08-04T09:00:05+00:00",
                "evidence_ids": [self.evidence.id],
                "scope": {"ports": [443], "target": "example.test"},
                "gaps": [
                    "linked resources not fetched",
                    "port range not scanned",
                ],
                "details": "Fetched the declared root endpoint.",
            },
        )
        self.assertRegex(coverage.id, r"\Acoverage_[0-9a-f]{64}\Z")
        with self.assertRaises(TypeError):
            coverage.scope["new"] = True  # type: ignore[index]

    def test_incomplete_coverage_must_disclose_gaps(self) -> None:
        for status in ("partial", "failed", "unavailable"):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self._coverage(status=status, gaps=())
            record = self._coverage(status=status, gaps=("budget exhausted",))
            self.assertEqual(record.status, status)

        not_applicable = self._coverage(status="not-applicable", gaps=())
        self.assertEqual(not_applicable.status, "not-applicable")

    def test_coverage_rejects_unscoped_unsupported_or_invalid_runs(self) -> None:
        invalid_overrides = (
            {"subject_id": "subject_bad"},
            {"capability": ""},
            {"status": "unknown"},
            {"started_at": "2026-08-04T09:00:00"},
            {"finished_at": "2026-08-04T08:59:59+00:00"},
            {"evidence_ids": ()},
            {"scope": {}},
            {"scope": {"limit": float("inf")}},
            {"gaps": "not an iterable of gap records"},
            {"gaps": ("same", "same")},
            {"details": ""},
        )
        for override in invalid_overrides:
            with self.subTest(override=override), self.assertRaises(
                (TypeError, ValueError)
            ):
                self._coverage(**override)


if __name__ == "__main__":
    unittest.main()
