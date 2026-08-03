from __future__ import annotations

import hashlib
import io
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from resurgam._json import strict_json_loads
from resurgam.intelligence import CaseStore, DecompositionLimits
from resurgam.intelligence.artifacts import ArtifactStore
from resurgam.intelligence.operations import (
    decompose_case_artifact,
    ingest_case_artifact,
)


FIXED_TIME = datetime(2026, 8, 1, 3, 15, tzinfo=timezone.utc)


def fixed_clock() -> datetime:
    return FIXED_TIME


def _zip_bytes(member_path: str, payload: bytes) -> bytes:
    buffer = io.BytesIO()
    member = zipfile.ZipInfo(member_path, date_time=(2026, 8, 1, 0, 0, 0))
    member.compress_type = zipfile.ZIP_STORED
    member.external_attr = 0o100600 << 16
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(member, payload)
    return buffer.getvalue()


def _tar_bytes(member_path: str, payload: bytes) -> bytes:
    buffer = io.BytesIO()
    member = tarfile.TarInfo(member_path)
    member.size = len(payload)
    member.mode = 0o600
    member.mtime = 0
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        archive.addfile(member, io.BytesIO(payload))
    return buffer.getvalue()


def nested_archive_fixture() -> tuple[bytes, tuple[bytes, ...]]:
    leaf = b"recursive case fixture\n"
    inner_zip = _zip_bytes("payload.txt", leaf)
    middle_tar = _tar_bytes("deep/inner.zip", inner_zip)
    root_zip = _zip_bytes("middle.tar", middle_tar)
    return root_zip, (middle_tar, inner_zip, leaf)


class RecursiveCaseDecompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)

    def test_nested_lineage_evidence_raw_receipt_and_idempotency(self) -> None:
        root_payload, derived_payloads = nested_archive_fixture()
        source = self.workspace / "root.zip"
        source.write_bytes(root_payload)

        with CaseStore.create(self.workspace, "Recursive Case") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            root_digest = ingested["artifact"]["sha256"]
            limits = DecompositionLimits(max_depth=3)

            first = decompose_case_artifact(
                case,
                root_digest,
                limits=limits,
                clock=fixed_clock,
            )
            first_graph = case.export_graph()
            first_counts = case.summary()["counts"]
            second = decompose_case_artifact(
                case,
                root_digest,
                limits=limits,
                clock=fixed_clock,
            )

            self.assertEqual(first, second)
            self.assertEqual(first_graph, case.export_graph())
            self.assertEqual(first_counts, case.summary()["counts"])

            receipt = first["receipt"]
            self.assertEqual(
                receipt["schema_version"],
                "resurgam.recursive-decomposition.v1",
            )
            self.assertEqual(receipt["status"], "complete")
            self.assertEqual(receipt["root_sha256"], root_digest)
            self.assertEqual(receipt["counts"]["layers_executed"], 3)
            self.assertEqual(receipt["counts"]["nodes_discovered"], 4)
            self.assertEqual(receipt["counts"]["children_emitted"], 3)

            nodes = receipt["nodes"]
            self.assertEqual([node["sequence"] for node in nodes], [0, 1, 2, 3])
            self.assertEqual([node["depth"] for node in nodes], [0, 1, 2, 3])
            self.assertEqual(
                [node["parent_sequence"] for node in nodes],
                [None, 0, 1, 2],
            )
            expected_digests = [
                root_digest,
                *(hashlib.sha256(payload).hexdigest() for payload in derived_payloads),
            ]
            self.assertEqual(
                [node["artifact"]["sha256"] for node in nodes],
                expected_digests,
            )
            self.assertEqual(
                [node["execution"]["disposition"] for node in nodes],
                ["decomposed", "decomposed", "decomposed", "leaf"],
            )

            raw_path = case.root / first["raw_path"]
            self.assertEqual(strict_json_loads(raw_path.read_bytes()), receipt)
            self.assertEqual(
                hashlib.sha256(raw_path.read_bytes()).hexdigest(),
                first["decomposition"]["properties"]["receipt_sha256"],
            )

            graph = case.export_graph()
            artifact_ids = {
                entity["properties"]["sha256"]: entity["id"]
                for entity in graph["entities"]
                if entity["kind"] == "artifact"
            }
            contains = [
                relationship
                for relationship in graph["relationships"]
                if relationship["predicate"] == "contains"
            ]
            self.assertEqual(len(contains), 3)
            for occurrence in receipt["occurrences"]:
                matches = [
                    relationship
                    for relationship in contains
                    if relationship["source_id"]
                    == artifact_ids[occurrence["parent_sha256"]]
                    and relationship["target_id"]
                    == artifact_ids[occurrence["child_sha256"]]
                    and relationship["properties"]["member_path"]
                    == occurrence["member_path"]
                ]
                self.assertEqual(len(matches), 1)
                relationship = matches[0]
                self.assertEqual(
                    relationship["source_id"],
                    artifact_ids[occurrence["parent_sha256"]],
                )
                self.assertEqual(
                    relationship["target_id"],
                    artifact_ids[occurrence["child_sha256"]],
                )
                self.assertEqual(relationship["properties"]["depth"], 1)
                self.assertEqual(
                    relationship["properties"]["parent_sha256"],
                    occurrence["parent_sha256"],
                )
                self.assertEqual(
                    relationship["properties"]["member_path"],
                    occurrence["member_path"],
                )

            analysed_by = [
                relationship
                for relationship in graph["relationships"]
                if relationship["predicate"] == "analysed-by"
            ]
            self.assertEqual(len(analysed_by), 3)
            self.assertEqual(
                {item["properties"]["run_depth"] for item in analysed_by},
                {0, 1, 2},
            )
            observation_id = first["observation_id"]
            entity_evidence = graph["evidence_links"]["entities"]
            for entity in graph["entities"]:
                self.assertIn(
                    {"entity_id": entity["id"], "evidence_id": observation_id},
                    entity_evidence,
                )
            relationship_evidence = graph["evidence_links"]["relationships"]
            for relationship in graph["relationships"]:
                self.assertIn(
                    {
                        "relationship_id": relationship["id"],
                        "evidence_id": observation_id,
                    },
                    relationship_evidence,
                )

    def test_graph_failure_rolls_back_receipt_but_retains_derived_cas(self) -> None:
        root_payload, derived_payloads = nested_archive_fixture()
        source = self.workspace / "root.zip"
        source.write_bytes(root_payload)

        with CaseStore.create(self.workspace, "Recursive Rollback") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            baseline = case.export_graph()
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced recursive graph failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced recursive"):
                    decompose_case_artifact(
                        case,
                        ingested["artifact"]["sha256"],
                        limits=DecompositionLimits(max_depth=3),
                        clock=fixed_clock,
                    )

            self.assertEqual(case.export_graph(), baseline)
            raw_directory = case.root / "raw" / "analysis.archive-decomposition"
            self.assertEqual(
                list(raw_directory.iterdir()) if raw_directory.exists() else [],
                [],
            )
            store = ArtifactStore(case.root / "artifacts")
            for payload in derived_payloads:
                digest = hashlib.sha256(payload).hexdigest()
                self.assertEqual(store.resolve(digest).read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
