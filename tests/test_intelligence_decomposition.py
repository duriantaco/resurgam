from __future__ import annotations

import hashlib
import io
import stat
import struct
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from resurgam._json import canonical_json, strict_json_loads
from resurgam.intelligence import CaseStore
from resurgam.intelligence.artifacts import ArtifactStore
from resurgam.intelligence.decomposition import (
    DecompositionLimits,
    decompose_artifact,
)
from resurgam.intelligence.operations import (
    decompose_case_artifact,
    ingest_case_artifact,
)


def fixed_clock() -> datetime:
    return datetime(2026, 7, 31, 12, 0, tzinfo=timezone.utc)


def patch_single_zip_header(
    path: Path,
    *,
    encrypted: bool = False,
    compression: int | None = None,
) -> None:
    """Patch one-entry ZIP metadata without relying on optional compressors."""

    payload = bytearray(path.read_bytes())
    eocd_offset = payload.rfind(b"PK\x05\x06")
    if eocd_offset < 0:
        raise AssertionError("test ZIP has no end-of-central-directory record")
    central_offset = struct.unpack_from("<I", payload, eocd_offset + 16)[0]
    if payload[central_offset : central_offset + 4] != b"PK\x01\x02":
        raise AssertionError("test ZIP has no central-directory header")
    local_offset = struct.unpack_from("<I", payload, central_offset + 42)[0]
    if payload[local_offset : local_offset + 4] != b"PK\x03\x04":
        raise AssertionError("test ZIP has no local-file header")

    if encrypted:
        local_flags = struct.unpack_from("<H", payload, local_offset + 6)[0]
        central_flags = struct.unpack_from("<H", payload, central_offset + 8)[0]
        struct.pack_into("<H", payload, local_offset + 6, local_flags | 0x1)
        struct.pack_into("<H", payload, central_offset + 8, central_flags | 0x1)
    if compression is not None:
        struct.pack_into("<H", payload, local_offset + 8, compression)
        struct.pack_into("<H", payload, central_offset + 10, compression)
    path.write_bytes(payload)


def corrupt_single_zip_payload(path: Path) -> None:
    """Flip one stored member byte so reading it fails its CRC check."""

    payload = bytearray(path.read_bytes())
    local_offset = payload.find(b"PK\x03\x04")
    if local_offset < 0:
        raise AssertionError("test ZIP has no local-file header")
    name_size, extra_size = struct.unpack_from("<HH", payload, local_offset + 26)
    data_offset = local_offset + 30 + name_size + extra_size
    payload[data_offset] ^= 0xFF
    path.write_bytes(payload)


def truncate_single_zip_member(path: Path, *, removed_bytes: int) -> None:
    """Remove member bytes while retaining a readable central directory."""

    payload = bytearray(path.read_bytes())
    local_offset = payload.find(b"PK\x03\x04")
    eocd_offset = payload.rfind(b"PK\x05\x06")
    if local_offset < 0 or eocd_offset < 0:
        raise AssertionError("test ZIP structure is incomplete")
    central_offset = struct.unpack_from("<I", payload, eocd_offset + 16)[0]
    name_size, extra_size = struct.unpack_from("<HH", payload, local_offset + 26)
    data_offset = local_offset + 30 + name_size + extra_size
    if removed_bytes < 1 or data_offset + removed_bytes >= central_offset:
        raise AssertionError("invalid member truncation for test ZIP")
    del payload[central_offset - removed_bytes : central_offset]
    new_eocd_offset = eocd_offset - removed_bytes
    struct.pack_into(
        "<I",
        payload,
        new_eocd_offset + 16,
        central_offset - removed_bytes,
    )
    path.write_bytes(payload)


class ArtifactStreamTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = ArtifactStore(self.root / "artifacts", max_artifact_bytes=64)

    def test_stream_ingest_is_content_addressed_and_reports_creation(self) -> None:
        first = self.store.ingest_stream_with_status(
            io.BytesIO(b"derived bytes"),
            source_name="inside/data.bin",
            expected_size=13,
        )
        second = self.store.ingest_stream_with_status(
            io.BytesIO(b"derived bytes"),
            source_name="elsewhere/data.bin",
            expected_size=13,
        )

        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertEqual(first.artifact.sha256, second.artifact.sha256)
        self.assertEqual(first.artifact.stored_path.stat().st_mode & 0o777, 0o400)

    def test_stream_ingest_rejects_size_mismatch_and_cleans_staging(self) -> None:
        with self.assertRaisesRegex(ValueError, "declared size"):
            self.store.ingest_stream(
                io.BytesIO(b"short"),
                source_name="member.bin",
                expected_size=6,
            )
        self.assertEqual(list((self.root / "artifacts" / ".incoming").iterdir()), [])

    def test_stream_ingest_does_not_structurally_parse_nested_archives(self) -> None:
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex\n039\x00")

        store = ArtifactStore(self.root / "nested-artifacts")
        artifact = store.ingest_stream(
            io.BytesIO(nested.getvalue()),
            source_name="nested.apk",
        )

        self.assertEqual(artifact.format, "zip")
        self.assertEqual(artifact.properties["inspection"], "shallow")


class ArchiveDecompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def test_zip_decomposition_is_deterministic_bounded_and_read_only(self) -> None:
        source = self.root / "fixture.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("safe/data.txt", b"hello")
            archive.writestr(
                "bin/native",
                b"\x7fELF" + bytes([2, 1]) + bytes(12) + b"\x3e\x00",
            )
        root_artifact = self.store.ingest(source)

        first = decompose_artifact(root_artifact, self.store)
        second = decompose_artifact(root_artifact, self.store)

        self.assertEqual(first.status, "complete")
        self.assertEqual(first, second)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(
            canonical_json(first.to_dict()),
            canonical_json(second.to_dict()),
        )
        self.assertEqual([child.member_path for child in first.children], [
            "safe/data.txt",
            "bin/native",
        ])
        self.assertEqual(first.total_emitted_bytes, sum(
            child.artifact.size for child in first.children
        ))
        for child in first.children:
            self.assertEqual(child.artifact.stored_path.stat().st_mode & 0o777, 0o400)
        native = first.children[1].artifact
        self.assertEqual(native.format, "elf")
        self.assertEqual(native.architecture, "x86-64")

    def test_zip_records_hostile_paths_links_duplicates_and_ratio_limit(self) -> None:
        source = self.root / "hostile.zip"
        link = zipfile.ZipInfo("safe/link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("../escape", b"no")
                archive.writestr("/absolute", b"no")
                archive.writestr("bad\\path", b"no")
                archive.writestr(link, b"target")
                archive.writestr("duplicate", b"one")
                archive.writestr("duplicate", b"two")
                archive.writestr("bomb.txt", b"A" * 4096)
        root_artifact = self.store.ingest(source)

        result = decompose_artifact(
            root_artifact,
            self.store,
            limits=DecompositionLimits(max_expansion_ratio=2.0),
        )

        self.assertEqual(result.status, "partial")
        reasons = {item.reason for item in result.skipped}
        self.assertIn("ambiguous-member-path", reasons)
        self.assertIn("absolute-member-path", reasons)
        self.assertIn("backslash-member-path", reasons)
        self.assertIn("symlink-member", reasons)
        self.assertIn("expansion-ratio-limit", reasons)
        duplicate_children = [
            child for child in result.children if child.member_path == "duplicate"
        ]
        self.assertEqual(len(duplicate_children), 2)
        self.assertEqual(len(result.warnings), 1)

    def test_zip_records_encryption_and_unsupported_compression(self) -> None:
        fixtures = (
            ("encrypted.zip", {"encrypted": True}, "encrypted-member"),
            ("unsupported.zip", {"compression": 99}, "unsupported-compression"),
        )
        for filename, patch, expected_reason in fixtures:
            with self.subTest(reason=expected_reason):
                source = self.root / filename
                with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
                    archive.writestr("member.bin", b"payload")
                patch_single_zip_header(source, **patch)

                result = decompose_artifact(self.store.ingest(source), self.store)

                self.assertEqual(result.status, "partial")
                self.assertEqual(result.archive_kind, "zip")
                self.assertEqual(result.children, ())
                self.assertEqual(
                    [member.reason for member in result.skipped],
                    [expected_reason],
                )

    def test_zip_records_corrupt_crc_and_truncated_member(self) -> None:
        corrupt = self.root / "corrupt-crc.zip"
        with zipfile.ZipFile(corrupt, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("member.bin", b"payload")
        corrupt_single_zip_payload(corrupt)

        truncated = self.root / "truncated-member.zip"
        with zipfile.ZipFile(truncated, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("member.bin", b"payload")
        truncate_single_zip_member(truncated, removed_bytes=2)

        for source in (corrupt, truncated):
            with self.subTest(source=source.name):
                result = decompose_artifact(self.store.ingest(source), self.store)

                self.assertEqual(result.status, "partial")
                self.assertEqual(result.archive_kind, "zip")
                self.assertEqual(result.children, ())
                self.assertEqual(len(result.skipped), 1)
                self.assertEqual(
                    result.skipped[0].reason,
                    "member-read-error:BadZipFile",
                )

    def test_corrupt_outer_archive_is_failed_not_called_unsupported(self) -> None:
        broken_zip = self.root / "broken.zip"
        with zipfile.ZipFile(broken_zip, "w") as archive:
            archive.writestr("member.bin", b"payload")
        broken_zip.write_bytes(broken_zip.read_bytes()[:-16])

        broken_tar = self.root / "broken.tar"
        with tarfile.open(broken_tar, "w") as archive:
            member = tarfile.TarInfo("member.bin")
            member.size = 7
            archive.addfile(member, io.BytesIO(b"payload"))
        damaged = bytearray(broken_tar.read_bytes())
        damaged[148] ^= 0x01
        broken_tar.write_bytes(damaged)

        for source, expected_kind in ((broken_zip, "zip"), (broken_tar, "tar")):
            with self.subTest(source=source.name):
                artifact = self.store.ingest(source)
                self.assertEqual(artifact.format, expected_kind)
                result = decompose_artifact(artifact, self.store)
                self.assertEqual(result.status, "failed")
                self.assertEqual(result.archive_kind, expected_kind)
                self.assertIn("archive-read-error", str(result.stop_reason))

    def test_zip_enforces_path_and_per_member_byte_limits(self) -> None:
        source = self.root / "bounded.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("123456789", b"x")
            archive.writestr("C:/x", b"x")
            archive.writestr("large", b"12345")
            archive.writestr("ok", b"ok")

        result = decompose_artifact(
            self.store.ingest(source),
            self.store,
            limits=DecompositionLimits(max_path_bytes=8, max_member_bytes=4),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual([child.member_path for child in result.children], ["ok"])
        skipped = {member.member_path: member.reason for member in result.skipped}
        self.assertEqual(skipped["123456789"], "overlong-member-path")
        self.assertEqual(skipped["C:/x"], "absolute-member-path")
        self.assertEqual(skipped["large"], "member-expanded-byte-limit")

    def test_tar_rejects_links_and_enforces_total_bytes(self) -> None:
        source = self.root / "fixture.tar"
        with tarfile.open(source, "w") as archive:
            regular = tarfile.TarInfo("safe/one.txt")
            regular.size = 3
            archive.addfile(regular, io.BytesIO(b"one"))
            symlink = tarfile.TarInfo("safe/link")
            symlink.type = tarfile.SYMTYPE
            symlink.linkname = "one.txt"
            archive.addfile(symlink)
            hardlink = tarfile.TarInfo("safe/hard")
            hardlink.type = tarfile.LNKTYPE
            hardlink.linkname = "safe/one.txt"
            archive.addfile(hardlink)
            second = tarfile.TarInfo("safe/two.txt")
            second.size = 3
            archive.addfile(second, io.BytesIO(b"two"))
        root_artifact = self.store.ingest(source)

        result = decompose_artifact(
            root_artifact,
            self.store,
            limits=DecompositionLimits(max_total_bytes=4),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual([child.member_path for child in result.children], [
            "safe/one.txt"
        ])
        self.assertEqual(result.stop_reason, "total-expanded-byte-limit")
        reasons = {item.reason for item in result.skipped}
        self.assertIn("symlink-member", reasons)
        self.assertIn("hardlink-member", reasons)

    def test_tar_rejects_devices_fifo_and_sparse_members(self) -> None:
        source = self.root / "special.tar"
        with tarfile.open(source, "w", format=tarfile.GNU_FORMAT) as archive:
            character = tarfile.TarInfo("devices/character")
            character.type = tarfile.CHRTYPE
            character.devmajor = 1
            character.devminor = 3
            archive.addfile(character)

            block = tarfile.TarInfo("devices/block")
            block.type = tarfile.BLKTYPE
            block.devmajor = 8
            block.devminor = 0
            archive.addfile(block)

            fifo = tarfile.TarInfo("run/pipe")
            fifo.type = tarfile.FIFOTYPE
            archive.addfile(fifo)

            sparse = tarfile.TarInfo("data/sparse")
            sparse.type = tarfile.GNUTYPE_SPARSE
            sparse.size = 3
            sparse.sparse = [(0, 3)]
            archive.addfile(sparse, io.BytesIO(b"abc"))

            regular = tarfile.TarInfo("safe.txt")
            regular.size = 2
            archive.addfile(regular, io.BytesIO(b"ok"))

        result = decompose_artifact(self.store.ingest(source), self.store)

        self.assertEqual(result.status, "partial")
        self.assertEqual([child.member_path for child in result.children], ["safe.txt"])
        skipped = {member.member_path: member.reason for member in result.skipped}
        self.assertEqual(skipped["devices/character"], "device-member")
        self.assertEqual(skipped["devices/block"], "device-member")
        self.assertEqual(skipped["run/pipe"], "fifo-member")
        self.assertEqual(skipped["data/sparse"], "sparse-member")

    def test_tar_records_nul_from_pax_member_path(self) -> None:
        source = self.root / "nul-path.tar"
        with tarfile.open(source, "w", format=tarfile.PAX_FORMAT) as archive:
            member = tarfile.TarInfo("fallback")
            member.size = 1
            member.pax_headers = {"path": "bad\x00name"}
            archive.addfile(member, io.BytesIO(b"x"))

        result = decompose_artifact(self.store.ingest(source), self.store)

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.children, ())
        self.assertEqual(len(result.skipped), 1)
        self.assertEqual(result.skipped[0].member_path, "bad\x00name")
        self.assertEqual(result.skipped[0].reason, "nul-member-path")

    def test_compressed_tar_enforces_global_expansion_ratio(self) -> None:
        source = self.root / "compressed.tar.gz"
        payload = b"A" * 64_000
        with tarfile.open(source, "w:gz") as archive:
            member = tarfile.TarInfo("large.txt")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))

        artifact = self.store.ingest(source)
        self.assertEqual(artifact.format, "gzip")
        result = decompose_artifact(
            artifact,
            self.store,
            limits=DecompositionLimits(max_expansion_ratio=2.0),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.archive_kind, "tar")
        self.assertEqual(result.stop_reason, "expansion-ratio-limit")
        self.assertEqual(result.children, ())
        self.assertEqual(result.skipped[0].reason, "expansion-ratio-limit")

    def test_entry_and_timeout_limits_are_explicit(self) -> None:
        source = self.root / "many.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("one", b"1")
            archive.writestr("two", b"2")
        root_artifact = self.store.ingest(source)

        entry_limited = decompose_artifact(
            root_artifact,
            self.store,
            limits=DecompositionLimits(max_entries=1),
        )
        self.assertEqual(entry_limited.status, "partial")
        self.assertEqual(entry_limited.stop_reason, "entry-limit")
        self.assertEqual(len(entry_limited.children), 1)

        moments = iter((0.0, 2.0))
        timed_out = decompose_artifact(
            root_artifact,
            self.store,
            limits=DecompositionLimits(timeout_seconds=1.0),
            monotonic=lambda: next(moments),
        )
        self.assertEqual(timed_out.status, "partial")
        self.assertEqual(timed_out.stop_reason, "timeout")
        self.assertFalse(timed_out.children)

    def test_non_archive_is_explicitly_unavailable(self) -> None:
        source = self.root / "plain.bin"
        source.write_bytes(b"not an archive")
        result = decompose_artifact(self.store.ingest(source), self.store)
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.stop_reason, "not-a-supported-archive")


class CaseDecompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)

    def test_case_decomposition_commits_children_lineage_and_receipt(self) -> None:
        source = self.workspace / "application.apk"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex\n039\x00")

        with CaseStore.create(self.workspace, "Decomposition") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            first = decompose_case_artifact(
                case,
                ingested["artifact"]["sha256"],
                clock=fixed_clock,
            )
            second = decompose_case_artifact(
                case,
                ingested["artifact"]["sha256"],
                clock=fixed_clock,
            )

            self.assertEqual(first, second)
            self.assertEqual(first["receipt"]["status"], "complete")
            self.assertEqual(first["receipt"]["counts"]["children_emitted"], 2)
            raw_path = case.root / first["raw_path"]
            raw_bytes = raw_path.read_bytes()
            raw = strict_json_loads(raw_bytes)
            self.assertEqual(raw, first["receipt"])
            self.assertEqual(stat.S_IMODE(raw_path.stat().st_mode), 0o400)
            self.assertEqual(
                hashlib.sha256(raw_bytes).hexdigest(),
                first["decomposition"]["properties"]["receipt_sha256"],
            )

            graph = case.export_graph()
            contains = [
                relationship
                for relationship in graph["relationships"]
                if relationship["predicate"] == "contains"
            ]
            self.assertEqual(len(contains), 2)
            self.assertEqual(
                {item["properties"]["member_path"] for item in contains},
                {"AndroidManifest.xml", "classes.dex"},
            )
            relationship_evidence = graph["evidence_links"]["relationships"]
            for relationship in contains:
                self.assertIn(
                    {
                        "relationship_id": relationship["id"],
                        "evidence_id": first["observation_id"],
                    },
                    relationship_evidence,
                )
            for child in first["children"]:
                stored = case.root / child["entity"]["properties"]["stored_path"]
                self.assertEqual(stored.stat().st_mode & 0o777, 0o400)

    def test_failed_graph_commit_retains_cas_but_removes_raw_receipt(self) -> None:
        source = self.workspace / "archive.zip"
        child_payload = b"new child"
        child_digest = hashlib.sha256(child_payload).hexdigest()
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("child.bin", child_payload)

        with CaseStore.create(self.workspace, "Rollback") as case:
            ingested = ingest_case_artifact(case, source, clock=fixed_clock)
            with mock.patch.object(
                case,
                "add_relationship",
                side_effect=RuntimeError("forced commit failure"),
            ):
                with self.assertRaisesRegex(RuntimeError, "forced commit"):
                    decompose_case_artifact(
                        case,
                        ingested["artifact"]["sha256"],
                        clock=fixed_clock,
                    )

            child_path = case.root / "artifacts" / "sha256" / child_digest[:2] / child_digest
            self.assertTrue(child_path.is_file())
            self.assertEqual(child_path.read_bytes(), child_payload)
            raw_root = case.root / "raw" / "analysis.archive-decomposition"
            self.assertEqual(list(raw_root.iterdir()) if raw_root.exists() else [], [])
            self.assertEqual(case.summary()["counts"]["relationships"], 0)


if __name__ == "__main__":
    unittest.main()
