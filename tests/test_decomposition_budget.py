from __future__ import annotations

import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from resurgam.intelligence.artifacts import ArtifactStore
from resurgam.intelligence.decomposition import (
    DecompositionBudget,
    _BoundedMemberReader,
    _ReadLimitExceeded,
    decompose_artifact,
)


def _corrupt_first_stored_member(path: Path) -> None:
    payload = bytearray(path.read_bytes())
    local_offset = payload.find(b"PK\x03\x04")
    if local_offset < 0:
        raise AssertionError("test ZIP has no local-file header")
    name_size, extra_size = struct.unpack_from("<HH", payload, local_offset + 26)
    data_offset = local_offset + 30 + name_size + extra_size
    payload[data_offset] ^= 0xFF
    path.write_bytes(payload)


class DecompositionBudgetRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def test_corrupt_member_reserves_bytes_and_exhausts_cumulative_cap(self) -> None:
        source = self.root / "corrupt-first.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("corrupt.bin", b"four")
            archive.writestr("must-not-run.bin", b"next")
        _corrupt_first_stored_member(source)
        budget = DecompositionBudget(
            max_entries=10,
            max_expanded_bytes=4,
            deadline=10.0,
        )

        result = decompose_artifact(
            self.store.ingest(source),
            self.store,
            budget=budget,
            monotonic=lambda: 0.0,
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "total-expanded-byte-limit")
        self.assertEqual(result.children, ())
        self.assertEqual(
            [member.reason for member in result.skipped],
            ["member-read-error:BadZipFile", "total-expanded-byte-limit"],
        )
        self.assertEqual(budget.entries_consumed, 2)
        self.assertEqual(budget.expanded_bytes_consumed, 4)

    def test_custom_shared_expansion_reason_is_terminal_for_zip(self) -> None:
        source = self.root / "ratio-limited.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("too-large.bin", b"12")
            archive.writestr("must-not-run.bin", b"x")
        budget = DecompositionBudget(
            max_entries=10,
            max_expanded_bytes=1,
            deadline=10.0,
            expanded_stop_reason="root-expansion-ratio-limit",
        )

        result = decompose_artifact(
            self.store.ingest(source),
            self.store,
            budget=budget,
            monotonic=lambda: 0.0,
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "root-expansion-ratio-limit")
        self.assertEqual(result.entries_seen, 1)
        self.assertEqual(result.children, ())
        self.assertEqual(
            [member.member_path for member in result.skipped],
            ["too-large.bin"],
        )
        self.assertEqual(budget.entries_consumed, 1)
        self.assertEqual(budget.expanded_bytes_consumed, 0)

    def test_expired_deadline_does_not_consume_an_entry(self) -> None:
        source = self.root / "expired.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("member.bin", b"payload")
        budget = DecompositionBudget(
            max_entries=1,
            max_expanded_bytes=64,
            deadline=1.0,
        )

        with mock.patch(
            "resurgam.intelligence.decomposition._DeadlineFile",
            side_effect=lambda stream, **_kwargs: stream,
        ):
            result = decompose_artifact(
                self.store.ingest(source),
                self.store,
                budget=budget,
                monotonic=lambda: 2.0,
            )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "timeout")
        self.assertEqual(result.entries_seen, 0)
        self.assertEqual(budget.entries_consumed, 0)

    def test_member_reader_checks_deadline_after_eof_and_exception(self) -> None:
        for error in (None, OSError("late read failure")):
            with self.subTest(error=type(error).__name__ if error else "eof"):
                now = [0.0]

                class LateStream:
                    def read(self, _size: int = -1) -> bytes:
                        now[0] = 2.0
                        if error is not None:
                            raise error
                        return b""

                reader = _BoundedMemberReader(
                    LateStream(),
                    byte_limit=0,
                    deadline=1.0,
                    monotonic=lambda: now[0],
                )

                with self.assertRaises(_ReadLimitExceeded) as caught:
                    reader.read()
                self.assertEqual(caught.exception.reason, "timeout")

    def test_exact_byte_exhaustion_still_allows_empty_member(self) -> None:
        source = self.root / "empty-at-boundary.zip"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("one-byte.bin", b"x")
            archive.writestr("empty.bin", b"")
        budget = DecompositionBudget(
            max_entries=2,
            max_expanded_bytes=1,
            deadline=10.0,
        )

        result = decompose_artifact(
            self.store.ingest(source),
            self.store,
            budget=budget,
            monotonic=lambda: 0.0,
        )

        self.assertEqual(result.status, "complete")
        self.assertIsNone(result.stop_reason)
        self.assertEqual(
            [child.member_path for child in result.children],
            ["one-byte.bin", "empty.bin"],
        )
        self.assertEqual(result.total_emitted_bytes, 1)
        self.assertEqual(budget.entries_consumed, 2)
        self.assertEqual(budget.expanded_bytes_consumed, 1)

    def test_derived_same_bytes_have_canonical_name_independent_identity(self) -> None:
        payload = b"console.log('same derived bytes');\n"

        first = self.store.ingest_stream_with_status(
            io.BytesIO(payload),
            source_name="inside/script.js",
        )
        second = self.store.ingest_stream_with_status(
            io.BytesIO(payload),
            source_name="elsewhere/blob.bin",
        )

        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertEqual(first.artifact.to_dict(), second.artifact.to_dict())
        self.assertEqual(first.artifact.source_name, first.artifact.sha256)
        self.assertEqual(first.artifact.format, "text")


if __name__ == "__main__":
    unittest.main()
