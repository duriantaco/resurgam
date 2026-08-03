from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

from resurgam.intelligence.analysis_store import (
    AnalysisOutputLimits,
    AnalysisStore,
)


RESULT_DIGEST = hashlib.sha256(b"analysis result").hexdigest()


class AnalysisStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = AnalysisStore(self.root / "analysis")

    def test_stage_manifest_publish_and_idempotent_reuse(self) -> None:
        with self.store.stage() as first_stage:
            (first_stage / "cfg").mkdir()
            (first_stage / "binary.json").write_bytes(b'{"format":"ELF"}\n')
            (first_stage / "cfg" / "index.json").write_bytes(b"{}\n")
            manifest = self.store.manifest(first_stage)
            with self.store.publication_lock():
                first = self.store.publish(
                    first_stage,
                    RESULT_DIGEST,
                    expected_manifest=manifest,
                )

        self.assertTrue(first.created)
        self.assertEqual(first.path.name, RESULT_DIGEST)
        self.assertEqual(first.path.parent.name, RESULT_DIGEST[:2])
        self.assertEqual(self.store.manifest(first.path), manifest)
        self.assertEqual(stat.S_IMODE(first.path.stat().st_mode), 0o500)
        self.assertEqual(
            stat.S_IMODE((first.path / "binary.json").stat().st_mode),
            0o400,
        )
        self.assertEqual(
            stat.S_IMODE((first.path / "cfg").stat().st_mode),
            0o500,
        )

        with self.store.stage() as second_stage:
            (second_stage / "cfg").mkdir()
            (second_stage / "binary.json").write_bytes(b'{"format":"ELF"}\n')
            (second_stage / "cfg" / "index.json").write_bytes(b"{}\n")
            with self.store.publication_lock():
                second = self.store.publish(
                    second_stage,
                    RESULT_DIGEST,
                    expected_manifest=self.store.manifest(second_stage),
                )
                self.assertFalse(self.store.cleanup(second))

        self.assertFalse(second.created)
        self.assertEqual(second.path, first.path)
        self.assertTrue(first.path.is_dir())

    def test_manifest_rejects_links_special_files_and_limits(self) -> None:
        with self.store.stage() as stage:
            (stage / "target").write_bytes(b"data")
            (stage / "link").symlink_to("target")
            with self.assertRaisesRegex(ValueError, "symlinks"):
                self.store.manifest(stage)

        with self.store.stage() as stage:
            os.mkfifo(stage / "fifo")
            with self.assertRaisesRegex(ValueError, "special file"):
                self.store.manifest(stage)

        limited = AnalysisStore(
            self.root / "limited",
            limits=AnalysisOutputLimits(
                max_entries=2,
                max_file_bytes=3,
                max_total_bytes=4,
                max_path_bytes=8,
            ),
        )
        with limited.stage() as stage:
            (stage / "large").write_bytes(b"1234")
            with self.assertRaisesRegex(ValueError, "file exceeds"):
                limited.manifest(stage)

    def test_publish_rejects_a_changed_stage_and_corrupt_existing_tree(self) -> None:
        with self.store.stage() as stage:
            output = stage / "result.json"
            output.write_bytes(b"first")
            manifest = self.store.manifest(stage)
            output.write_bytes(b"second")
            with self.store.publication_lock():
                with self.assertRaisesRegex(ValueError, "changed"):
                    self.store.publish(
                        stage,
                        RESULT_DIGEST,
                        expected_manifest=manifest,
                    )

        with self.store.stage() as stage:
            (stage / "result.json").write_bytes(b"stable")
            manifest = self.store.manifest(stage)
            with self.store.publication_lock():
                publication = self.store.publish(
                    stage,
                    RESULT_DIGEST,
                    expected_manifest=manifest,
                )
        publication.path.chmod(0o700)
        (publication.path / "result.json").chmod(0o600)
        (publication.path / "result.json").write_bytes(b"corrupt")
        with self.store.stage() as stage:
            (stage / "result.json").write_bytes(b"stable")
            with self.store.publication_lock():
                with self.assertRaisesRegex(ValueError, "immutable|integrity"):
                    self.store.publish(
                        stage,
                        RESULT_DIGEST,
                        expected_manifest=self.store.manifest(stage),
                    )

    def test_cleanup_removes_only_the_created_verified_publication(self) -> None:
        with self.store.stage() as stage:
            (stage / "result.json").write_bytes(b"stable")
            with self.store.publication_lock():
                publication = self.store.publish(
                    stage,
                    RESULT_DIGEST,
                    expected_manifest=self.store.manifest(stage),
                )
                self.assertTrue(self.store.cleanup(publication))
        self.assertFalse(publication.path.exists())

    def test_publication_lock_fails_fast_for_a_concurrent_writer(self) -> None:
        other = AnalysisStore(self.root / "analysis")
        with self.store.publication_lock():
            with self.assertRaisesRegex(RuntimeError, "in progress"):
                with other.publication_lock():
                    self.fail("concurrent lock unexpectedly acquired")


if __name__ == "__main__":
    unittest.main()
