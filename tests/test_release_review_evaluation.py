from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock
import zipfile

from examples.release_review.evaluate import (
    expected_changes,
    normalized_files,
    score_changes,
    sha256,
    wheel_oracle,
)


class ReleaseReviewEvaluationTests(unittest.TestCase):
    def test_incorrect_value_is_both_a_miss_and_an_unsupported_claim(self) -> None:
        expected = {("modified", "module.py"): {"before": "a", "after": "b"}}
        reported = {("modified", "module.py"): {"before": "a", "after": "c"}}
        score = score_changes(expected, reported)
        self.assertEqual(score["correct"], 0)
        self.assertEqual(score["missed"], [["modified", "module.py"]])
        self.assertEqual(score["unsupported"], [["modified", "module.py"]])

    def test_metric_distinguishes_missing_and_invented_changes(self) -> None:
        expected = expected_changes({"removed": "x", "same": "y"}, {"same": "y"})
        score = score_changes(expected, {("added", "invented"): {"after": "z"}})
        self.assertEqual(score["expected"], 1)
        self.assertEqual(score["reported"], 1)
        self.assertEqual(score["missed"], [["removed", "removed"]])
        self.assertEqual(score["unsupported"], [["added", "invented"]])

    def test_metadata_path_normalization_preserves_raw_paths_and_source_paths(
        self,
    ) -> None:
        raw = {
            "demo-1.dist-info/METADATA": {"sha256": "a"},
            "demo-1/module.py": {"sha256": "b"},
        }
        normalized = normalized_files({"name": "demo", "version": "1", "files": raw})
        self.assertIn("demo-<version>.dist-info/METADATA", normalized)
        self.assertIn("demo-1/module.py", normalized)
        self.assertIn("demo-1.dist-info/METADATA", raw)

    def test_oracle_checks_locked_bytes_and_uses_headers_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.whl"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "demo-1.dist-info/METADATA",
                    "Name: demo\nVersion: 1\nRequires-Python: >=3.11\n"
                    "Requires-Dist: useful>=1\n\nRequires-Dist: body-is-not-a-dependency\n",
                )
                archive.writestr(
                    "demo/module.py", "raise RuntimeError('never execute')"
                )
            pin = {
                "sha256": sha256(path.read_bytes()),
                "size": path.stat().st_size,
                "version": "1",
            }
            result = wheel_oracle(path, pin)
            self.assertEqual(result["dependencies"], {"useful": ["useful>=1"]})
            self.assertEqual(len(result["files"]), 2)
            with self.assertRaisesRegex(ValueError, "locked release"):
                wheel_oracle(path, {**pin, "sha256": "0" * 64})

    def test_readme_archive_is_rejected_before_member_contents_are_opened(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.whl"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("README.md", "unread fixture body")
            pin = {
                "sha256": sha256(path.read_bytes()),
                "size": path.stat().st_size,
                "version": "1",
            }
            with mock.patch.object(zipfile.ZipFile, "read") as read:
                with self.assertRaisesRegex(ValueError, "README"):
                    wheel_oracle(path, pin)
                read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
