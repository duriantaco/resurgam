from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path

from resurgam.project import Project
from resurgam.targets import TargetSpec


class ProjectTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target_path = self.root / "owned-target"
        self.target_path.write_bytes(b"stable target")

    def test_identity_includes_interface_configuration_without_secrets(
        self,
    ) -> None:
        first = TargetSpec(
            self.target_path,
            arguments=("--token", "argument-secret"),
            environment={"API_TOKEN": "environment-secret"},
        ).pinned()
        second = TargetSpec(
            self.target_path,
            arguments=("--different",),
        ).pinned()
        first_project = Project.for_target(self.root / "workspace", first)
        second_project = Project.for_target(self.root / "workspace", second)

        self.assertNotEqual(first_project.root, second_project.root)
        with first_project.lock():
            first_project.initialise(first)

        rendered = (first_project.root / "manifest.json").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("argument-secret", rendered)
        self.assertNotIn("environment-secret", rendered)
        manifest = json.loads(rendered)
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(
            manifest["project_identity"]["target_sha256"],
            first.expected_sha256,
        )
        self.assertEqual(
            stat.S_IMODE(first_project.root.stat().st_mode),
            0o700,
        )

    def test_project_lock_rejects_a_concurrent_writer(self) -> None:
        target = TargetSpec(self.target_path).pinned()
        project = Project.for_target(self.root / "workspace", target)

        with project.lock():
            with self.assertRaisesRegex(ValueError, "busy"):
                with project.lock():
                    self.fail("a second writer acquired the project lock")

    def test_pinned_target_rejects_digest_drift(self) -> None:
        target = TargetSpec(self.target_path).pinned()
        self.target_path.write_bytes(b"changed target")

        with self.assertRaisesRegex(ValueError, "changed after it was pinned"):
            target.sha256()

    def test_project_root_cannot_be_a_symlink(self) -> None:
        real = self.root / "real-project"
        real.mkdir()
        link = self.root / "linked-project"
        link.symlink_to(real, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "not a real directory"):
            with Project(link).lock():
                self.fail("a symlink was accepted as a project root")


if __name__ == "__main__":
    unittest.main()
