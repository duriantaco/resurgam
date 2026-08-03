from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import resurgam.static.ghidra as legacy


class RetiredHostGhidraTests(unittest.TestCase):
    def test_discovery_and_command_construction_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "analyzeHeadless"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o755)

            with self.assertRaisesRegex(
                legacy.GhidraUnavailableError,
                "host-side Ghidra execution has been removed",
            ):
                legacy.discover_analyze_headless(executable)
            with self.assertRaisesRegex(
                legacy.GhidraUnavailableError,
                "isolated",
            ):
                legacy.build_headless_command(
                    analyze_headless=executable,
                    target=executable,
                    output=Path(directory) / "output",
                    project_directory=Path(directory) / "project",
                )
        self.assertFalse(legacy.ghidra_available())

    def test_backend_rejects_before_any_runner_can_execute(self) -> None:
        runner = mock.Mock(side_effect=AssertionError("must not execute"))
        with self.assertRaisesRegex(
            legacy.GhidraUnavailableError,
            "artifact analyse",
        ):
            legacy.GhidraHeadlessBackend(runner=runner)
        runner.assert_not_called()

    def test_legacy_module_contains_no_process_execution_primitive(self) -> None:
        source = Path(legacy.__file__).read_text(encoding="utf-8")
        self.assertNotIn("subprocess", source)
        self.assertNotIn("run_bounded_process", source)


if __name__ == "__main__":
    unittest.main()
