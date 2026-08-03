from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resurgam._json import (
    StrictJSONError,
    canonical_json,
    strict_json_loads,
    write_json,
    write_json_lines,
)


class ArtifactWriterTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_json_writes_are_atomic_and_preserve_the_previous_artifact(
        self,
    ) -> None:
        destination = self.root / "report.json"
        destination.write_text('{"old":true}\n', encoding="utf-8")

        with (
            mock.patch(
                "resurgam._json.os.replace",
                side_effect=OSError("simulated publish failure"),
            ),
            self.assertRaisesRegex(OSError, "publish failure"),
        ):
            write_json(destination, {"new": True})

        self.assertEqual(
            destination.read_text(encoding="utf-8"),
            '{"old":true}\n',
        )
        self.assertEqual(
            [path.name for path in self.root.iterdir()],
            ["report.json"],
        )

    def test_json_lines_are_atomic_when_generation_fails(self) -> None:
        destination = self.root / "records.jsonl"
        destination.write_text('{"old":true}\n', encoding="utf-8")

        def values() -> object:
            yield {"first": 1}
            raise RuntimeError("simulated generation failure")

        with self.assertRaisesRegex(RuntimeError, "generation failure"):
            write_json_lines(destination, values())

        self.assertEqual(
            destination.read_text(encoding="utf-8"),
            '{"old":true}\n',
        )
        self.assertEqual(
            [path.name for path in self.root.iterdir()],
            ["records.jsonl"],
        )

    def test_unordered_values_are_rendered_deterministically(self) -> None:
        self.assertEqual(canonical_json({"items": {3, 1, 2}}), '{"items":[1,2,3]}')
        with self.assertRaisesRegex(ValueError, "keys collide"):
            canonical_json({1: "integer", "1": "string"})

    def test_json_output_remains_valid_and_newline_terminated(self) -> None:
        destination = self.root / "artifact.json"
        write_json(destination, {"value": "é"})
        rendered = destination.read_text(encoding="utf-8")
        self.assertTrue(rendered.endswith("\n"))
        self.assertEqual(json.loads(rendered), {"value": "é"})

    def test_strict_json_rejects_non_finite_and_duplicate_values(self) -> None:
        for rendered in ("NaN", "Infinity", "-Infinity", "1e400"):
            with self.subTest(rendered=rendered):
                with self.assertRaises(StrictJSONError):
                    strict_json_loads(rendered)
        with self.assertRaises(StrictJSONError):
            strict_json_loads('{"value":1,"value":2}')
        with self.assertRaises(StrictJSONError):
            strict_json_loads(r'{"value":"\ud800"}')


if __name__ == "__main__":
    unittest.main()
