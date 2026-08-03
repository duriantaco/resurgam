from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from resurgam.cli.common import parse_environment
from resurgam.targets import InputTransport, InterfaceSpec
from resurgam.targets import TargetSpec


class InterfaceTests(unittest.TestCase):
    def test_stdin_and_argv_json_are_canonical(self) -> None:
        value = {"z": 1, "a": "é"}
        stdin = InterfaceSpec().encode(value)
        self.assertEqual(stdin.stdin, '{"a":"é","z":1}\n'.encode())
        argv = InterfaceSpec(InputTransport.ARGV_JSON).encode(value)
        self.assertEqual(json.loads(argv.arguments[0]), value)

    def test_cli_flags_are_stable_and_do_not_use_a_shell(self) -> None:
        payload = InterfaceSpec(InputTransport.CLI_FLAGS).encode(
            {
                "verbose": True,
                "dry_run": False,
                "count": 3,
                "tag": ["one", "two"],
            }
        )
        self.assertEqual(
            payload.arguments,
            ("--count", "3", "--tag", "one", "--tag", "two", "--verbose"),
        )
        with self.assertRaises(ValueError):
            InterfaceSpec(InputTransport.CLI_FLAGS).encode({"bad;name": "x"})

    def test_structured_file_rejects_traversal(self) -> None:
        with self.assertRaises(ValueError):
            InterfaceSpec(
                InputTransport.STRUCTURED_FILE,
                file_name="../input.json",
            ).encode({"x": 1})

    def test_target_pin_detects_subsequent_content_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "target"
            path.write_bytes(b"first")
            target = TargetSpec(path).pinned()
            path.write_bytes(b"second")

            with self.assertRaisesRegex(ValueError, "changed after it was pinned"):
                target.sha256()

    def test_environment_parser_rejects_ambiguous_or_unsafe_names(self) -> None:
        self.assertEqual(parse_environment(["SAFE=value"]), {"SAFE": "value"})
        with self.assertRaisesRegex(ValueError, "invalid environment"):
            parse_environment(["BAD-NAME=value"])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_environment(["SAFE=first", "SAFE=second"])
        with self.assertRaisesRegex(ValueError, "NUL"):
            parse_environment(["SAFE=value\x00suffix"])


if __name__ == "__main__":
    unittest.main()
