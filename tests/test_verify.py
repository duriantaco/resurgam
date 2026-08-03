from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from resurgam.verify.equivalence import ComparisonPolicy, compare_observations
from resurgam.verify.regression import load_cases


def observation(
    stdout: bytes = b"",
    *,
    stderr: bytes = b"",
    exit_code: int = 0,
    files: list[dict] | None = None,
) -> dict:
    def stream(value: bytes) -> dict[str, str]:
        return {"captured_base64": base64.b64encode(value).decode("ascii")}

    return {
        "behavior": {
            "stdout": stream(stdout),
            "stderr": stream(stderr),
            "termination": {"kind": "exit", "exit_code": exit_code},
            "filesystem": {"effects": files or []},
        }
    }


class EquivalenceTests(unittest.TestCase):
    def test_json_policy_records_formatting_but_accepts_same_value(self) -> None:
        left = observation(b'{"x":1}\n')
        right = observation(b'{ "x": 1 }')
        result = compare_observations(left, right)
        self.assertTrue(result.equivalent)
        self.assertFalse(result.raw_stdout_match)
        self.assertTrue(result.structured_output_match)

        strict = compare_observations(
            left,
            right,
            ComparisonPolicy(require_raw_stdout_when_json=True),
        )
        self.assertFalse(strict.equivalent)
        self.assertEqual(strict.mismatches[0].dimension, "stdout")

    def test_dimensions_are_independent(self) -> None:
        left = observation(
            b'{"x":1}',
            stderr=b"warning",
            files=[{"path": "out", "kind": "created", "after_sha256": "a"}],
        )
        right = observation(
            b'{"x":2}',
            stderr=b"",
            exit_code=2,
            files=[{"path": "out", "kind": "created", "after_sha256": "b"}],
        )
        result = compare_observations(left, right)
        self.assertFalse(result.equivalent)
        self.assertEqual(
            {mismatch.dimension for mismatch in result.mismatches},
            {"structured_output", "stderr", "termination", "filesystem"},
        )

    def test_structured_json_distinguishes_booleans_from_numbers_recursively(
        self,
    ) -> None:
        left = observation(b'{"outer":[true,{"value":false}]}')
        right = observation(b'{"outer":[1,{"value":0}]}')

        result = compare_observations(left, right)

        self.assertFalse(result.equivalent)
        self.assertFalse(result.structured_output_match)
        self.assertEqual(result.mismatches[0].dimension, "structured_output")

    def test_structured_json_preserves_numeric_equivalence_recursively(self) -> None:
        left = observation(b'{"outer":[1,{"value":2.0}]}')
        right = observation(b'{"outer":[1.0,{"value":2}]}')

        result = compare_observations(left, right)

        self.assertTrue(result.equivalent)
        self.assertTrue(result.structured_output_match)

    def test_structured_json_rejects_non_finite_numbers(self) -> None:
        for value in (b"NaN", b"Infinity", b"-Infinity", b"1e400"):
            with self.subTest(value=value):
                left = observation(b'{"value":' + value + b"}")
                right = observation(b'{"value": ' + value + b"}")

                result = compare_observations(left, right)

                self.assertFalse(result.equivalent)
                self.assertIsNone(result.structured_output_match)
                self.assertEqual(result.mismatches[0].dimension, "stdout")

    def test_structured_json_rejects_duplicate_object_keys(self) -> None:
        left = observation(b'{"value":1,"value":2}')
        right = observation(b'{"value":2}')

        result = compare_observations(left, right)

        self.assertFalse(result.equivalent)
        self.assertIsNone(result.structured_output_match)
        self.assertEqual(result.mismatches[0].dimension, "stdout")

    def test_case_loader_supports_json_and_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            array = root / "cases.json"
            array.write_text(json.dumps([1, {"input": 2}]))
            lines = root / "cases.jsonl"
            lines.write_text('{"input":3}\n4\n')
            self.assertEqual(load_cases(array), [1, 2])
            self.assertEqual(load_cases(lines), [3, 4])

    def test_truncated_streams_compare_full_hash_not_only_prefix(self) -> None:
        prefix = base64.b64encode(b"same-prefix").decode("ascii")
        left = observation()
        right = observation()
        left["behavior"]["stdout"] = {
            "captured_base64": prefix,
            "total_bytes": 100,
            "sha256": "a" * 64,
            "truncated": True,
        }
        right["behavior"]["stdout"] = {
            "captured_base64": prefix,
            "total_bytes": 100,
            "sha256": "b" * 64,
            "truncated": True,
        }
        result = compare_observations(left, right)
        self.assertFalse(result.equivalent)
        self.assertFalse(result.raw_stdout_match)
        self.assertIsNone(result.structured_output_match)

    def test_ambiguous_docker_termination_cannot_be_claimed_equivalent(
        self,
    ) -> None:
        left = observation(b'{"ok":true}', exit_code=137)
        right = observation(b'{"ok":true}', exit_code=137)
        left["behavior"]["termination"]["ambiguous"] = True
        right["behavior"]["termination"]["ambiguous"] = True

        result = compare_observations(left, right)

        self.assertFalse(result.equivalent)
        self.assertFalse(result.termination_match)
        self.assertEqual(result.mismatches[0].dimension, "termination")


if __name__ == "__main__":
    unittest.main()
