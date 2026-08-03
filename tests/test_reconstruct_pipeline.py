from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from resurgam.pipeline.reconstruct import Reconstructor
from resurgam.targets import TargetSpec


SCHEMA = {
    "type": "object",
    "properties": {
        "country": {"enum": ["SG", "US"]},
        "total": {"type": "integer", "minimum": 0, "maximum": 150},
        "tier": {"enum": ["standard", "gold"]},
    },
    "required": ["country", "total", "tier"],
    "additionalProperties": False,
}


def calculate(order: dict[str, object]) -> dict[str, float | int]:
    subtotal = int(order["total"])
    discount = subtotal * 0.10 if order["tier"] == "gold" else 0
    if subtotal >= 100:
        shipping = 0
    elif order["country"] == "SG":
        shipping = 5
    else:
        shipping = 20
    return {
        "shipping": shipping,
        "discount": discount,
        "total": subtotal - discount + shipping,
    }


class FakeRunner:
    def run_target(self, target: TargetSpec, value: object) -> dict:
        output = json.dumps(calculate(value), separators=(",", ":")).encode()
        stream = {
            "captured_base64": base64.b64encode(output).decode("ascii"),
            "total_bytes": len(output),
            "truncated": False,
        }
        return {
            "behavior": {
                "termination": {"kind": "exit", "exit_code": 0},
                "stdout": stream,
            }
        }


class ReconstructionPipelineTests(unittest.TestCase):
    def test_counterexample_loop_writes_runnable_evidence_backed_clone(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target_path = root / "placeholder"
            target_path.write_bytes(b"owned fixture")
            target = TargetSpec(target_path)
            result = Reconstructor(FakeRunner()).reconstruct(
                target,
                SCHEMA,
                runs=80,
                seed=7,
            )
            self.assertFalse(result.known_counterexamples)
            namespace: dict[str, object] = {}
            exec(result.generated, namespace)
            for value in (
                {"country": "SG", "total": 42, "tier": "gold"},
                {"country": "US", "total": 42, "tier": "standard"},
                {"country": "US", "total": 120, "tier": "gold"},
            ):
                self.assertEqual(namespace["reconstructed"](value), calculate(value))

            output = root / "clone"
            Reconstructor.write(result, output)
            for name in (
                "main.py",
                "ir.json",
                "evidence.json",
                "pseudocode.txt",
                "source-map.json",
                "reconstruction.json",
                "corpus.jsonl",
            ):
                self.assertTrue((output / name).is_file(), name)
            compile((output / "main.py").read_text(), str(output / "main.py"), "exec")


if __name__ == "__main__":
    unittest.main()
