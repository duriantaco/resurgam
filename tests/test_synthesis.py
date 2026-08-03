from __future__ import annotations

import unittest

from resurgam.codegen import generate_python
from resurgam.synthesis import Example, synthesise
from resurgam.synthesis import lower_to_ir
from resurgam.synthesis.models import AffineModel, ObjectModel, SplitModel


def shipping(order: dict[str, object]) -> dict[str, float | int]:
    subtotal = int(order["total"])
    discount = subtotal * 0.10 if order["tier"] == "gold" else 0
    if subtotal >= 100:
        shipping_cost = 0
    elif order["country"] == "SG":
        shipping_cost = 5
    else:
        shipping_cost = 20
    return {
        "shipping": shipping_cost,
        "discount": discount,
        "total": subtotal - discount + shipping_cost,
    }


class SynthesisTests(unittest.TestCase):
    def test_recovers_affine_expression(self) -> None:
        examples = [
            Example({"x": value}, value * 2 + 1, f"probe:{value}")
            for value in (-10, -1, 0, 1, 4, 100)
        ]
        result = synthesise(examples)
        self.assertIsInstance(result.program.root, AffineModel)
        self.assertEqual(result.program.evaluate({"x": 19}), 39)
        self.assertEqual(result.exact_training_matches, len(examples))

    def test_recovers_shipping_decisions_and_conditional_arithmetic(self) -> None:
        inputs = [
            {"country": country, "total": total, "tier": tier}
            for country in ("SG", "US")
            for total in (0, 20, 50, 80, 99, 100, 101, 150)
            for tier in ("standard", "gold")
        ]
        examples = [
            Example(value, shipping(value), f"probe:{index}")
            for index, value in enumerate(inputs)
        ]
        result = synthesise(examples, max_depth=8)
        self.assertIsInstance(result.program.root, ObjectModel)
        self.assertEqual(result.exact_training_matches, len(examples))
        for value in (
            {"country": "SG", "total": 42, "tier": "gold"},
            {"country": "US", "total": 42, "tier": "standard"},
            {"country": "AQ", "total": 500, "tier": "gold"},
        ):
            self.assertEqual(result.program.evaluate(value), shipping(value))

    def test_model_keeps_evidence(self) -> None:
        result = synthesise(
            [
                Example({"flag": False}, "off", "probe:false"),
                Example({"flag": True}, "on", "probe:true"),
            ]
        )
        self.assertIsInstance(result.program.root, SplitModel)
        self.assertEqual(
            set(result.program.root.evidence_ids),
            {"probe:false", "probe:true"},
        )

    def test_lowered_ir_generates_executable_evidence_mapped_python(self) -> None:
        examples = [
            Example({"x": value}, value * 2 + 1, f"probe:{value}")
            for value in (-2, 0, 3)
        ]
        learned = synthesise(examples)
        lowered = lower_to_ir(learned.program, examples)
        generated = generate_python(lowered.program)
        namespace: dict[str, object] = {}
        exec(generated, namespace)
        self.assertEqual(namespace["reconstructed"]({"x": 9}), 19)
        lowered.evidence.validate()
        self.assertTrue(lowered.evidence.rules)
        self.assertTrue(
            any(entry.evidence_ids for entry in generated.source_map.entries)
        )


if __name__ == "__main__":
    unittest.main()
