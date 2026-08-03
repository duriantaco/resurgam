from __future__ import annotations

import copy
import unittest

from resurgam.explore import (
    SchemaError,
    boundary_values,
    flatten_numeric_fields,
    generate_cases,
    generate_inputs,
    infer_integer_transition_boundaries,
    is_valid,
    mutate_inputs,
    validate_schema,
    validation_errors,
)


ORDER_SCHEMA = {
    "type": "object",
    "properties": {
        "country": {"type": "string", "minLength": 2, "maxLength": 2},
        "total": {"type": "integer", "minimum": 0, "maximum": 200},
        "tier": {"enum": ["standard", "gold"]},
        "weights": {
            "type": "array",
            "items": {"type": "number", "minimum": 0},
            "minItems": 1,
            "maxItems": 3,
        },
        "expedited": {"type": "boolean"},
        "note": {"type": "null"},
    },
    "required": ["country", "total", "tier", "weights"],
    "additionalProperties": False,
}


class SchemaTests(unittest.TestCase):
    def test_supported_subset_validates_recursively(self) -> None:
        value = {
            "country": "SG",
            "total": 100,
            "tier": "gold",
            "weights": [1, 2.5],
            "expedited": True,
            "note": None,
        }
        self.assertTrue(is_valid(value, ORDER_SCHEMA))
        self.assertFalse(is_valid({**value, "total": True}, ORDER_SCHEMA))
        self.assertFalse(is_valid({**value, "tier": "platinum"}, ORDER_SCHEMA))
        issues = validation_errors({**value, "extra": 1}, ORDER_SCHEMA)
        self.assertEqual(issues[0].json_path, "$.extra")

    def test_rejects_unsupported_composition(self) -> None:
        with self.assertRaises(SchemaError):
            validate_schema({"oneOf": [{"type": "integer"}, {"type": "string"}]})

    def test_flattens_nested_numeric_fields_without_booleans(self) -> None:
        value = {
            "total": 80,
            "active": True,
            "lines": [{"price": 2.5, "taxed": False}, {"price": -1}],
        }
        self.assertEqual(
            flatten_numeric_fields(value),
            {
                "$.lines[0].price": 2.5,
                "$.lines[1].price": -1,
                "$.total": 80,
            },
        )


class GenerationTests(unittest.TestCase):
    def test_generation_is_seeded_unique_and_capped(self) -> None:
        first = generate_cases(ORDER_SCHEMA, seed=41, max_runs=24)
        second = generate_cases(ORDER_SCHEMA, seed=41, max_runs=24)
        different = generate_cases(ORDER_SCHEMA, seed=42, max_runs=24)

        self.assertEqual(first, second)
        self.assertEqual(len(first), 24)
        self.assertEqual(
            len({repr(case.value) for case in first}),
            len(first),
        )
        self.assertNotEqual(first, different)
        self.assertIn("boundary", {case.strategy for case in first})
        self.assertIn("invalid", {case.strategy for case in first})
        self.assertIn("mutation", {case.strategy for case in first})
        self.assertTrue(any(case.valid for case in first))
        self.assertTrue(any(not case.valid for case in first))

    def test_zero_cap_and_run_cap_alias(self) -> None:
        self.assertEqual(generate_inputs({"type": "integer"}, max_runs=0), ())
        self.assertEqual(
            len(generate_inputs({"type": "integer"}, run_cap=3)),
            3,
        )
        with self.assertRaises(ValueError):
            generate_inputs({"type": "integer"}, max_runs=4, run_cap=3)

    def test_known_good_inputs_are_mutated_without_modification(self) -> None:
        known_good = {
            "country": "SG",
            "total": 80,
            "tier": "gold",
            "weights": [2.5],
        }
        original = copy.deepcopy(known_good)
        cases = generate_cases(
            ORDER_SCHEMA,
            seed=7,
            max_runs=40,
            known_good=[known_good],
        )
        self.assertEqual(known_good, original)
        self.assertTrue(
            any(
                case.strategy == "known-good" and case.value == known_good
                for case in cases
            )
        )

    def test_enum_members_and_array_lengths_are_explored(self) -> None:
        enum_values = generate_inputs({"enum": ["red", "green"]}, max_runs=8)
        self.assertIn("red", enum_values)
        self.assertIn("green", enum_values)

        arrays = boundary_values(
            {
                "type": "array",
                "items": {"type": "integer"},
                "minItems": 1,
                "maxItems": 2,
            }
        )
        self.assertIn([], arrays)
        self.assertTrue(any(len(value) == 1 for value in arrays))
        self.assertTrue(any(len(value) == 2 for value in arrays))
        self.assertTrue(any(len(value) == 3 for value in arrays))

    def test_mutations_are_seeded_capped_and_do_not_modify_input(self) -> None:
        value = {"amount": 10, "tags": ["x"], "active": True}
        original = copy.deepcopy(value)
        first = mutate_inputs(value, seed=12, max_mutations=7)
        second = mutate_inputs(value, seed=12, max_mutations=7)
        other = mutate_inputs(value, seed=13, max_mutations=7)
        self.assertEqual(value, original)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertEqual(len(first), 7)
        self.assertNotIn(value, first)


class TransitionInferenceTests(unittest.TestCase):
    def test_infers_exact_and_sparse_integer_transitions(self) -> None:
        transitions = infer_integer_transition_boundaries(
            [
                (98, {"shipping": 5}),
                (99, {"shipping": 5}),
                (100, {"shipping": 0}),
                (101, {"shipping": 0}),
                (200, {"shipping": 20}),
            ]
        )
        self.assertEqual(len(transitions), 2)
        self.assertTrue(transitions[0].is_exact)
        self.assertEqual(transitions[0].boundary, 100)
        self.assertEqual(
            (transitions[1].lower_value, transitions[1].upper_value),
            (101, 200),
        )
        self.assertIsNone(transitions[1].boundary)

    def test_duplicate_sample_conflicts_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            infer_integer_transition_boundaries([(10, "a"), (10, "b")])
        with self.assertRaises(TypeError):
            infer_integer_transition_boundaries([(10.0, "a")])


if __name__ == "__main__":
    unittest.main()
