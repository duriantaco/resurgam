from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from resurgam.pipeline.reconstruct import Reconstructor, _json_equivalent
from resurgam.synthesis import LearnedProgram, synthesise
from resurgam.synthesis.learner import SynthesisResult
from resurgam.synthesis.models import ConstantModel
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
    def __init__(self):
        self.inputs = []

    def run_target(self, target: TargetSpec, value: object) -> dict:
        self.inputs.append(value)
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
    def test_counterexample_loop_writes_clone_and_retains_independent_failures(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target_path = root / "placeholder"
            target_path.write_bytes(b"owned fixture")
            target = TargetSpec(target_path)
            runner = FakeRunner()
            result = Reconstructor(runner).reconstruct(
                target,
                SCHEMA,
                runs=80,
                seed=7,
            )
            self.assertEqual(len(runner.inputs), result.probes_executed)
            self.assertLessEqual(result.probes_executed, 80)
            development = {
                json.dumps(item.input_value, sort_keys=True)
                for item in (*result.examples, *result.adaptive_validation_examples)
            }
            self.assertTrue(result.validation_examples)
            self.assertTrue(
                all(
                    json.dumps(item.input_value, sort_keys=True) not in development
                    for item in result.validation_examples
                )
            )
            self.assertEqual(result.training_matches, len(result.examples))
            self.assertTrue(result.known_counterexamples)
            self.assertLess(result.validation_matches, result.validation_inputs)
            namespace: dict[str, object] = {}
            exec(result.generated, namespace)
            for value in (
                {"country": "SG", "total": 42, "tier": "gold"},
                {"country": "US", "total": 42, "tier": "standard"},
            ):
                self.assertEqual(namespace["reconstructed"](value), calculate(value))
            final_failures = {
                item.evidence_id
                for item in result.validation_examples
                if not _json_equivalent(
                    result.learned.evaluate(item.input_value), item.output_value
                )
            }
            self.assertEqual(set(result.known_counterexamples), final_failures)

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
                "validation-corpus.jsonl",
            ):
                self.assertTrue((output / name).is_file(), name)
            compile((output / "main.py").read_text(), str(output / "main.py"), "exec")

    def test_training_and_adaptive_failures_are_counted(self) -> None:
        def limited_learner(examples):
            # A limited hypothesis space can leave training examples unmatched.
            program = LearnedProgram(
                ConstantModel(0, tuple(item.evidence_id for item in examples)), ()
            )
            return SynthesisResult(program, len(examples), len(examples), ())

        result, runner = self._controlled_reconstruction(
            lambda value: value % 2, learner=limited_learner
        )
        self.assertEqual(len(runner.inputs), 20)
        self.assertLess(result.training_matches, len(result.examples))
        self.assertEqual(len(result.known_counterexamples), 10)
        self.assertEqual(result.observed_agreement, 0.5)
        self.assertEqual(result.independent_agreement, 0.5)
        self.assertEqual(result.successful_json_examples, 20)
        summary = result.to_dict()["summary"]
        self.assertEqual(
            summary["training_matches"]
            + summary["adaptive_validation_matches"]
            + summary["independent_evaluation_matches"],
            10,
        )

    def test_independent_failures_never_train_or_repair_the_frozen_model(self) -> None:
        learning_inputs = []
        independent_started = False

        def output(value):
            nonlocal independent_started
            if value >= 16:
                independent_started = True
                self.assertTrue(learning_inputs)
            return int(value >= 16)

        def tracking_learner(examples):
            self.assertFalse(independent_started)
            learning_inputs.append(tuple(item.input_value for item in examples))
            return synthesise(examples)

        result, runner = self._controlled_reconstruction(
            output, learner=tracking_learner
        )
        self.assertEqual(runner.inputs, list(range(20)))
        self.assertEqual(result.validation_inputs, 4)
        self.assertEqual(result.validation_matches, 0)
        self.assertEqual(result.counterexample_iterations, 0)
        self.assertEqual(len(result.known_counterexamples), 4)
        self.assertEqual(result.independent_agreement, 0.0)
        self.assertEqual(result.observed_agreement, 0.8)
        self.assertTrue(all(value < 16 for batch in learning_inputs for value in batch))
        self.assertEqual(
            {item.input_value for item in result.validation_examples},
            {16, 17, 18, 19},
        )
        self.assertEqual(result.learned.evaluate(19), 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            Reconstructor.write(result, root)
            saved = [
                json.loads(line)
                for line in (root / "validation-corpus.jsonl").read_text().splitlines()
            ]
            self.assertEqual(
                [
                    row["input"]
                    for row in saved
                    if row["partition"] == "independent_evaluation"
                ],
                [16, 17, 18, 19],
            )
            self.assertTrue(
                all(
                    json.loads(line)["input"] < 16
                    for line in (root / "corpus.jsonl").read_text().splitlines()
                )
            )

    def test_unsupported_probes_have_separate_denominators(self) -> None:
        result, runner = self._controlled_reconstruction(
            lambda value: 0, unsupported={1, 16, 17}
        )
        summary = result.to_dict()["summary"]
        self.assertEqual(len(runner.inputs), 20)
        self.assertEqual(summary["probes_executed"], 20)
        self.assertEqual(summary["successful_json_examples"], 17)
        self.assertEqual(summary["unsupported_observations"], 3)
        self.assertEqual(summary["independent_evaluation_probes"], 4)
        self.assertEqual(summary["independent_evaluation_inputs"], 2)
        self.assertEqual(summary["independent_evaluation_unsupported"], 2)
        self.assertEqual(
            [item.partition for item in result.unsupported],
            ["development", "independent_evaluation", "independent_evaluation"],
        )
        self.assertEqual(result.independent_agreement, 1.0)
        self.assertEqual(result.observed_agreement, 1.0)
        self.assertEqual(
            summary["generated_code_verification"], "syntax compilation only"
        )
        self.assertIn("learned-model JSON outputs", summary["confidence_scope"])

    def test_no_supported_independent_outputs_is_not_zero_agreement(self) -> None:
        result, _ = self._controlled_reconstruction(
            lambda value: 0, unsupported={16, 17, 18, 19}
        )
        self.assertIsNone(result.independent_agreement)
        self.assertEqual(result.independent_evaluation_status, "unsupported")
        self.assertEqual(result.validation_probes_executed, 4)
        self.assertEqual(result.validation_inputs, 0)

    def test_small_budget_and_exhausted_schema_report_unavailable(self) -> None:
        for runs, candidates in ((1, [0]), (10, [0])):
            with self.subTest(runs=runs):
                result, runner = self._controlled_reconstruction(
                    lambda value: 0, runs=runs, candidates=candidates
                )
                self.assertLessEqual(len(runner.inputs), runs)
                self.assertIsNone(result.independent_agreement)
                self.assertEqual(result.independent_evaluation_status, "unavailable")
                self.assertEqual(result.validation_probes_executed, 0)
                self.assertTrue(
                    result.to_dict()["independent_evaluation"]["unavailable_reason"]
                )

    def test_json_agreement_distinguishes_booleans_and_numbers(self) -> None:
        self.assertFalse(_json_equivalent(True, 1.0))
        self.assertFalse(_json_equivalent(0.0, False))
        self.assertFalse(_json_equivalent({"result": [True]}, {"result": [1.0]}))
        self.assertTrue(_json_equivalent(1, 1.0))
        self.assertTrue(_json_equivalent({"result": [False]}, {"result": [False]}))
        self.assertFalse(_json_equivalent(2**53 + 1, float(2**53)))
        self.assertFalse(_json_equivalent(float(2**53), 2**53 + 1))
        self.assertFalse(_json_equivalent(10**1000, 1.0))

    def test_unsupported_active_probe_does_not_reserve_the_only_training_candidate(
        self,
    ) -> None:
        runner = RecordingRunner(lambda value: 0, unsupported={0})
        result = Reconstructor(runner).reconstruct(
            TargetSpec(Path("unused-owned-fixture")), {"enum": [0, 1]}, runs=2
        )
        self.assertEqual(runner.inputs, [0, 1])
        self.assertEqual(result.training_matches, 1)
        self.assertEqual(len(result.unsupported), 1)
        self.assertEqual(result.independent_evaluation_status, "unavailable")

    def test_invalid_budgets_fail_before_target_execution(self) -> None:
        for kwargs in ({"runs": 0}, {"runs": True}, {"max_counterexamples": -1}):
            runner = RecordingRunner(lambda value: 0)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Reconstructor(runner).reconstruct(
                    TargetSpec(Path("unused-owned-fixture")), SCHEMA, **kwargs
                )
            self.assertEqual(runner.inputs, [])

    @staticmethod
    def _controlled_reconstruction(
        output,
        *,
        learner=synthesise,
        unsupported=(),
        runs=20,
        candidates=None,
    ):
        runner = RecordingRunner(output, unsupported=unsupported)
        prefix = "resurgam.pipeline.reconstruct"
        with (
            patch(
                f"{prefix}.ExplorationPipeline.run",
                return_value=SimpleNamespace(records=()),
            ),
            patch(
                f"{prefix}.reconstruction_inputs",
                return_value=tuple(range(runs) if candidates is None else candidates),
            ),
            patch(f"{prefix}.synthesise", side_effect=learner),
            # Keep this fixture's partition fixed; the end-to-end test above
            # exercises real seeded selection and active exploration.
            patch(
                f"{prefix}.random.Random",
                return_value=SimpleNamespace(
                    sample=lambda values, count: list(values)[-count:] if count else []
                ),
            ),
        ):
            result = Reconstructor(runner).reconstruct(
                TargetSpec(Path("unused-owned-fixture")),
                {"type": "integer", "minimum": 0, "maximum": 100},
                runs=runs,
            )
        return result, runner


class RecordingRunner:
    def __init__(self, output, *, unsupported=()):
        self.output = output
        self.unsupported = set(unsupported)
        self.inputs = []

    def run_target(self, target, value):
        self.inputs.append(value)
        output = (
            "not JSON" if value in self.unsupported else json.dumps(self.output(value))
        )
        return {
            "behavior": {
                "termination": {"kind": "exit", "exit_code": 0},
                "stdout": output,
            }
        }


if __name__ == "__main__":
    unittest.main()
