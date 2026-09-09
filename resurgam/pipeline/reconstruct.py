"""End-to-end deterministic reconstruction with a counterexample loop."""

from __future__ import annotations

import itertools
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from resurgam._json import (
    atomic_write_text,
    stable_digest,
    to_jsonable,
    write_json,
    write_json_lines,
)
from resurgam.codegen import (
    GeneratedCode,
    generate_cli_module,
    generate_pseudocode,
    generate_python,
)
from resurgam.explore import (
    boundary_values,
    default_value,
    generate_cases,
    is_valid,
    validate_schema,
)
from resurgam.pipeline.explore import ExplorationPipeline
from resurgam.synthesis import (
    Example,
    LearnedProgram,
    LoweredReconstruction,
    lower_to_ir,
    synthesise,
)
from resurgam.targets import TargetSpec
from resurgam.pipeline.observations import successful_json_output


@dataclass(frozen=True)
class UnsupportedProbe:
    probe_id: str
    input_value: Any
    reason: str
    partition: str = "development"


@dataclass(frozen=True)
class ReconstructionResult:
    learned: LearnedProgram
    lowered: LoweredReconstruction
    generated: GeneratedCode
    pseudocode: GeneratedCode
    examples: tuple[Example, ...]
    validation_inputs: int
    validation_matches: int
    counterexample_iterations: int
    known_counterexamples: tuple[str, ...]
    unsupported: tuple[UnsupportedProbe, ...]
    probes_executed: int
    training_matches: int
    adaptive_validation_examples: tuple[Example, ...]
    adaptive_validation_matches: int
    validation_examples: tuple[Example, ...]
    validation_probe_budget: int
    validation_probes_executed: int
    validation_selection_seed: int

    @property
    def successful_json_examples(self) -> int:
        return (
            len(self.examples)
            + len(self.adaptive_validation_examples)
            + self.validation_inputs
        )

    @property
    def observed_agreement(self) -> float:
        denominator = self.successful_json_examples
        matched = (
            self.training_matches
            + self.adaptive_validation_matches
            + self.validation_matches
        )
        return matched / denominator if denominator else 0.0

    @property
    def independent_agreement(self) -> float | None:
        if not self.validation_inputs:
            return None
        return self.validation_matches / self.validation_inputs

    @property
    def independent_evaluation_status(self) -> str:
        if not self.validation_probes_executed:
            return "unavailable"
        if not self.validation_inputs:
            return "unsupported"
        return "evaluated"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "evaluation_method": "independent_holdout_v1",
            "summary": {
                "probes_executed": self.probes_executed,
                "successful_json_examples": self.successful_json_examples,
                "training_examples": len(self.examples),
                "training_matches": self.training_matches,
                "adaptive_validation_inputs": len(self.adaptive_validation_examples),
                "adaptive_validation_matches": self.adaptive_validation_matches,
                # Retain these public names, now for genuinely untouched cases.
                "held_out_validation_inputs": self.validation_inputs,
                "held_out_validation_matches": self.validation_matches,
                "independent_evaluation_status": self.independent_evaluation_status,
                "independent_evaluation_probe_budget": self.validation_probe_budget,
                "independent_evaluation_probes": self.validation_probes_executed,
                "independent_evaluation_inputs": self.validation_inputs,
                "independent_evaluation_matches": self.validation_matches,
                "independent_evaluation_agreement": self.independent_agreement,
                "independent_evaluation_unsupported": (
                    self.validation_probes_executed - self.validation_inputs
                ),
                "counterexample_iterations": self.counterexample_iterations,
                "known_counterexamples": len(self.known_counterexamples),
                "unsupported_observations": len(self.unsupported),
                "observed_agreement": self.observed_agreement,
                "confidence_scope": (
                    "learned-model JSON outputs on successful executed probes only; "
                    "training and adaptive validation are not independent evidence"
                ),
                "agreement_denominator": "successful JSON outputs only",
                "generated_code_verification": "syntax compilation only",
                "verification_limits": [
                    "Unsupported target observations are excluded from agreement.",
                    "Independent evaluation never feeds back into synthesis.",
                    "Generated code and CLI behavior have not been differentially verified.",
                    "Unobserved inputs and non-JSON behavior are not verified.",
                ],
            },
            "independent_evaluation": {
                "selection_seed": self.validation_selection_seed,
                "input_selection": (
                    "seeded sample of distinct input candidates; outputs remain "
                    "unobserved until the model and generated code are frozen"
                ),
                "unavailable_reason": (
                    "runs budget leaves no independent probe"
                    if not self.validation_probe_budget
                    else "no distinct generated inputs remain after development probes"
                    if not self.validation_probes_executed
                    else "no independent probe produced a successful JSON output"
                    if not self.validation_inputs
                    else None
                ),
                "probe_ids": [item.evidence_id for item in self.validation_examples],
            },
            "known_counterexamples": list(self.known_counterexamples),
            "unsupported": to_jsonable(self.unsupported),
            "model": self.learned.to_dict(),
        }


class Reconstructor:
    def __init__(self, runner: Any):
        self.runner = runner

    def reconstruct(
        self,
        target: TargetSpec,
        schema: Mapping[str, Any],
        *,
        runs: int = 100,
        seed: int = 0,
        known_good: Sequence[Any] = (),
        max_counterexamples: int = 100,
    ) -> ReconstructionResult:
        validate_schema(schema)
        if type(runs) is not int or runs < 1:
            raise ValueError("runs must be a positive integer")
        if type(max_counterexamples) is not int or max_counterexamples < 0:
            raise ValueError("max_counterexamples must be a non-negative integer")
        validation_budget = min(runs - 1, max(1, runs // 5))
        development_budget = runs - validation_budget
        active_budget = min(development_budget, max(1, min(16, runs // 3)))
        exploration = ExplorationPipeline(self.runner).run(
            target,
            schema,
            runs=active_budget,
            seed=seed,
        )
        pending = reconstruction_inputs(
            schema,
            runs=runs,
            seed=seed,
            known_good=known_good,
        )
        observed: list[tuple[Any, Any]] = [
            (record.value, record.observation) for record in exploration.records
        ]
        seen_inputs = {stable_digest(value) for value, _ in observed}
        remaining_inputs = tuple(
            value for value in pending if stable_digest(value) not in seen_inputs
        )
        active_has_success = any(
            successful_json_output(observation)[0] for _, observation in observed
        )
        reserve = min(
            validation_budget,
            # A small generated corpus should not lose most of its training
            # cases just because the requested execution ceiling is large.
            max(1, (len(observed) + len(remaining_inputs)) // 5),
            max(0, len(remaining_inputs) - (0 if active_has_success else 1)),
        )
        development_budget = runs - reserve
        reserved_positions = set(
            random.Random(seed).sample(range(len(remaining_inputs)), reserve)
        )
        validation_values = tuple(
            value
            for index, value in enumerate(remaining_inputs)
            if index in reserved_positions
        )
        development_values = tuple(
            value
            for index, value in enumerate(remaining_inputs)
            if index not in reserved_positions
        )
        for value in development_values:
            if len(observed) >= development_budget:
                break
            marker = stable_digest(value)
            if marker in seen_inputs:
                continue
            seen_inputs.add(marker)
            observed.append((value, self.runner.run_target(target, value)))

        # Independent inputs were reserved before development filling, even if
        # the generator yielded fewer than runs candidates. Their outputs stay
        # unobserved until the program and generated code are frozen below.

        successes: list[Example] = []
        unsupported: list[UnsupportedProbe] = []
        for index, (input_value, observation) in enumerate(observed):
            probe_id = f"probe:{index:06d}:{stable_digest(input_value)[:12]}"
            success, output_value, reason = successful_json_output(observation)
            if success:
                successes.append(Example(input_value, output_value, probe_id))
            else:
                unsupported.append(
                    UnsupportedProbe(probe_id, input_value, reason or "unknown")
                )
        if not successes:
            raise ValueError(
                "no probe produced a successful JSON output; check the schema "
                "and input transport"
            )

        split = max(1, min(len(successes), max(8, len(successes) // 2)))
        training = list(successes[:split])
        adaptive_validation = list(successes[split:])
        iterations = 0
        while True:
            result = synthesise(training)
            mismatch = next(
                (
                    example
                    for example in adaptive_validation
                    if not _matches(result.program, example)
                ),
                None,
            )
            if mismatch is None or iterations >= max_counterexamples:
                break
            adaptive_validation.remove(mismatch)
            training.append(mismatch)
            iterations += 1

        final = synthesise(training)
        lowered = lower_to_ir(final.program, training)
        generated_function = generate_python(lowered.program)
        generated = generate_cli_module(generated_function, target.interface)
        pseudocode = generate_pseudocode(lowered.program)
        compile(str(generated), "<resurgam-reconstruction>", "exec")

        independent: list[Example] = []
        for input_value in validation_values:
            index = len(observed)
            observation = self.runner.run_target(target, input_value)
            observed.append((input_value, observation))
            probe_id = f"probe:{index:06d}:{stable_digest(input_value)[:12]}"
            success, output_value, reason = successful_json_output(observation)
            if success:
                independent.append(Example(input_value, output_value, probe_id))
            else:
                unsupported.append(
                    UnsupportedProbe(
                        probe_id,
                        input_value,
                        reason or "unknown",
                        "independent_evaluation",
                    )
                )

        training_failures = _counterexamples(final.program, training)
        adaptive_failures = _counterexamples(final.program, adaptive_validation)
        independent_failures = _counterexamples(final.program, independent)
        return ReconstructionResult(
            learned=final.program,
            lowered=lowered,
            generated=generated,
            pseudocode=pseudocode,
            examples=tuple(training),
            validation_inputs=len(independent),
            validation_matches=len(independent) - len(independent_failures),
            counterexample_iterations=iterations,
            known_counterexamples=(
                training_failures + adaptive_failures + independent_failures
            ),
            unsupported=tuple(unsupported),
            probes_executed=len(observed),
            training_matches=len(training) - len(training_failures),
            adaptive_validation_examples=tuple(adaptive_validation),
            adaptive_validation_matches=(
                len(adaptive_validation) - len(adaptive_failures)
            ),
            validation_examples=tuple(independent),
            validation_probe_budget=validation_budget,
            validation_probes_executed=len(validation_values),
            validation_selection_seed=seed,
        )

    @staticmethod
    def write(result: ReconstructionResult, output: Path) -> None:
        output.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output / "main.py", str(result.generated))
        result.lowered.program.write_json(output / "ir.json")
        result.lowered.evidence.write_json(output / "evidence.json")
        atomic_write_text(
            output / "pseudocode.txt",
            str(result.pseudocode),
        )
        atomic_write_text(
            output / "source-map.json",
            result.generated.source_map.to_json() + "\n",
        )
        write_json(output / "reconstruction.json", result.to_dict())
        write_json_lines(
            output / "corpus.jsonl",
            (
                {
                    "schema_version": 1,
                    "probe_id": example.evidence_id,
                    "input": example.input_value,
                    "output": example.output_value,
                }
                for example in result.examples
            ),
        )
        write_json_lines(
            output / "validation-corpus.jsonl",
            (
                {
                    "schema_version": 1,
                    "partition": partition,
                    "probe_id": example.evidence_id,
                    "input": example.input_value,
                    "output": example.output_value,
                }
                for partition, examples in (
                    ("adaptive_validation", result.adaptive_validation_examples),
                    ("independent_evaluation", result.validation_examples),
                )
                for example in examples
            ),
        )


def _matches(program: LearnedProgram, example: Example) -> bool:
    try:
        return _json_equivalent(
            program.evaluate(example.input_value), example.output_value
        )
    except (ArithmeticError, LookupError, TypeError, ValueError):
        # A model that cannot evaluate a successful target input did not match it.
        return False


def _counterexamples(
    program: LearnedProgram, examples: Sequence[Example]
) -> tuple[str, ...]:
    return tuple(item.evidence_id for item in examples if not _matches(program, item))


def reconstruction_inputs(
    schema: Mapping[str, Any],
    *,
    runs: int,
    seed: int,
    known_good: Sequence[Any],
) -> tuple[Any, ...]:
    if runs < 1:
        raise ValueError("runs must be positive")
    candidates: list[Any] = list(known_good)
    # Put interaction probes before the prolific mutation pool so a modest
    # budget still observes combinations of fields.
    candidates.extend(_pairwise_object_inputs(schema, limit=runs * 3))
    # Valid boundary and mutation probes remain the primary corpus.
    candidates.extend(
        case.value
        for case in generate_cases(
            schema,
            seed=seed,
            max_runs=max(runs * 2, 32),
            known_good=known_good,
            include_invalid=False,
        )
        if case.valid
    )
    result: list[Any] = []
    seen: set[str] = set()
    for value in candidates:
        if not is_valid(value, schema):
            continue
        marker = stable_digest(value)
        if marker in seen:
            continue
        seen.add(marker)
        result.append(value)
        if len(result) >= runs:
            break
    if not result:
        raise ValueError("schema did not yield any valid probes")
    return tuple(result)


def _pairwise_object_inputs(
    schema: Mapping[str, Any],
    *,
    limit: int,
) -> Iterable[Any]:
    if schema.get("type") != "object":
        return ()
    properties = schema.get("properties", {})
    baseline = default_value(schema, include_optional=True)
    if not isinstance(baseline, dict):
        return ()
    values: dict[str, list[Any]] = {}
    for name, child_schema in sorted(properties.items()):
        child_values: list[Any] = []
        for value in boundary_values(child_schema, max_candidates=24):
            if is_valid(value, child_schema) and value not in child_values:
                child_values.append(value)
            if len(child_values) >= 8:
                break
        if child_values:
            values[name] = child_values

    output: list[Any] = [dict(baseline)]
    for name, candidates in values.items():
        for value in candidates:
            item = dict(baseline)
            item[name] = value
            output.append(item)
    for left_name, right_name in itertools.combinations(values, 2):
        for left_value, right_value in itertools.product(
            values[left_name],
            values[right_name],
        ):
            item = dict(baseline)
            item[left_name] = left_value
            item[right_name] = right_value
            output.append(item)
            if len(output) >= limit:
                return tuple(output)
    return tuple(output)


def _json_equivalent(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        # Python's mixed numeric comparison preserves large integer precision;
        # converting both sides to float would hide mismatches above 2**53.
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equivalent(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equivalent(a, b) for a, b in zip(left, right)
        )
    return left == right
