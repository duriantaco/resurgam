"""End-to-end deterministic reconstruction with a counterexample loop."""

from __future__ import annotations

import itertools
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

    @property
    def observed_agreement(self) -> float:
        denominator = len(self.examples) + self.validation_inputs
        matched = len(self.examples) + self.validation_matches
        return matched / denominator if denominator else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "summary": {
                "probes_executed": self.probes_executed,
                "successful_json_examples": (
                    len(self.examples) + self.validation_inputs
                ),
                "training_examples": len(self.examples),
                "held_out_validation_inputs": self.validation_inputs,
                "held_out_validation_matches": self.validation_matches,
                "counterexample_iterations": self.counterexample_iterations,
                "known_counterexamples": len(self.known_counterexamples),
                "unsupported_observations": len(self.unsupported),
                "observed_agreement": self.observed_agreement,
                "confidence_scope": "executed probes only",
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
        active_budget = min(runs, max(1, min(16, runs // 3)))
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
        for value in pending:
            if len(observed) >= runs:
                break
            marker = stable_digest(value)
            if marker in seen_inputs:
                continue
            seen_inputs.add(marker)
            observed.append((value, self.runner.run_target(target, value)))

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
        held_out = list(successes[split:])
        iterations = 0
        while True:
            result = synthesise(training)
            mismatch = next(
                (
                    example
                    for example in held_out
                    if not _json_equivalent(
                        result.program.evaluate(example.input_value),
                        example.output_value,
                    )
                ),
                None,
            )
            if mismatch is None or iterations >= max_counterexamples:
                break
            held_out.remove(mismatch)
            training.append(mismatch)
            iterations += 1

        final = synthesise(training)
        remaining_counterexamples = tuple(
            example.evidence_id
            for example in held_out
            if not _json_equivalent(
                final.program.evaluate(example.input_value),
                example.output_value,
            )
        )
        validation_matches = len(held_out) - len(remaining_counterexamples)
        lowered = lower_to_ir(final.program, training)
        generated_function = generate_python(lowered.program)
        generated = generate_cli_module(generated_function, target.interface)
        pseudocode = generate_pseudocode(lowered.program)
        compile(str(generated), "<resurgam-reconstruction>", "exec")
        return ReconstructionResult(
            learned=final.program,
            lowered=lowered,
            generated=generated,
            pseudocode=pseudocode,
            examples=tuple(training),
            validation_inputs=len(held_out),
            validation_matches=validation_matches,
            counterexample_iterations=iterations,
            known_counterexamples=remaining_counterexamples,
            unsupported=tuple(unsupported),
            probes_executed=len(observed),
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
    if isinstance(left, float) and isinstance(right, (int, float)):
        return left == float(right)
    if isinstance(right, float) and isinstance(left, (int, float)):
        return float(left) == right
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
