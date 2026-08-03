"""Counterexample-friendly structured output learner."""

from __future__ import annotations

from dataclasses import dataclass
import itertools
from typing import Any, Sequence

from resurgam.synthesis.arithmetic import fit_affine
from resurgam.synthesis.decisions import DecisionExample, learn_decision_model
from resurgam.synthesis.models import (
    ArrayModel,
    DependentAffineModel,
    Model,
    ObjectModel,
)


@dataclass(frozen=True)
class Example:
    input_value: Any
    output_value: Any
    evidence_id: str


@dataclass(frozen=True)
class LearnedProgram:
    root: Model
    feature_paths: tuple[tuple[str | int, ...], ...]

    def evaluate(self, input_value: Any) -> Any:
        return self.root.evaluate(input_value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "feature_paths": [list(path) for path in self.feature_paths],
            "root": self.root.to_dict(),
        }


@dataclass(frozen=True)
class SynthesisResult:
    program: LearnedProgram
    training_examples: int
    exact_training_matches: int
    known_counterexamples: tuple[str, ...]


def synthesise(
    examples: Sequence[Example],
    *,
    max_depth: int = 8,
    max_affine_terms: int = 3,
) -> SynthesisResult:
    if not examples:
        raise ValueError("at least one successful example is required")
    feature_paths = tuple(_common_scalar_paths([item.input_value for item in examples]))
    model = _learn_output(
        examples,
        feature_paths,
        max_depth=max_depth,
        max_affine_terms=max_affine_terms,
    )
    learned = LearnedProgram(model, feature_paths)
    failures = tuple(
        example.evidence_id
        for example in examples
        if not _same(learned.evaluate(example.input_value), example.output_value)
    )
    return SynthesisResult(
        program=learned,
        training_examples=len(examples),
        exact_training_matches=len(examples) - len(failures),
        known_counterexamples=failures,
    )


def _learn_output(
    examples: Sequence[Example],
    feature_paths: tuple[tuple[str | int, ...], ...],
    *,
    max_depth: int,
    max_affine_terms: int,
) -> Model:
    first = examples[0].output_value
    if isinstance(first, dict) and all(
        isinstance(example.output_value, dict)
        and example.output_value.keys() == first.keys()
        for example in examples
    ):
        fields: dict[str, Model] = {}
        for key in first:
            field_examples = [
                Example(
                    example.input_value,
                    example.output_value[key],
                    example.evidence_id,
                )
                for example in examples
            ]
            dependent = _fit_dependent_output(
                field_examples,
                examples,
                tuple(fields),
                feature_paths,
            )
            fields[key] = dependent or _learn_output(
                field_examples,
                feature_paths,
                max_depth=max_depth,
                max_affine_terms=max_affine_terms,
            )
        return ObjectModel(
            fields=fields,
            evidence_ids=tuple(
                dict.fromkeys(example.evidence_id for example in examples)
            ),
        )
    if isinstance(first, list) and all(
        isinstance(example.output_value, list)
        and len(example.output_value) == len(first)
        for example in examples
    ):
        return ArrayModel(
            items=tuple(
                _learn_output(
                    [
                        Example(
                            example.input_value,
                            example.output_value[index],
                            example.evidence_id,
                        )
                        for example in examples
                    ],
                    feature_paths,
                    max_depth=max_depth,
                    max_affine_terms=max_affine_terms,
                )
                for index in range(len(first))
            ),
            evidence_ids=tuple(
                dict.fromkeys(example.evidence_id for example in examples)
            ),
        )
    return learn_decision_model(
        [
            DecisionExample(
                example.input_value,
                example.output_value,
                example.evidence_id,
            )
            for example in examples
        ],
        feature_paths,
        max_depth=max_depth,
        max_affine_terms=max_affine_terms,
    )


def _fit_dependent_output(
    field_examples: Sequence[Example],
    object_examples: Sequence[Example],
    prior_fields: tuple[str, ...],
    feature_paths: tuple[tuple[str | int, ...], ...],
) -> DependentAffineModel | None:
    if not prior_fields:
        return None
    outputs = [example.output_value for example in field_examples]
    if any(
        isinstance(value, bool) or not isinstance(value, (int, float))
        for value in outputs
    ):
        return None
    usable_prior = tuple(
        key
        for key in prior_fields
        if all(
            isinstance(example.output_value[key], (int, float))
            and not isinstance(example.output_value[key], bool)
            for example in object_examples
        )
    )
    if not usable_prior:
        return None
    augmented = [
        {
            "input": example.input_value,
            "output": {key: object_example.output_value[key] for key in usable_prior},
        }
        for example, object_example in zip(field_examples, object_examples)
    ]
    augmented_paths = [("input", *path) for path in feature_paths] + [
        ("output", key) for key in usable_prior
    ]
    affine = fit_affine(
        augmented,
        outputs,
        augmented_paths,
        [example.evidence_id for example in field_examples],
        max_terms=min(4, len(augmented_paths)),
    )
    if affine is None or not any(path[0] == "output" for path in affine.terms):
        return None

    input_terms = [
        (path[1:], coefficient)
        for path, coefficient in affine.terms.items()
        if path[0] == "input"
    ]
    output_terms = [
        (str(path[1]), coefficient)
        for path, coefficient in affine.terms.items()
        if path[0] == "output"
    ]
    # Floating-point order is observable. Try every small term order and retain
    # the first one reproducing all training values exactly.
    combined = [("input", path, coefficient) for path, coefficient in input_terms] + [
        ("output", key, coefficient) for key, coefficient in output_terms
    ]
    permutations = (
        itertools.permutations(combined) if len(combined) <= 6 else [combined]
    )
    for order in permutations:
        candidate = DependentAffineModel(
            input_terms=tuple(
                (item[1], item[2]) for item in order if item[0] == "input"
            ),
            output_terms=tuple(
                (item[1], item[2]) for item in order if item[0] == "output"
            ),
            intercept=affine.intercept,
            evidence_ids=affine.evidence_ids,
            integral_output=affine.integral_output,
        )
        if all(
            _same(
                candidate.evaluate_with_outputs(
                    example.input_value,
                    object_example.output_value,
                ),
                example.output_value,
            )
            for example, object_example in zip(field_examples, object_examples)
        ):
            return candidate
    return None


def _common_scalar_paths(values: Sequence[Any]) -> list[tuple[str | int, ...]]:
    if not values:
        return []
    common = set(_scalar_paths(values[0]))
    for value in values[1:]:
        common.intersection_update(_scalar_paths(value))
    return sorted(common, key=repr)


def _scalar_paths(
    value: Any, path: tuple[str | int, ...] = ()
) -> list[tuple[str | int, ...]]:
    paths: list[tuple[str | int, ...]] = []
    if isinstance(value, dict):
        for key in sorted(value):
            paths.extend(_scalar_paths(value[key], (*path, key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            paths.extend(_scalar_paths(item, (*path, index)))
    elif isinstance(value, (str, int, float, bool)) or value is None:
        paths.append(path)
    return paths


def _same(left: Any, right: Any) -> bool:
    if isinstance(left, float) and isinstance(right, (int, float)):
        return abs(left - float(right)) <= 1e-9
    if isinstance(right, float) and isinstance(left, (int, float)):
        return abs(float(left) - right) <= 1e-9
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(_same(a, b) for a, b in zip(left, right))
    return left == right
