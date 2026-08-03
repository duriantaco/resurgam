"""Evidence-carrying decision-tree recovery."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from resurgam.synthesis.arithmetic import fit_affine
from resurgam.synthesis.models import (
    ConstantModel,
    FeaturePath,
    Model,
    SplitModel,
    get_path,
)


@dataclass(frozen=True)
class DecisionExample:
    input_value: Any
    output_value: Any
    evidence_id: str


@dataclass(frozen=True)
class _Candidate:
    path: FeaturePath
    operator_name: str
    pivot: Any

    def matches(self, value: Any) -> bool:
        try:
            feature = get_path(value, self.path)
        except (KeyError, IndexError, TypeError):
            return False
        if self.operator_name == "eq":
            return type(feature) is type(self.pivot) and feature == self.pivot
        if self.operator_name == "ge":
            try:
                return feature >= self.pivot
            except TypeError:
                return False
        raise AssertionError(self.operator_name)


def learn_decision_model(
    examples: Sequence[DecisionExample],
    feature_paths: Sequence[FeaturePath],
    *,
    max_depth: int = 8,
    max_affine_terms: int = 3,
) -> Model:
    if not examples:
        raise ValueError("at least one example is required")
    memo: dict[tuple[tuple[str, ...], int], Model] = {}
    return _learn(
        list(examples),
        tuple(feature_paths),
        depth=0,
        max_depth=max_depth,
        max_affine_terms=max_affine_terms,
        memo=memo,
    )


def _learn(
    examples: list[DecisionExample],
    feature_paths: tuple[FeaturePath, ...],
    *,
    depth: int,
    max_depth: int,
    max_affine_terms: int,
    memo: dict[tuple[tuple[str, ...], int], Model],
) -> Model:
    memo_key = (
        tuple(sorted(example.evidence_id for example in examples)),
        max_depth - depth,
    )
    cached = memo.get(memo_key)
    if cached is not None:
        return cached
    leaf = _exact_leaf(examples, feature_paths, max_affine_terms)
    if leaf is not None:
        memo[memo_key] = leaf
        return leaf
    if depth >= max_depth:
        result = _majority_leaf(examples)
        memo[memo_key] = result
        return result

    best_model: Model | None = None
    best_key: tuple[Any, ...] | None = None
    for candidate in _candidates(examples, feature_paths):
        then_examples = [
            example for example in examples if candidate.matches(example.input_value)
        ]
        else_examples = [
            example
            for example in examples
            if not candidate.matches(example.input_value)
        ]
        if not then_examples or not else_examples:
            continue
        then_model = _learn(
            then_examples,
            feature_paths,
            depth=depth + 1,
            max_depth=max_depth,
            max_affine_terms=max_affine_terms,
            memo=memo,
        )
        else_model = _learn(
            else_examples,
            feature_paths,
            depth=depth + 1,
            max_depth=max_depth,
            max_affine_terms=max_affine_terms,
            memo=memo,
        )
        model = SplitModel(
            path=candidate.path,
            operator_name=candidate.operator_name,
            pivot=candidate.pivot,
            then_model=then_model,
            else_model=else_model,
            evidence_ids=tuple(
                dict.fromkeys(example.evidence_id for example in examples)
            ),
        )
        mismatches = sum(
            not _same_value(
                model.evaluate(example.input_value),
                example.output_value,
            )
            for example in examples
        )
        key = (
            mismatches,
            _model_cost(model),
            _split_penalty(candidate, then_examples, else_examples),
            len(candidate.path),
            repr(candidate.path),
            candidate.operator_name,
            repr(candidate.pivot),
        )
        if best_key is None or key < best_key:
            best_key = key
            best_model = model

    result = best_model if best_model is not None else _majority_leaf(examples)
    memo[memo_key] = result
    return result


def _model_cost(model: Model) -> float:
    if isinstance(model, SplitModel):
        return 1.0 + _model_cost(model.then_model) + _model_cost(model.else_model)
    terms = getattr(model, "terms", None)
    if terms is not None:
        return 1.0 + len(terms) * 0.05
    return 1.0


def _exact_leaf(
    examples: Sequence[DecisionExample],
    feature_paths: Sequence[FeaturePath],
    max_affine_terms: int,
) -> Model | None:
    outputs = [example.output_value for example in examples]
    evidence = [example.evidence_id for example in examples]
    first = outputs[0]
    if all(_same_value(first, output) for output in outputs[1:]):
        return ConstantModel(first, tuple(dict.fromkeys(evidence)))
    return fit_affine(
        [example.input_value for example in examples],
        outputs,
        feature_paths,
        evidence,
        max_terms=max_affine_terms,
    )


def _majority_leaf(examples: Sequence[DecisionExample]) -> ConstantModel:
    values: list[tuple[str, Any, int]] = []
    for example in examples:
        marker = _marker(example.output_value)
        for index, (known_marker, value, count) in enumerate(values):
            if known_marker == marker:
                values[index] = (known_marker, value, count + 1)
                break
        else:
            values.append((marker, example.output_value, 1))
    _, selected, _ = max(values, key=lambda item: (item[2], item[0]))
    return ConstantModel(
        selected,
        tuple(dict.fromkeys(example.evidence_id for example in examples)),
    )


def _group_cost(
    examples: Sequence[DecisionExample],
    feature_paths: Sequence[FeaturePath],
    max_affine_terms: int,
) -> float:
    if _exact_leaf(examples, feature_paths, max_affine_terms) is not None:
        return 0.0
    outputs = [example.output_value for example in examples]
    if all(
        isinstance(value, (int, float)) and not isinstance(value, bool)
        for value in outputs
    ):
        mean = sum(float(value) for value in outputs) / len(outputs)
        return sum((float(value) - mean) ** 2 for value in outputs)
    counts: dict[str, int] = {}
    for value in outputs:
        marker = _marker(value)
        counts[marker] = counts.get(marker, 0) + 1
    return float(len(outputs) - max(counts.values()))


def _split_penalty(
    candidate: _Candidate,
    then_examples: Sequence[DecisionExample],
    else_examples: Sequence[DecisionExample],
) -> float:
    imbalance = abs(len(then_examples) - len(else_examples)) / (
        len(then_examples) + len(else_examples)
    )
    numeric_penalty = 0.001 if candidate.operator_name == "ge" else 0.0
    return imbalance * 1e-4 + numeric_penalty


def _candidate_order(
    item: tuple[float, _Candidate, list[DecisionExample], list[DecisionExample]],
) -> tuple[Any, ...]:
    score, candidate, then_examples, else_examples = item
    return (
        score,
        len(candidate.path),
        repr(candidate.path),
        candidate.operator_name,
        repr(candidate.pivot),
    )


def _candidates(
    examples: Sequence[DecisionExample],
    feature_paths: Sequence[FeaturePath],
) -> Iterable[_Candidate]:
    for path in feature_paths:
        values: list[Any] = []
        for example in examples:
            try:
                value = get_path(example.input_value, path)
            except (KeyError, IndexError, TypeError):
                continue
            if not any(_same_value(value, known) for known in values):
                values.append(value)
        if len(values) < 2:
            continue
        if all(
            isinstance(value, (int, float)) and not isinstance(value, bool)
            for value in values
        ):
            ordered = sorted(values)
            for pivot in ordered[1:]:
                yield _Candidate(path, "ge", pivot)
        elif len(values) <= 12:
            for value in sorted(values, key=repr):
                yield _Candidate(path, "eq", value)


def _same_value(left: Any, right: Any) -> bool:
    return type(left) is type(right) and left == right


def _marker(value: Any) -> str:
    return f"{type(value).__name__}:{value!r}"
