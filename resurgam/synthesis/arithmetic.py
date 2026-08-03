"""Exact affine recovery over small numeric feature sets."""

from __future__ import annotations

import itertools
from fractions import Fraction
from typing import Any, Sequence

from resurgam.synthesis.models import (
    AffineModel,
    FeaturePath,
    get_path,
)


def fit_affine(
    inputs: Sequence[Any],
    outputs: Sequence[int | float],
    feature_paths: Sequence[FeaturePath],
    evidence_ids: Sequence[str],
    *,
    max_terms: int = 3,
) -> AffineModel | None:
    if not inputs or len(inputs) != len(outputs):
        return None
    if any(
        isinstance(output, bool) or not isinstance(output, (int, float))
        for output in outputs
    ):
        return None
    targets = [_fraction(output) for output in outputs]
    usable: list[FeaturePath] = []
    for path in feature_paths:
        try:
            values = [get_path(item, path) for item in inputs]
        except (KeyError, IndexError, TypeError):
            continue
        if (
            all(
                isinstance(value, (int, float)) and not isinstance(value, bool)
                for value in values
            )
            and len(set(map(str, values))) > 1
        ):
            usable.append(path)

    for term_count in range(1, min(max_terms, len(usable)) + 1):
        for paths in itertools.combinations(usable, term_count):
            rows = [
                [Fraction(1), *[_fraction(get_path(item, path)) for path in paths]]
                for item in inputs
            ]
            coefficients = _least_squares_exact(rows, targets)
            if coefficients is None:
                continue
            coefficients = [
                coefficient.limit_denominator(1_000_000) for coefficient in coefficients
            ]
            if all(
                _numeric_match(
                    sum(
                        coefficient * value
                        for coefficient, value in zip(coefficients, row)
                    ),
                    target,
                )
                for row, target in zip(rows, targets)
            ):
                terms = {
                    path: coefficient
                    for path, coefficient in zip(paths, coefficients[1:])
                    if coefficient
                }
                return AffineModel(
                    terms=terms,
                    intercept=coefficients[0],
                    evidence_ids=tuple(dict.fromkeys(evidence_ids)),
                    integral_output=all(
                        isinstance(output, int) and not isinstance(output, bool)
                        for output in outputs
                    ),
                )
    return None


def _least_squares_exact(
    rows: Sequence[Sequence[Fraction]],
    targets: Sequence[Fraction],
) -> list[Fraction] | None:
    """Solve A*x=b through exact normal equations, returning None if singular."""

    columns = len(rows[0])
    matrix: list[list[Fraction]] = []
    for left_column in range(columns):
        matrix.append(
            [
                *[
                    sum(row[left_column] * row[right_column] for row in rows)
                    for right_column in range(columns)
                ],
                sum(row[left_column] * target for row, target in zip(rows, targets)),
            ]
        )
    return _gaussian_elimination(matrix)


def _gaussian_elimination(matrix: list[list[Fraction]]) -> list[Fraction] | None:
    size = len(matrix)
    for column in range(size):
        pivot = next(
            (row for row in range(column, size) if matrix[row][column]),
            None,
        )
        if pivot is None:
            return None
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        divisor = matrix[column][column]
        matrix[column] = [value / divisor for value in matrix[column]]
        for row in range(size):
            if row == column:
                continue
            factor = matrix[row][column]
            if factor:
                matrix[row] = [
                    value - factor * pivot_value
                    for value, pivot_value in zip(matrix[row], matrix[column])
                ]
    return [matrix[row][-1] for row in range(size)]


def _fraction(value: int | float) -> Fraction:
    return Fraction(str(value))


def _numeric_match(left: Fraction, right: Fraction) -> bool:
    if left == right:
        return True
    difference = abs(float(left - right))
    scale = max(1.0, abs(float(left)), abs(float(right)))
    return difference <= 1e-12 * scale
