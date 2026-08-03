"""Deterministic learned behaviour models used before lowering to the IR."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping


PathPart = str | int
FeaturePath = tuple[PathPart, ...]


def get_path(value: Any, path: FeaturePath) -> Any:
    current = value
    for part in path:
        current = current[part]
    return current


class Model:
    evidence_ids: tuple[str, ...]

    def evaluate(self, input_value: Any) -> Any:
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class ConstantModel(Model):
    value: Any
    evidence_ids: tuple[str, ...] = ()

    def evaluate(self, input_value: Any) -> Any:
        return self.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "constant",
            "value": self.value,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class AffineModel(Model):
    terms: Mapping[FeaturePath, Fraction]
    intercept: Fraction = Fraction(0)
    evidence_ids: tuple[str, ...] = ()
    integral_output: bool = False

    def evaluate(self, input_value: Any) -> Any:
        if not self.integral_output:
            result_float = float(self.intercept)
            for path, coefficient in self.terms.items():
                result_float += float(coefficient) * get_path(input_value, path)
            return result_float
        result = self.intercept
        for path, coefficient in self.terms.items():
            result += coefficient * _fraction(get_path(input_value, path))
        if result.denominator == 1:
            return result.numerator
        return float(result)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "affine",
            "terms": [
                {
                    "path": list(path),
                    "coefficient": _fraction_dict(coefficient),
                }
                for path, coefficient in sorted(
                    self.terms.items(), key=lambda pair: repr(pair[0])
                )
            ],
            "intercept": _fraction_dict(self.intercept),
            "integral_output": self.integral_output,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class SplitModel(Model):
    path: FeaturePath
    operator_name: str
    pivot: Any
    then_model: Model
    else_model: Model
    evidence_ids: tuple[str, ...] = ()

    def evaluate(self, input_value: Any) -> Any:
        try:
            feature = get_path(input_value, self.path)
        except (KeyError, IndexError, TypeError):
            feature = _MISSING
        predicate = _OPERATORS[self.operator_name](feature, self.pivot)
        return (self.then_model if predicate else self.else_model).evaluate(input_value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "split",
            "path": list(self.path),
            "operator": self.operator_name,
            "pivot": self.pivot,
            "then": self.then_model.to_dict(),
            "else": self.else_model.to_dict(),
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class DependentAffineModel(Model):
    """Affine expression over input features and earlier structured outputs."""

    input_terms: tuple[tuple[FeaturePath, Fraction], ...]
    output_terms: tuple[tuple[str, Fraction], ...]
    intercept: Fraction = Fraction(0)
    evidence_ids: tuple[str, ...] = ()
    integral_output: bool = False

    def evaluate(self, input_value: Any) -> Any:
        raise RuntimeError(
            "dependent output models must be evaluated inside their ObjectModel"
        )

    def evaluate_with_outputs(
        self,
        input_value: Any,
        outputs: Mapping[str, Any],
    ) -> Any:
        ordered_values = [
            (coefficient, get_path(input_value, path))
            for path, coefficient in self.input_terms
        ]
        ordered_values.extend(
            (coefficient, outputs[key]) for key, coefficient in self.output_terms
        )
        if not self.integral_output:
            result_float = float(self.intercept)
            for coefficient, value in ordered_values:
                result_float += float(coefficient) * value
            return result_float
        result = self.intercept
        for coefficient, value in ordered_values:
            result += coefficient * _fraction(value)
        return result.numerator if result.denominator == 1 else float(result)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "dependent_affine",
            "input_terms": [
                {
                    "path": list(path),
                    "coefficient": _fraction_dict(coefficient),
                }
                for path, coefficient in self.input_terms
            ],
            "output_terms": [
                {
                    "field": key,
                    "coefficient": _fraction_dict(coefficient),
                }
                for key, coefficient in self.output_terms
            ],
            "intercept": _fraction_dict(self.intercept),
            "integral_output": self.integral_output,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class ObjectModel(Model):
    fields: Mapping[str, Model]
    evidence_ids: tuple[str, ...] = ()

    def evaluate(self, input_value: Any) -> Any:
        outputs: dict[str, Any] = {}
        for key, model in self.fields.items():
            if isinstance(model, DependentAffineModel):
                outputs[key] = model.evaluate_with_outputs(input_value, outputs)
            else:
                outputs[key] = model.evaluate(input_value)
        return outputs

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "object",
            "fields": {
                key: model.to_dict() for key, model in sorted(self.fields.items())
            },
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class ArrayModel(Model):
    items: tuple[Model, ...]
    evidence_ids: tuple[str, ...] = ()

    def evaluate(self, input_value: Any) -> Any:
        return [model.evaluate(input_value) for model in self.items]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "array",
            "items": [model.to_dict() for model in self.items],
            "evidence_ids": list(self.evidence_ids),
        }


class _Missing:
    pass


_MISSING = _Missing()


def _safe_ge(left: Any, right: Any) -> bool:
    try:
        return left is not _MISSING and left >= right
    except TypeError:
        return False


def _safe_eq(left: Any, right: Any) -> bool:
    return left is not _MISSING and type(left) is type(right) and left == right


_OPERATORS = {
    "ge": _safe_ge,
    "eq": _safe_eq,
}


def _fraction(value: int | float | Fraction) -> Fraction:
    if isinstance(value, Fraction):
        return value
    if isinstance(value, bool):
        raise TypeError("booleans are not numeric features")
    return Fraction(str(value))


def _fraction_dict(value: Fraction) -> dict[str, int]:
    return {"numerator": value.numerator, "denominator": value.denominator}
