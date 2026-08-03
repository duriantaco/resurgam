"""Boundary candidates and transition inference for input exploration."""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .schema import JSONValue, default_value, is_json_value, validate_schema


@dataclass(frozen=True, slots=True)
class BoundaryCandidate:
    """A generated value and the boundary rationale that produced it."""

    value: JSONValue
    reason: str


@dataclass(frozen=True, slots=True)
class IntegerTransition:
    """A signature change bracketed by two observed integer inputs."""

    lower_value: int
    upper_value: int
    lower_signature: Any
    upper_signature: Any

    @property
    def is_exact(self) -> bool:
        return self.upper_value == self.lower_value + 1

    @property
    def boundary(self) -> int | None:
        """The first new-signature input when the observations are adjacent."""

        return self.upper_value if self.is_exact else None

    @property
    def width(self) -> int:
        return self.upper_value - self.lower_value


def boundary_candidates(
    schema: Mapping[str, Any], *, max_candidates: int = 512
) -> tuple[BoundaryCandidate, ...]:
    """Generate deterministic near-boundary values for a supported schema.

    Candidates deliberately include both sides of constraints.  Callers can use
    schema validation to classify them as valid boundary probes or invalid-input
    probes.
    """

    validate_schema(schema)
    if max_candidates < 0:
        raise ValueError("max_candidates must be non-negative")
    raw = _candidate_values(schema, max_candidates=max_candidates)
    result: list[BoundaryCandidate] = []
    seen: set[str] = set()
    for candidate in raw:
        if len(result) >= max_candidates:
            break
        key = _canonical(candidate.value)
        if key in seen:
            continue
        seen.add(key)
        result.append(candidate)
    return tuple(result)


def boundary_values(
    schema: Mapping[str, Any], *, max_candidates: int = 512
) -> tuple[JSONValue, ...]:
    """Return only values from :func:`boundary_candidates`."""

    return tuple(
        candidate.value
        for candidate in boundary_candidates(schema, max_candidates=max_candidates)
    )


def _candidate_values(
    schema: Mapping[str, Any], *, max_candidates: int
) -> list[BoundaryCandidate]:
    enum = schema.get("enum")
    if enum is not None:
        return [
            BoundaryCandidate(copy.deepcopy(value), f"enum[{index}]")
            for index, value in enumerate(enum[:max_candidates])
        ]

    schema_type = schema.get("type")
    if schema_type is None:
        return [BoundaryCandidate(None, "unconstrained representative")]
    if schema_type == "null":
        return [BoundaryCandidate(None, "null")]
    if schema_type == "boolean":
        return [
            BoundaryCandidate(False, "boolean false"),
            BoundaryCandidate(True, "boolean true"),
        ]
    if schema_type == "integer":
        return _integer_candidates(schema)
    if schema_type == "number":
        return _number_candidates(schema)
    if schema_type == "string":
        return _string_candidates(schema)
    if schema_type == "array":
        return _array_candidates(schema, max_candidates=max_candidates)
    if schema_type == "object":
        return _object_candidates(schema, max_candidates=max_candidates)
    raise AssertionError(f"validated but unhandled schema type: {schema_type!r}")


def _integer_candidates(schema: Mapping[str, Any]) -> list[BoundaryCandidate]:
    values: list[tuple[int, str]] = [
        (0, "zero"),
        (1, "one"),
        (-1, "negative one"),
        (-(2**31), "signed 32-bit minimum"),
        (2**31 - 1, "signed 32-bit maximum"),
    ]
    for keyword in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if keyword not in schema:
            continue
        bound = schema[keyword]
        floor = math.floor(bound)
        ceil = math.ceil(bound)
        for value in sorted({floor - 1, floor, ceil, ceil + 1}):
            values.append((value, f"around {keyword}={bound}"))
    return [BoundaryCandidate(value, reason) for value, reason in values]


def _number_candidates(schema: Mapping[str, Any]) -> list[BoundaryCandidate]:
    values: list[tuple[int | float, str]] = [
        (0, "zero"),
        (1, "one"),
        (-1, "negative one"),
        (0.5, "positive fraction"),
        (-0.5, "negative fraction"),
        (1e12, "large positive"),
        (-1e12, "large negative"),
    ]
    for keyword in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if keyword not in schema:
            continue
        bound = schema[keyword]
        before = math.nextafter(float(bound), -math.inf)
        after = math.nextafter(float(bound), math.inf)
        values.extend(
            [
                (before, f"immediately below {keyword}={bound}"),
                (bound, f"at {keyword}={bound}"),
                (after, f"immediately above {keyword}={bound}"),
            ]
        )
    return [BoundaryCandidate(value, reason) for value, reason in values]


def _string_candidates(schema: Mapping[str, Any]) -> list[BoundaryCandidate]:
    lengths = {0, 1}
    for keyword in ("minLength", "maxLength"):
        if keyword not in schema:
            continue
        bound = schema[keyword]
        lengths.update({max(0, bound - 1), bound, bound + 1})
    candidates = [
        BoundaryCandidate("a" * length, f"string length {length}")
        for length in sorted(length for length in lengths if length <= 256)
    ]
    candidates.extend(
        [
            BoundaryCandidate(" ", "whitespace"),
            BoundaryCandidate("é", "non-ASCII"),
            BoundaryCandidate("\x00", "NUL character"),
        ]
    )
    return candidates


def _array_candidates(
    schema: Mapping[str, Any], *, max_candidates: int
) -> list[BoundaryCandidate]:
    item_schema = schema.get("items", {})
    item = default_value(item_schema, include_optional=True)
    lengths = {0, 1}
    for keyword in ("minItems", "maxItems"):
        if keyword not in schema:
            continue
        bound = schema[keyword]
        lengths.update({max(0, bound - 1), bound, bound + 1})
    candidates = [
        BoundaryCandidate(
            [copy.deepcopy(item) for _ in range(length)],
            f"array length {length}",
        )
        for length in sorted(length for length in lengths if length <= 64)
    ]

    minimum = schema.get("minItems", 0)
    maximum = schema.get("maxItems")
    materialised_length = max(1, minimum)
    if materialised_length <= 64 and (
        maximum is None or materialised_length <= maximum
    ):
        child_candidates = _candidate_values(item_schema, max_candidates=max_candidates)
        for child in child_candidates:
            value = [copy.deepcopy(item) for _ in range(materialised_length)]
            value[0] = copy.deepcopy(child.value)
            candidates.append(BoundaryCandidate(value, f"item[0]: {child.reason}"))
            if len(candidates) >= max_candidates:
                break
    return candidates


def _object_candidates(
    schema: Mapping[str, Any], *, max_candidates: int
) -> list[BoundaryCandidate]:
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    minimum = default_value(schema)
    all_fields = default_value(schema, include_optional=True)
    candidates = [
        BoundaryCandidate(minimum, "required properties only"),
        BoundaryCandidate(all_fields, "all declared properties"),
    ]

    for name in sorted(required):
        missing = copy.deepcopy(all_fields)
        missing.pop(name, None)
        candidates.append(
            BoundaryCandidate(missing, f"missing required property {name!r}")
        )

    for name in sorted(properties):
        child_candidates = _candidate_values(
            properties[name], max_candidates=max_candidates
        )
        for child in child_candidates:
            value = copy.deepcopy(minimum)
            value[name] = copy.deepcopy(child.value)
            candidates.append(
                BoundaryCandidate(value, f"property {name!r}: {child.reason}")
            )
            if len(candidates) >= max_candidates:
                return candidates

    additional = schema.get("additionalProperties", True)
    extra = copy.deepcopy(all_fields)
    extra[_unused_property_name(extra)] = None
    candidates.append(
        BoundaryCandidate(
            extra,
            "unexpected property" if additional is False else "additional property",
        )
    )
    return candidates


def _unused_property_name(value: Mapping[str, Any]) -> str:
    name = "__unexpected__"
    while name in value:
        name = f"_{name}"
    return name


def infer_integer_transition_boundaries(
    samples: Mapping[int, Any] | Iterable[tuple[int, Any]],
) -> tuple[IntegerTransition, ...]:
    """Infer adjacent signature-change brackets from integer observations.

    A transition is exact only when the bracketing inputs differ by one.
    Sparse observations still produce a useful interval, but ``boundary`` is
    then ``None`` to avoid claiming an unobserved threshold.
    """

    items = samples.items() if isinstance(samples, Mapping) else samples
    by_value: dict[int, tuple[Any, Hashable]] = {}
    for value, signature in items:
        if type(value) is not int:
            raise TypeError("sample values must be integers")
        signature_key = _signature_key(signature)
        previous = by_value.get(value)
        if previous is not None and previous[1] != signature_key:
            raise ValueError(f"conflicting signatures for sample value {value}")
        by_value[value] = (copy.deepcopy(signature), signature_key)

    ordered = sorted(by_value.items())
    transitions: list[IntegerTransition] = []
    for (lower, (lower_signature, lower_key)), (
        upper,
        (upper_signature, upper_key),
    ) in zip(ordered, ordered[1:]):
        if lower_key == upper_key:
            continue
        transitions.append(
            IntegerTransition(
                lower_value=lower,
                upper_value=upper,
                lower_signature=lower_signature,
                upper_signature=upper_signature,
            )
        )
    return tuple(transitions)


def infer_integer_boundaries(
    samples: Mapping[int, Any] | Iterable[tuple[int, Any]],
) -> tuple[IntegerTransition, ...]:
    """Compatibility alias for :func:`infer_integer_transition_boundaries`."""

    return infer_integer_transition_boundaries(samples)


def infer_transition_boundaries(
    samples: Mapping[int, Any] | Iterable[tuple[int, Any]],
) -> tuple[IntegerTransition, ...]:
    """Compatibility alias for :func:`infer_integer_transition_boundaries`."""

    return infer_integer_transition_boundaries(samples)


def _canonical(value: JSONValue) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _signature_key(signature: Any) -> Hashable:
    if is_json_value(signature):
        return ("json", _canonical(signature))
    try:
        hash(signature)
    except TypeError:
        return ("repr", type(signature).__qualname__, repr(signature))
    return ("hashable", type(signature), signature)
