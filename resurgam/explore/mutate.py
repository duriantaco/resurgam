"""Deterministic, structure-aware mutations for JSON-compatible inputs."""

from __future__ import annotations

import copy
import json
import random
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .boundaries import boundary_candidates
from .schema import (
    JSONPath,
    JSONValue,
    format_json_path,
    is_json_value,
    validate_schema,
)


@dataclass(frozen=True, slots=True)
class MutationCandidate:
    """A mutated value and a compact explanation of the operation."""

    value: JSONValue
    reason: str


def mutation_candidates(
    value: JSONValue,
    schema: Mapping[str, Any] | None = None,
    *,
    seed: int = 0,
    max_mutations: int = 64,
) -> tuple[MutationCandidate, ...]:
    """Return unique deterministic mutations, shuffled by a local seed."""

    if not is_json_value(value):
        raise TypeError("value must be JSON-compatible")
    if max_mutations < 0:
        raise ValueError("max_mutations must be non-negative")
    if schema is not None:
        validate_schema(schema)

    raw: list[MutationCandidate] = []
    if schema is not None:
        for candidate in boundary_candidates(
            schema, max_candidates=max(16, max_mutations * 2)
        ):
            raw.append(
                MutationCandidate(
                    copy.deepcopy(candidate.value),
                    f"schema boundary: {candidate.reason}",
                )
            )

    for path, current in _walk(value):
        for replacement, reason in _local_replacements(current):
            raw.append(
                MutationCandidate(
                    _replace_at_path(value, path, replacement),
                    f"{format_json_path(path)}: {reason}",
                )
            )

        if isinstance(current, dict):
            for name in sorted(current):
                raw.append(
                    MutationCandidate(
                        _delete_at_path(value, path + (name,)),
                        f"{format_json_path(path + (name,))}: delete property",
                    )
                )
            extra_name = _unused_property_name(current)
            extra = copy.deepcopy(current)
            extra[extra_name] = None
            raw.append(
                MutationCandidate(
                    _replace_at_path(value, path, extra),
                    f"{format_json_path(path)}: add property {extra_name!r}",
                )
            )

        elif isinstance(current, list):
            if current:
                raw.append(
                    MutationCandidate(
                        _replace_at_path(value, path, current[:-1]),
                        f"{format_json_path(path)}: remove final item",
                    )
                )
                raw.append(
                    MutationCandidate(
                        _replace_at_path(value, path, list(reversed(current))),
                        f"{format_json_path(path)}: reverse items",
                    )
                )
                raw.append(
                    MutationCandidate(
                        _replace_at_path(value, path, current + [current[-1]]),
                        f"{format_json_path(path)}: duplicate final item",
                    )
                )
            else:
                raw.append(
                    MutationCandidate(
                        _replace_at_path(value, path, [None]),
                        f"{format_json_path(path)}: add null item",
                    )
                )

    random.Random(seed).shuffle(raw)
    original_key = _canonical(value)
    seen = {original_key}
    result: list[MutationCandidate] = []
    for candidate in raw:
        key = _canonical(candidate.value)
        if key in seen:
            continue
        seen.add(key)
        result.append(candidate)
        if len(result) >= max_mutations:
            break
    return tuple(result)


def mutate_inputs(
    value: JSONValue,
    schema: Mapping[str, Any] | None = None,
    *,
    seed: int = 0,
    max_mutations: int = 64,
) -> tuple[JSONValue, ...]:
    """Return only values from :func:`mutation_candidates`."""

    return tuple(
        candidate.value
        for candidate in mutation_candidates(
            value,
            schema,
            seed=seed,
            max_mutations=max_mutations,
        )
    )


def mutate(
    value: JSONValue,
    schema: Mapping[str, Any] | None = None,
    *,
    seed: int = 0,
) -> JSONValue:
    """Return one deterministic mutation, or a copy when none exists."""

    candidates = mutation_candidates(value, schema, seed=seed, max_mutations=1)
    return candidates[0].value if candidates else copy.deepcopy(value)


def _walk(value: JSONValue, path: JSONPath = ()) -> list[tuple[JSONPath, JSONValue]]:
    result = [(path, value)]
    if isinstance(value, dict):
        for name in sorted(value):
            result.extend(_walk(value[name], path + (name,)))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            result.extend(_walk(child, path + (index,)))
    return result


def _local_replacements(value: JSONValue) -> list[tuple[JSONValue, str]]:
    if value is None:
        return [(0, "replace null with zero"), ("", "replace null with empty string")]
    if type(value) is bool:
        return [
            (not value, "toggle boolean"),
            (2, "replace boolean with integer"),
        ]
    if type(value) is int:
        return [
            (0, "set to zero"),
            (1, "set to one"),
            (-1, "set to negative one"),
            (value - 1, "decrement"),
            (value + 1, "increment"),
            (-value, "negate"),
            (value * 2, "double"),
        ]
    if type(value) is float:
        return [
            (0.0, "set to zero"),
            (value - 1.0, "decrement"),
            (value + 1.0, "increment"),
            (-value, "negate"),
            (value / 2.0, "halve"),
        ]
    if isinstance(value, str):
        return [
            ("", "empty string"),
            (" ", "whitespace"),
            (value[:-1], "truncate final character"),
            (value + "a", "append character"),
            (value.upper(), "uppercase"),
            (value + "\x00", "append NUL"),
        ]
    if isinstance(value, list):
        return [([], "empty array")]
    if isinstance(value, dict):
        return [({}, "empty object")]
    raise AssertionError(f"not a JSON value: {value!r}")


def _replace_at_path(
    root: JSONValue, path: JSONPath, replacement: JSONValue
) -> JSONValue:
    if not path:
        return copy.deepcopy(replacement)
    result = copy.deepcopy(root)
    parent: Any = result
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = copy.deepcopy(replacement)
    return result


def _delete_at_path(root: JSONValue, path: JSONPath) -> JSONValue:
    result = copy.deepcopy(root)
    parent: Any = result
    for part in path[:-1]:
        parent = parent[part]
    del parent[path[-1]]
    return result


def _unused_property_name(value: Mapping[str, Any]) -> str:
    name = "__unexpected__"
    while name in value:
        name = f"_{name}"
    return name


def _canonical(value: JSONValue) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
