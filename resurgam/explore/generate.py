"""Deterministic orchestration of baseline, boundary, invalid, and mutation probes."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .boundaries import boundary_candidates
from .mutate import mutation_candidates
from .schema import JSONValue, default_value, is_json_value, is_valid, validate_schema


@dataclass(frozen=True, slots=True)
class GeneratedInput:
    """A generated probe value with provenance and validity classification."""

    value: JSONValue
    strategy: str
    reason: str
    valid: bool


def generate_cases(
    schema: Mapping[str, Any],
    *,
    seed: int = 0,
    max_runs: int = 100,
    run_cap: int | None = None,
    known_good: Iterable[JSONValue] = (),
    include_invalid: bool = True,
) -> tuple[GeneratedInput, ...]:
    """Generate a deterministic, capped exploration corpus.

    Boundary, explicit-invalid, and mutation pools are interleaved so a
    practical run cap does not let one prolific strategy starve the others.
    """

    validate_schema(schema)
    cap = _resolve_cap(max_runs, run_cap)
    if cap == 0:
        return ()

    baseline = default_value(schema)
    seeds: list[GeneratedInput] = [
        GeneratedInput(
            value=copy.deepcopy(baseline),
            strategy="baseline",
            reason="deterministic schema representative",
            valid=True,
        )
    ]
    mutation_seeds: list[JSONValue] = [baseline]
    for index, value in enumerate(known_good):
        if not is_json_value(value):
            raise TypeError(f"known_good[{index}] is not JSON-compatible")
        if not is_valid(value, schema):
            raise ValueError(f"known_good[{index}] does not satisfy the schema")
        mutation_seeds.append(copy.deepcopy(value))
        seeds.append(
            GeneratedInput(
                value=copy.deepcopy(value),
                strategy="known-good",
                reason=f"caller-supplied known-good input {index}",
                valid=True,
            )
        )

    boundary_pool: list[GeneratedInput] = []
    invalid_pool: list[GeneratedInput] = []
    boundary_source = boundary_candidates(schema, max_candidates=max(32, cap * 4))
    for candidate in boundary_source:
        valid = is_valid(candidate.value, schema)
        generated = GeneratedInput(
            value=copy.deepcopy(candidate.value),
            strategy="boundary" if valid else "invalid",
            reason=candidate.reason,
            valid=valid,
        )
        (boundary_pool if valid else invalid_pool).append(generated)

    if include_invalid:
        invalid_pool.extend(_explicit_invalid_cases(schema))
    else:
        invalid_pool.clear()

    mutation_pool: list[GeneratedInput] = []
    per_seed_limit = max(16, cap * 3)
    for index, value in enumerate(mutation_seeds):
        for candidate in mutation_candidates(
            value,
            schema,
            seed=seed + index,
            max_mutations=per_seed_limit,
        ):
            valid = is_valid(candidate.value, schema)
            if not include_invalid and not valid:
                continue
            mutation_pool.append(
                GeneratedInput(
                    value=copy.deepcopy(candidate.value),
                    strategy="mutation",
                    reason=candidate.reason,
                    valid=valid,
                )
            )

    result: list[GeneratedInput] = []
    seen: set[str] = set()

    def add(candidate: GeneratedInput) -> None:
        if len(result) >= cap:
            return
        key = _canonical(candidate.value)
        if key in seen:
            return
        seen.add(key)
        result.append(candidate)

    for candidate in seeds:
        add(candidate)

    pools = [boundary_pool, invalid_pool, mutation_pool]
    positions = [0, 0, 0]
    while len(result) < cap:
        progressed = False
        for pool_index, pool in enumerate(pools):
            while positions[pool_index] < len(pool):
                candidate = pool[positions[pool_index]]
                positions[pool_index] += 1
                before = len(result)
                add(candidate)
                if len(result) != before:
                    progressed = True
                    break
            if len(result) >= cap:
                break
        if not progressed:
            break

    return tuple(result)


def generate_inputs(
    schema: Mapping[str, Any],
    *,
    seed: int = 0,
    max_runs: int = 100,
    run_cap: int | None = None,
    known_good: Iterable[JSONValue] = (),
    include_invalid: bool = True,
) -> tuple[JSONValue, ...]:
    """Return only values from :func:`generate_cases`."""

    return tuple(
        case.value
        for case in generate_cases(
            schema,
            seed=seed,
            max_runs=max_runs,
            run_cap=run_cap,
            known_good=known_good,
            include_invalid=include_invalid,
        )
    )


def generate(
    schema: Mapping[str, Any],
    *,
    seed: int = 0,
    max_runs: int = 100,
    run_cap: int | None = None,
    known_good: Iterable[JSONValue] = (),
    include_invalid: bool = True,
) -> tuple[JSONValue, ...]:
    """Compatibility alias for :func:`generate_inputs`."""

    return generate_inputs(
        schema,
        seed=seed,
        max_runs=max_runs,
        run_cap=run_cap,
        known_good=known_good,
        include_invalid=include_invalid,
    )


def _explicit_invalid_cases(
    schema: Mapping[str, Any],
) -> list[GeneratedInput]:
    sentinels: tuple[JSONValue, ...] = (
        None,
        False,
        0,
        0.5,
        "",
        [],
        {},
    )
    result: list[GeneratedInput] = []
    for value in sentinels:
        if is_valid(value, schema):
            continue
        result.append(
            GeneratedInput(
                value=copy.deepcopy(value),
                strategy="invalid",
                reason=f"wrong type or constraint: {type(value).__name__}",
                valid=False,
            )
        )

    enum = schema.get("enum")
    if enum is not None:
        for sentinel in ("__resurgam_not_in_enum__", 987654321, None):
            if not is_valid(sentinel, schema):
                result.append(
                    GeneratedInput(
                        value=sentinel,
                        strategy="invalid",
                        reason="value outside enum",
                        valid=False,
                    )
                )
                break
    return result


def _resolve_cap(max_runs: int, run_cap: int | None) -> int:
    if type(max_runs) is not int or max_runs < 0:
        raise ValueError("max_runs must be a non-negative integer")
    if run_cap is None:
        return max_runs
    if type(run_cap) is not int or run_cap < 0:
        raise ValueError("run_cap must be a non-negative integer")
    if max_runs != 100 and max_runs != run_cap:
        raise ValueError("max_runs and run_cap disagree")
    return run_cap


def _canonical(value: JSONValue) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
