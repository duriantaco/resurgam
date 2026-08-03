"""Executable, behavior-driven input exploration pipeline."""

from __future__ import annotations

import copy
import hashlib
import json
import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from resurgam._json import write_json_lines
from resurgam.explore import (
    JSONPath,
    JSONValue,
    default_value,
    format_json_path,
    generate_cases,
    is_valid,
    validate_schema,
)
from resurgam.targets.base import TargetSpec


PROBE_RECORD_SCHEMA_VERSION = "resurgam.probe-record.v1"
EXPLORATION_REPORT_SCHEMA_VERSION = "resurgam.exploration-report.v1"


class Runner(Protocol):
    """The runner surface consumed by exploration."""

    def run_target(self, target: TargetSpec, value: object) -> Any:
        """Execute *target* for one JSON-compatible input."""


@dataclass(frozen=True, slots=True)
class ProbeProvenance:
    """Why a probe was executed."""

    strategy: str
    reason: str
    seed: int
    field_path: str | None = None
    parent_probe_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "reason": self.reason,
            "seed": self.seed,
            "field_path": self.field_path,
            "parent_probe_ids": list(self.parent_probe_ids),
        }


@dataclass(frozen=True, slots=True)
class ProbeRecord:
    """One versioned input/observation pair retained by exploration."""

    ordinal: int
    probe_id: str
    value: JSONValue
    input_signature: str
    behavior_signature: str
    output_signature: str
    provenance: ProbeProvenance
    observation: Mapping[str, Any]
    timed_out: bool
    crashed: bool
    schema_version: str = field(default=PROBE_RECORD_SCHEMA_VERSION, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": "probe",
            "ordinal": self.ordinal,
            "probe_id": self.probe_id,
            "input": copy.deepcopy(self.value),
            "input_signature": self.input_signature,
            "behavior_signature": self.behavior_signature,
            "output_signature": self.output_signature,
            "provenance": self.provenance.to_dict(),
            "timed_out": self.timed_out,
            "crashed": self.crashed,
            "observation": copy.deepcopy(dict(self.observation)),
        }


@dataclass(frozen=True, slots=True)
class InferredBoundary:
    """An exact or budget-limited integer behavior transition."""

    field_path: str
    lower_value: int
    upper_value: int
    lower_behavior_signature: str
    upper_behavior_signature: str
    lower_probe_id: str
    upper_probe_id: str

    @property
    def exact(self) -> bool:
        return self.upper_value == self.lower_value + 1

    @property
    def boundary(self) -> int | None:
        return self.upper_value if self.exact else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "field_path": self.field_path,
            "lower_value": self.lower_value,
            "upper_value": self.upper_value,
            "exact": self.exact,
            "boundary": self.boundary,
            "lower_behavior_signature": self.lower_behavior_signature,
            "upper_behavior_signature": self.upper_behavior_signature,
            "lower_probe_id": self.lower_probe_id,
            "upper_probe_id": self.upper_probe_id,
        }


@dataclass(frozen=True, slots=True)
class ExplorationReport:
    """Versioned summary plus all retained probe observations."""

    seed: int
    run_cap: int
    records: tuple[ProbeRecord, ...]
    inferred_boundaries: tuple[InferredBoundary, ...]
    unique_behavior_count: int
    unique_output_count: int
    crash_count: int
    timeout_count: int
    coverage_available: bool = False
    coverage: Mapping[str, Any] | None = None
    coverage_reason: str = "coverage was not supplied by the runner"
    schema_version: str = field(default=EXPLORATION_REPORT_SCHEMA_VERSION, init=False)

    @property
    def executions(self) -> int:
        return len(self.records)

    @property
    def budget_exhausted(self) -> bool:
        return self.executions >= self.run_cap

    @property
    def observations(self) -> tuple[Mapping[str, Any], ...]:
        return tuple(record.observation for record in self.records)

    def to_dict(self) -> dict[str, Any]:
        strategy_counts = Counter(record.provenance.strategy for record in self.records)
        coverage: dict[str, Any] = {
            "available": self.coverage_available,
            "reason": self.coverage_reason,
        }
        if self.coverage_available and self.coverage is not None:
            coverage["summary"] = copy.deepcopy(dict(self.coverage))
        return {
            "schema_version": self.schema_version,
            "seed": self.seed,
            "run_cap": self.run_cap,
            "executions": self.executions,
            "budget_exhausted": self.budget_exhausted,
            "unique_behavior_count": self.unique_behavior_count,
            "unique_output_count": self.unique_output_count,
            "crash_count": self.crash_count,
            "timeout_count": self.timeout_count,
            "strategy_counts": dict(sorted(strategy_counts.items())),
            "coverage": coverage,
            "inferred_boundaries": [
                boundary.to_dict() for boundary in self.inferred_boundaries
            ],
            "records": [record.to_dict() for record in self.records],
        }


@dataclass(frozen=True, slots=True)
class _IntegerField:
    path: JSONPath
    lower: int
    upper: int
    baseline: JSONValue

    @property
    def label(self) -> str:
        return format_json_path(self.path)


@dataclass(frozen=True, slots=True)
class _Interval:
    field: _IntegerField
    lower_value: int
    upper_value: int
    lower_record: ProbeRecord
    upper_record: ProbeRecord


class ExplorationPipeline:
    """Execute generated probes and actively refine integer transitions."""

    def __init__(self, runner: Runner) -> None:
        self.runner = runner

    def run(
        self,
        target: TargetSpec,
        schema: Mapping[str, Any],
        *,
        runs: int = 100,
        seed: int = 0,
        artifact_path: Path | str | None = None,
    ) -> ExplorationReport:
        validate_schema(schema)
        if type(runs) is not int or runs < 0:
            raise ValueError("runs must be a non-negative integer")
        if type(seed) is not int:
            raise TypeError("seed must be an integer")

        baseline = _valid_baseline(schema, seed=seed)
        fields = _bounded_integer_fields(schema, baseline)
        records: list[ProbeRecord] = []
        by_input: dict[str, ProbeRecord] = {}

        def execute(
            value: JSONValue, provenance: ProbeProvenance
        ) -> ProbeRecord | None:
            input_signature = _stable_digest(value)
            existing = by_input.get(input_signature)
            if existing is not None:
                return existing
            if len(records) >= runs:
                return None

            observation = self.runner.run_target(target, copy.deepcopy(value))
            observation_dict = (
                observation
                if isinstance(observation, Mapping)
                else observation.to_dict()
            )
            if not isinstance(observation_dict, Mapping):
                raise TypeError("Observation.to_dict() must return a mapping")
            retained = copy.deepcopy(dict(observation_dict))
            behavior = _behavior_projection(retained)
            behavior_signature = _stable_digest(behavior)
            output_signature = _stable_digest(_output_projection(retained, behavior))
            timed_out, crashed = _termination_flags(retained, behavior)
            ordinal = len(records)
            probe_id = f"probe-{ordinal:06d}-{input_signature[:10]}"
            record = ProbeRecord(
                ordinal=ordinal,
                probe_id=probe_id,
                value=copy.deepcopy(value),
                input_signature=input_signature,
                behavior_signature=behavior_signature,
                output_signature=output_signature,
                provenance=provenance,
                observation=retained,
                timed_out=timed_out,
                crashed=crashed,
            )
            records.append(record)
            by_input[input_signature] = record
            return record

        baseline_record = execute(
            baseline,
            ProbeProvenance(
                strategy="baseline",
                reason="valid deterministic schema baseline",
                seed=seed,
            ),
        )

        samples: dict[JSONPath, dict[int, ProbeRecord]] = {
            field.path: {} for field in fields
        }
        if baseline_record is not None:
            for field in fields:
                current = _get_at_path(field.baseline, field.path)
                if (
                    type(current) is int
                    and field.lower <= current <= field.upper
                    and _canonical(field.baseline) == _canonical(baseline)
                ):
                    samples[field.path][current] = baseline_record

        # Sample endpoint/anchor ranks round-robin across fields.  This gives
        # every bounded field endpoints before a large field consumes the cap.
        anchors = {field.path: _anchor_values(field) for field in fields}
        maximum_anchor_count = max(
            (len(values) for values in anchors.values()), default=0
        )
        for anchor_index in range(maximum_anchor_count):
            for field in fields:
                values = anchors[field.path]
                if anchor_index >= len(values):
                    continue
                value = values[anchor_index]
                probe_value = _set_at_path(field.baseline, field.path, value)
                if not is_valid(probe_value, schema):
                    continue
                record = execute(
                    probe_value,
                    ProbeProvenance(
                        strategy="boundary-anchor",
                        reason=_anchor_reason(
                            value,
                            field,
                            anchor_index=anchor_index,
                        ),
                        seed=seed,
                        field_path=field.label,
                        parent_probe_ids=(
                            ()
                            if baseline_record is None
                            else (baseline_record.probe_id,)
                        ),
                    ),
                )
                if record is not None:
                    samples[field.path][value] = record

        # Refine all currently visible differing intervals fairly.  A third
        # behavior at a midpoint splits one interval into two, both of which
        # return to the queue.
        intervals = _differing_intervals(fields, samples)
        while intervals and len(records) < runs:
            interval = intervals.pop(0)
            if interval.upper_value - interval.lower_value <= 1:
                continue
            midpoint = (
                interval.lower_value
                + (interval.upper_value - interval.lower_value) // 2
            )
            probe_value = _set_at_path(
                interval.field.baseline,
                interval.field.path,
                midpoint,
            )
            record = execute(
                probe_value,
                ProbeProvenance(
                    strategy="boundary-bisection",
                    reason=(
                        f"bisect differing interval "
                        f"[{interval.lower_value}, {interval.upper_value}]"
                    ),
                    seed=seed,
                    field_path=interval.field.label,
                    parent_probe_ids=(
                        interval.lower_record.probe_id,
                        interval.upper_record.probe_id,
                    ),
                ),
            )
            if record is None:
                break
            samples[interval.field.path][midpoint] = record
            intervals.extend(_split_differing_interval(interval, midpoint, record))

        # Fill any remaining budget with the general boundary/invalid/mutation
        # corpus.  Repeated values use the earlier retained observation.
        if len(records) < runs:
            generated = generate_cases(
                schema,
                seed=seed,
                max_runs=max(64, runs * 4),
                known_good=(baseline,),
                include_invalid=True,
            )
            for candidate in generated:
                if len(records) >= runs:
                    break
                execute(
                    candidate.value,
                    ProbeProvenance(
                        strategy=f"generated-{candidate.strategy}",
                        reason=candidate.reason,
                        seed=seed,
                    ),
                )

        boundaries = _report_boundaries(fields, samples)
        coverage_available, coverage, coverage_reason = _coverage_summary(records)
        report = ExplorationReport(
            seed=seed,
            run_cap=runs,
            records=tuple(records),
            inferred_boundaries=boundaries,
            unique_behavior_count=len(
                {record.behavior_signature for record in records}
            ),
            unique_output_count=len({record.output_signature for record in records}),
            crash_count=sum(record.crashed for record in records),
            timeout_count=sum(record.timed_out for record in records),
            coverage_available=coverage_available,
            coverage=coverage,
            coverage_reason=coverage_reason,
        )
        if artifact_path is not None:
            write_probe_jsonl(Path(artifact_path), report.records)
        return report


def explore_target(
    runner: Runner,
    target: TargetSpec,
    schema: Mapping[str, Any],
    *,
    runs: int = 100,
    seed: int = 0,
    artifact_path: Path | str | None = None,
) -> ExplorationReport:
    """Convenience entry point for :class:`ExplorationPipeline`."""

    return ExplorationPipeline(runner).run(
        target,
        schema,
        runs=runs,
        seed=seed,
        artifact_path=artifact_path,
    )


def run_exploration(
    runner: Runner,
    target: TargetSpec,
    schema: Mapping[str, Any],
    *,
    runs: int = 100,
    seed: int = 0,
    artifact_path: Path | str | None = None,
) -> ExplorationReport:
    """Compatibility alias for :func:`explore_target`."""

    return explore_target(
        runner,
        target,
        schema,
        runs=runs,
        seed=seed,
        artifact_path=artifact_path,
    )


def write_probe_jsonl(path: Path | str, records: Sequence[ProbeRecord]) -> Path:
    """Atomically write one versioned retained probe per JSONL line."""

    destination = Path(path)
    write_json_lines(destination, (record.to_dict() for record in records))
    return destination


def _valid_baseline(schema: Mapping[str, Any], *, seed: int) -> JSONValue:
    candidates = [
        default_value(schema),
        default_value(schema, include_optional=True),
    ]
    for candidate in candidates:
        if is_valid(candidate, schema):
            return candidate
    for candidate in generate_cases(
        schema,
        seed=seed,
        max_runs=128,
        include_invalid=False,
    ):
        if is_valid(candidate.value, schema):
            return candidate.value
    raise ValueError("schema has no constructible valid baseline")


def _bounded_integer_fields(
    schema: Mapping[str, Any], baseline: JSONValue
) -> tuple[_IntegerField, ...]:
    discovered: list[_IntegerField] = []

    def visit(
        child_schema: Mapping[str, Any],
        path: JSONPath,
    ) -> None:
        schema_type = child_schema.get("type")
        if schema_type == "integer" and "enum" not in child_schema:
            bounds = _inclusive_integer_bounds(child_schema)
            if bounds is None:
                return
            lower, upper = bounds
            field_baseline = _materialize_object_path(baseline, schema, path)
            if field_baseline is None:
                return
            discovered.append(_IntegerField(path, lower, upper, field_baseline))
            return
        if schema_type == "object":
            for name in sorted(child_schema.get("properties", {})):
                visit(
                    child_schema["properties"][name],
                    path + (name,),
                )

    visit(schema, ())
    return tuple(sorted(discovered, key=lambda field: field.label))


def _inclusive_integer_bounds(
    schema: Mapping[str, Any],
) -> tuple[int, int] | None:
    if "exclusiveMinimum" in schema:
        lower = math.floor(schema["exclusiveMinimum"]) + 1
    elif "minimum" in schema:
        lower = math.ceil(schema["minimum"])
    else:
        return None
    if "exclusiveMaximum" in schema:
        upper = math.ceil(schema["exclusiveMaximum"]) - 1
    elif "maximum" in schema:
        upper = math.floor(schema["maximum"])
    else:
        return None
    if lower > upper:
        return None
    return lower, upper


def _materialize_object_path(
    baseline: JSONValue,
    root_schema: Mapping[str, Any],
    path: JSONPath,
) -> JSONValue | None:
    value = copy.deepcopy(baseline)
    if not path:
        return value
    current_value: Any = value
    current_schema: Mapping[str, Any] = root_schema
    for part in path:
        if not isinstance(part, str) or not isinstance(current_value, dict):
            return None
        child_schema = current_schema.get("properties", {}).get(part)
        if not isinstance(child_schema, Mapping):
            return None
        if part not in current_value:
            current_value[part] = default_value(child_schema)
        current_value = current_value[part]
        current_schema = child_schema
    return value


def _anchor_values(field: _IntegerField) -> tuple[int, ...]:
    lower = field.lower
    upper = field.upper
    span = upper - lower
    current = _get_at_path(field.baseline, field.path)
    raw = [
        lower,
        upper,
        current,
        0,
        1,
        -1,
        lower + span // 2,
        lower + span // 4,
        lower + (3 * span) // 4,
    ]
    values: list[int] = []
    for value in raw:
        if type(value) is not int or value < lower or value > upper:
            continue
        if value not in values:
            values.append(value)
    return tuple(values)


def _anchor_reason(value: int, field: _IntegerField, *, anchor_index: int) -> str:
    if value == field.lower:
        return f"lower endpoint {field.lower}"
    if value == field.upper:
        return f"upper endpoint {field.upper}"
    return f"bounded integer anchor {anchor_index}: {value}"


def _differing_intervals(
    fields: Sequence[_IntegerField],
    samples: Mapping[JSONPath, Mapping[int, ProbeRecord]],
) -> list[_Interval]:
    intervals: list[_Interval] = []
    for integer_field in fields:
        ordered = sorted(samples[integer_field.path].items())
        for (lower_value, lower_record), (
            upper_value,
            upper_record,
        ) in zip(ordered, ordered[1:]):
            if lower_record.behavior_signature != upper_record.behavior_signature:
                intervals.append(
                    _Interval(
                        integer_field,
                        lower_value,
                        upper_value,
                        lower_record,
                        upper_record,
                    )
                )
    return intervals


def _split_differing_interval(
    interval: _Interval,
    midpoint: int,
    midpoint_record: ProbeRecord,
) -> list[_Interval]:
    result: list[_Interval] = []
    if interval.lower_record.behavior_signature != midpoint_record.behavior_signature:
        result.append(
            _Interval(
                interval.field,
                interval.lower_value,
                midpoint,
                interval.lower_record,
                midpoint_record,
            )
        )
    if midpoint_record.behavior_signature != interval.upper_record.behavior_signature:
        result.append(
            _Interval(
                interval.field,
                midpoint,
                interval.upper_value,
                midpoint_record,
                interval.upper_record,
            )
        )
    return result


def _report_boundaries(
    fields: Sequence[_IntegerField],
    samples: Mapping[JSONPath, Mapping[int, ProbeRecord]],
) -> tuple[InferredBoundary, ...]:
    result: list[InferredBoundary] = []
    for interval in _differing_intervals(fields, samples):
        result.append(
            InferredBoundary(
                field_path=interval.field.label,
                lower_value=interval.lower_value,
                upper_value=interval.upper_value,
                lower_behavior_signature=(interval.lower_record.behavior_signature),
                upper_behavior_signature=(interval.upper_record.behavior_signature),
                lower_probe_id=interval.lower_record.probe_id,
                upper_probe_id=interval.upper_record.probe_id,
            )
        )
    return tuple(result)


def _get_at_path(value: JSONValue, path: JSONPath) -> JSONValue:
    current: Any = value
    for part in path:
        current = current[part]
    return current


def _set_at_path(value: JSONValue, path: JSONPath, replacement: int) -> JSONValue:
    if not path:
        return replacement
    result = copy.deepcopy(value)
    parent: Any = result
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = replacement
    return result


def _behavior_projection(
    observation: Mapping[str, Any],
) -> dict[str, Any]:
    raw = observation.get("behavior")
    if raw is None:
        raw = observation.get("behavior_projection")
    if not isinstance(raw, Mapping):
        raise KeyError(
            "Observation.to_dict() must expose 'behavior' or 'behavior_projection'"
        )
    behavior = copy.deepcopy(dict(raw))
    # These identify the particular input/backend, not what the program did.
    # Including them would make every probe appear behaviorally unique.
    behavior.pop("request", None)
    behavior.pop("isolation", None)
    return behavior


def _output_projection(
    observation: Mapping[str, Any],
    behavior: Mapping[str, Any],
) -> Any:
    for key in ("structured_output", "output", "stdout"):
        if key in behavior:
            return copy.deepcopy(behavior[key])
    return copy.deepcopy(observation.get("stdout"))


def _termination_flags(
    observation: Mapping[str, Any],
    behavior: Mapping[str, Any],
) -> tuple[bool, bool]:
    termination = behavior.get("termination", {})
    if not isinstance(termination, Mapping):
        termination = {}
    kind = str(
        termination.get(
            "kind",
            observation.get("termination_kind", ""),
        )
    ).lower()
    timed_out = (
        bool(observation.get("timed_out", termination.get("timed_out", False)))
        or kind == "timeout"
    )
    crashed = bool(observation.get("crashed", False)) or kind in {
        "signal",
        "oom",
        "crash",
    }
    return timed_out, crashed


def _coverage_summary(
    records: Sequence[ProbeRecord],
) -> tuple[bool, Mapping[str, Any] | None, str]:
    if not records:
        return False, None, "no observations were executed"
    available: list[Mapping[str, Any]] = []
    for record in records:
        behavior = _behavior_projection(record.observation)
        coverage = behavior.get("coverage")
        if not isinstance(coverage, Mapping) or coverage.get("available") is not True:
            return False, None, "coverage was not supplied by every observation"
        available.append(coverage)
    # Do not invent block or branch counts.  Retain only the runner's explicit
    # availability statement and number of covered observations.
    return (
        True,
        {"observations_with_coverage": len(available)},
        "coverage availability was explicitly reported by every observation",
    )


def _stable_digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


__all__ = [
    "EXPLORATION_REPORT_SCHEMA_VERSION",
    "PROBE_RECORD_SCHEMA_VERSION",
    "ExplorationPipeline",
    "ExplorationReport",
    "InferredBoundary",
    "ProbeProvenance",
    "ProbeRecord",
    "explore_target",
    "run_exploration",
    "write_probe_jsonl",
]
