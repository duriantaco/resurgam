"""Versioned, path-free contracts for artifact-analysis planning and receipts.

The records in this module are deliberately data only.  In particular, an
``AnalysisRequest`` cannot carry a command line, executable name, or host path.
An orchestrator resolves the content-addressed artifact and invokes a reviewed
adapter after planning has completed.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal, TypeAlias

from resurgam._json import stable_digest


ANALYZER_METADATA_SCHEMA = "resurgam.analyzer-metadata.v1"
ANALYSIS_LIMITS_SCHEMA = "resurgam.analysis-limits.v1"
ANALYSIS_REQUEST_SCHEMA = "resurgam.analysis-request.v1"
ANALYSIS_RESULT_SCHEMA = "resurgam.analysis-result.v1"
PLANNED_ANALYZER_SCHEMA = "resurgam.planned-analyzer.v1"
ANALYSIS_PLAN_SCHEMA = "resurgam.analysis-plan.v1"

AnalyzerExecutionKind: TypeAlias = Literal["in-process", "external"]
AnalyzerPlanStatus: TypeAlias = Literal[
    "eligible",
    "unavailable",
    "not-applicable",
]
AnalysisPlanStatus: TypeAlias = Literal["ready", "unavailable", "not-applicable"]
AnalysisResultStatus: TypeAlias = Literal[
    "complete",
    "partial",
    "unavailable",
    "failed",
]

_TOKEN = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_EXECUTION_KINDS = frozenset({"in-process", "external"})
_ANALYZER_PLAN_STATUSES = frozenset({"eligible", "unavailable", "not-applicable"})
_ANALYSIS_PLAN_STATUSES = frozenset({"ready", "unavailable", "not-applicable"})
_ANALYSIS_RESULT_STATUSES = frozenset({"complete", "partial", "unavailable", "failed"})


@dataclass(frozen=True, slots=True)
class AnalyzerMetadata:
    """Static capabilities and routing constraints for one reviewed analyser."""

    name: str
    version: str
    accepted_formats: Iterable[str]
    capabilities: Iterable[str]
    execution_kind: AnalyzerExecutionKind
    network_required: bool
    priority: int
    description: str
    output_schema_version: str = ANALYSIS_RESULT_SCHEMA

    schema_version: ClassVar[str] = ANALYZER_METADATA_SCHEMA

    def __post_init__(self) -> None:
        _validate_token(self.name, "name")
        _validate_text(self.version, "version")
        object.__setattr__(
            self,
            "accepted_formats",
            _normalise_tokens(self.accepted_formats, "accepted_formats"),
        )
        object.__setattr__(
            self,
            "capabilities",
            _normalise_tokens(self.capabilities, "capabilities"),
        )
        if self.execution_kind not in _EXECUTION_KINDS:
            raise ValueError("execution_kind must be 'in-process' or 'external'")
        if type(self.network_required) is not bool:
            raise TypeError("network_required must be a boolean")
        if (
            isinstance(self.priority, bool)
            or not isinstance(self.priority, int)
            or self.priority < 0
        ):
            raise ValueError("priority must be a non-negative integer")
        _validate_text(self.description, "description")
        _validate_text(self.output_schema_version, "output_schema_version")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "version": self.version,
            "accepted_formats": list(self.accepted_formats),
            "capabilities": list(self.capabilities),
            "execution_kind": self.execution_kind,
            "network_required": self.network_required,
            "priority": self.priority,
            "description": self.description,
            "output_schema_version": self.output_schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AnalyzerMetadata":
        record = _record(
            value,
            cls.schema_version,
            {
                "name",
                "version",
                "accepted_formats",
                "capabilities",
                "execution_kind",
                "network_required",
                "priority",
                "description",
                "output_schema_version",
            },
        )
        return cls(
            name=record["name"],
            version=record["version"],
            accepted_formats=_sequence(record["accepted_formats"], "accepted_formats"),
            capabilities=_sequence(record["capabilities"], "capabilities"),
            execution_kind=record["execution_kind"],
            network_required=record["network_required"],
            priority=record["priority"],
            description=record["description"],
            output_schema_version=record["output_schema_version"],
        )


@dataclass(frozen=True, slots=True)
class AnalysisLimits:
    """Generic resource budgets carried by every typed analysis request."""

    timeout_seconds: float = 60.0
    max_output_bytes: int = 64 * 1024 * 1024
    memory_bytes: int = 1024 * 1024 * 1024
    max_processes: int = 64

    schema_version: ClassVar[str] = ANALYSIS_LIMITS_SCHEMA

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(float(self.timeout_seconds))
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        for name in ("max_output_bytes", "memory_bytes", "max_processes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "timeout_seconds": float(self.timeout_seconds),
            "max_output_bytes": self.max_output_bytes,
            "memory_bytes": self.memory_bytes,
            "max_processes": self.max_processes,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AnalysisLimits":
        record = _record(
            value,
            cls.schema_version,
            {
                "timeout_seconds",
                "max_output_bytes",
                "memory_bytes",
                "max_processes",
            },
        )
        return cls(
            timeout_seconds=record["timeout_seconds"],
            max_output_bytes=record["max_output_bytes"],
            memory_bytes=record["memory_bytes"],
            max_processes=record["max_processes"],
        )


@dataclass(frozen=True, slots=True)
class AnalysisRequest:
    """A typed request against immutable artifact bytes.

    ``explicit_analyzer`` selects a registered analyser by identifier.  It is
    not an executable or path and the registry will never silently fall back
    when the selected analyser is unavailable or inapplicable.
    """

    artifact_sha256: str
    artifact_format: str
    requested_capabilities: Iterable[str]
    explicit_analyzer: str | None = None
    limits: AnalysisLimits = field(default_factory=AnalysisLimits)

    schema_version: ClassVar[str] = ANALYSIS_REQUEST_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.artifact_sha256, "artifact_sha256")
        _validate_token(self.artifact_format, "artifact_format")
        object.__setattr__(
            self,
            "requested_capabilities",
            _normalise_tokens(
                self.requested_capabilities,
                "requested_capabilities",
            ),
        )
        if self.explicit_analyzer is not None:
            _validate_token(self.explicit_analyzer, "explicit_analyzer")
        if not isinstance(self.limits, AnalysisLimits):
            raise TypeError("limits must be AnalysisLimits")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_sha256": self.artifact_sha256,
            "artifact_format": self.artifact_format,
            "requested_capabilities": list(self.requested_capabilities),
            "explicit_analyzer": self.explicit_analyzer,
            "limits": self.limits.to_dict(),
            "limits_digest": self.limits.digest,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AnalysisRequest":
        record = _record(
            value,
            cls.schema_version,
            {
                "artifact_sha256",
                "artifact_format",
                "requested_capabilities",
                "explicit_analyzer",
                "limits",
                "limits_digest",
            },
        )
        limits = AnalysisLimits.from_dict(_mapping(record["limits"], "limits"))
        _validate_sha256(record["limits_digest"], "limits_digest")
        if record["limits_digest"] != limits.digest:
            raise ValueError("limits_digest does not match limits")
        return cls(
            artifact_sha256=record["artifact_sha256"],
            artifact_format=record["artifact_format"],
            requested_capabilities=_sequence(
                record["requested_capabilities"],
                "requested_capabilities",
            ),
            explicit_analyzer=record["explicit_analyzer"],
            limits=limits,
        )


@dataclass(frozen=True, slots=True)
class PlannedAnalyzer:
    """One analyser's deterministic applicability assessment."""

    name: str
    version: str
    priority: int
    status: AnalyzerPlanStatus
    reason: str
    accepted_formats: Iterable[str]
    capabilities: Iterable[str]
    execution_kind: AnalyzerExecutionKind
    network_required: bool
    output_schema_version: str
    metadata_sha256: str

    schema_version: ClassVar[str] = PLANNED_ANALYZER_SCHEMA

    def __post_init__(self) -> None:
        _validate_token(self.name, "name")
        _validate_text(self.version, "version")
        if (
            isinstance(self.priority, bool)
            or not isinstance(self.priority, int)
            or self.priority < 0
        ):
            raise ValueError("priority must be a non-negative integer")
        if self.status not in _ANALYZER_PLAN_STATUSES:
            raise ValueError("status must be eligible, unavailable, or not-applicable")
        _validate_text(self.reason, "reason")
        object.__setattr__(
            self,
            "accepted_formats",
            _normalise_tokens(self.accepted_formats, "accepted_formats"),
        )
        object.__setattr__(
            self,
            "capabilities",
            _normalise_tokens(self.capabilities, "capabilities"),
        )
        if self.execution_kind not in _EXECUTION_KINDS:
            raise ValueError("execution_kind must be 'in-process' or 'external'")
        if type(self.network_required) is not bool:
            raise TypeError("network_required must be a boolean")
        _validate_text(self.output_schema_version, "output_schema_version")
        _validate_sha256(self.metadata_sha256, "metadata_sha256")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "version": self.version,
            "priority": self.priority,
            "status": self.status,
            "reason": self.reason,
            "accepted_formats": list(self.accepted_formats),
            "capabilities": list(self.capabilities),
            "execution_kind": self.execution_kind,
            "network_required": self.network_required,
            "output_schema_version": self.output_schema_version,
            "metadata_sha256": self.metadata_sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PlannedAnalyzer":
        record = _record(
            value,
            cls.schema_version,
            {
                "name",
                "version",
                "priority",
                "status",
                "reason",
                "accepted_formats",
                "capabilities",
                "execution_kind",
                "network_required",
                "output_schema_version",
                "metadata_sha256",
            },
        )
        return cls(
            name=record["name"],
            version=record["version"],
            priority=record["priority"],
            status=record["status"],
            reason=record["reason"],
            accepted_formats=_sequence(record["accepted_formats"], "accepted_formats"),
            capabilities=_sequence(record["capabilities"], "capabilities"),
            execution_kind=record["execution_kind"],
            network_required=record["network_required"],
            output_schema_version=record["output_schema_version"],
            metadata_sha256=record["metadata_sha256"],
        )


@dataclass(frozen=True, slots=True)
class AnalysisPlan:
    """A complete, side-effect-free routing decision."""

    request: AnalysisRequest
    status: AnalysisPlanStatus
    reason: str
    candidates: Iterable[PlannedAnalyzer]
    selected_analyzer: str | None = None

    schema_version: ClassVar[str] = ANALYSIS_PLAN_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.request, AnalysisRequest):
            raise TypeError("request must be an AnalysisRequest")
        if self.status not in _ANALYSIS_PLAN_STATUSES:
            raise ValueError("status must be ready, unavailable, or not-applicable")
        _validate_text(self.reason, "reason")
        candidates = _planned_analyzers(self.candidates)
        object.__setattr__(self, "candidates", candidates)
        if self.selected_analyzer is not None:
            _validate_token(self.selected_analyzer, "selected_analyzer")
        selected = [
            candidate
            for candidate in candidates
            if candidate.name == self.selected_analyzer
        ]
        if self.status == "ready":
            if len(selected) != 1 or selected[0].status != "eligible":
                raise ValueError(
                    "a ready plan must select exactly one eligible analyzer"
                )
        elif self.selected_analyzer is not None:
            raise ValueError("a non-ready plan cannot select an analyzer")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request": self.request.to_dict(),
            "request_digest": self.request.digest,
            "status": self.status,
            "reason": self.reason,
            "selected_analyzer": self.selected_analyzer,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AnalysisPlan":
        record = _record(
            value,
            cls.schema_version,
            {
                "request",
                "request_digest",
                "status",
                "reason",
                "selected_analyzer",
                "candidates",
            },
        )
        request = AnalysisRequest.from_dict(_mapping(record["request"], "request"))
        _validate_sha256(record["request_digest"], "request_digest")
        if record["request_digest"] != request.digest:
            raise ValueError("request_digest does not match request")
        return cls(
            request=request,
            status=record["status"],
            reason=record["reason"],
            selected_analyzer=record["selected_analyzer"],
            candidates=tuple(
                PlannedAnalyzer.from_dict(_mapping(item, "candidates item"))
                for item in _sequence(record["candidates"], "candidates")
            ),
        )


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Immutable receipt returned by a future analyser execution layer."""

    request_digest: str
    artifact_sha256: str
    artifact_format: str
    analyzer_name: str
    analyzer_version: str
    requested_capabilities: Iterable[str]
    completed_capabilities: Iterable[str]
    status: AnalysisResultStatus
    configuration_sha256: str
    limits_sha256: str
    output_sha256: str | None = None
    tool_sha256: str | None = None
    reason: str | None = None
    warnings: Iterable[str] = ()

    schema_version: ClassVar[str] = ANALYSIS_RESULT_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.request_digest, "request_digest")
        _validate_sha256(self.artifact_sha256, "artifact_sha256")
        _validate_token(self.artifact_format, "artifact_format")
        _validate_token(self.analyzer_name, "analyzer_name")
        _validate_text(self.analyzer_version, "analyzer_version")
        requested = _normalise_tokens(
            self.requested_capabilities,
            "requested_capabilities",
        )
        completed = _normalise_tokens(
            self.completed_capabilities,
            "completed_capabilities",
            allow_empty=True,
        )
        if not set(completed).issubset(requested):
            raise ValueError(
                "completed_capabilities must be a subset of requested_capabilities"
            )
        object.__setattr__(self, "requested_capabilities", requested)
        object.__setattr__(self, "completed_capabilities", completed)
        if self.status not in _ANALYSIS_RESULT_STATUSES:
            raise ValueError("status must be complete, partial, unavailable, or failed")
        _validate_sha256(self.configuration_sha256, "configuration_sha256")
        _validate_sha256(self.limits_sha256, "limits_sha256")
        _validate_optional_sha256(self.output_sha256, "output_sha256")
        _validate_optional_sha256(self.tool_sha256, "tool_sha256")
        if self.reason is not None:
            _validate_text(self.reason, "reason")
        warnings = _normalise_texts(self.warnings, "warnings")
        object.__setattr__(self, "warnings", warnings)

        if self.status == "complete":
            if completed != requested:
                raise ValueError(
                    "a complete result must complete every requested capability"
                )
            if self.output_sha256 is None:
                raise ValueError("a complete result must have an output_sha256")
        elif self.status == "partial":
            if completed == requested:
                raise ValueError("a partial result cannot complete every capability")
            if self.output_sha256 is None or self.reason is None:
                raise ValueError("a partial result requires output_sha256 and a reason")
        else:
            if completed or self.output_sha256 is not None or self.reason is None:
                raise ValueError(
                    "an unavailable or failed result requires only a reason"
                )

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request_digest": self.request_digest,
            "artifact_sha256": self.artifact_sha256,
            "artifact_format": self.artifact_format,
            "analyzer_name": self.analyzer_name,
            "analyzer_version": self.analyzer_version,
            "requested_capabilities": list(self.requested_capabilities),
            "completed_capabilities": list(self.completed_capabilities),
            "status": self.status,
            "configuration_sha256": self.configuration_sha256,
            "limits_sha256": self.limits_sha256,
            "output_sha256": self.output_sha256,
            "tool_sha256": self.tool_sha256,
            "reason": self.reason,
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AnalysisResult":
        record = _record(
            value,
            cls.schema_version,
            {
                "request_digest",
                "artifact_sha256",
                "artifact_format",
                "analyzer_name",
                "analyzer_version",
                "requested_capabilities",
                "completed_capabilities",
                "status",
                "configuration_sha256",
                "limits_sha256",
                "output_sha256",
                "tool_sha256",
                "reason",
                "warnings",
            },
        )
        return cls(
            request_digest=record["request_digest"],
            artifact_sha256=record["artifact_sha256"],
            artifact_format=record["artifact_format"],
            analyzer_name=record["analyzer_name"],
            analyzer_version=record["analyzer_version"],
            requested_capabilities=_sequence(
                record["requested_capabilities"],
                "requested_capabilities",
            ),
            completed_capabilities=_sequence(
                record["completed_capabilities"],
                "completed_capabilities",
            ),
            status=record["status"],
            configuration_sha256=record["configuration_sha256"],
            limits_sha256=record["limits_sha256"],
            output_sha256=record["output_sha256"],
            tool_sha256=record["tool_sha256"],
            reason=record["reason"],
            warnings=_sequence(record["warnings"], "warnings"),
        )


def _record(
    value: Mapping[str, Any],
    schema_version: str,
    fields: set[str],
) -> Mapping[str, Any]:
    record = _mapping(value, "record")
    expected = {"schema_version", *fields}
    observed = set(record)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        raise ValueError("invalid record fields: " + "; ".join(details))
    if record["schema_version"] != schema_version:
        raise ValueError(f"unsupported schema_version: {record['schema_version']!r}")
    return record


def _mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    if any(type(key) is not str for key in value):
        raise TypeError(f"{field_name} keys must be strings")
    return value


def _sequence(value: Any, field_name: str) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(
        value, (list, tuple)
    ):
        raise TypeError(f"{field_name} must be an array")
    return tuple(value)


def _validate_text(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} cannot be empty")
    if "\x00" in value or any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError(f"{field_name} contains an invalid character")


def _validate_token(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase dotted identifier")


def _validate_sha256(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")


def _validate_optional_sha256(value: Any, field_name: str) -> None:
    if value is not None:
        _validate_sha256(value, field_name)


def _normalise_tokens(
    values: Iterable[str],
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be an iterable of identifiers")
    materialised = tuple(values)
    if not materialised and not allow_empty:
        raise ValueError(f"{field_name} cannot be empty")
    for value in materialised:
        _validate_token(value, field_name)
    if len(set(materialised)) != len(materialised):
        raise ValueError(f"{field_name} cannot contain duplicates")
    return tuple(sorted(materialised))


def _normalise_texts(
    values: Iterable[str],
    field_name: str,
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be an iterable of strings")
    materialised = tuple(values)
    for value in materialised:
        _validate_text(value, field_name)
    if len(set(materialised)) != len(materialised):
        raise ValueError(f"{field_name} cannot contain duplicates")
    return tuple(sorted(materialised))


def _planned_analyzers(
    values: Iterable[PlannedAnalyzer],
) -> tuple[PlannedAnalyzer, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError("candidates must be an iterable of PlannedAnalyzer records")
    candidates = tuple(values)
    if any(not isinstance(candidate, PlannedAnalyzer) for candidate in candidates):
        raise TypeError("candidates must contain only PlannedAnalyzer records")
    names = [candidate.name for candidate in candidates]
    if len(set(names)) != len(names):
        raise ValueError("candidates cannot contain duplicate analyzer names")
    return tuple(
        sorted(
            candidates,
            key=lambda candidate: (
                candidate.priority,
                candidate.name,
                candidate.version,
            ),
        )
    )


__all__ = [
    "ANALYSIS_LIMITS_SCHEMA",
    "ANALYSIS_PLAN_SCHEMA",
    "ANALYSIS_REQUEST_SCHEMA",
    "ANALYSIS_RESULT_SCHEMA",
    "ANALYZER_METADATA_SCHEMA",
    "PLANNED_ANALYZER_SCHEMA",
    "AnalysisLimits",
    "AnalysisPlan",
    "AnalysisPlanStatus",
    "AnalysisRequest",
    "AnalysisResult",
    "AnalysisResultStatus",
    "AnalyzerExecutionKind",
    "AnalyzerMetadata",
    "AnalyzerPlanStatus",
    "PlannedAnalyzer",
]
