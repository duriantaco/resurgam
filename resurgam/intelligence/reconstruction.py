"""Typed, execution-free planning for case-bound reconstruction.

This module deliberately stops before execution.  It binds an exact case
snapshot, case-attached artifact, input-schema byte sequence, supported
interface, budgets, and reviewed runner policy into immutable records.  It
contains no runner, subprocess, publication, or graph-mutation primitive.  A
caller may still use :class:`CaseStore`, whose open operation normalises owned
case permissions; this module does not promise a literally write-free open.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Literal, TypeAlias

from resurgam._json import stable_digest, strict_json_loads
from resurgam.explore import default_value, is_valid, validate_schema
from resurgam.intelligence.artifacts import (
    Artifact,
    ArtifactStore,
    inspect_artifact_header,
)
from resurgam.intelligence.case import CaseStore, safe_case_slug
from resurgam.intelligence.identifiers import normalize_identifier
from resurgam.intelligence.model import SCHEMA_NAME, SCHEMA_VERSION
from resurgam.sandbox.config import DEFAULT_SANDBOX_IMAGE, SANDBOX_PLATFORM


RECONSTRUCTION_CASE_INPUT_SCHEMA = "resurgam.reconstruction-case-input.v1"
RECONSTRUCTION_ARTIFACT_INPUT_SCHEMA = (
    "resurgam.reconstruction-artifact-input.v1"
)
RECONSTRUCTION_SCHEMA_INPUT_SCHEMA = "resurgam.reconstruction-schema-input.v1"
RECONSTRUCTION_INTERFACE_SCHEMA = "resurgam.reconstruction-interface.v1"
RECONSTRUCTION_PROBE_LIMITS_SCHEMA = "resurgam.reconstruction-probe-limits.v1"
RECONSTRUCTION_BUDGETS_SCHEMA = "resurgam.reconstruction-budgets.v1"
RECONSTRUCTION_RUNNER_POLICY_SCHEMA = "resurgam.reconstruction-runner-policy.v1"
CASE_RECONSTRUCTION_REQUEST_SCHEMA = "resurgam.case-reconstruction-request.v1"
RECONSTRUCTION_ELIGIBILITY_SCHEMA = "resurgam.reconstruction-eligibility.v1"
CASE_RECONSTRUCTION_PLAN_SCHEMA = "resurgam.case-reconstruction-plan.v1"

MAX_SCHEMA_BYTES = 1024 * 1024
MAX_SCHEMA_ENTRIES = 20_000
MAX_SCHEMA_DEPTH = 32
MAX_RECONSTRUCTION_RUNS = 10_000
MAX_TOTAL_PROBE_SECONDS = 86_400
MAX_GENERATED_INPUT_NODES = 100_000
MAX_STRUCTURAL_MINIMUM = 10_000

ReconstructionEligibilityStatus: TypeAlias = Literal[
    "eligible",
    "not-applicable",
]
CaseReconstructionPlanStatus: TypeAlias = Literal["ready", "not-applicable"]

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_ELF_MACHINE_X86_64 = 0x3E
_MAX_ARTIFACT_HEADER_BYTES = 1024 * 1024
_PLAN_STAGES = (
    "behaviour.explore",
    "reconstruction.synthesise",
    "verification.independent-differential",
)
_ENGINE = "resurgam.reconstructor"


class ReconstructionPlanningError(ValueError):
    """A case-bound reconstruction plan could not be safely produced."""


@dataclass(frozen=True, slots=True)
class ReconstructionCaseInput:
    """Exact case schema and graph snapshot used during planning."""

    case_slug: str
    case_schema_name: str
    case_schema_version: int
    case_graph_sha256: str

    schema_version: ClassVar[str] = RECONSTRUCTION_CASE_INPUT_SCHEMA

    def __post_init__(self) -> None:
        _validate_case_slug(self.case_slug)
        if self.case_schema_name != SCHEMA_NAME:
            raise ValueError("case_schema_name is not supported")
        if (
            type(self.case_schema_version) is not int
            or self.case_schema_version != SCHEMA_VERSION
        ):
            raise ValueError("case_schema_version is not supported")
        _validate_sha256(self.case_graph_sha256, "case_graph_sha256")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_slug": self.case_slug,
            "case_schema_name": self.case_schema_name,
            "case_schema_version": self.case_schema_version,
            "case_graph_sha256": self.case_graph_sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionCaseInput":
        record = _record(
            value,
            cls.schema_version,
            {
                "case_slug",
                "case_schema_name",
                "case_schema_version",
                "case_graph_sha256",
            },
        )
        return cls(
            case_slug=record["case_slug"],
            case_schema_name=record["case_schema_name"],
            case_schema_version=record["case_schema_version"],
            case_graph_sha256=record["case_graph_sha256"],
        )


@dataclass(frozen=True, slots=True)
class ReconstructionArtifactInput:
    """Portable identity of the exact case artifact selected for planning."""

    entity_id: str
    sha256: str
    size: int
    format: str
    architecture: str | None

    schema_version: ClassVar[str] = RECONSTRUCTION_ARTIFACT_INPUT_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.entity_id, str) or not _ENTITY_ID.fullmatch(
            self.entity_id
        ):
            raise ValueError("entity_id must be a deterministic entity identifier")
        _validate_sha256(self.sha256, "sha256")
        _nonnegative_integer(self.size, "size")
        _validate_token(self.format, "format")
        if self.architecture is not None:
            _validate_token(self.architecture, "architecture")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "entity_id": self.entity_id,
            "sha256": self.sha256,
            "size": self.size,
            "format": self.format,
            "architecture": self.architecture,
        }

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "ReconstructionArtifactInput":
        record = _record(
            value,
            cls.schema_version,
            {"entity_id", "sha256", "size", "format", "architecture"},
        )
        return cls(
            entity_id=record["entity_id"],
            sha256=record["sha256"],
            size=record["size"],
            format=record["format"],
            architecture=record["architecture"],
        )


@dataclass(frozen=True, slots=True)
class ReconstructionSchemaInput:
    """Bounded exact UTF-8 JSON Schema bytes and their digest."""

    schema_json: str
    size: int
    sha256: str
    media_type: str = "application/schema+json"

    schema_version: ClassVar[str] = RECONSTRUCTION_SCHEMA_INPUT_SCHEMA

    def __post_init__(self) -> None:
        if self.media_type != "application/schema+json":
            raise ValueError("schema media_type is not supported")
        if not isinstance(self.schema_json, str):
            raise TypeError("schema_json must be a string")
        try:
            encoded = self.schema_json.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("schema_json must be valid UTF-8 text") from error
        if not encoded or len(encoded) > MAX_SCHEMA_BYTES:
            raise ValueError(
                f"schema_json must contain between 1 and {MAX_SCHEMA_BYTES} bytes"
            )
        _nonnegative_integer(self.size, "schema size")
        if self.size != len(encoded):
            raise ValueError("schema size does not match schema_json bytes")
        _validate_sha256(self.sha256, "schema sha256")
        if hashlib.sha256(encoded).hexdigest() != self.sha256:
            raise ValueError("schema sha256 does not match schema_json bytes")
        _parse_supported_schema(encoded)

    @classmethod
    def from_bytes(cls, value: bytes) -> "ReconstructionSchemaInput":
        if not isinstance(value, bytes):
            raise TypeError("schema bytes must be bytes")
        if not value or len(value) > MAX_SCHEMA_BYTES:
            raise ValueError(
                f"schema bytes must contain between 1 and {MAX_SCHEMA_BYTES} bytes"
            )
        try:
            rendered = value.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("schema bytes must be UTF-8") from error
        if rendered.startswith("\ufeff"):
            raise ValueError("schema bytes cannot contain a UTF-8 byte-order mark")
        return cls(
            schema_json=rendered,
            size=len(value),
            sha256=hashlib.sha256(value).hexdigest(),
        )

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def value(self) -> Mapping[str, Any]:
        return _parse_supported_schema(self.schema_json.encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "media_type": self.media_type,
            "schema_json": self.schema_json,
            "size": self.size,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionSchemaInput":
        record = _record(
            value,
            cls.schema_version,
            {"media_type", "schema_json", "size", "sha256"},
        )
        return cls(
            media_type=record["media_type"],
            schema_json=record["schema_json"],
            size=record["size"],
            sha256=record["sha256"],
        )


@dataclass(frozen=True, slots=True)
class ReconstructionInterface:
    """The deliberately narrow first case-bound behavioural interface."""

    input_transport: str = "stdin_json"
    output_transport: str = "stdout_json"
    json_newline: bool = True

    schema_version: ClassVar[str] = RECONSTRUCTION_INTERFACE_SCHEMA

    def __post_init__(self) -> None:
        if self.input_transport != "stdin_json":
            raise ValueError("only stdin_json input is supported in Phase 5A")
        if self.output_transport != "stdout_json":
            raise ValueError("only stdout_json output is supported in Phase 5A")
        if self.json_newline is not True:
            raise ValueError("json_newline must be true in Phase 5A")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "input_transport": self.input_transport,
            "output_transport": self.output_transport,
            "json_newline": self.json_newline,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionInterface":
        record = _record(
            value,
            cls.schema_version,
            {"input_transport", "output_transport", "json_newline"},
        )
        return cls(
            input_transport=record["input_transport"],
            output_transport=record["output_transport"],
            json_newline=record["json_newline"],
        )


@dataclass(frozen=True, slots=True)
class ReconstructionProbeLimits:
    """Exact per-probe resource policy intended for a future executor."""

    timeout_seconds: float = 5.0
    termination_grace_seconds: float = 0.25
    cpu_seconds: int = 5
    memory_bytes: int = 256 * 1024 * 1024
    pids: int = 64
    open_files: int = 128
    max_stdin_bytes: int = 1024 * 1024
    max_output_bytes: int = 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    max_total_file_bytes: int = 128 * 1024 * 1024
    max_files: int = 4096
    cpus: float = 1.0

    schema_version: ClassVar[str] = RECONSTRUCTION_PROBE_LIMITS_SCHEMA

    def __post_init__(self) -> None:
        for name in ("timeout_seconds", "cpus"):
            value = getattr(self, name)
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not math.isfinite(float(value))
                or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")
        grace = self.termination_grace_seconds
        if (
            not isinstance(grace, (int, float))
            or isinstance(grace, bool)
            or not math.isfinite(float(grace))
            or grace < 0
        ):
            raise ValueError(
                "termination_grace_seconds must be finite and non-negative"
            )
        for name in (
            "cpu_seconds",
            "memory_bytes",
            "pids",
            "open_files",
            "max_stdin_bytes",
            "max_output_bytes",
            "max_file_bytes",
            "max_total_file_bytes",
            "max_files",
        ):
            _positive_integer(getattr(self, name), name)
        if self.memory_bytes < 16 * 1024 * 1024:
            raise ValueError("memory_bytes must be at least 16 MiB")
        if self.open_files < 16:
            raise ValueError("open_files must be at least 16")
        if self.max_total_file_bytes < self.max_file_bytes:
            raise ValueError(
                "max_total_file_bytes cannot be smaller than max_file_bytes"
            )
        maximums = {
            "timeout_seconds": 3600,
            "termination_grace_seconds": 60,
            "cpu_seconds": 3600,
            "memory_bytes": 16 * 1024 * 1024 * 1024,
            "pids": 4096,
            "open_files": 4096,
            "max_stdin_bytes": 64 * 1024 * 1024,
            "max_output_bytes": 64 * 1024 * 1024,
            "max_file_bytes": 1024 * 1024 * 1024,
            "max_total_file_bytes": 2 * 1024 * 1024 * 1024,
            "max_files": 100_000,
            "cpus": 16,
        }
        for name, maximum in maximums.items():
            if getattr(self, name) > maximum:
                raise ValueError(f"{name} cannot exceed {maximum}")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "timeout_seconds": float(self.timeout_seconds),
            "termination_grace_seconds": float(self.termination_grace_seconds),
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "pids": self.pids,
            "open_files": self.open_files,
            "max_stdin_bytes": self.max_stdin_bytes,
            "max_output_bytes": self.max_output_bytes,
            "max_file_bytes": self.max_file_bytes,
            "max_total_file_bytes": self.max_total_file_bytes,
            "max_files": self.max_files,
            "cpus": float(self.cpus),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionProbeLimits":
        record = _record(
            value,
            cls.schema_version,
            {
                "timeout_seconds",
                "termination_grace_seconds",
                "cpu_seconds",
                "memory_bytes",
                "pids",
                "open_files",
                "max_stdin_bytes",
                "max_output_bytes",
                "max_file_bytes",
                "max_total_file_bytes",
                "max_files",
                "cpus",
            },
        )
        return cls(**{name: record[name] for name in record if name != "schema_version"})


@dataclass(frozen=True, slots=True)
class ReconstructionBudgets:
    """Algorithmic and per-probe budgets for one reconstruction request."""

    runs: int = 100
    seed: int = 0
    max_counterexamples: int = 100
    probe_limits: ReconstructionProbeLimits = field(
        default_factory=ReconstructionProbeLimits
    )

    schema_version: ClassVar[str] = RECONSTRUCTION_BUDGETS_SCHEMA

    def __post_init__(self) -> None:
        if (
            not isinstance(self.runs, int)
            or isinstance(self.runs, bool)
            or not 1 <= self.runs <= MAX_RECONSTRUCTION_RUNS
        ):
            raise ValueError(
                f"runs must be between 1 and {MAX_RECONSTRUCTION_RUNS}"
            )
        if (
            not isinstance(self.seed, int)
            or isinstance(self.seed, bool)
            or not -(2**63) <= self.seed < 2**63
        ):
            raise ValueError("seed must be a signed 64-bit integer")
        if (
            not isinstance(self.max_counterexamples, int)
            or isinstance(self.max_counterexamples, bool)
            or not 0 <= self.max_counterexamples <= MAX_RECONSTRUCTION_RUNS
        ):
            raise ValueError(
                "max_counterexamples must be between zero and "
                f"{MAX_RECONSTRUCTION_RUNS}"
            )
        if not isinstance(self.probe_limits, ReconstructionProbeLimits):
            raise TypeError("probe_limits must be ReconstructionProbeLimits")
        if self.runs * self.probe_limits.timeout_seconds > MAX_TOTAL_PROBE_SECONDS:
            raise ValueError(
                "runs multiplied by timeout_seconds cannot exceed "
                f"{MAX_TOTAL_PROBE_SECONDS}"
            )

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "runs": self.runs,
            "seed": self.seed,
            "max_counterexamples": self.max_counterexamples,
            "probe_limits": self.probe_limits.to_dict(),
            "probe_limits_digest": self.probe_limits.digest,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionBudgets":
        record = _record(
            value,
            cls.schema_version,
            {
                "runs",
                "seed",
                "max_counterexamples",
                "probe_limits",
                "probe_limits_digest",
            },
        )
        limits = ReconstructionProbeLimits.from_dict(
            _mapping(record["probe_limits"], "probe_limits")
        )
        _validate_sha256(record["probe_limits_digest"], "probe_limits_digest")
        if record["probe_limits_digest"] != limits.digest:
            raise ValueError("probe_limits_digest does not match probe_limits")
        return cls(
            runs=record["runs"],
            seed=record["seed"],
            max_counterexamples=record["max_counterexamples"],
            probe_limits=limits,
        )


@dataclass(frozen=True, slots=True)
class ReconstructionRunnerPolicy:
    """Reviewed isolation properties required by the future execution phase."""

    image: str = DEFAULT_SANDBOX_IMAGE
    backend: str = "docker"
    platform: str = SANDBOX_PLATFORM
    network_disabled: bool = True
    read_only_root: bool = True
    credentials_scrubbed: bool = True
    capabilities_dropped: bool = True
    no_new_privileges: bool = True
    image_resolution_required: bool = True

    schema_version: ClassVar[str] = RECONSTRUCTION_RUNNER_POLICY_SCHEMA

    def __post_init__(self) -> None:
        if self.backend != "docker":
            raise ValueError("case-bound reconstruction requires the Docker backend")
        if self.platform != "linux/amd64":
            raise ValueError("case-bound reconstruction requires linux/amd64")
        _validate_image(self.image)
        for name in (
            "network_disabled",
            "read_only_root",
            "credentials_scrubbed",
            "capabilities_dropped",
            "no_new_privileges",
            "image_resolution_required",
        ):
            if getattr(self, name) is not True:
                raise ValueError(f"{name} must be true")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "backend": self.backend,
            "image": self.image,
            "platform": self.platform,
            "network_disabled": self.network_disabled,
            "read_only_root": self.read_only_root,
            "credentials_scrubbed": self.credentials_scrubbed,
            "capabilities_dropped": self.capabilities_dropped,
            "no_new_privileges": self.no_new_privileges,
            "image_resolution_required": self.image_resolution_required,
        }

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "ReconstructionRunnerPolicy":
        record = _record(
            value,
            cls.schema_version,
            {
                "backend",
                "image",
                "platform",
                "network_disabled",
                "read_only_root",
                "credentials_scrubbed",
                "capabilities_dropped",
                "no_new_privileges",
                "image_resolution_required",
            },
        )
        return cls(**{name: record[name] for name in record if name != "schema_version"})


@dataclass(frozen=True, slots=True)
class CaseReconstructionRequest:
    """Path-free, digest-bound request for a future reconstruction run."""

    case: ReconstructionCaseInput
    artifact: ReconstructionArtifactInput
    input_schema: ReconstructionSchemaInput
    interface: ReconstructionInterface = field(default_factory=ReconstructionInterface)
    budgets: ReconstructionBudgets = field(default_factory=ReconstructionBudgets)
    runner_policy: ReconstructionRunnerPolicy = field(
        default_factory=ReconstructionRunnerPolicy
    )
    language: str = "python"
    engine: str = _ENGINE
    stages: tuple[str, ...] = _PLAN_STAGES

    schema_version: ClassVar[str] = CASE_RECONSTRUCTION_REQUEST_SCHEMA

    def __post_init__(self) -> None:
        for name, value, expected in (
            ("case", self.case, ReconstructionCaseInput),
            ("artifact", self.artifact, ReconstructionArtifactInput),
            ("input_schema", self.input_schema, ReconstructionSchemaInput),
            ("interface", self.interface, ReconstructionInterface),
            ("budgets", self.budgets, ReconstructionBudgets),
            ("runner_policy", self.runner_policy, ReconstructionRunnerPolicy),
        ):
            if not isinstance(value, expected):
                raise TypeError(f"{name} must be {expected.__name__}")
        if self.language != "python":
            raise ValueError("the first case-bound reconstruction emits Python only")
        if self.engine != _ENGINE:
            raise ValueError("reconstruction engine is not supported")
        stages = tuple(self.stages)
        if stages != _PLAN_STAGES:
            raise ValueError("reconstruction stages must match the reviewed workflow")
        object.__setattr__(self, "stages", stages)
        _validate_schema_against_probe_limits(
            self.input_schema.value,
            self.budgets.probe_limits,
        )

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case": self.case.to_dict(),
            "case_digest": self.case.digest,
            "artifact": self.artifact.to_dict(),
            "artifact_digest": self.artifact.digest,
            "input_schema": self.input_schema.to_dict(),
            "input_schema_digest": self.input_schema.digest,
            "interface": self.interface.to_dict(),
            "interface_digest": self.interface.digest,
            "budgets": self.budgets.to_dict(),
            "budgets_digest": self.budgets.digest,
            "runner_policy": self.runner_policy.to_dict(),
            "runner_policy_digest": self.runner_policy.digest,
            "language": self.language,
            "engine": self.engine,
            "stages": list(self.stages),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CaseReconstructionRequest":
        record = _record(
            value,
            cls.schema_version,
            {
                "case",
                "case_digest",
                "artifact",
                "artifact_digest",
                "input_schema",
                "input_schema_digest",
                "interface",
                "interface_digest",
                "budgets",
                "budgets_digest",
                "runner_policy",
                "runner_policy_digest",
                "language",
                "engine",
                "stages",
            },
        )
        case = ReconstructionCaseInput.from_dict(_mapping(record["case"], "case"))
        artifact = ReconstructionArtifactInput.from_dict(
            _mapping(record["artifact"], "artifact")
        )
        input_schema = ReconstructionSchemaInput.from_dict(
            _mapping(record["input_schema"], "input_schema")
        )
        interface = ReconstructionInterface.from_dict(
            _mapping(record["interface"], "interface")
        )
        budgets = ReconstructionBudgets.from_dict(
            _mapping(record["budgets"], "budgets")
        )
        runner_policy = ReconstructionRunnerPolicy.from_dict(
            _mapping(record["runner_policy"], "runner_policy")
        )
        for field_name, observed, expected in (
            ("case_digest", record["case_digest"], case.digest),
            ("artifact_digest", record["artifact_digest"], artifact.digest),
            (
                "input_schema_digest",
                record["input_schema_digest"],
                input_schema.digest,
            ),
            ("interface_digest", record["interface_digest"], interface.digest),
            ("budgets_digest", record["budgets_digest"], budgets.digest),
            (
                "runner_policy_digest",
                record["runner_policy_digest"],
                runner_policy.digest,
            ),
        ):
            _validate_sha256(observed, field_name)
            if observed != expected:
                raise ValueError(f"{field_name} does not match its record")
        return cls(
            case=case,
            artifact=artifact,
            input_schema=input_schema,
            interface=interface,
            budgets=budgets,
            runner_policy=runner_policy,
            language=record["language"],
            engine=record["engine"],
            stages=_text_tuple(record["stages"], "stages"),
        )


@dataclass(frozen=True, slots=True)
class ReconstructionEligibility:
    """Deterministic assessment of the deliberately narrow Phase 5A route."""

    request_sha256: str
    status: ReconstructionEligibilityStatus
    reason: str
    format_supported: bool
    architecture_supported: bool
    elf_header_supported: bool
    executable_type_supported: bool

    schema_version: ClassVar[str] = RECONSTRUCTION_ELIGIBILITY_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.request_sha256, "request_sha256")
        if self.status not in {"eligible", "not-applicable"}:
            raise ValueError("eligibility status must be eligible or not-applicable")
        _validate_text(self.reason, "reason")
        checks = (
            self.format_supported,
            self.architecture_supported,
            self.elf_header_supported,
            self.executable_type_supported,
        )
        if any(type(value) is not bool for value in checks):
            raise TypeError("eligibility checks must be booleans")
        expected_status, expected_reason = _canonical_eligibility_decision(*checks)
        if self.status != expected_status:
            raise ValueError("eligibility status does not match its checks")
        if self.reason != expected_reason:
            raise ValueError("eligibility reason does not match its checks")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request_sha256": self.request_sha256,
            "status": self.status,
            "reason": self.reason,
            "checks": {
                "format_supported": self.format_supported,
                "architecture_supported": self.architecture_supported,
                "elf_header_supported": self.elf_header_supported,
                "executable_type_supported": self.executable_type_supported,
            },
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReconstructionEligibility":
        record = _record(
            value,
            cls.schema_version,
            {"request_sha256", "status", "reason", "checks"},
        )
        checks = _exact_mapping(
            record["checks"],
            "checks",
            {
                "format_supported",
                "architecture_supported",
                "elf_header_supported",
                "executable_type_supported",
            },
        )
        return cls(
            request_sha256=record["request_sha256"],
            status=record["status"],
            reason=record["reason"],
            format_supported=checks["format_supported"],
            architecture_supported=checks["architecture_supported"],
            elf_header_supported=checks["elf_header_supported"],
            executable_type_supported=checks["executable_type_supported"],
        )


@dataclass(frozen=True, slots=True)
class CaseReconstructionPlan:
    """Complete execution-free decision; execution is intentionally absent."""

    request: CaseReconstructionRequest
    eligibility: ReconstructionEligibility
    status: CaseReconstructionPlanStatus
    reason: str

    schema_version: ClassVar[str] = CASE_RECONSTRUCTION_PLAN_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.request, CaseReconstructionRequest):
            raise TypeError("request must be CaseReconstructionRequest")
        if not isinstance(self.eligibility, ReconstructionEligibility):
            raise TypeError("eligibility must be ReconstructionEligibility")
        if self.eligibility.request_sha256 != self.request.digest:
            raise ValueError("eligibility does not belong to request")
        if self.status not in {"ready", "not-applicable"}:
            raise ValueError("plan status must be ready or not-applicable")
        _validate_text(self.reason, "reason")
        expected = (
            "ready" if self.eligibility.status == "eligible" else "not-applicable"
        )
        if self.status != expected:
            raise ValueError("plan status does not match eligibility")
        if self.reason != self.eligibility.reason:
            raise ValueError("plan reason does not match eligibility")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request": self.request.to_dict(),
            "request_sha256": self.request.digest,
            "eligibility": self.eligibility.to_dict(),
            "eligibility_sha256": self.eligibility.digest,
            "status": self.status,
            "reason": self.reason,
            "execution_started": False,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CaseReconstructionPlan":
        record = _record(
            value,
            cls.schema_version,
            {
                "request",
                "request_sha256",
                "eligibility",
                "eligibility_sha256",
                "status",
                "reason",
                "execution_started",
            },
        )
        if record["execution_started"] is not False:
            raise ValueError("a Phase 5A plan cannot claim execution")
        request = CaseReconstructionRequest.from_dict(
            _mapping(record["request"], "request")
        )
        eligibility = ReconstructionEligibility.from_dict(
            _mapping(record["eligibility"], "eligibility")
        )
        for field_name, observed, expected in (
            ("request_sha256", record["request_sha256"], request.digest),
            (
                "eligibility_sha256",
                record["eligibility_sha256"],
                eligibility.digest,
            ),
        ):
            _validate_sha256(observed, field_name)
            if observed != expected:
                raise ValueError(f"{field_name} does not match its record")
        return cls(
            request=request,
            eligibility=eligibility,
            status=record["status"],
            reason=record["reason"],
        )


def read_reconstruction_schema(path: Path) -> ReconstructionSchemaInput:
    """Read one stable, bounded, regular schema file without following links."""

    candidate = Path(path)
    try:
        path_status = candidate.lstat()
    except OSError as error:
        raise ReconstructionPlanningError(
            f"cannot inspect reconstruction schema: {candidate}"
        ) from error
    if stat.S_ISLNK(path_status.st_mode) or not stat.S_ISREG(path_status.st_mode):
        raise ReconstructionPlanningError(
            "reconstruction schema must be a regular non-link file"
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(candidate, flags)
    except OSError as error:
        raise ReconstructionPlanningError(
            f"cannot open reconstruction schema: {candidate}"
        ) from error
    try:
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise ReconstructionPlanningError(
                    "reconstruction schema must be a regular file"
                )
            if _stat_identity(path_status) != _stat_identity(before):
                raise ReconstructionPlanningError(
                    "reconstruction schema changed before it could be read"
                )
            if before.st_size < 1 or before.st_size > MAX_SCHEMA_BYTES:
                raise ReconstructionPlanningError(
                    "reconstruction schema must be between 1 and "
                    f"{MAX_SCHEMA_BYTES} bytes"
                )
            payload = bytearray()
            while len(payload) <= MAX_SCHEMA_BYTES:
                chunk = os.read(
                    descriptor,
                    min(64 * 1024, MAX_SCHEMA_BYTES + 1 - len(payload)),
                )
                if not chunk:
                    break
                payload.extend(chunk)
            after = os.fstat(descriptor)
            if _stat_identity(before) != _stat_identity(after):
                raise ReconstructionPlanningError(
                    "reconstruction schema changed while it was being read"
                )
            if len(payload) != before.st_size or len(payload) > MAX_SCHEMA_BYTES:
                raise ReconstructionPlanningError(
                    "reconstruction schema changed or exceeded its byte bound"
                )
        except OSError as error:
            raise ReconstructionPlanningError(
                "cannot read reconstruction schema"
            ) from error
    finally:
        os.close(descriptor)
    return ReconstructionSchemaInput.from_bytes(bytes(payload))


def plan_case_reconstruction(
    case: CaseStore,
    reference: str,
    *,
    input_schema: ReconstructionSchemaInput,
    interface: ReconstructionInterface | None = None,
    budgets: ReconstructionBudgets | None = None,
    runner_policy: ReconstructionRunnerPolicy | None = None,
) -> CaseReconstructionPlan:
    """Resolve one case/CAS artifact and return a deterministic plan only."""

    if not isinstance(case, CaseStore):
        raise TypeError("case must be CaseStore")
    if not isinstance(input_schema, ReconstructionSchemaInput):
        raise TypeError("input_schema must be ReconstructionSchemaInput")
    selected_interface = interface or ReconstructionInterface()
    selected_budgets = budgets or ReconstructionBudgets()
    selected_policy = runner_policy or ReconstructionRunnerPolicy()
    if not isinstance(selected_interface, ReconstructionInterface):
        raise TypeError("interface must be ReconstructionInterface")
    if not isinstance(selected_budgets, ReconstructionBudgets):
        raise TypeError("budgets must be ReconstructionBudgets")
    if not isinstance(selected_policy, ReconstructionRunnerPolicy):
        raise TypeError("runner_policy must be ReconstructionRunnerPolicy")

    graph = case.export_graph()
    artifact_record = _resolve_case_artifact(graph, case.slug, reference)
    artifact, elf_checks = _resolve_verified_artifact(case, artifact_record)
    case_input = ReconstructionCaseInput(
        case_slug=case.slug,
        case_schema_name=str(graph["schema"]["name"]),
        case_schema_version=graph["schema"]["version"],
        case_graph_sha256=stable_digest(graph),
    )
    artifact_input = ReconstructionArtifactInput(
        entity_id=str(artifact_record["id"]),
        sha256=artifact.sha256,
        size=artifact.size,
        format=artifact.format,
        architecture=artifact.architecture,
    )
    request = CaseReconstructionRequest(
        case=case_input,
        artifact=artifact_input,
        input_schema=input_schema,
        interface=selected_interface,
        budgets=selected_budgets,
        runner_policy=selected_policy,
    )
    eligibility = _assess_eligibility(request, elf_checks)
    status: CaseReconstructionPlanStatus = (
        "ready" if eligibility.status == "eligible" else "not-applicable"
    )
    return CaseReconstructionPlan(
        request=request,
        eligibility=eligibility,
        status=status,
        reason=eligibility.reason,
    )


def _resolve_case_artifact(
    graph: Mapping[str, Any],
    case_slug: str,
    reference: str,
) -> Mapping[str, Any]:
    if not isinstance(reference, str):
        raise TypeError("artifact reference must be a string")
    records = graph.get("entities")
    if not isinstance(records, list):
        raise ReconstructionPlanningError("case graph entities are invalid")
    artifacts = [
        item
        for item in records
        if isinstance(item, Mapping) and item.get("kind") == "artifact"
    ]
    if reference.startswith("entity_"):
        matches = [item for item in artifacts if item.get("id") == reference]
    else:
        key = normalize_identifier("artifact", reference)
        matches = [item for item in artifacts if item.get("key") == key]
    if not matches:
        raise ReconstructionPlanningError(
            f"artifact is not attached to case {case_slug}: {reference}"
        )
    if len(matches) != 1:
        raise ReconstructionPlanningError(f"artifact reference is ambiguous: {reference}")
    return matches[0]


def _resolve_verified_artifact(
    case: CaseStore,
    record: Mapping[str, Any],
) -> tuple[Artifact, tuple[bool, bool]]:
    properties = _mapping(record.get("properties"), "artifact properties")
    digest = properties.get("sha256")
    _validate_sha256(digest, "artifact sha256")
    claimed_size = properties.get("size")
    _nonnegative_integer(claimed_size, "artifact size")
    store = ArtifactStore.open_existing(case.root / "artifacts")
    try:
        stored = store.resolve(digest, expected_size=claimed_size)
    except ValueError as error:
        raise ReconstructionPlanningError(
            "case artifact bytes are unavailable or failed integrity verification"
        ) from error
    artifact, elf_checks = _inspect_verified_artifact_descriptor(
        stored,
        digest=digest,
        expected_size=claimed_size,
        max_bytes=store.max_artifact_bytes,
    )
    expected_relative = stored.relative_to(case.root).as_posix()
    claims = {
        "format": artifact.format,
        "media_type": artifact.media_type,
        "architecture": artifact.architecture,
        "stored_path": expected_relative,
        "identification": dict(artifact.properties),
    }
    for name, expected in claims.items():
        if properties.get(name) != expected:
            raise ReconstructionPlanningError(
                f"case artifact {name} does not match its verified bytes"
            )
    if record.get("key") != f"sha256:{digest}":
        raise ReconstructionPlanningError("case artifact key does not match its digest")
    try:
        store.resolve(digest, expected_size=claimed_size)
    except ValueError as error:
        raise ReconstructionPlanningError(
            "case artifact changed while it was being assessed"
        ) from error
    return artifact, elf_checks


def _inspect_verified_artifact_descriptor(
    path: Path,
    *,
    digest: str,
    expected_size: int,
    max_bytes: int,
) -> tuple[Artifact, tuple[bool, bool]]:
    """Hash, identify, and assess one CAS object through a single stable fd."""

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ReconstructionPlanningError(
            "cannot open verified case artifact bytes"
        ) from error
    try:
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o400
                or before.st_size != expected_size
                or before.st_size > max_bytes
            ):
                raise ReconstructionPlanningError(
                    "case artifact failed descriptor integrity verification"
                )
            observed = hashlib.sha256()
            observed_size = 0
            header = bytearray()
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                observed_size += len(chunk)
                if observed_size > max_bytes:
                    raise ReconstructionPlanningError(
                        "case artifact exceeded its descriptor byte bound"
                    )
                observed.update(chunk)
                remaining = _MAX_ARTIFACT_HEADER_BYTES - len(header)
                if remaining > 0:
                    header.extend(chunk[:remaining])
            if observed_size != expected_size or observed.hexdigest() != digest:
                raise ReconstructionPlanningError(
                    "case artifact digest or size changed during assessment"
                )
            artifact = inspect_artifact_header(
                path,
                bytes(header),
                sha256=digest,
                size=observed_size,
                source_name=digest,
                structural=False,
            )
            elf_checks = _inspect_supported_elf_descriptor(descriptor, before)
            after = os.fstat(descriptor)
        except OSError as error:
            raise ReconstructionPlanningError(
                "cannot read verified case artifact bytes"
            ) from error
    finally:
        os.close(descriptor)
    try:
        path_status = path.lstat()
    except OSError as error:
        raise ReconstructionPlanningError(
            "case artifact changed after descriptor assessment"
        ) from error
    if (
        _stat_identity(before) != _stat_identity(after)
        or _stat_identity(after) != _stat_identity(path_status)
        or path_status.st_nlink != 1
        or stat.S_IMODE(path_status.st_mode) != 0o400
    ):
        raise ReconstructionPlanningError(
            "case artifact changed during descriptor assessment"
        )
    return artifact, elf_checks


def _assess_eligibility(
    request: CaseReconstructionRequest,
    elf_checks: tuple[bool, bool],
) -> ReconstructionEligibility:
    artifact = request.artifact
    format_supported = artifact.format == "elf"
    architecture_supported = artifact.architecture == "x86-64"
    header_supported, executable_supported = elf_checks
    checks = (
        format_supported,
        architecture_supported,
        header_supported,
        executable_supported,
    )
    status, reason = _canonical_eligibility_decision(*checks)
    return ReconstructionEligibility(
        request_sha256=request.digest,
        status=status,
        reason=reason,
        format_supported=format_supported,
        architecture_supported=architecture_supported,
        elf_header_supported=header_supported,
        executable_type_supported=executable_supported,
    )


def _inspect_supported_elf_descriptor(
    descriptor: int,
    status: os.stat_result,
) -> tuple[bool, bool]:
    """Assess the supported ELF subset without reopening the verified path."""

    header = os.pread(descriptor, 64, 0)
    if len(header) < 64 or header[:4] != b"\x7fELF":
        return False, False
    object_type = int.from_bytes(header[16:18], "little")
    machine = int.from_bytes(header[18:20], "little")
    version = int.from_bytes(header[20:24], "little")
    entry_point = int.from_bytes(header[24:32], "little")
    program_offset = int.from_bytes(header[32:40], "little")
    header_size = int.from_bytes(header[52:54], "little")
    program_entry_size = int.from_bytes(header[54:56], "little")
    program_count = int.from_bytes(header[56:58], "little")
    table_size = program_entry_size * program_count
    table_end = program_offset + table_size
    structural_header = (
        header[4:7] == b"\x02\x01\x01"
        and header[7] in {0, 3}
        and header[8] == 0
        and machine == _ELF_MACHINE_X86_64
        and version == 1
        and header_size == 64
        and program_entry_size == 56
        and 1 <= program_count <= 128
        and 64 <= program_offset <= _MAX_ARTIFACT_HEADER_BYTES
        and table_end <= status.st_size
        and table_end <= _MAX_ARTIFACT_HEADER_BYTES
    )
    if not structural_header:
        return False, False
    table = os.pread(descriptor, table_size, program_offset)
    if len(table) != table_size:
        return False, False

    maximum_user_address = 0x0000_8000_0000_0000
    minimum_virtual_address = 0 if object_type == 3 else 0x1000
    minimum_entry_point = 1 if object_type == 3 else 0x1000
    loadable = False
    entry_in_executable_load = False
    interpreter_count = 0
    interpreter_range: tuple[int, int] | None = None
    load_file_ranges: list[tuple[int, int]] = []
    for index in range(0, table_size, program_entry_size):
        record = table[index : index + program_entry_size]
        segment_type = int.from_bytes(record[0:4], "little")
        segment_flags = int.from_bytes(record[4:8], "little")
        file_offset = int.from_bytes(record[8:16], "little")
        virtual_address = int.from_bytes(record[16:24], "little")
        file_size = int.from_bytes(record[32:40], "little")
        memory_size = int.from_bytes(record[40:48], "little")
        alignment = int.from_bytes(record[48:56], "little")
        aligned = (
            alignment in {0, 1}
            or (
                alignment <= 2**31
                and alignment & (alignment - 1) == 0
                and virtual_address % alignment == file_offset % alignment
            )
        )
        virtual_end = virtual_address + memory_size
        segment_in_file = (
            file_size <= memory_size
            and file_offset <= status.st_size
            and file_size <= status.st_size - file_offset
        )
        segment_in_user_space = (
            memory_size > 0
            and minimum_virtual_address <= virtual_address < maximum_user_address
            and virtual_address < virtual_end <= maximum_user_address
        )
        if (
            segment_type == 1
            and segment_in_file
            and segment_in_user_space
            and aligned
        ):
            loadable = True
            load_file_ranges.append((file_offset, file_offset + file_size))
            entry_offset = entry_point - virtual_address
            if (
                minimum_entry_point <= entry_point < maximum_user_address
                and segment_flags & 0x1
                and virtual_address <= entry_point
                and entry_offset < file_size
            ):
                entry_in_executable_load = True
        elif segment_type == 3:
            interpreter_count += 1
            if segment_in_file and 1 < file_size <= 4096:
                interpreter = os.pread(descriptor, file_size, file_offset)
                if (
                    len(interpreter) == file_size
                    and interpreter.endswith(b"\x00")
                    and interpreter[:-1].startswith(b"/")
                    and b"\x00" not in interpreter[:-1]
                ):
                    interpreter_range = (file_offset, file_offset + file_size)
    interpreter_is_loadable = interpreter_range is not None and any(
        start <= interpreter_range[0] and interpreter_range[1] <= end
        for start, end in load_file_ranges
    )
    executable_supported = (
        entry_in_executable_load
        and interpreter_count <= 1
        and (interpreter_count == 0 or interpreter_is_loadable)
        and (
            object_type == 2
            or (
                object_type == 3
                and interpreter_count == 1
                and interpreter_is_loadable
            )
        )
    )
    return loadable, executable_supported


def _canonical_eligibility_decision(
    format_supported: bool,
    architecture_supported: bool,
    elf_header_supported: bool,
    executable_type_supported: bool,
) -> tuple[ReconstructionEligibilityStatus, str]:
    checks = (
        format_supported,
        architecture_supported,
        elf_header_supported,
        executable_type_supported,
    )
    if any(type(value) is not bool for value in checks):
        raise TypeError("eligibility checks must be booleans")
    if not format_supported:
        return (
            "not-applicable",
            "only ELF artifacts are supported by the first case-bound route",
        )
    if not architecture_supported:
        return (
            "not-applicable",
            "only x86-64 artifacts are supported by the first case-bound route",
        )
    if not elf_header_supported:
        return (
            "not-applicable",
            "ELF header is truncated, malformed, or outside the supported ABI",
        )
    if not executable_type_supported:
        return (
            "not-applicable",
            "ELF object type, executable entry point, or PIE interpreter is unsupported",
        )
    return (
        "eligible",
        "eligible for planning; execution and verification have not started",
    )


def _parse_supported_schema(value: bytes) -> Mapping[str, Any]:
    try:
        parsed = strict_json_loads(value)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError("schema_json must contain strict JSON") from error
    if not isinstance(parsed, Mapping):
        raise ValueError("schema_json root must be an object")
    _validate_schema_complexity(parsed)
    validate_schema(parsed)
    _validate_reconstruction_schema_keywords(parsed)
    return parsed


def _validate_reconstruction_schema_keywords(schema: Mapping[str, Any]) -> None:
    """Reject keywords that the current generator/validator would ignore."""

    common = {"type", "enum", "default"}
    by_type = {
        "object": {
            "properties",
            "required",
            "additionalProperties",
            "minProperties",
            "maxProperties",
        },
        "array": {"items", "minItems", "maxItems"},
        "string": {"minLength", "maxLength"},
        "integer": {
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
        },
        "number": {
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
        },
        "boolean": set(),
        "null": set(),
        None: set(),
    }
    pending: list[tuple[Mapping[str, Any], str]] = [(schema, "$")]
    while pending:
        current, path = pending.pop()
        schema_type = current.get("type")
        allowed = common | by_type.get(schema_type, set())
        unsupported = sorted(set(current) - allowed)
        if unsupported:
            raise ValueError(
                f"schema_json {path} has unsupported keyword(s): "
                + ", ".join(unsupported)
            )
        for keyword in ("minLength", "minItems", "minProperties"):
            minimum = current.get(keyword)
            if minimum is not None and minimum > MAX_STRUCTURAL_MINIMUM:
                raise ValueError(
                    f"schema_json {path} {keyword} cannot exceed "
                    f"{MAX_STRUCTURAL_MINIMUM}"
                )
        for keyword in (
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
        ):
            bound = current.get(keyword)
            if bound is not None:
                try:
                    finite_bound = float(bound)
                except (OverflowError, ValueError) as error:
                    raise ValueError(
                        f"schema_json {path} {keyword} is outside finite bounds"
                    ) from error
                if not math.isfinite(finite_bound):
                    raise ValueError(
                        f"schema_json {path} {keyword} is outside finite bounds"
                    )
        if schema_type == "object":
            properties = _mapping(current.get("properties", {}), "properties")
            for name, child in properties.items():
                pending.append((_mapping(child, f"property {name}"), f"{path}.{name}"))
            additional = current.get("additionalProperties", True)
            if isinstance(additional, Mapping):
                pending.append((additional, f"{path}.*"))
        elif schema_type == "array":
            pending.append(
                (_mapping(current.get("items", {}), "items"), f"{path}[0]")
            )


def _validate_schema_against_probe_limits(
    schema: Mapping[str, Any],
    limits: ReconstructionProbeLimits,
) -> None:
    """Prove deterministic generated representatives fit the input budget."""

    for include_optional in (False, True):
        nodes, encoded_bytes = _estimate_generated_value(
            schema,
            include_optional=include_optional,
        )
        if nodes > MAX_GENERATED_INPUT_NODES:
            raise ValueError(
                "schema deterministic input exceeds "
                f"{MAX_GENERATED_INPUT_NODES} generated nodes"
            )
        if encoded_bytes + 1 > limits.max_stdin_bytes:
            raise ValueError(
                "schema deterministic input exceeds max_stdin_bytes"
            )
    try:
        baseline = default_value(schema)
        complete = default_value(schema, include_optional=True)
    except (OverflowError, RecursionError, ValueError) as error:
        raise ValueError(
            "schema cannot produce a bounded deterministic input"
        ) from error
    if not is_valid(baseline, schema):
        raise ValueError("schema cannot produce a valid deterministic input")
    for generated in (baseline, complete):
        encoded = json.dumps(
            generated,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(encoded) + 1 > limits.max_stdin_bytes:
            raise ValueError("schema deterministic input exceeds max_stdin_bytes")


def _estimate_generated_value(
    schema: Mapping[str, Any],
    *,
    include_optional: bool,
) -> tuple[int, int]:
    """Return generated JSON node and UTF-8 byte estimates without allocation."""

    if "default" in schema and is_valid(schema["default"], schema):
        return _estimate_concrete_json(schema["default"])
    if "enum" in schema:
        value = schema["enum"][0]
        if not is_valid(value, schema):
            raise ValueError("schema first enum member violates its constraints")
        return _estimate_concrete_json(value)

    schema_type = schema.get("type")
    if schema_type is None or schema_type == "null":
        return 1, 4
    if schema_type == "boolean":
        return 1, 5
    if schema_type in {"integer", "number"}:
        try:
            value = default_value(schema)
        except (OverflowError, ValueError) as error:
            raise ValueError("numeric schema has no generated value") from error
        return _estimate_concrete_json(value)
    if schema_type == "string":
        length = schema.get("minLength", 0)
        return 1, length + 2
    if schema_type == "array":
        count = schema.get("minItems", 0)
        child_nodes, child_bytes = _estimate_generated_value(
            _mapping(schema.get("items", {}), "items"),
            include_optional=include_optional,
        )
        return (
            1 + (count * child_nodes),
            2 + (count * child_bytes) + max(0, count - 1),
        )
    if schema_type == "object":
        properties = _mapping(schema.get("properties", {}), "properties")
        required = tuple(schema.get("required", ()))
        minimum = schema.get("minProperties", 0)
        maximum = schema.get("maxProperties")
        if minimum > len(required):
            raise ValueError(
                "object minProperties exceeds its deterministic required fields"
            )
        if maximum is not None and len(required) > maximum:
            raise ValueError("object required fields exceed maxProperties")
        names = tuple(sorted(properties)) if include_optional else required
        nodes = 1
        encoded_bytes = 2 + max(0, len(names) - 1)
        for name in names:
            child_nodes, child_bytes = _estimate_generated_value(
                _mapping(properties[name], f"property {name}"),
                include_optional=include_optional,
            )
            nodes += child_nodes
            encoded_bytes += len(
                json.dumps(name, ensure_ascii=False).encode("utf-8")
            )
            encoded_bytes += 1 + child_bytes
        return nodes, encoded_bytes
    raise ValueError(f"schema has unsupported type {schema_type!r}")


def _estimate_concrete_json(value: Any) -> tuple[int, int]:
    nodes = 0
    pending = [value]
    while pending:
        current = pending.pop()
        nodes += 1
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, Mapping):
            pending.extend(current.values())
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return nodes, len(encoded)


def _validate_schema_complexity(value: Any) -> None:
    entries = 0
    pending: list[tuple[Any, int]] = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > MAX_SCHEMA_DEPTH:
            raise ValueError(f"schema_json exceeds depth {MAX_SCHEMA_DEPTH}")
        entries += 1
        if entries > MAX_SCHEMA_ENTRIES:
            raise ValueError(f"schema_json exceeds {MAX_SCHEMA_ENTRIES} entries")
        if isinstance(item, Mapping):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise TypeError("schema_json object keys must be strings")
                _validate_schema_string(key, "schema key", 1024)
                pending.append((child, depth + 1))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            _validate_schema_string(item, "schema string", 65_536)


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


def _exact_mapping(
    value: Any,
    field_name: str,
    fields: set[str],
) -> Mapping[str, Any]:
    record = _mapping(value, field_name)
    if set(record) != fields:
        raise ValueError(f"{field_name} has invalid fields")
    return record


def _text_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    output = tuple(value)
    for item in output:
        _validate_text(item, field_name)
    return output


def _validate_case_slug(value: Any) -> None:
    if not isinstance(value, str) or safe_case_slug(value) != value:
        raise ValueError("case_slug must be a canonical safe case slug")


def _validate_sha256(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")


def _validate_token(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase dotted identifier")


def _validate_text(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} cannot be empty")
    if any(
        ord(character) < 0x20
        or ord(character) == 0x7F
        or "\ud800" <= character <= "\udfff"
        for character in value
    ):
        raise ValueError(f"{field_name} contains an invalid character")


def _validate_schema_string(value: str, field_name: str, maximum: int) -> None:
    if "\x00" in value or any(
        "\ud800" <= character <= "\udfff" for character in value
    ):
        raise ValueError(f"{field_name} contains an invalid character")
    if len(value.encode("utf-8")) > maximum:
        raise ValueError(f"{field_name} exceeds {maximum} UTF-8 bytes")


def _validate_image(value: Any) -> None:
    _validate_text(value, "image")
    assert isinstance(value, str)
    if (
        len(value.encode("utf-8")) > 512
        or value.startswith("-")
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/@:-]*", value) is None
    ):
        raise ValueError("image must be a bounded Docker image reference")


def _positive_integer(value: Any, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{field_name} must be a positive integer")


def _nonnegative_integer(value: Any, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


__all__ = [
    "CASE_RECONSTRUCTION_PLAN_SCHEMA",
    "CASE_RECONSTRUCTION_REQUEST_SCHEMA",
    "MAX_RECONSTRUCTION_RUNS",
    "MAX_SCHEMA_BYTES",
    "MAX_TOTAL_PROBE_SECONDS",
    "CaseReconstructionPlan",
    "CaseReconstructionRequest",
    "ReconstructionArtifactInput",
    "ReconstructionBudgets",
    "ReconstructionCaseInput",
    "ReconstructionEligibility",
    "ReconstructionInterface",
    "ReconstructionPlanningError",
    "ReconstructionProbeLimits",
    "ReconstructionRunnerPolicy",
    "ReconstructionSchemaInput",
    "plan_case_reconstruction",
    "read_reconstruction_schema",
]
