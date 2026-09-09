"""Strict, path-free contracts for isolated analyser execution."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Literal

from resurgam._json import stable_digest
from resurgam.sandbox.config import SUPPORTED_GHIDRA_VERSION


TOOL_EXECUTION_LIMITS_SCHEMA = "resurgam.tool-execution-limits.v1"
NATIVE_INVENTORY_REQUEST_SCHEMA = "resurgam.native-inventory-request.v1"
GHIDRA_CONFIGURATION_SCHEMA = "resurgam.ghidra-configuration.v1"
GHIDRA_REQUEST_SCHEMA = "resurgam.ghidra-request.v1"
TOOL_STREAM_RECEIPT_SCHEMA = "resurgam.tool-stream-receipt.v1"
TOOL_ISOLATION_RECEIPT_SCHEMA = "resurgam.tool-isolation-receipt.v2"
TOOL_RUN_RECEIPT_SCHEMA = "resurgam.tool-run-receipt.v1"

ToolRunStatus = Literal["complete", "failed"]

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
_RUN_STATUSES = frozenset({"complete", "failed"})
_ISOLATION_PROFILES = {
    "native-inventory-v1": {
        "command": (
            "/usr/local/bin/python3",
            "-I",
            "/opt/resurgam/adapter.py",
        ),
        "filesystem_scope": ("adapter", "input", "request"),
    },
    "ghidra-export-v1": {
        "command": (
            "/usr/local/bin/python3",
            "-I",
            "/opt/resurgam/adapter.py",
        ),
        "filesystem_scope": ("adapter", "exporter", "input", "request"),
    },
    "ghidra-export-v2": {
        "command": (
            "/usr/local/bin/python3",
            "-I",
            "/opt/resurgam/adapter.py",
        ),
        "filesystem_scope": ("adapter", "exporter", "input", "output", "request"),
    },
}


@dataclass(frozen=True, slots=True)
class ToolExecutionLimits:
    """Effective host and container budgets for one analyser invocation."""

    timeout_seconds: float = 60.0
    termination_grace_seconds: float = 0.5
    cpu_seconds: int = 60
    memory_bytes: int = 512 * 1024 * 1024
    pids: int = 32
    open_files: int = 128
    cpus: float = 1.0
    max_capture_bytes: int = 64 * 1024 * 1024
    tmpfs_bytes: int = 64 * 1024 * 1024

    schema_version: ClassVar[str] = TOOL_EXECUTION_LIMITS_SCHEMA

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
            "max_capture_bytes",
            "tmpfs_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.memory_bytes < 16 * 1024 * 1024:
            raise ValueError("memory_bytes must be at least 16 MiB")
        if self.open_files < 16:
            raise ValueError("open_files must be at least 16")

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
            "cpus": float(self.cpus),
            "max_capture_bytes": self.max_capture_bytes,
            "tmpfs_bytes": self.tmpfs_bytes,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ToolExecutionLimits:
        record = _strict_record(
            value,
            cls.schema_version,
            {
                "timeout_seconds",
                "termination_grace_seconds",
                "cpu_seconds",
                "memory_bytes",
                "pids",
                "open_files",
                "cpus",
                "max_capture_bytes",
                "tmpfs_bytes",
            },
        )
        return cls(
            timeout_seconds=record["timeout_seconds"],
            termination_grace_seconds=record["termination_grace_seconds"],
            cpu_seconds=record["cpu_seconds"],
            memory_bytes=record["memory_bytes"],
            pids=record["pids"],
            open_files=record["open_files"],
            cpus=record["cpus"],
            max_capture_bytes=record["max_capture_bytes"],
            tmpfs_bytes=record["tmpfs_bytes"],
        )


@dataclass(frozen=True, slots=True)
class NativeInventoryConfiguration:
    """The only caller-controlled values accepted by the native adapter."""

    max_strings: int = 20_000
    min_string_length: int = 4

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_strings, int)
            or isinstance(self.max_strings, bool)
            or not 1 <= self.max_strings <= 100_000
        ):
            raise ValueError("max_strings must be between 1 and 100000")
        if (
            not isinstance(self.min_string_length, int)
            or isinstance(self.min_string_length, bool)
            or not 1 <= self.min_string_length <= 65_536
        ):
            raise ValueError("min_string_length must be between 1 and 65536")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, int]:
        return {
            "max_strings": self.max_strings,
            "min_string_length": self.min_string_length,
        }

    def request(self, *, source_reference: str) -> dict[str, Any]:
        _validate_text(source_reference, "source_reference")
        return {
            "schema_version": NATIVE_INVENTORY_REQUEST_SCHEMA,
            "source_reference": source_reference,
            **self.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class GhidraConfiguration:
    """Fixed-version, bounded configuration for the isolated Ghidra adapter."""

    exporter_sha256: str
    ghidra_version: str = SUPPORTED_GHIDRA_VERSION
    analysis_timeout_seconds: int = 600
    max_artifacts: int = 10_000
    max_document_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 24 * 1024 * 1024
    max_program_bytes: int = 128 * 1024 * 1024
    max_path_bytes: int = 4_096
    max_diagnostic_bytes: int = 1024 * 1024

    schema_version: ClassVar[str] = GHIDRA_CONFIGURATION_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.exporter_sha256, "exporter_sha256")
        if self.ghidra_version != SUPPORTED_GHIDRA_VERSION:
            raise ValueError(f"ghidra_version must be {SUPPORTED_GHIDRA_VERSION}")
        for name, maximum in (
            ("analysis_timeout_seconds", 86_400),
            ("max_artifacts", 10_000),
            ("max_document_bytes", 16 * 1024 * 1024),
            ("max_total_bytes", 32 * 1024 * 1024),
            ("max_program_bytes", 512 * 1024 * 1024),
            ("max_path_bytes", 4_096),
            ("max_diagnostic_bytes", 1024 * 1024),
        ):
            value = getattr(self, name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= maximum
            ):
                raise ValueError(f"{name} must be between 1 and {maximum}")
        if self.max_document_bytes > self.max_total_bytes:
            raise ValueError("max_document_bytes cannot exceed max_total_bytes")
        if self.max_artifacts < 9:
            raise ValueError("max_artifacts must allow the nine required documents")
        if self.max_path_bytes < len("decompiled/index.json".encode("utf-8")):
            raise ValueError("max_path_bytes cannot represent required documents")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "exporter_sha256": self.exporter_sha256,
            "ghidra_version": self.ghidra_version,
            "analysis_timeout_seconds": self.analysis_timeout_seconds,
            "max_artifacts": self.max_artifacts,
            "max_document_bytes": self.max_document_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_program_bytes": self.max_program_bytes,
            "max_path_bytes": self.max_path_bytes,
            "max_diagnostic_bytes": self.max_diagnostic_bytes,
        }

    def request(
        self,
        *,
        source_reference: str,
        artifact_sha256: str,
        artifact_format: str,
        artifact_size: int,
    ) -> dict[str, Any]:
        _validate_text(source_reference, "source_reference")
        _validate_sha256(artifact_sha256, "artifact_sha256")
        _validate_token(artifact_format, "artifact_format")
        if (
            not isinstance(artifact_size, int)
            or isinstance(artifact_size, bool)
            or artifact_size < 0
        ):
            raise ValueError("artifact_size must be a non-negative integer")
        configuration = self.to_dict()
        configuration.pop("schema_version")
        return {
            "schema_version": GHIDRA_REQUEST_SCHEMA,
            "source_reference": source_reference,
            "artifact_sha256": artifact_sha256,
            "artifact_format": artifact_format,
            "artifact_size": artifact_size,
            **configuration,
        }


@dataclass(frozen=True, slots=True)
class ToolStreamReceipt:
    """Integrity metadata for a completely drained, bounded stream."""

    retained_bytes: int
    total_bytes: int
    sha256: str
    truncated: bool

    schema_version: ClassVar[str] = TOOL_STREAM_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        for name in ("retained_bytes", "total_bytes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.retained_bytes > self.total_bytes:
            raise ValueError("retained_bytes cannot exceed total_bytes")
        _validate_sha256(self.sha256, "sha256")
        if type(self.truncated) is not bool:
            raise TypeError("truncated must be a boolean")
        if self.truncated != (self.retained_bytes < self.total_bytes):
            raise ValueError("stream truncation metadata is inconsistent")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "retained_bytes": self.retained_bytes,
            "total_bytes": self.total_bytes,
            "sha256": self.sha256,
            "truncated": self.truncated,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ToolStreamReceipt:
        record = _strict_record(
            value,
            cls.schema_version,
            {"retained_bytes", "total_bytes", "sha256", "truncated"},
        )
        return cls(
            retained_bytes=record["retained_bytes"],
            total_bytes=record["total_bytes"],
            sha256=record["sha256"],
            truncated=record["truncated"],
        )


@dataclass(frozen=True, slots=True)
class ToolIsolationReceipt:
    """Stable projection of the enforced Docker isolation boundary."""

    image: str
    image_id: str
    profile: str = "native-inventory-v1"
    platform: str = "linux/amd64"
    command: tuple[str, ...] = (
        "/usr/local/bin/python3",
        "-I",
        "/opt/resurgam/adapter.py",
    )
    filesystem_scope: tuple[str, ...] = ("adapter", "input", "request")
    backend: str = "docker"
    network_disabled: bool = True
    read_only_root: bool = True
    credentials_scrubbed: bool = True
    capabilities_dropped: bool = True
    no_new_privileges: bool = True

    schema_version: ClassVar[str] = TOOL_ISOLATION_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        _validate_text(self.image, "image")
        if not _IMAGE_ID.fullmatch(self.image_id):
            raise ValueError("image_id must be an immutable Docker SHA-256 ID")
        if self.platform != "linux/amd64":
            raise ValueError("tool platform must be linux/amd64")
        if self.backend != "docker":
            raise ValueError("tool isolation backend must be docker")
        selected_profile = _ISOLATION_PROFILES.get(self.profile)
        if selected_profile is None:
            raise ValueError("tool isolation profile is not reviewed")
        command = tuple(self.command)
        if command != selected_profile["command"]:
            raise ValueError("tool command must match its reviewed profile")
        scope = tuple(self.filesystem_scope)
        if scope != selected_profile["filesystem_scope"]:
            raise ValueError("tool filesystem scope must match its reviewed profile")
        object.__setattr__(self, "command", command)
        object.__setattr__(self, "filesystem_scope", scope)
        for name in (
            "network_disabled",
            "read_only_root",
            "credentials_scrubbed",
            "capabilities_dropped",
            "no_new_privileges",
        ):
            if getattr(self, name) is not True:
                raise ValueError(f"{name} must be true")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "backend": self.backend,
            "profile": self.profile,
            "image": self.image,
            "image_id": self.image_id,
            "platform": self.platform,
            "command": list(self.command),
            "filesystem_scope": list(self.filesystem_scope),
            "network_disabled": self.network_disabled,
            "read_only_root": self.read_only_root,
            "credentials_scrubbed": self.credentials_scrubbed,
            "capabilities_dropped": self.capabilities_dropped,
            "no_new_privileges": self.no_new_privileges,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ToolIsolationReceipt:
        record = _strict_record(
            value,
            cls.schema_version,
            {
                "backend",
                "profile",
                "image",
                "image_id",
                "platform",
                "command",
                "filesystem_scope",
                "network_disabled",
                "read_only_root",
                "credentials_scrubbed",
                "capabilities_dropped",
                "no_new_privileges",
            },
        )
        return cls(
            backend=record["backend"],
            profile=record["profile"],
            image=record["image"],
            image_id=record["image_id"],
            platform=record["platform"],
            command=_text_tuple(record["command"], "command"),
            filesystem_scope=_text_tuple(
                record["filesystem_scope"], "filesystem_scope"
            ),
            network_disabled=record["network_disabled"],
            read_only_root=record["read_only_root"],
            credentials_scrubbed=record["credentials_scrubbed"],
            capabilities_dropped=record["capabilities_dropped"],
            no_new_privileges=record["no_new_privileges"],
        )


@dataclass(frozen=True, slots=True)
class ToolRunReceipt:
    """Immutable, host-path-free receipt for one reviewed tool invocation."""

    adapter_name: str
    adapter_version: str
    adapter_sha256: str
    artifact_sha256: str
    artifact_format: str
    artifact_size: int
    analysis_request_sha256: str
    analysis_plan_sha256: str
    analyzer_metadata_sha256: str
    request_sha256: str
    configuration_sha256: str
    limits_sha256: str
    status: ToolRunStatus
    timed_out: bool
    stdout: ToolStreamReceipt
    stderr: ToolStreamReceipt
    isolation: ToolIsolationReceipt
    returncode: int | None = None
    output_sha256: str | None = None
    reason: str | None = None
    warnings: tuple[str, ...] = ()

    schema_version: ClassVar[str] = TOOL_RUN_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        _validate_token(self.adapter_name, "adapter_name")
        _validate_text(self.adapter_version, "adapter_version")
        for name in (
            "adapter_sha256",
            "artifact_sha256",
            "analysis_request_sha256",
            "analysis_plan_sha256",
            "analyzer_metadata_sha256",
            "request_sha256",
            "configuration_sha256",
            "limits_sha256",
        ):
            _validate_sha256(getattr(self, name), name)
        _validate_token(self.artifact_format, "artifact_format")
        if (
            not isinstance(self.artifact_size, int)
            or isinstance(self.artifact_size, bool)
            or self.artifact_size < 0
        ):
            raise ValueError("artifact_size must be a non-negative integer")
        if self.status not in _RUN_STATUSES:
            raise ValueError("status must be complete or failed")
        if type(self.timed_out) is not bool:
            raise TypeError("timed_out must be a boolean")
        if self.returncode is not None and (
            not isinstance(self.returncode, int) or isinstance(self.returncode, bool)
        ):
            raise TypeError("returncode must be an integer or None")
        if not isinstance(self.stdout, ToolStreamReceipt):
            raise TypeError("stdout must be a ToolStreamReceipt")
        if not isinstance(self.stderr, ToolStreamReceipt):
            raise TypeError("stderr must be a ToolStreamReceipt")
        if not isinstance(self.isolation, ToolIsolationReceipt):
            raise TypeError("isolation must be a ToolIsolationReceipt")
        if self.output_sha256 is not None:
            _validate_sha256(self.output_sha256, "output_sha256")
        if self.reason is not None:
            _validate_text(self.reason, "reason")
        warnings = tuple(self.warnings)
        for warning in warnings:
            _validate_text(warning, "warnings")
        if len(set(warnings)) != len(warnings):
            raise ValueError("warnings cannot contain duplicates")
        object.__setattr__(self, "warnings", tuple(sorted(warnings)))
        if self.status == "complete":
            if (
                self.timed_out
                or self.returncode != 0
                or self.output_sha256 is None
                or self.reason is not None
                or self.stdout.truncated
            ):
                raise ValueError("complete tool receipt has inconsistent outcome")
        elif self.output_sha256 is not None or self.reason is None:
            raise ValueError("failed tool receipt requires only a failure reason")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "adapter": {
                "name": self.adapter_name,
                "version": self.adapter_version,
                "sha256": self.adapter_sha256,
            },
            "artifact": {
                "sha256": self.artifact_sha256,
                "format": self.artifact_format,
                "size": self.artifact_size,
            },
            "analysis_request_sha256": self.analysis_request_sha256,
            "analysis_plan_sha256": self.analysis_plan_sha256,
            "analyzer_metadata_sha256": self.analyzer_metadata_sha256,
            "request_sha256": self.request_sha256,
            "configuration_sha256": self.configuration_sha256,
            "limits_sha256": self.limits_sha256,
            "status": self.status,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "stdout": self.stdout.to_dict(),
            "stderr": self.stderr.to_dict(),
            "output_sha256": self.output_sha256,
            "isolation": self.isolation.to_dict(),
            "reason": self.reason,
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ToolRunReceipt:
        record = _strict_record(
            value,
            cls.schema_version,
            {
                "adapter",
                "artifact",
                "analysis_request_sha256",
                "analysis_plan_sha256",
                "analyzer_metadata_sha256",
                "request_sha256",
                "configuration_sha256",
                "limits_sha256",
                "status",
                "returncode",
                "timed_out",
                "stdout",
                "stderr",
                "output_sha256",
                "isolation",
                "reason",
                "warnings",
            },
        )
        adapter = _plain_record(
            record["adapter"], {"name", "version", "sha256"}, "adapter"
        )
        artifact = _plain_record(
            record["artifact"], {"sha256", "format", "size"}, "artifact"
        )
        return cls(
            adapter_name=adapter["name"],
            adapter_version=adapter["version"],
            adapter_sha256=adapter["sha256"],
            artifact_sha256=artifact["sha256"],
            artifact_format=artifact["format"],
            artifact_size=artifact["size"],
            analysis_request_sha256=record["analysis_request_sha256"],
            analysis_plan_sha256=record["analysis_plan_sha256"],
            analyzer_metadata_sha256=record["analyzer_metadata_sha256"],
            request_sha256=record["request_sha256"],
            configuration_sha256=record["configuration_sha256"],
            limits_sha256=record["limits_sha256"],
            status=record["status"],
            returncode=record["returncode"],
            timed_out=record["timed_out"],
            stdout=ToolStreamReceipt.from_dict(_mapping(record["stdout"], "stdout")),
            stderr=ToolStreamReceipt.from_dict(_mapping(record["stderr"], "stderr")),
            output_sha256=record["output_sha256"],
            isolation=ToolIsolationReceipt.from_dict(
                _mapping(record["isolation"], "isolation")
            ),
            reason=record["reason"],
            warnings=_text_tuple(record["warnings"], "warnings"),
        )


def _strict_record(
    value: Mapping[str, Any],
    schema: str,
    fields: set[str],
) -> dict[str, Any]:
    record = _plain_record(value, fields | {"schema_version"}, schema)
    if record["schema_version"] != schema:
        raise ValueError(f"unsupported schema version: {record['schema_version']!r}")
    return record


def _plain_record(
    value: Any,
    fields: set[str],
    description: str,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{description} must be an object")
    record = dict(value)
    if set(record) != fields:
        missing = sorted(fields - set(record))
        unknown = sorted(set(record) - fields)
        detail: list[str] = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if unknown:
            detail.append("unknown " + ", ".join(unknown))
        raise ValueError(f"invalid {description} fields: {'; '.join(detail)}")
    return record


def _mapping(value: Any, description: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{description} must be an object")
    return value


def _text_tuple(value: Any, description: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise TypeError(f"{description} must be an array")
    result = tuple(value)
    for item in result:
        _validate_text(item, description)
    return result


def _validate_sha256(value: Any, description: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{description} must be a lowercase SHA-256 digest")


def _validate_token(value: Any, description: str) -> None:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError(f"{description} must be a stable identifier")


def _validate_text(value: Any, description: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or any("\ud800" <= character <= "\udfff" for character in value)
    ):
        raise ValueError(f"{description} must be non-empty safe text")


__all__ = [
    "GHIDRA_CONFIGURATION_SCHEMA",
    "GHIDRA_REQUEST_SCHEMA",
    "GhidraConfiguration",
    "NATIVE_INVENTORY_REQUEST_SCHEMA",
    "NativeInventoryConfiguration",
    "SUPPORTED_GHIDRA_VERSION",
    "TOOL_EXECUTION_LIMITS_SCHEMA",
    "TOOL_ISOLATION_RECEIPT_SCHEMA",
    "TOOL_RUN_RECEIPT_SCHEMA",
    "TOOL_STREAM_RECEIPT_SCHEMA",
    "ToolExecutionLimits",
    "ToolIsolationReceipt",
    "ToolRunReceipt",
    "ToolRunStatus",
    "ToolStreamReceipt",
]
