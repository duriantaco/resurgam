"""Versioned, deterministic observation records."""

from __future__ import annotations

import base64
import hashlib
import json
import signal as signal_module
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


SCHEMA_VERSION = "resurgam.observation.v2"


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _signal_name(number: int | None) -> str | None:
    if number is None:
        return None
    try:
        return signal_module.Signals(number).name
    except ValueError:
        return f"SIG{number}"


@dataclass(frozen=True)
class CapturedStream:
    """A bounded prefix plus a digest of all bytes drained from a stream."""

    data: bytes = b""
    total_bytes: int = 0
    sha256: str = field(default_factory=lambda: hashlib.sha256(b"").hexdigest())
    truncated: bool = False

    @classmethod
    def complete(cls, data: bytes) -> "CapturedStream":
        return cls(
            data=data,
            total_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            truncated=False,
        )

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", errors="replace")

    def behavior_dict(self) -> dict[str, Any]:
        return {
            "captured_base64": base64.b64encode(self.data).decode("ascii"),
            "captured_bytes": len(self.data),
            "total_bytes": self.total_bytes,
            "sha256": self.sha256,
            "truncated": self.truncated,
        }

    def to_dict(self) -> dict[str, Any]:
        result = self.behavior_dict()
        result["text"] = self.text
        return result


@dataclass(frozen=True)
class FileMetadata:
    kind: str
    mode: int
    size: int | None = None
    sha256: str | None = None
    link_target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "kind": self.kind,
            "mode": self.mode,
        }
        if self.size is not None:
            result["size"] = self.size
        if self.sha256 is not None:
            result["sha256"] = self.sha256
        if self.link_target is not None:
            result["link_target"] = self.link_target
        return result


@dataclass(frozen=True)
class FileEffect:
    path: str
    effect: str
    before: FileMetadata | None = None
    after: FileMetadata | None = None

    @staticmethod
    def _content_digest(metadata: FileMetadata | None) -> str | None:
        if metadata is None:
            return None
        if metadata.sha256 is not None:
            return metadata.sha256
        if metadata.link_target is not None:
            return hashlib.sha256(
                b"symlink\x00"
                + metadata.link_target.encode(
                    "utf-8",
                    errors="surrogateescape",
                )
            ).hexdigest()
        return None

    def behavior_dict(self) -> dict[str, Any]:
        """Flat, version-stable shape consumed by differential verification."""

        effective = self.after if self.after is not None else self.before
        return {
            "path": self.path,
            "kind": self.effect,
            "file_type": None if effective is None else effective.kind,
            "mode": None if effective is None else effective.mode,
            "before_sha256": self._content_digest(self.before),
            "after_sha256": self._content_digest(self.after),
            "before_size": None if self.before is None else self.before.size,
            "after_size": None if self.after is None else self.after.size,
        }

    def to_dict(self) -> dict[str, Any]:
        result = self.behavior_dict()
        result.update(
            {
                "effect": self.effect,
                "before": None if self.before is None else self.before.to_dict(),
                "after": None if self.after is None else self.after.to_dict(),
            }
        )
        return result


@dataclass(frozen=True)
class FacilityRecord:
    """Honest capability reporting for optional observation facilities."""

    available: bool
    method: str
    completeness: str
    values: tuple[Any, ...] = ()
    reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", tuple(self.values))

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "available": self.available,
            "method": self.method,
            "completeness": self.completeness,
            "values": list(self.values),
        }
        if self.reason is not None:
            result["reason"] = self.reason
        return result


@dataclass(frozen=True)
class IsolationRecord:
    backend: str
    isolated: bool
    image: str | None = None
    image_id: str | None = None
    network_disabled: bool = False
    read_only_root: bool = False
    credentials_scrubbed: bool = True
    filesystem_scope: tuple[str, ...] = ("work",)
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "filesystem_scope", tuple(self.filesystem_scope))
        object.__setattr__(self, "warnings", tuple(self.warnings))

    def behavior_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "isolated": self.isolated,
            "network_disabled": self.network_disabled,
            "read_only_root": self.read_only_root,
            "credentials_scrubbed": self.credentials_scrubbed,
            "filesystem_scope": list(self.filesystem_scope),
        }

    def to_dict(self) -> dict[str, Any]:
        result = self.behavior_dict()
        result["image"] = self.image
        result["image_id"] = self.image_id
        result["warnings"] = list(self.warnings)
        return result


@dataclass(frozen=True)
class Observation:
    """Everything observably produced by one execution.

    ``behavior_projection`` deliberately excludes wall-clock duration, host
    paths, container names, and other volatile telemetry.  Its digest can
    therefore be used to check deterministic replay.
    """

    target_sha256: str
    arguments: tuple[str, ...] = ()
    stdin_sha256: str = field(default_factory=lambda: hashlib.sha256(b"").hexdigest())
    input_files: tuple[Mapping[str, Any], ...] = ()
    environment: Mapping[str, str] = field(default_factory=dict)
    python_script: bool = False
    exit_code: int | None = None
    signal: int | None = None
    signal_source: str | None = None
    termination_ambiguous: bool = False
    timed_out: bool = False
    oom_killed: bool = False
    stdout: CapturedStream = field(default_factory=CapturedStream)
    stderr: CapturedStream = field(default_factory=CapturedStream)
    files: tuple[FileEffect, ...] = ()
    environment_access: FacilityRecord = field(
        default_factory=lambda: FacilityRecord(
            available=False,
            method="unavailable",
            completeness="none",
            reason=(
                "environment-variable reads occur in userspace and were not "
                "instrumented"
            ),
        )
    )
    syscalls: FacilityRecord = field(
        default_factory=lambda: FacilityRecord(
            available=False,
            method="unavailable",
            completeness="none",
            reason="syscall tracing was not enabled",
        )
    )
    isolation: IsolationRecord = field(
        default_factory=lambda: IsolationRecord(
            backend="unknown",
            isolated=False,
        )
    )
    duration_seconds: float = 0.0
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "arguments", tuple(self.arguments))
        object.__setattr__(
            self,
            "input_files",
            tuple(MappingProxyType(dict(item)) for item in self.input_files),
        )
        object.__setattr__(
            self,
            "environment",
            MappingProxyType(dict(self.environment)),
        )
        object.__setattr__(self, "files", tuple(self.files))
        object.__setattr__(self, "warnings", tuple(self.warnings))

    @property
    def termination_kind(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.oom_killed:
            return "oom"
        if self.signal is not None:
            return "signal"
        return "exit"

    @property
    def behavior_projection(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "request": {
                "target_sha256": self.target_sha256,
                "arguments": [
                    {
                        "position": index,
                        "sha256": hashlib.sha256(
                            value.encode("utf-8")
                        ).hexdigest(),
                    }
                    for index, value in enumerate(self.arguments)
                ],
                "stdin_sha256": self.stdin_sha256,
                "files": [
                    dict(sorted(item.items()))
                    for item in sorted(
                        self.input_files,
                        key=lambda item: str(item.get("path", "")),
                    )
                ],
                "environment": [
                    {
                        "name": key,
                        "sha256": hashlib.sha256(
                            self.environment[key].encode("utf-8")
                        ).hexdigest(),
                    }
                    for key in sorted(self.environment)
                ],
                "python_script": self.python_script,
            },
            "termination": {
                "kind": self.termination_kind,
                "exit_code": self.exit_code,
                "signal": self.signal,
                "signal_name": _signal_name(self.signal),
                "signal_source": self.signal_source,
                "ambiguous": self.termination_ambiguous,
                "timed_out": self.timed_out,
                "oom_killed": self.oom_killed,
            },
            "stdout": self.stdout.behavior_dict(),
            "stderr": self.stderr.behavior_dict(),
            "filesystem": [
                effect.behavior_dict()
                for effect in sorted(
                    self.files,
                    key=lambda item: (item.path, item.effect),
                )
            ],
            "environment_access": self.environment_access.to_dict(),
            "syscalls": self.syscalls.to_dict(),
            "isolation": self.isolation.behavior_dict(),
        }

    @property
    def stable_digest(self) -> str:
        return hashlib.sha256(_canonical_json(self.behavior_projection)).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        effects = [effect.to_dict() for effect in self.files]
        written = [
            effect.path
            for effect in self.files
            if effect.effect in {"created", "modified"}
        ]
        behavior = self.behavior_projection
        return {
            "schema_version": SCHEMA_VERSION,
            "exit_code": self.exit_code,
            "signal": self.signal,
            "signal_name": _signal_name(self.signal),
            "signal_source": self.signal_source,
            "termination_ambiguous": self.termination_ambiguous,
            "termination_kind": self.termination_kind,
            "timed_out": self.timed_out,
            "oom_killed": self.oom_killed,
            "stdout": self.stdout.text,
            "stderr": self.stderr.text,
            "stdout_capture": self.stdout.to_dict(),
            "stderr_capture": self.stderr.to_dict(),
            "files_written": written,
            "file_effects": effects,
            "environment_access": self.environment_access.to_dict(),
            "syscalls": self.syscalls.to_dict(),
            "execution_time_seconds": self.duration_seconds,
            "telemetry": {
                "execution_time_seconds": self.duration_seconds,
            },
            "isolation": self.isolation.to_dict(),
            "warnings": list(self.warnings),
            "behavior": behavior,
            "behavior_projection": behavior,
            "stable_digest": self.stable_digest,
        }


__all__ = [
    "CapturedStream",
    "FacilityRecord",
    "FileEffect",
    "FileMetadata",
    "IsolationRecord",
    "Observation",
    "SCHEMA_VERSION",
]
