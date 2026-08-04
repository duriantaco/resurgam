"""Bounded, dependency-free package-manifest inventory.

Archive paths and manifest contents are evidence data only.  This module never
extracts a path, imports package code, invokes a package manager, or evaluates a
script, marker, build backend, or URL.
"""

from __future__ import annotations

import configparser
import bz2
import gzip
import hashlib
import lzma
import math
import re
import stat
import struct
import tarfile
import time
import tomllib
import zipfile
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from resurgam._json import stable_digest, strict_json_loads
from resurgam.intelligence.package_identity import (
    canonical_package_name,
    package_purl,
)


ECOSYSTEM_INVENTORY_SCHEMA = "resurgam.ecosystem-inventory.v1"
ECOSYSTEM_LIMITS_SCHEMA = "resurgam.ecosystem-inventory-limits.v1"
ECOSYSTEM_ANALYZER_NAME = "resurgam.ecosystem-manifest"
ECOSYSTEM_ANALYZER_VERSION = "1"

InventoryStatus = Literal["complete", "partial", "failed"]
ManifestKind = Literal[
    "npm-package-json",
    "npm-package-lock",
    "python-pyproject",
    "python-wheel-metadata",
    "python-wheel-file",
    "python-entry-points",
]
_MANIFEST_KINDS = frozenset(
    {
        "npm-package-json",
        "npm-package-lock",
        "python-pyproject",
        "python-wheel-metadata",
        "python-wheel-file",
        "python-entry-points",
    }
)

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_PEP508_NAME = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[([^\]\r\n]*)\])?"
)
_PEP508_EXTRA = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
_PEP440_CLAUSE = re.compile(
    r"(?:===|~=|==|!=|<=|>=|<|>)\s*[A-Za-z0-9][A-Za-z0-9.*+!_~-]*\Z"
)
_DIRECT_REFERENCE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[^\s\x00]+\Z")
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+")
_ASSIGNMENT_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P<separator>\s*=\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_INLINE_FLAG_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--[A-Za-z][A-Za-z0-9_-]*)"
    r"(?P<separator>=)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_FOLLOWING_FLAG_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--[A-Za-z][A-Za-z0-9_-]*)"
    r"(?P<separator>\s+)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_REDACTED_VALUE = "<redacted>"
_URL_REDACTED_VALUE = "__redacted__"
_SENSITIVE_KEYS = frozenset(
    {
        "ACCESS_KEY",
        "APIKEY",
        "API_KEY",
        "AUTHORIZATION",
        "AUTH_TOKEN",
        "CLIENT_SECRET",
        "CREDENTIAL",
        "CREDENTIALS",
        "NPM_TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "PRIVATE_KEY",
        "SECRET",
        "TOKEN",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "_ACCESS_KEY",
    "_API_KEY",
    "_AUTH_TOKEN",
    "_CLIENT_SECRET",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PASSWORD",
    "_PASSWD",
    "_PASSPHRASE",
    "_PRIVATE_KEY",
    "_SECRET",
    "_TOKEN",
)
_SENSITIVE_FLAGS = frozenset(
    {
        "--access-key",
        "--api-key",
        "--auth-token",
        "--authorization",
        "--client-secret",
        "--credential",
        "--credentials",
        "--password",
        "--passwd",
        "--passphrase",
        "--private-key",
        "--secret",
        "--token",
    }
)
_MARKER_TOKEN = re.compile(
    r"\s*(?:(?P<string>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")|"
    r"(?P<operator>===|~=|==|!=|<=|>=|<|>)|"
    r"(?P<lparen>\()|(?P<rparen>\))|"
    r"(?P<word>[A-Za-z_][A-Za-z0-9_.-]*))"
)
_MARKER_VARIABLES = frozenset(
    {
        "extra",
        "implementation_name",
        "implementation_version",
        "os_name",
        "platform_machine",
        "platform_python_implementation",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_full_version",
        "python_version",
        "sys_platform",
    }
)
_ZIP_METHODS = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
    }
)
_ARCHIVE_FORMATS = frozenset(
    {
        "android_apk",
        "android_app_bundle",
        "docker_image_archive",
        "gzip",
        "ios_ipa",
        "java_archive",
        "oci_image_archive",
        "python_wheel",
        "tar",
        "zip",
    }
)
_DIRECT_FORMATS = frozenset({"json", "text"})

_TECHNOLOGIES: dict[tuple[str, str], tuple[str, str]] = {
    ("npm", "@angular/core"): ("Angular", "frontend-framework"),
    ("npm", "@nestjs/core"): ("NestJS", "server-framework"),
    ("npm", "@sveltejs/kit"): ("SvelteKit", "frontend-framework"),
    ("npm", "electron"): ("Electron", "desktop-runtime"),
    ("npm", "esbuild"): ("esbuild", "build-tool"),
    ("npm", "express"): ("Express", "server-framework"),
    ("npm", "expo"): ("Expo", "mobile-toolchain"),
    ("npm", "fastify"): ("Fastify", "server-framework"),
    ("npm", "jest"): ("Jest", "test-tool"),
    ("npm", "koa"): ("Koa", "server-framework"),
    ("npm", "next"): ("Next.js", "frontend-framework"),
    ("npm", "react"): ("React", "ui-library"),
    ("npm", "react-native"): ("React Native", "mobile-framework"),
    ("npm", "svelte"): ("Svelte", "frontend-framework"),
    ("npm", "typescript"): ("TypeScript", "language-toolchain"),
    ("npm", "vite"): ("Vite", "build-tool"),
    ("npm", "vitest"): ("Vitest", "test-tool"),
    ("npm", "vue"): ("Vue", "frontend-framework"),
    ("npm", "webpack"): ("webpack", "build-tool"),
    ("PyPI", "django"): ("Django", "web-framework"),
    ("PyPI", "fastapi"): ("FastAPI", "web-framework"),
    ("PyPI", "flask"): ("Flask", "web-framework"),
    ("PyPI", "hatchling"): ("Hatchling", "build-backend"),
    ("PyPI", "maturin"): ("Maturin", "build-backend"),
    ("PyPI", "numpy"): ("NumPy", "data-library"),
    ("PyPI", "pandas"): ("pandas", "data-library"),
    ("PyPI", "poetry-core"): ("Poetry", "build-backend"),
    ("PyPI", "setuptools"): ("setuptools", "build-backend"),
    ("PyPI", "sqlalchemy"): ("SQLAlchemy", "database-library"),
    ("PyPI", "starlette"): ("Starlette", "web-framework"),
    ("PyPI", "torch"): ("PyTorch", "machine-learning-library"),
}


@dataclass(frozen=True, slots=True)
class EcosystemInventoryLimits:
    timeout_seconds: float = 10.0
    max_archive_entries: int = 10_000
    max_archive_metadata_bytes: int = 32 * 1024 * 1024
    max_archive_traversal_bytes: int = 512 * 1024 * 1024
    max_manifests: int = 128
    max_manifest_bytes: int = 4 * 1024 * 1024
    max_total_manifest_bytes: int = 16 * 1024 * 1024
    max_path_bytes: int = 4_096
    max_expansion_ratio: float = 100.0
    max_document_depth: int = 64
    max_document_nodes: int = 200_000
    max_aggregate_text_bytes: int = 8 * 1024 * 1024
    max_text_bytes: int = 16 * 1024
    max_dependencies: int = 10_000
    max_locked_packages: int = 25_000
    max_scripts: int = 1_024
    max_entry_points: int = 4_096
    max_diagnostics: int = 1_024

    schema_version: str = field(default=ECOSYSTEM_LIMITS_SCHEMA, init=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(float(self.timeout_seconds))
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        if (
            not isinstance(self.max_expansion_ratio, (int, float))
            or isinstance(self.max_expansion_ratio, bool)
            or not math.isfinite(float(self.max_expansion_ratio))
            or self.max_expansion_ratio <= 0
        ):
            raise ValueError("max_expansion_ratio must be finite and positive")
        for name in (
            "max_archive_entries",
            "max_archive_metadata_bytes",
            "max_archive_traversal_bytes",
            "max_manifests",
            "max_manifest_bytes",
            "max_total_manifest_bytes",
            "max_path_bytes",
            "max_document_depth",
            "max_document_nodes",
            "max_aggregate_text_bytes",
            "max_text_bytes",
            "max_dependencies",
            "max_locked_packages",
            "max_scripts",
            "max_entry_points",
            "max_diagnostics",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_path_bytes > 4_096:
            raise ValueError("max_path_bytes cannot exceed the hard 4096-byte cap")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, int | float | str]:
        return {
            "schema_version": self.schema_version,
            "timeout_seconds": float(self.timeout_seconds),
            "max_archive_entries": self.max_archive_entries,
            "max_archive_metadata_bytes": self.max_archive_metadata_bytes,
            "max_archive_traversal_bytes": self.max_archive_traversal_bytes,
            "max_manifests": self.max_manifests,
            "max_manifest_bytes": self.max_manifest_bytes,
            "max_total_manifest_bytes": self.max_total_manifest_bytes,
            "max_path_bytes": self.max_path_bytes,
            "max_expansion_ratio": float(self.max_expansion_ratio),
            "max_document_depth": self.max_document_depth,
            "max_document_nodes": self.max_document_nodes,
            "max_aggregate_text_bytes": self.max_aggregate_text_bytes,
            "max_text_bytes": self.max_text_bytes,
            "max_dependencies": self.max_dependencies,
            "max_locked_packages": self.max_locked_packages,
            "max_scripts": self.max_scripts,
            "max_entry_points": self.max_entry_points,
            "max_diagnostics": self.max_diagnostics,
        }


@dataclass(frozen=True, slots=True)
class ManifestInput:
    root_artifact_sha256: str
    logical_path: str
    ordinal: int
    payload: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.root_artifact_sha256):
            raise ValueError("root_artifact_sha256 must be lowercase SHA-256")
        if self.logical_path != "$artifact":
            reason = archive_member_path_rejection(self.logical_path, 4_096)
            if reason is not None:
                raise ValueError(f"unsafe manifest member path: {reason}")
        if not isinstance(self.ordinal, int) or isinstance(self.ordinal, bool):
            raise TypeError("ordinal must be an integer")
        if self.ordinal < 0:
            raise ValueError("ordinal must be non-negative")
        if not isinstance(self.payload, bytes):
            raise TypeError("payload must be bytes")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    @property
    def source_id(self) -> str:
        return stable_digest(
            {
                "root_artifact_sha256": self.root_artifact_sha256,
                "logical_path": self.logical_path,
                "ordinal": self.ordinal,
                "sha256": self.sha256,
                "size": len(self.payload),
            }
        )


@dataclass(frozen=True, slots=True)
class EcosystemInventoryResult:
    root_artifact_sha256: str
    artifact_format: str
    archive_kind: str | None
    direct_manifest_kind: ManifestKind | None
    status: InventoryStatus
    limits: EcosystemInventoryLimits
    entries_seen: int
    candidates_seen: int
    bytes_read: int
    manifests: tuple[dict[str, Any], ...]
    technologies: tuple[dict[str, Any], ...]
    skipped: tuple[dict[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    stop_reason: str | None = None

    @property
    def applicable(self) -> bool:
        return bool(self.manifests or self.candidates_seen)

    @property
    def counts(self) -> dict[str, int]:
        return {
            "entries_seen": self.entries_seen,
            "candidates_seen": self.candidates_seen,
            "manifests_emitted": len(self.manifests),
            "valid_manifests": sum(
                item["status"] == "valid" for item in self.manifests
            ),
            "invalid_manifests": sum(
                item["status"] != "valid" for item in self.manifests
            ),
            "packages": sum(item["package"] is not None for item in self.manifests),
            "dependency_declarations": sum(
                len(item["dependencies"]) for item in self.manifests
            ),
            "locked_packages": sum(
                len(item["locked_packages"]) for item in self.manifests
            ),
            "scripts": sum(len(item["scripts"]) for item in self.manifests),
            "entry_points": sum(len(item["entry_points"]) for item in self.manifests),
            "technology_signals": len(self.technologies),
            "members_skipped": len(self.skipped),
            "bytes_read": self.bytes_read,
        }

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ECOSYSTEM_INVENTORY_SCHEMA,
            "root_artifact_sha256": self.root_artifact_sha256,
            "artifact_format": self.artifact_format,
            "archive_kind": self.archive_kind,
            "direct_manifest_kind": self.direct_manifest_kind,
            "generator": {
                "name": ECOSYSTEM_ANALYZER_NAME,
                "version": ECOSYSTEM_ANALYZER_VERSION,
            },
            "status": self.status,
            "applicable": self.applicable,
            "limits": self.limits.to_dict(),
            "counts": self.counts,
            "manifests": list(self.manifests),
            "technologies": list(self.technologies),
            "skipped": list(self.skipped),
            "warnings": list(self.warnings),
            "stop_reason": self.stop_reason,
        }

    def summary(self, *, item_limit: int = 64) -> dict[str, Any]:
        if (
            not isinstance(item_limit, int)
            or isinstance(item_limit, bool)
            or item_limit < 1
        ):
            raise ValueError("item_limit must be a positive integer")
        packages: list[dict[str, Any]] = []
        dependencies: list[dict[str, Any]] = []
        locked: list[dict[str, Any]] = []
        scripts: list[dict[str, Any]] = []
        entry_points: list[dict[str, Any]] = []
        manifests: list[dict[str, Any]] = []
        for manifest in self.manifests:
            manifests.append(
                {
                    "id": manifest["id"],
                    "path": manifest["path"],
                    "kind": manifest["kind"],
                    "status": manifest["status"],
                    "sha256": manifest["sha256"],
                    "diagnostics": manifest["diagnostics"],
                }
            )
            package = manifest["package"]
            if package is not None:
                packages.append({"manifest_id": manifest["id"], **package})
            dependencies.extend(
                {"manifest_id": manifest["id"], **record}
                for record in manifest["dependencies"]
            )
            locked.extend(
                {"manifest_id": manifest["id"], **record}
                for record in manifest["locked_packages"]
            )
            scripts.extend(
                {"manifest_id": manifest["id"], **record}
                for record in manifest["scripts"]
            )
            entry_points.extend(
                {"manifest_id": manifest["id"], **record}
                for record in manifest["entry_points"]
            )
        collections = {
            "manifests": manifests,
            "packages": packages,
            "dependencies": dependencies,
            "locked_packages": locked,
            "scripts": scripts,
            "entry_points": entry_points,
            "technologies": list(self.technologies),
        }
        return {
            "schema_version": "resurgam.ecosystem-summary.v1",
            "status": self.status,
            "applicable": self.applicable,
            "counts": self.counts,
            **{name: values[:item_limit] for name, values in collections.items()},
            "truncated": {
                name: len(values) > item_limit for name, values in collections.items()
            },
            "warnings": list(self.warnings[:item_limit]),
            "stop_reason": self.stop_reason,
        }


@dataclass(slots=True)
class _SemanticBudget:
    limits: EcosystemInventoryLimits
    dependencies: int = 0
    locked_packages: int = 0
    scripts: int = 0
    entry_points: int = 0
    diagnostics: int = 0
    limits_hit: set[str] = field(default_factory=set)

    def allow(self, field: str) -> bool:
        limit = getattr(self.limits, f"max_{field}")
        value = getattr(self, field)
        if value >= limit:
            self.limits_hit.add(field)
            return False
        setattr(self, field, value + 1)
        return True


@dataclass(frozen=True, slots=True)
class _Discovery:
    archive_kind: str | None
    status: InventoryStatus
    entries_seen: int
    candidates_seen: int
    inputs: tuple[ManifestInput, ...]
    bytes_read: int
    skipped: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...]
    stop_reason: str | None


class _DeadlineExceeded(ValueError):
    pass


class _DeadlineFile:
    def __init__(
        self,
        stream: Any,
        *,
        deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._stream = stream
        self._deadline = deadline
        self._monotonic = monotonic

    def _perform(self, operation: Callable[..., Any], *args: Any) -> Any:
        if self._monotonic() > self._deadline:
            raise _DeadlineExceeded("timeout")
        value = operation(*args)
        if self._monotonic() > self._deadline:
            raise _DeadlineExceeded("timeout")
        return value

    def read(self, size: int = -1) -> bytes:
        return self._perform(self._stream.read, size)

    def readinto(self, buffer: bytearray) -> int | None:
        return self._perform(self._stream.readinto, buffer)

    def readline(self, size: int = -1) -> bytes:
        return self._perform(self._stream.readline, size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._perform(self._stream.seek, offset, whence)

    def tell(self) -> int:
        return self._perform(self._stream.tell)

    def seekable(self) -> bool:
        return self._stream.seekable()

    def readable(self) -> bool:
        return self._stream.readable()


def analyse_ecosystem_artifact(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    artifact_format: str,
    direct_manifest_kind: ManifestKind | None = None,
    limits: EcosystemInventoryLimits | None = None,
    monotonic: Callable[[], float] | None = None,
) -> EcosystemInventoryResult:
    """Discover and parse supported manifests from one immutable artifact."""

    selected_limits = limits or EcosystemInventoryLimits()
    if not isinstance(selected_limits, EcosystemInventoryLimits):
        raise TypeError("limits must be EcosystemInventoryLimits")
    if not _SHA256.fullmatch(artifact_sha256):
        raise ValueError("artifact_sha256 must be lowercase SHA-256")
    if artifact_format not in _ARCHIVE_FORMATS | _DIRECT_FORMATS:
        raise ValueError("artifact format is outside the ecosystem analyzer route")
    if direct_manifest_kind is not None:
        if direct_manifest_kind not in _MANIFEST_KINDS:
            raise ValueError("direct_manifest_kind is unsupported")
        if artifact_format not in _DIRECT_FORMATS:
            raise ValueError(
                "direct_manifest_kind requires a direct JSON/text artifact"
            )
    timer = monotonic or time.monotonic
    deadline = timer() + selected_limits.timeout_seconds
    discovery = _discover_manifest_inputs(
        Path(artifact_path),
        artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        direct_manifest_kind=direct_manifest_kind,
        limits=selected_limits,
        deadline=deadline,
        monotonic=timer,
    )
    budget = _SemanticBudget(selected_limits)
    manifests: list[dict[str, Any]] = []
    warnings = list(discovery.warnings)
    status = discovery.status
    stop_reason = discovery.stop_reason
    for source in sorted(
        discovery.inputs,
        key=lambda item: (item.logical_path, item.ordinal, item.sha256),
    ):
        if timer() > deadline:
            status = "partial"
            stop_reason = stop_reason or "timeout"
            break
        kind = (
            direct_manifest_kind
            if source.logical_path == "$artifact"
            else classify_manifest_path(source.logical_path)
        )
        if kind is None:
            kind = _classify_direct_payload(source.payload)
        if kind is None:
            continue
        record = _parse_manifest(source, kind, selected_limits, budget)
        manifests.append(record)
        if record["status"] != "valid":
            status = "partial"
    technologies = _technology_signals(manifests)
    if budget.limits_hit or any(
        _has_limit_diagnostic(manifest["diagnostics"]) for manifest in manifests
    ):
        status = "partial"
        stop_reason = stop_reason or "semantic-record-limit"
    return EcosystemInventoryResult(
        root_artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        archive_kind=discovery.archive_kind,
        direct_manifest_kind=direct_manifest_kind,
        status=status,
        limits=selected_limits,
        entries_seen=discovery.entries_seen,
        candidates_seen=discovery.candidates_seen,
        bytes_read=discovery.bytes_read,
        manifests=tuple(manifests),
        technologies=tuple(technologies),
        skipped=discovery.skipped,
        warnings=tuple(warnings),
        stop_reason=stop_reason,
    )


def classify_manifest_path(path: str) -> ManifestKind | None:
    if path == "$artifact":
        return None
    parts = path.split("/")
    basename = parts[-1]
    folded = basename.casefold()
    if folded == "package.json":
        return "npm-package-json"
    if folded in {"package-lock.json", "npm-shrinkwrap.json"}:
        return "npm-package-lock"
    if folded == "pyproject.toml":
        return "python-pyproject"
    if len(parts) >= 2 and parts[-2].casefold().endswith(".dist-info"):
        if basename == "METADATA":
            return "python-wheel-metadata"
        if basename == "WHEEL":
            return "python-wheel-file"
        if folded == "entry_points.txt":
            return "python-entry-points"
    return None


def classify_direct_source_name(source_name: str) -> ManifestKind | None:
    """Map an evidence-bound supplied basename to a direct manifest kind."""

    if not isinstance(source_name, str) or not source_name or "\x00" in source_name:
        return None
    basename = source_name.replace("\\", "/").rsplit("/", 1)[-1]
    folded = basename.casefold()
    if folded == "package.json":
        return "npm-package-json"
    if folded in {"package-lock.json", "npm-shrinkwrap.json"}:
        return "npm-package-lock"
    if folded == "pyproject.toml":
        return "python-pyproject"
    if basename == "METADATA":
        return "python-wheel-metadata"
    if basename == "WHEEL":
        return "python-wheel-file"
    if folded == "entry_points.txt":
        return "python-entry-points"
    return None


def archive_member_path_rejection(value: str, maximum_bytes: int) -> str | None:
    if not isinstance(value, str) or not value:
        return "empty-member-path"
    if "\x00" in value:
        return "nul-member-path"
    if "\\" in value:
        return "backslash-member-path"
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return "invalid-unicode-member-path"
    if len(encoded) > maximum_bytes:
        return "overlong-member-path"
    logical = value[:-1] if value.endswith("/") else value
    if not logical:
        return "empty-member-path"
    if logical.startswith("/") or _WINDOWS_DRIVE.match(logical):
        return "absolute-member-path"
    if any(part in {"", ".", ".."} for part in logical.split("/")):
        return "ambiguous-member-path"
    return None


def _discover_manifest_inputs(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    artifact_format: str,
    direct_manifest_kind: ManifestKind | None,
    limits: EcosystemInventoryLimits,
    deadline: float,
    monotonic: Callable[[], float],
) -> _Discovery:
    try:
        status = artifact_path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect ecosystem analyzer input: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError("ecosystem analyzer input must be a regular file")
    if artifact_format in _DIRECT_FORMATS:
        if status.st_size > limits.max_manifest_bytes:
            return _Discovery(
                archive_kind=None,
                status="partial",
                entries_seen=1,
                candidates_seen=1 if direct_manifest_kind is not None else 0,
                inputs=(),
                bytes_read=0,
                skipped=(
                    {
                        "path": "$artifact",
                        "ordinal": 0,
                        "reason": "manifest-byte-limit",
                        "declared_size": status.st_size,
                    },
                ),
                warnings=(),
                stop_reason="manifest-byte-limit",
            )
        try:
            payload = _read_file_bounded(
                artifact_path,
                byte_limit=limits.max_manifest_bytes,
                deadline=deadline,
                monotonic=monotonic,
            )
        except (OSError, _DeadlineExceeded) as error:
            reason = "timeout" if isinstance(error, _DeadlineExceeded) else "read-error"
            return _Discovery(
                archive_kind=None,
                status="failed",
                entries_seen=1,
                candidates_seen=1,
                inputs=(),
                bytes_read=0,
                skipped=(),
                warnings=(f"direct manifest read failed: {type(error).__name__}",),
                stop_reason=reason,
            )
        kind = direct_manifest_kind or _classify_direct_payload(payload)
        return _Discovery(
            archive_kind=None,
            status="complete",
            entries_seen=1,
            candidates_seen=1 if kind is not None else 0,
            inputs=(
                ManifestInput(
                    artifact_sha256,
                    "$artifact",
                    0,
                    payload,
                ),
            )
            if kind is not None
            else (),
            bytes_read=len(payload) if kind is not None else 0,
            skipped=(),
            warnings=(),
            stop_reason=None,
        )

    zip_formats = {
        "android_apk",
        "android_app_bundle",
        "ios_ipa",
        "java_archive",
        "python_wheel",
        "zip",
    }
    if artifact_format in zip_formats:
        return _discover_zip_inputs(
            artifact_path,
            artifact_sha256=artifact_sha256,
            limits=limits,
            deadline=deadline,
            monotonic=monotonic,
        )
    return _discover_tar_inputs(
        artifact_path,
        artifact_sha256=artifact_sha256,
        limits=limits,
        deadline=deadline,
        monotonic=monotonic,
    )


def _discover_zip_inputs(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    limits: EcosystemInventoryLimits,
    deadline: float,
    monotonic: Callable[[], float],
) -> _Discovery:
    inputs: list[ManifestInput] = []
    skipped: list[dict[str, Any]] = []
    warnings: list[str] = []
    candidates_seen = 0
    entries_seen = 0
    bytes_read = 0
    stop_reason: str | None = None
    try:
        declared_entries, central_directory_bytes = _zip_directory_metadata(
            artifact_path,
            max_entries=limits.max_archive_entries,
            max_directory_bytes=limits.max_archive_metadata_bytes,
            deadline=deadline,
            monotonic=monotonic,
        )
    except (OSError, ValueError) as error:
        return _Discovery(
            "zip",
            "failed",
            0,
            0,
            (),
            0,
            (),
            (f"ZIP preflight failed: {type(error).__name__}",),
            f"archive-preflight-error:{type(error).__name__}",
        )
    if declared_entries > limits.max_archive_entries:
        return _Discovery(
            "zip",
            "partial",
            0,
            0,
            (),
            0,
            (),
            (
                "ZIP entry count exceeds the configured archive-entry limit "
                f"({declared_entries} > {limits.max_archive_entries})",
            ),
            "archive-entry-limit",
        )
    if central_directory_bytes > limits.max_archive_metadata_bytes:
        return _Discovery(
            "zip",
            "partial",
            0,
            0,
            (),
            0,
            (),
            (
                "ZIP central directory exceeds the configured metadata limit "
                f"({central_directory_bytes} > "
                f"{limits.max_archive_metadata_bytes})",
            ),
            "archive-metadata-byte-limit",
        )
    try:
        with artifact_path.open("rb") as raw:
            bounded_archive = _DeadlineFile(
                raw,
                deadline=deadline,
                monotonic=monotonic,
            )
            with zipfile.ZipFile(bounded_archive) as archive:
                infos = archive.infolist()
                if len(infos) != declared_entries:
                    raise ValueError("ZIP entry count changed after preflight")
                selected_infos = infos
                entries_seen = len(infos)
                grouped: dict[
                    str,
                    list[tuple[int, zipfile.ZipInfo, str | None]],
                ] = defaultdict(list)
                for ordinal, info in enumerate(selected_infos):
                    kind = classify_manifest_path(info.filename)
                    if kind is None:
                        continue
                    candidates_seen += 1
                    reason = archive_member_path_rejection(
                        info.filename,
                        limits.max_path_bytes,
                    )
                    if reason is None and info.is_dir():
                        reason = "directory-member"
                    mode = (info.external_attr >> 16) & 0xFFFF
                    file_type = stat.S_IFMT(mode)
                    if reason is None and stat.S_ISLNK(mode):
                        reason = "symlink-member"
                    if (
                        reason is None
                        and file_type
                        and not stat.S_ISREG(mode)
                        and not stat.S_ISDIR(mode)
                    ):
                        reason = "special-file-member"
                    if reason is None and info.flag_bits & 0x1:
                        reason = "encrypted-member"
                    if reason is None and info.compress_type not in _ZIP_METHODS:
                        reason = "unsupported-compression"
                    grouped[info.filename].append((ordinal, info, reason))

                candidates: list[tuple[str, int, zipfile.ZipInfo]] = []
                for member_path, occurrences in sorted(grouped.items()):
                    if len(occurrences) > 1:
                        safe_member_path, _, _ = _safe_evidence_path(member_path)
                        warnings.append(
                            "ambiguous duplicate manifest member path: "
                            f"{safe_member_path}"
                        )
                        skipped.extend(
                            _skipped(
                                member_path,
                                ordinal,
                                "duplicate-member-path",
                                info.file_size,
                            )
                            for ordinal, info, _reason in occurrences
                        )
                        continue
                    ordinal, info, reason = occurrences[0]
                    if reason is not None:
                        skipped.append(
                            _skipped(member_path, ordinal, reason, info.file_size)
                        )
                        continue
                    candidates.append((member_path, ordinal, info))
                candidates.sort(key=lambda item: (item[0], item[1]))
                if len(candidates) > limits.max_manifests:
                    stop_reason = stop_reason or "manifest-count-limit"
                    for member_path, ordinal, info in candidates[
                        limits.max_manifests :
                    ]:
                        skipped.append(
                            _skipped(
                                member_path,
                                ordinal,
                                "manifest-count-limit",
                                info.file_size,
                            )
                        )
                    candidates = candidates[: limits.max_manifests]
                for member_path, ordinal, info in candidates:
                    if monotonic() > deadline:
                        stop_reason = stop_reason or "timeout"
                        skipped.append(
                            _skipped(member_path, ordinal, "timeout", info.file_size)
                        )
                        break
                    reason = _manifest_size_rejection(
                        declared_size=info.file_size,
                        compressed_size=info.compress_size,
                        bytes_read=bytes_read,
                        archive_size=max(1, artifact_path.stat().st_size),
                        limits=limits,
                    )
                    if reason is not None:
                        skipped.append(
                            _skipped(member_path, ordinal, reason, info.file_size)
                        )
                        stop_reason = stop_reason or (
                            reason if reason != "manifest-byte-limit" else None
                        )
                        continue
                    bytes_read += info.file_size
                    try:
                        with archive.open(info, "r") as member:
                            payload = _read_stream_bounded(
                                member,
                                byte_limit=min(
                                    limits.max_manifest_bytes,
                                    info.file_size,
                                ),
                                deadline=deadline,
                                monotonic=monotonic,
                            )
                        if len(payload) != info.file_size:
                            raise ValueError("declared-size-mismatch")
                    except _DeadlineExceeded:
                        skipped.append(
                            _skipped(member_path, ordinal, "timeout", info.file_size)
                        )
                        stop_reason = stop_reason or "timeout"
                        break
                    except (
                        EOFError,
                        OSError,
                        RuntimeError,
                        ValueError,
                        zipfile.BadZipFile,
                    ) as error:
                        skipped.append(
                            _skipped(
                                member_path,
                                ordinal,
                                f"member-read-error:{type(error).__name__}",
                                info.file_size,
                            )
                        )
                        continue
                    inputs.append(
                        ManifestInput(
                            artifact_sha256,
                            member_path,
                            ordinal,
                            payload,
                        )
                    )
    except _DeadlineExceeded:
        return _Discovery(
            "zip",
            "failed" if not inputs else "partial",
            entries_seen,
            candidates_seen,
            tuple(inputs),
            bytes_read,
            tuple(skipped),
            tuple(warnings),
            "timeout",
        )
    except (EOFError, OSError, ValueError, zipfile.BadZipFile) as error:
        warnings.append(f"ZIP manifest discovery failed: {type(error).__name__}")
        return _Discovery(
            "zip",
            "failed" if not inputs else "partial",
            entries_seen,
            candidates_seen,
            tuple(inputs),
            bytes_read,
            tuple(skipped),
            tuple(warnings),
            f"archive-read-error:{type(error).__name__}",
        )
    return _Discovery(
        "zip",
        "partial" if skipped or stop_reason else "complete",
        entries_seen,
        candidates_seen,
        tuple(inputs),
        bytes_read,
        tuple(sorted(skipped, key=_skipped_sort_key)),
        tuple(warnings),
        stop_reason,
    )


def _zip_directory_metadata(
    artifact_path: Path,
    *,
    max_entries: int,
    max_directory_bytes: int,
    deadline: float,
    monotonic: Callable[[], float],
) -> tuple[int, int]:
    size = artifact_path.stat().st_size
    tail_size = min(size, 65_557)
    with artifact_path.open("rb") as stream:
        stream.seek(size - tail_size)
        tail = stream.read(tail_size)
    offset = len(tail)
    while True:
        offset = tail.rfind(b"PK\x05\x06", 0, offset)
        if offset < 0:
            raise ValueError("ZIP end-of-central-directory record is missing")
        if offset + 22 <= len(tail):
            comment_bytes = int.from_bytes(tail[offset + 20 : offset + 22], "little")
            if offset + 22 + comment_bytes == len(tail):
                break
    (
        _signature,
        disk_number,
        directory_disk,
        entries_on_disk,
        total_entries,
        directory_bytes,
        directory_offset,
        _comment_bytes,
    ) = struct.unpack_from("<4s4H2LH", tail, offset)
    if disk_number != 0 or directory_disk != 0 or entries_on_disk != total_entries:
        raise ValueError("multi-disk ZIP archives are unsupported")
    if (
        total_entries == 0xFFFF
        or directory_bytes == 0xFFFFFFFF
        or directory_offset == 0xFFFFFFFF
    ):
        raise ValueError("ZIP64 central-directory metadata is unsupported")
    if directory_offset + directory_bytes > size:
        raise ValueError("ZIP central directory exceeds the artifact boundary")
    if total_entries > max_entries or directory_bytes > max_directory_bytes:
        return total_entries, directory_bytes

    eocd_offset = size - tail_size + offset
    prefix_bytes = eocd_offset - (directory_offset + directory_bytes)
    if prefix_bytes < 0:
        raise ValueError("ZIP central-directory offset is inconsistent")
    actual_directory_offset = directory_offset + prefix_bytes
    actual_directory_end = actual_directory_offset + directory_bytes
    if actual_directory_end != eocd_offset:
        raise ValueError("ZIP central-directory boundary is inconsistent")

    counted_entries = 0
    remaining = directory_bytes
    with artifact_path.open("rb") as stream:
        stream.seek(actual_directory_offset)
        while remaining:
            if monotonic() > deadline:
                raise _DeadlineExceeded("timeout")
            signature = stream.read(4)
            if len(signature) != 4:
                raise ValueError("ZIP central directory is truncated")
            if signature == b"PK\x01\x02":
                fixed = stream.read(42)
                if len(fixed) != 42:
                    raise ValueError("ZIP central-directory entry is truncated")
                name_bytes, extra_bytes, comment_bytes = struct.unpack_from(
                    "<3H",
                    fixed,
                    24,
                )
                record_bytes = 46 + name_bytes + extra_bytes + comment_bytes
                if record_bytes > remaining:
                    raise ValueError("ZIP central-directory entry exceeds its boundary")
                stream.seek(record_bytes - 46, 1)
                remaining -= record_bytes
                counted_entries += 1
                if counted_entries > max_entries:
                    raise ValueError(
                        "ZIP central-directory entry limit is inconsistent"
                    )
                continue
            if signature == b"PK\x05\x05":
                length_bytes = stream.read(2)
                if len(length_bytes) != 2:
                    raise ValueError("ZIP digital signature is truncated")
                payload_bytes = int.from_bytes(length_bytes, "little")
                record_bytes = 6 + payload_bytes
                if record_bytes != remaining:
                    raise ValueError("ZIP digital signature has an invalid boundary")
                stream.seek(payload_bytes, 1)
                remaining = 0
                continue
            raise ValueError("ZIP central directory contains an invalid record")
    if counted_entries != total_entries:
        raise ValueError("ZIP central-directory entry count is inconsistent")
    return total_entries, directory_bytes


def _discover_tar_inputs(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    limits: EcosystemInventoryLimits,
    deadline: float,
    monotonic: Callable[[], float],
) -> _Discovery:
    inputs: list[ManifestInput] = []
    skipped: list[dict[str, Any]] = []
    warnings: list[str] = []
    candidates_seen = 0
    entries_seen = 0
    bytes_read = 0
    traversal_bytes = 0
    stop_reason: str | None = None
    try:
        preflight_stop = _tar_stream_preflight(
            artifact_path,
            limits=limits,
            deadline=deadline,
            monotonic=monotonic,
        )
    except _DeadlineExceeded:
        return _Discovery(
            "tar",
            "failed",
            0,
            0,
            (),
            0,
            (),
            (),
            "timeout",
        )
    except (EOFError, OSError, ValueError, lzma.LZMAError) as error:
        return _Discovery(
            "tar",
            "failed",
            0,
            0,
            (),
            0,
            (),
            (f"TAR preflight failed: {type(error).__name__}",),
            f"archive-preflight-error:{type(error).__name__}",
        )
    if preflight_stop is not None:
        return _Discovery(
            "tar",
            "partial",
            0,
            0,
            (),
            0,
            (),
            (f"TAR preflight reached {preflight_stop}",),
            preflight_stop,
        )
    try:
        with artifact_path.open("rb") as raw:
            bounded_archive = _DeadlineFile(
                raw,
                deadline=deadline,
                monotonic=monotonic,
            )
            with tarfile.open(fileobj=bounded_archive, mode="r:*") as archive:
                grouped: dict[
                    str,
                    list[tuple[int, tarfile.TarInfo, str | None]],
                ] = defaultdict(list)
                for ordinal, info in enumerate(archive):
                    if ordinal >= limits.max_archive_entries:
                        stop_reason = "archive-entry-limit"
                        break
                    entries_seen += 1
                    if info.size < 0 or info.size > (
                        limits.max_archive_traversal_bytes - traversal_bytes
                    ):
                        stop_reason = "archive-traversal-byte-limit"
                        break
                    traversal_bytes += info.size
                    kind = classify_manifest_path(info.name)
                    if kind is None:
                        continue
                    candidates_seen += 1
                    reason = archive_member_path_rejection(
                        info.name,
                        limits.max_path_bytes,
                    )
                    if reason is None and info.isdir():
                        reason = "directory-member"
                    if reason is None and not info.isreg():
                        reason = _tar_special_reason(info)
                    if reason is None and info.issparse():
                        reason = "sparse-member"
                    grouped[info.name].append((ordinal, info, reason))

                candidates: list[tuple[str, int, tarfile.TarInfo]] = []
                for member_path, occurrences in sorted(grouped.items()):
                    if len(occurrences) > 1:
                        safe_member_path, _, _ = _safe_evidence_path(member_path)
                        warnings.append(
                            "ambiguous duplicate manifest member path: "
                            f"{safe_member_path}"
                        )
                        skipped.extend(
                            _skipped(
                                member_path,
                                ordinal,
                                "duplicate-member-path",
                                info.size,
                            )
                            for ordinal, info, _reason in occurrences
                        )
                        continue
                    ordinal, info, reason = occurrences[0]
                    if reason is not None:
                        skipped.append(
                            _skipped(member_path, ordinal, reason, info.size)
                        )
                        continue
                    candidates.append((member_path, ordinal, info))
                candidates.sort(key=lambda item: (item[0], item[1]))
                if len(candidates) > limits.max_manifests:
                    stop_reason = stop_reason or "manifest-count-limit"
                    for member_path, ordinal, info in candidates[
                        limits.max_manifests :
                    ]:
                        skipped.append(
                            _skipped(
                                member_path,
                                ordinal,
                                "manifest-count-limit",
                                info.size,
                            )
                        )
                    candidates = candidates[: limits.max_manifests]
                archive_size = max(1, artifact_path.stat().st_size)
                for member_path, ordinal, info in candidates:
                    if monotonic() > deadline:
                        stop_reason = stop_reason or "timeout"
                        skipped.append(
                            _skipped(member_path, ordinal, "timeout", info.size)
                        )
                        break
                    reason = _manifest_size_rejection(
                        declared_size=info.size,
                        compressed_size=None,
                        bytes_read=bytes_read,
                        archive_size=archive_size,
                        limits=limits,
                    )
                    if reason is not None:
                        skipped.append(
                            _skipped(member_path, ordinal, reason, info.size)
                        )
                        stop_reason = stop_reason or (
                            reason if reason != "manifest-byte-limit" else None
                        )
                        continue
                    bytes_read += info.size
                    member = archive.extractfile(info)
                    if member is None:
                        skipped.append(
                            _skipped(
                                member_path, ordinal, "member-unavailable", info.size
                            )
                        )
                        continue
                    try:
                        with member:
                            payload = _read_stream_bounded(
                                member,
                                byte_limit=min(
                                    limits.max_manifest_bytes,
                                    info.size,
                                ),
                                deadline=deadline,
                                monotonic=monotonic,
                            )
                        if len(payload) != info.size:
                            raise ValueError("declared-size-mismatch")
                    except _DeadlineExceeded:
                        skipped.append(
                            _skipped(member_path, ordinal, "timeout", info.size)
                        )
                        stop_reason = stop_reason or "timeout"
                        break
                    except (EOFError, OSError, ValueError, tarfile.TarError) as error:
                        skipped.append(
                            _skipped(
                                member_path,
                                ordinal,
                                f"member-read-error:{type(error).__name__}",
                                info.size,
                            )
                        )
                        continue
                    inputs.append(
                        ManifestInput(
                            artifact_sha256,
                            member_path,
                            ordinal,
                            payload,
                        )
                    )
    except _DeadlineExceeded:
        return _Discovery(
            "tar",
            "failed" if not inputs else "partial",
            entries_seen,
            candidates_seen,
            tuple(inputs),
            bytes_read,
            tuple(skipped),
            tuple(warnings),
            "timeout",
        )
    except (EOFError, OSError, ValueError, tarfile.TarError) as error:
        warnings.append(f"TAR manifest discovery failed: {type(error).__name__}")
        return _Discovery(
            "tar",
            "failed" if not inputs else "partial",
            entries_seen,
            candidates_seen,
            tuple(inputs),
            bytes_read,
            tuple(skipped),
            tuple(warnings),
            f"archive-read-error:{type(error).__name__}",
        )
    return _Discovery(
        "tar",
        "partial" if skipped or stop_reason else "complete",
        entries_seen,
        candidates_seen,
        tuple(inputs),
        bytes_read,
        tuple(sorted(skipped, key=_skipped_sort_key)),
        tuple(warnings),
        stop_reason,
    )


def _tar_stream_preflight(
    artifact_path: Path,
    *,
    limits: EcosystemInventoryLimits,
    deadline: float,
    monotonic: Callable[[], float],
) -> str | None:
    """Scan TAR records without asking ``tarfile`` to decode extension payloads."""

    with artifact_path.open("rb") as raw:
        magic = raw.read(6)
        raw.seek(0)
        stream: Any
        if magic.startswith(b"\x1f\x8b"):
            stream = gzip.GzipFile(fileobj=raw, mode="rb")
        elif magic.startswith(b"BZh"):
            stream = bz2.BZ2File(raw, mode="rb")
        elif magic.startswith(b"\xfd7zXZ\x00"):
            stream = lzma.LZMAFile(raw, mode="rb")
        else:
            stream = raw
        try:
            entries = 0
            metadata_bytes = 0
            traversal_bytes = 0
            while True:
                header = _read_tar_bytes(
                    stream,
                    512,
                    deadline=deadline,
                    monotonic=monotonic,
                    allow_eof=True,
                )
                if not header:
                    return None
                if len(header) != 512:
                    raise EOFError("TAR header is truncated")
                metadata_bytes += 512
                if metadata_bytes > limits.max_archive_metadata_bytes:
                    return "archive-metadata-byte-limit"
                if header == bytes(512):
                    return None
                _validate_tar_header_checksum(header)
                entries += 1
                if entries > limits.max_archive_entries:
                    return "archive-entry-limit"
                size = _parse_tar_number(header[124:136])
                if size < 0:
                    raise ValueError("negative TAR member size")
                type_flag = header[156:157]
                padded_size = ((size + 511) // 512) * 512
                if type_flag in {b"x", b"g", b"L", b"K"}:
                    metadata_bytes += padded_size
                    if metadata_bytes > limits.max_archive_metadata_bytes:
                        return "archive-metadata-byte-limit"
                else:
                    traversal_bytes += size
                    if traversal_bytes > limits.max_archive_traversal_bytes:
                        return "archive-traversal-byte-limit"
                _drain_tar_bytes(
                    stream,
                    padded_size,
                    deadline=deadline,
                    monotonic=monotonic,
                )
        finally:
            if stream is not raw:
                stream.close()


def _read_tar_bytes(
    stream: Any,
    size: int,
    *,
    deadline: float,
    monotonic: Callable[[], float],
    allow_eof: bool = False,
) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        if monotonic() > deadline:
            raise _DeadlineExceeded("timeout")
        chunk = stream.read(remaining)
        if monotonic() > deadline:
            raise _DeadlineExceeded("timeout")
        if not chunk:
            if allow_eof and remaining == size:
                return b""
            raise EOFError("TAR payload is truncated")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _drain_tar_bytes(
    stream: Any,
    size: int,
    *,
    deadline: float,
    monotonic: Callable[[], float],
) -> None:
    remaining = size
    while remaining:
        chunk_size = min(64 * 1024, remaining)
        _read_tar_bytes(
            stream,
            chunk_size,
            deadline=deadline,
            monotonic=monotonic,
        )
        remaining -= chunk_size


def _parse_tar_number(field: bytes) -> int:
    if not field:
        raise ValueError("empty TAR numeric field")
    if field[0] & 0x80:
        if field[0] & 0x40:
            raise ValueError("negative base-256 TAR number")
        return int.from_bytes(field, "big") & ((1 << (len(field) * 8 - 1)) - 1)
    rendered = field.rstrip(b"\x00 ").lstrip(b" ")
    if not rendered:
        return 0
    if any(byte not in b"01234567" for byte in rendered):
        raise ValueError("invalid octal TAR number")
    return int(rendered, 8)


def _validate_tar_header_checksum(header: bytes) -> None:
    expected = _parse_tar_number(header[148:156])
    checksum_header = header[:148] + (b" " * 8) + header[156:]
    unsigned = sum(checksum_header)
    signed = sum(byte if byte < 128 else byte - 256 for byte in checksum_header)
    if expected not in {unsigned, signed}:
        raise ValueError("invalid TAR header checksum")


def _manifest_size_rejection(
    *,
    declared_size: int,
    compressed_size: int | None,
    bytes_read: int,
    archive_size: int,
    limits: EcosystemInventoryLimits,
) -> str | None:
    if declared_size < 0:
        return "invalid-declared-size"
    if declared_size > limits.max_manifest_bytes:
        return "manifest-byte-limit"
    if declared_size > limits.max_total_manifest_bytes - bytes_read:
        return "total-manifest-byte-limit"
    if declared_size > math.floor(archive_size * limits.max_expansion_ratio):
        return "expansion-ratio-limit"
    if compressed_size is not None:
        ratio = (
            1.0
            if declared_size == 0
            else float("inf")
            if compressed_size == 0
            else declared_size / compressed_size
        )
        if ratio > limits.max_expansion_ratio:
            return "expansion-ratio-limit"
    return None


def _read_file_bounded(
    path: Path,
    *,
    byte_limit: int,
    deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    with path.open("rb") as stream:
        return _read_stream_bounded(
            stream,
            byte_limit=byte_limit,
            deadline=deadline,
            monotonic=monotonic,
        )


def _read_stream_bounded(
    stream: Any,
    *,
    byte_limit: int,
    deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if monotonic() > deadline:
            raise _DeadlineExceeded("timeout")
        chunk = stream.read(min(64 * 1024, byte_limit - total + 1))
        if not isinstance(chunk, bytes):
            raise TypeError("manifest stream must return bytes")
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > byte_limit:
            raise ValueError("manifest-byte-limit")
    return b"".join(chunks)


def _classify_direct_payload(payload: bytes) -> ManifestKind | None:
    try:
        value = strict_json_loads(payload)
    except (RecursionError, TypeError, ValueError, UnicodeError):
        value = None
    if isinstance(value, dict):
        lockfile_version = value.get("lockfileVersion")
        if isinstance(lockfile_version, int) and not isinstance(
            lockfile_version,
            bool,
        ):
            return "npm-package-lock"
        if _looks_like_direct_npm_manifest(value):
            return "npm-package-json"
    try:
        text = payload.decode("utf-8-sig")
        value = tomllib.loads(text)
    except (RecursionError, UnicodeError, tomllib.TOMLDecodeError):
        value = None
    if isinstance(value, dict) and any(
        field in value for field in ("project", "build-system")
    ):
        return "python-pyproject"
    header = payload.lstrip(b"\xef\xbb\xbf")[:256]
    if header.startswith(b"Metadata-Version:"):
        return "python-wheel-metadata"
    return None


def _looks_like_direct_npm_manifest(value: Mapping[str, Any]) -> bool:
    raw_name = value.get("name")
    if not isinstance(raw_name, str):
        return False
    try:
        canonical_package_name("npm", raw_name)
    except ValueError:
        return False

    for field_name in (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ):
        declarations = value.get(field_name)
        if isinstance(declarations, dict) and any(
            _looks_like_npm_dependency_pair(name, declaration)
            for name, declaration in declarations.items()
        ):
            return True

    scripts = value.get("scripts")
    if isinstance(scripts, dict) and any(
        _looks_like_direct_text(name) and _looks_like_direct_text(target)
        for name, target in scripts.items()
    ):
        return True

    package_manager = value.get("packageManager")
    if isinstance(package_manager, str) and re.fullmatch(
        r"(?i)(?:npm|pnpm|yarn|bun)@[!-~]{1,512}",
        package_manager,
    ):
        return True

    workspaces = value.get("workspaces")
    if isinstance(workspaces, dict):
        workspaces = workspaces.get("packages")
    if isinstance(workspaces, list) and any(
        _looks_like_direct_text(item) for item in workspaces
    ):
        return True

    bundled = value.get("bundleDependencies", value.get("bundledDependencies"))
    return isinstance(bundled, list) and any(
        isinstance(item, str) and _looks_like_npm_dependency_pair(item, "*")
        for item in bundled
    )


def _looks_like_npm_dependency_pair(name: Any, declaration: Any) -> bool:
    if not _looks_like_direct_text(name) or not _looks_like_direct_text(declaration):
        return False
    try:
        canonical_package_name("npm", name)
    except ValueError:
        return False
    return True


def _looks_like_direct_text(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value:
        return False
    try:
        return len(value.encode("utf-8")) <= 16 * 1024
    except UnicodeEncodeError:
        return False


def _skipped(path: str, ordinal: int, reason: str, size: int) -> dict[str, Any]:
    safe_path, path_sha256, path_truncated = _safe_evidence_path(path)
    return {
        "path": safe_path,
        "path_sha256": path_sha256,
        "path_truncated": path_truncated,
        "ordinal": ordinal,
        "reason": reason,
        "declared_size": size,
    }


def _safe_evidence_path(value: str) -> tuple[str, str, bool]:
    try:
        raw = value.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        raw = value.encode("utf-8", errors="backslashreplace")
    rendered = value.encode("utf-8", errors="backslashreplace").decode("utf-8")
    encoded = rendered.encode("utf-8")
    if len(encoded) <= 512:
        return rendered, hashlib.sha256(raw).hexdigest(), False
    preview = encoded[:480].decode("utf-8", errors="ignore") + "…"
    return preview, hashlib.sha256(raw).hexdigest(), True


def _skipped_sort_key(record: Mapping[str, Any]) -> tuple[str, int, str]:
    return (
        str(record["path"]),
        int(record["ordinal"]),
        str(record["reason"]),
    )


def _tar_special_reason(info: tarfile.TarInfo) -> str:
    if info.issym():
        return "symlink-member"
    if info.islnk():
        return "hardlink-member"
    if info.ischr() or info.isblk():
        return "device-member"
    if info.isfifo():
        return "fifo-member"
    return "special-file-member"


class _DocumentLimit(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _parse_manifest(
    source: ManifestInput,
    kind: ManifestKind,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    if kind in {"npm-package-json", "npm-package-lock"}:
        return _parse_npm_manifest(source, kind, limits, budget)
    if kind == "python-pyproject":
        return _parse_python_pyproject(source, limits, budget)
    if kind == "python-wheel-metadata":
        return _parse_wheel_metadata(source, limits, budget)
    if kind == "python-wheel-file":
        return _parse_wheel_file(source, limits, budget)
    return _parse_wheel_entry_points(source, limits, budget)


def _empty_manifest(
    source: ManifestInput,
    kind: ManifestKind,
) -> dict[str, Any]:
    return {
        "id": source.source_id,
        "kind": kind,
        "status": "valid",
        "path": source.logical_path,
        "sha256": source.sha256,
        "size": len(source.payload),
        "package": None,
        "dependencies": [],
        "locked_packages": [],
        "scripts": [],
        "entry_points": [],
        "attributes": {},
        "diagnostics": [],
    }


def _invalid_manifest(
    source: ManifestInput,
    kind: ManifestKind,
    *,
    code: str,
    message: str,
    budget: _SemanticBudget,
    status: str = "invalid",
) -> dict[str, Any]:
    record = _empty_manifest(source, kind)
    record["status"] = status
    _add_diagnostic(record["diagnostics"], budget, code, None, message)
    return record


def _decode_utf8(
    source: ManifestInput,
    kind: ManifestKind,
    budget: _SemanticBudget,
) -> tuple[str | None, dict[str, Any] | None]:
    try:
        text = source.payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, _invalid_manifest(
            source,
            kind,
            code="invalid-encoding",
            message="manifest is not valid UTF-8",
            budget=budget,
        )
    return text, None


def _validate_document_shape(value: Any, limits: EcosystemInventoryLimits) -> None:
    nodes = 0
    text_bytes = 0
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > limits.max_document_nodes:
            raise _DocumentLimit("document-node-limit")
        if depth > limits.max_document_depth:
            raise _DocumentLimit("document-depth-limit")
        if isinstance(item, str):
            encoded = item.encode("utf-8")
            text_bytes += len(encoded)
            if len(encoded) > limits.max_text_bytes:
                raise _DocumentLimit("field-text-limit")
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise _DocumentLimit("non-text-object-key")
                encoded = key.encode("utf-8")
                text_bytes += len(encoded)
                if len(encoded) > limits.max_text_bytes:
                    raise _DocumentLimit("field-text-limit")
                pending.append((child, depth + 1))
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise _DocumentLimit("unsupported-document-value")
        if text_bytes > limits.max_aggregate_text_bytes:
            raise _DocumentLimit("aggregate-text-limit")


def _parse_npm_manifest(
    source: ManifestInput,
    kind: ManifestKind,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    try:
        value = strict_json_loads(source.payload)
        _validate_document_shape(value, limits)
    except _DocumentLimit as error:
        return _invalid_manifest(
            source,
            kind,
            code=error.code,
            message="manifest exceeds a configured document limit",
            budget=budget,
            status="limit-exceeded",
        )
    except (RecursionError, TypeError, ValueError, UnicodeError):
        return _invalid_manifest(
            source,
            kind,
            code="invalid-json",
            message="manifest is not strict JSON",
            budget=budget,
        )
    if not isinstance(value, dict):
        return _invalid_manifest(
            source,
            kind,
            code="invalid-root",
            message="npm manifest root must be an object",
            budget=budget,
        )
    if kind == "npm-package-lock":
        return _parse_npm_lock_value(source, value, limits, budget)
    record = _empty_manifest(source, kind)
    _populate_npm_package(record, value, limits, budget)
    _populate_npm_dependencies(record, value, limits, budget)
    _populate_npm_scripts(record, value, limits, budget)
    return record


def _populate_npm_package(
    record: dict[str, Any],
    value: Mapping[str, Any],
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> None:
    raw_name = _field_text(value.get("name"), "name", record, limits, budget)
    version = _field_text(value.get("version"), "version", record, limits, budget)
    engines = value.get("engines")
    node_runtime: str | None = None
    if isinstance(engines, dict):
        node_runtime = _field_text(
            engines.get("node"),
            "engines.node",
            record,
            limits,
            budget,
        )
        rendered_engines = {
            key: item
            for key, item in sorted(engines.items())
            if isinstance(key, str)
            and isinstance(item, str)
            and _text_within_limit(key, limits)
            and _text_within_limit(item, limits)
        }
        if rendered_engines:
            record["attributes"]["engines"] = rendered_engines
    package_manager = _field_text(
        value.get("packageManager"),
        "packageManager",
        record,
        limits,
        budget,
    )
    if package_manager is not None:
        record["attributes"]["package_manager"] = package_manager
    private = value.get("private") if isinstance(value.get("private"), bool) else None
    if value.get("private") is not None and private is None:
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-field-type",
            "private",
            "private must be a boolean",
        )
    workspaces = _npm_workspaces(value.get("workspaces"), limits)
    if workspaces:
        record["attributes"]["workspaces"] = workspaces
    if raw_name is not None:
        package = _package_declaration(
            "npm",
            raw_name,
            version=version,
            requires_runtime=node_runtime,
            private=private,
            diagnostics=record["diagnostics"],
            budget=budget,
        )
        record["package"] = package


def _populate_npm_dependencies(
    record: dict[str, Any],
    value: Mapping[str, Any],
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> None:
    groups = (
        ("dependencies", "runtime", False),
        ("devDependencies", "development", False),
        ("peerDependencies", "peer", False),
        ("optionalDependencies", "optional", True),
    )
    for field_name, scope, optional in groups:
        dependencies = value.get(field_name)
        if dependencies is None:
            continue
        if not isinstance(dependencies, dict):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                field_name,
                f"{field_name} must be an object",
            )
            continue
        for raw_name, declaration in sorted(dependencies.items()):
            if not budget.allow("dependencies"):
                _add_diagnostic(
                    record["diagnostics"],
                    budget,
                    "dependency-limit",
                    field_name,
                    "dependency declaration limit reached",
                )
                return
            dependency = _npm_dependency(
                raw_name,
                declaration,
                scope=scope,
                optional=optional,
                source_field=field_name,
                limits=limits,
            )
            if dependency is None:
                _add_diagnostic(
                    record["diagnostics"],
                    budget,
                    "invalid-dependency",
                    field_name,
                    "dependency name and declaration must be bounded text",
                )
                continue
            if dependency["sensitive_values_redacted"]:
                _record_sensitive_redaction(record, budget, field_name)
            record["dependencies"].append(dependency)

    bundled = value.get("bundleDependencies", value.get("bundledDependencies"))
    if bundled is not None:
        if not isinstance(bundled, list):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                "bundleDependencies",
                "bundleDependencies must be an array",
            )
        else:
            for raw_name in sorted(item for item in bundled if isinstance(item, str)):
                if not budget.allow("dependencies"):
                    _add_diagnostic(
                        record["diagnostics"],
                        budget,
                        "dependency-limit",
                        "bundleDependencies",
                        "dependency declaration limit reached",
                    )
                    return
                dependency = _npm_dependency(
                    raw_name,
                    None,
                    scope="bundled",
                    optional=False,
                    source_field="bundleDependencies",
                    limits=limits,
                )
                if dependency is not None:
                    record["dependencies"].append(dependency)
    record["dependencies"].sort(key=_dependency_sort_key)


def _populate_npm_scripts(
    record: dict[str, Any],
    value: Mapping[str, Any],
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> None:
    scripts = value.get("scripts")
    if scripts is not None:
        if not isinstance(scripts, dict):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                "scripts",
                "scripts must be an object",
            )
        else:
            for name, target in sorted(scripts.items()):
                if not budget.allow("scripts"):
                    _add_diagnostic(
                        record["diagnostics"],
                        budget,
                        "script-limit",
                        "scripts",
                        "script declaration limit reached",
                    )
                    break
                if not _bounded_pair(name, target, limits):
                    _add_diagnostic(
                        record["diagnostics"],
                        budget,
                        "invalid-script",
                        "scripts",
                        "script name and target must be bounded text",
                    )
                    continue
                projected_target, redacted = _sanitize_semantic_text(target)
                if redacted:
                    _record_sensitive_redaction(record, budget, "scripts")
                record["scripts"].append(
                    {
                        "kind": "npm-script",
                        "group": "scripts",
                        "name": name,
                        "target": projected_target,
                        "target_sha256": hashlib.sha256(target.encode()).hexdigest(),
                        "sensitive_values_redacted": redacted,
                    }
                )

    bin_value = value.get("bin")
    bin_entries: dict[str, str] = {}
    package = record["package"]
    if isinstance(bin_value, str) and package is not None:
        bin_entries[package["canonical_name"]] = bin_value
    elif isinstance(bin_value, dict):
        bin_entries = {
            key: target
            for key, target in bin_value.items()
            if _bounded_pair(key, target, limits)
        }
    for name, target in sorted(bin_entries.items()):
        _append_entry_point(
            record,
            budget,
            kind="npm-bin",
            group="bin",
            name=name,
            target=target,
        )
    for field_name in ("main", "module", "browser", "types", "typings"):
        target = value.get(field_name)
        if isinstance(target, str) and _text_within_limit(target, limits):
            _append_entry_point(
                record,
                budget,
                kind="npm-module",
                group="module",
                name=field_name,
                target=target,
            )
    record["scripts"].sort(key=_script_sort_key)
    record["entry_points"].sort(key=_script_sort_key)


def _parse_npm_lock_value(
    source: ManifestInput,
    value: Mapping[str, Any],
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    record = _empty_manifest(source, "npm-package-lock")
    lock_version = value.get("lockfileVersion")
    if not isinstance(lock_version, int) or isinstance(lock_version, bool):
        record["status"] = "invalid"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-lockfile-version",
            "lockfileVersion",
            "lockfileVersion must be an integer",
        )
        return record
    record["attributes"]["lockfile_version"] = lock_version
    if lock_version not in {1, 2, 3}:
        record["status"] = "unsupported"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "unsupported-lockfile-version",
            "lockfileVersion",
            "only npm lockfile versions 1 through 3 are supported",
        )
        return record

    packages = value.get("packages")
    root = packages.get("") if isinstance(packages, dict) else None
    root_record = root if isinstance(root, dict) else value
    _populate_npm_package(record, root_record, limits, budget)
    if isinstance(packages, dict):
        _populate_npm_dependencies(record, root_record, limits, budget)
        for install_path, locked_value in sorted(packages.items()):
            if install_path == "" or not isinstance(locked_value, dict):
                continue
            if not budget.allow("locked_packages"):
                _add_diagnostic(
                    record["diagnostics"],
                    budget,
                    "locked-package-limit",
                    "packages",
                    "locked package limit reached",
                )
                break
            locked = _npm_locked_package(
                install_path,
                locked_value,
                limits=limits,
            )
            if locked is not None:
                record["locked_packages"].append(locked)
    else:
        dependencies = value.get("dependencies")
        if isinstance(dependencies, dict):
            pending: list[tuple[str, Mapping[str, Any], int]] = [
                (name, item, 1)
                for name, item in sorted(dependencies.items(), reverse=True)
                if isinstance(name, str) and isinstance(item, dict)
            ]
            while pending:
                name, locked_value, depth = pending.pop()
                if depth > limits.max_document_depth:
                    _add_diagnostic(
                        record["diagnostics"],
                        budget,
                        "document-depth-limit",
                        "dependencies",
                        "nested lock dependency depth limit reached",
                    )
                    break
                if not budget.allow("locked_packages"):
                    _add_diagnostic(
                        record["diagnostics"],
                        budget,
                        "locked-package-limit",
                        "dependencies",
                        "locked package limit reached",
                    )
                    break
                locked = _npm_locked_package(name, locked_value, limits=limits)
                if locked is not None:
                    record["locked_packages"].append(locked)
                children = locked_value.get("dependencies")
                if isinstance(children, dict):
                    pending.extend(
                        (f"{name}/node_modules/{child}", item, depth + 1)
                        for child, item in sorted(children.items(), reverse=True)
                        if isinstance(child, str) and isinstance(item, dict)
                    )
    record["locked_packages"].sort(key=_locked_sort_key)
    return record


def _npm_locked_package(
    install_path: str,
    value: Mapping[str, Any],
    *,
    limits: EcosystemInventoryLimits,
) -> dict[str, Any] | None:
    raw_name = value.get("name")
    if not isinstance(raw_name, str):
        raw_name = _npm_name_from_install_path(install_path)
    if raw_name is None or not _text_within_limit(raw_name, limits):
        return None
    try:
        ecosystem, canonical_name = canonical_package_name("npm", raw_name)
    except ValueError:
        return None
    version = value.get("version") if isinstance(value.get("version"), str) else None
    integrity = (
        value.get("integrity") if isinstance(value.get("integrity"), str) else None
    )
    if version is not None and not _text_within_limit(version, limits):
        version = None
    if integrity is not None and not _text_within_limit(integrity, limits):
        integrity = None
    if not _text_within_limit(install_path, limits):
        return None
    return {
        "ecosystem": ecosystem,
        "raw_name": raw_name,
        "canonical_name": canonical_name,
        "purl": package_purl(ecosystem, canonical_name),
        "install_path": install_path,
        "version": version,
        "integrity": integrity,
        "development": value.get("dev") is True,
        "optional": value.get("optional") is True,
        "peer": value.get("peer") is True,
        "link": value.get("link") is True,
    }


def _npm_name_from_install_path(path: str) -> str | None:
    marker = "node_modules/"
    if marker in path:
        suffix = path.rsplit(marker, 1)[1]
    else:
        suffix = path
    parts = suffix.split("/")
    if parts and parts[0].startswith("@") and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if len(parts) == 1 and parts[0] else None


def _parse_python_pyproject(
    source: ManifestInput,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    text, invalid = _decode_utf8(
        source,
        "python-pyproject",
        budget,
    )
    if invalid is not None:
        return invalid
    assert text is not None
    try:
        value = tomllib.loads(text)
        _validate_document_shape(value, limits)
    except _DocumentLimit as error:
        return _invalid_manifest(
            source,
            "python-pyproject",
            code=error.code,
            message="manifest exceeds a configured document limit",
            budget=budget,
            status="limit-exceeded",
        )
    except tomllib.TOMLDecodeError:
        return _invalid_manifest(
            source,
            "python-pyproject",
            code="invalid-toml",
            message="manifest is not valid TOML",
            budget=budget,
        )
    record = _empty_manifest(source, "python-pyproject")
    project = value.get("project")
    if project is not None and not isinstance(project, dict):
        record["status"] = "invalid"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-field-type",
            "project",
            "project must be a table",
        )
        return record
    if not isinstance(project, dict):
        poetry = value.get("tool")
        if isinstance(poetry, dict) and "poetry" in poetry:
            record["status"] = "unsupported"
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "unsupported-poetry-metadata",
                "tool.poetry",
                "Poetry-only project metadata is not interpreted in this version",
            )
        project = {}

    raw_name = _field_text(project.get("name"), "project.name", record, limits, budget)
    version = _field_text(
        project.get("version"),
        "project.version",
        record,
        limits,
        budget,
    )
    requires_python = _field_text(
        project.get("requires-python"),
        "project.requires-python",
        record,
        limits,
        budget,
    )
    if raw_name is not None:
        record["package"] = _package_declaration(
            "PyPI",
            raw_name,
            version=version,
            requires_runtime=requires_python,
            private=None,
            diagnostics=record["diagnostics"],
            budget=budget,
        )
    dynamic = project.get("dynamic")
    if isinstance(dynamic, list):
        record["attributes"]["dynamic"] = sorted(
            item
            for item in dynamic
            if isinstance(item, str) and _text_within_limit(item, limits)
        )
    if requires_python is not None:
        record["attributes"]["requires_python"] = requires_python

    _append_python_requirements(
        record,
        project.get("dependencies"),
        scope="runtime",
        source_field="project.dependencies",
        limits=limits,
        budget=budget,
        optional=False,
    )
    optional_dependencies = project.get("optional-dependencies")
    if optional_dependencies is not None:
        if not isinstance(optional_dependencies, dict):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                "project.optional-dependencies",
                "optional-dependencies must be a table",
            )
        else:
            for group, requirements in sorted(optional_dependencies.items()):
                if not isinstance(group, str) or not _text_within_limit(group, limits):
                    continue
                _append_python_requirements(
                    record,
                    requirements,
                    scope=f"optional:{group}",
                    source_field=f"project.optional-dependencies.{group}",
                    limits=limits,
                    budget=budget,
                    optional=True,
                )

    build_system = value.get("build-system")
    if build_system is not None:
        if not isinstance(build_system, dict):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                "build-system",
                "build-system must be a table",
            )
        else:
            backend = _field_text(
                build_system.get("build-backend"),
                "build-system.build-backend",
                record,
                limits,
                budget,
            )
            if backend is not None:
                record["attributes"]["build_backend"] = backend
            _append_python_requirements(
                record,
                build_system.get("requires"),
                scope="build",
                source_field="build-system.requires",
                limits=limits,
                budget=budget,
                optional=False,
            )

    _append_python_entry_point_table(
        record,
        project.get("scripts"),
        kind="python-console-script",
        group="console_scripts",
        field="project.scripts",
        limits=limits,
        budget=budget,
    )
    _append_python_entry_point_table(
        record,
        project.get("gui-scripts"),
        kind="python-gui-script",
        group="gui_scripts",
        field="project.gui-scripts",
        limits=limits,
        budget=budget,
    )
    groups = project.get("entry-points")
    if groups is not None:
        if not isinstance(groups, dict):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-field-type",
                "project.entry-points",
                "entry-points must be a table",
            )
        else:
            for group, entries in sorted(groups.items()):
                if not isinstance(group, str) or not _text_within_limit(group, limits):
                    continue
                _append_python_entry_point_table(
                    record,
                    entries,
                    kind="python-entry-point",
                    group=group,
                    field=f"project.entry-points.{group}",
                    limits=limits,
                    budget=budget,
                )
    record["dependencies"].sort(key=_dependency_sort_key)
    record["entry_points"].sort(key=_script_sort_key)
    return record


def _parse_wheel_metadata(
    source: ManifestInput,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    try:
        message = BytesParser(policy=policy.compat32).parsebytes(source.payload)
    except (TypeError, ValueError):
        return _invalid_manifest(
            source,
            "python-wheel-metadata",
            code="invalid-wheel-metadata",
            message="wheel metadata headers could not be parsed",
            budget=budget,
        )
    record = _empty_manifest(source, "python-wheel-metadata")
    if message.defects:
        record["status"] = "invalid"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "malformed-email-header",
            None,
            "wheel metadata contains malformed header syntax",
        )
    names = message.get_all("Name", [])
    versions = message.get_all("Version", [])
    if len(names) != 1:
        record["status"] = "invalid"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "ambiguous-package-name",
            "Name",
            "wheel metadata must contain exactly one Name header",
        )
    if len(versions) > 1:
        record["status"] = "invalid"
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "ambiguous-package-version",
            "Version",
            "wheel metadata must not repeat Version",
        )
    raw_name = _field_text(
        str(names[0]) if len(names) == 1 else None,
        "Name",
        record,
        limits,
        budget,
    )
    version = _field_text(
        str(versions[0]) if len(versions) == 1 else None,
        "Version",
        record,
        limits,
        budget,
    )
    raw_requires_python = message.get("Requires-Python")
    requires_python = _field_text(
        str(raw_requires_python) if raw_requires_python is not None else None,
        "Requires-Python",
        record,
        limits,
        budget,
    )
    if raw_name is not None:
        record["package"] = _package_declaration(
            "PyPI",
            raw_name,
            version=version,
            requires_runtime=requires_python,
            private=None,
            diagnostics=record["diagnostics"],
            budget=budget,
        )
    extras = sorted(
        {
            str(item)
            for item in message.get_all("Provides-Extra", [])
            if _text_within_limit(str(item), limits)
        }
    )
    if extras:
        record["attributes"]["provides_extra"] = extras
    if requires_python is not None:
        record["attributes"]["requires_python"] = requires_python
    for requirement in sorted(
        str(item) for item in message.get_all("Requires-Dist", [])
    ):
        if not budget.allow("dependencies"):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "dependency-limit",
                "Requires-Dist",
                "dependency declaration limit reached",
            )
            break
        dependency = _python_dependency(
            requirement,
            scope="runtime",
            optional=False,
            source_field="Requires-Dist",
            limits=limits,
        )
        if dependency is None:
            record["status"] = "partial"
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "unparsed-requirement",
                "Requires-Dist",
                "requirement did not begin with a supported distribution name",
            )
            continue
        if dependency["sensitive_values_redacted"]:
            _record_sensitive_redaction(record, budget, "Requires-Dist")
        record["dependencies"].append(dependency)
    record["dependencies"].sort(key=_dependency_sort_key)
    return record


def _parse_wheel_file(
    source: ManifestInput,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    try:
        message = BytesParser(policy=policy.compat32).parsebytes(source.payload)
    except (TypeError, ValueError):
        return _invalid_manifest(
            source,
            "python-wheel-file",
            code="invalid-wheel-file",
            message="WHEEL headers could not be parsed",
            budget=budget,
        )
    record = _empty_manifest(source, "python-wheel-file")
    attributes: dict[str, Any] = {}
    for header, key in (
        ("Wheel-Version", "wheel_version"),
        ("Generator", "generator"),
        ("Root-Is-Purelib", "root_is_purelib"),
        ("Build", "build"),
    ):
        values = message.get_all(header, [])
        if len(values) > 1:
            record["status"] = "invalid"
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "ambiguous-wheel-field",
                header,
                "WHEEL field must not be repeated",
            )
        elif values and _text_within_limit(str(values[0]), limits):
            attributes[key] = str(values[0])
    tags = sorted(
        {
            str(item)
            for item in message.get_all("Tag", [])
            if _text_within_limit(str(item), limits)
        }
    )
    if tags:
        attributes["tags"] = tags
    record["attributes"] = attributes
    return record


def _parse_wheel_entry_points(
    source: ManifestInput,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> dict[str, Any]:
    text, invalid = _decode_utf8(source, "python-entry-points", budget)
    if invalid is not None:
        return invalid
    assert text is not None
    if any(line[:1].isspace() and line.strip() for line in text.splitlines()):
        return _invalid_manifest(
            source,
            "python-entry-points",
            code="multiline-entry-point",
            message="multiline entry-point values are not accepted",
            budget=budget,
        )
    parser = configparser.ConfigParser(
        interpolation=None,
        strict=True,
        empty_lines_in_values=False,
        default_section="__resurgam_no_defaults__",
    )
    parser.optionxform = str
    try:
        parser.read_string(text)
    except configparser.Error:
        return _invalid_manifest(
            source,
            "python-entry-points",
            code="invalid-entry-points",
            message="entry_points.txt is not strict INI",
            budget=budget,
        )
    record = _empty_manifest(source, "python-entry-points")
    for group in sorted(parser.sections()):
        if not _text_within_limit(group, limits):
            continue
        for name, target in sorted(parser.items(group, raw=True)):
            if not _bounded_pair(name, target, limits):
                _add_diagnostic(
                    record["diagnostics"],
                    budget,
                    "invalid-entry-point",
                    group,
                    "entry-point name and target must be bounded text",
                )
                continue
            _append_entry_point(
                record,
                budget,
                kind="python-entry-point",
                group=group,
                name=name,
                target=target,
            )
    record["entry_points"].sort(key=_script_sort_key)
    return record


def _append_python_requirements(
    record: dict[str, Any],
    value: Any,
    *,
    scope: str,
    source_field: str,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
    optional: bool,
) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-field-type",
            source_field,
            f"{source_field} must be an array",
        )
        return
    for requirement in sorted(item for item in value if isinstance(item, str)):
        if not budget.allow("dependencies"):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "dependency-limit",
                source_field,
                "dependency declaration limit reached",
            )
            return
        dependency = _python_dependency(
            requirement,
            scope=scope,
            optional=optional,
            source_field=source_field,
            limits=limits,
        )
        if dependency is None:
            record["status"] = "partial"
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "unparsed-requirement",
                source_field,
                "requirement did not begin with a supported distribution name",
            )
            continue
        if dependency["sensitive_values_redacted"]:
            _record_sensitive_redaction(record, budget, source_field)
        record["dependencies"].append(dependency)


def _append_python_entry_point_table(
    record: dict[str, Any],
    value: Any,
    *,
    kind: str,
    group: str,
    field: str,
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> None:
    if value is None:
        return
    if not isinstance(value, dict):
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-field-type",
            field,
            f"{field} must be a table",
        )
        return
    for name, target in sorted(value.items()):
        if not _bounded_pair(name, target, limits):
            _add_diagnostic(
                record["diagnostics"],
                budget,
                "invalid-entry-point",
                field,
                "entry-point name and target must be bounded text",
            )
            continue
        _append_entry_point(
            record,
            budget,
            kind=kind,
            group=group,
            name=name,
            target=target,
        )


def _append_entry_point(
    record: dict[str, Any],
    budget: _SemanticBudget,
    *,
    kind: str,
    group: str,
    name: str,
    target: str,
) -> None:
    if not budget.allow("entry_points"):
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "entry-point-limit",
            group,
            "entry-point declaration limit reached",
        )
        return
    projected_target, redacted = _sanitize_semantic_text(target)
    if redacted:
        _record_sensitive_redaction(record, budget, group)
    record["entry_points"].append(
        {
            "kind": kind,
            "group": group,
            "name": name,
            "target": projected_target,
            "target_sha256": hashlib.sha256(target.encode()).hexdigest(),
            "sensitive_values_redacted": redacted,
        }
    )


def _package_declaration(
    ecosystem: str,
    raw_name: str,
    *,
    version: str | None,
    requires_runtime: str | None,
    private: bool | None,
    diagnostics: list[dict[str, Any]],
    budget: _SemanticBudget,
) -> dict[str, Any] | None:
    try:
        canonical_ecosystem, canonical_name = canonical_package_name(
            ecosystem,
            raw_name,
        )
    except ValueError:
        _add_diagnostic(
            diagnostics,
            budget,
            "invalid-package-name",
            "name",
            "package name is not valid for the declared ecosystem",
        )
        return None
    return {
        "ecosystem": canonical_ecosystem,
        "raw_name": raw_name,
        "canonical_name": canonical_name,
        "purl": package_purl(canonical_ecosystem, canonical_name),
        "version": version,
        "requires_runtime": requires_runtime,
        "private": private,
    }


def _npm_dependency(
    raw_name: Any,
    declaration: Any,
    *,
    scope: str,
    optional: bool,
    source_field: str,
    limits: EcosystemInventoryLimits,
) -> dict[str, Any] | None:
    if not isinstance(raw_name, str) or not _text_within_limit(raw_name, limits):
        return None
    if declaration is not None and (
        not isinstance(declaration, str) or not _text_within_limit(declaration, limits)
    ):
        return None
    try:
        ecosystem, canonical_name = canonical_package_name("npm", raw_name)
    except ValueError:
        return None
    projected_declaration, redacted = _sanitize_optional_semantic_text(declaration)
    return {
        "ecosystem": ecosystem,
        "raw_name": raw_name,
        "canonical_name": canonical_name,
        "purl": package_purl(ecosystem, canonical_name),
        "scope": scope,
        "declaration": projected_declaration,
        "declaration_sha256": (
            hashlib.sha256(declaration.encode()).hexdigest()
            if declaration is not None
            else None
        ),
        "sensitive_values_redacted": redacted,
        "resolved_version": None,
        "direct": True,
        "optional": optional,
        "source_field": source_field,
    }


def _python_dependency(
    requirement: str,
    *,
    scope: str,
    optional: bool,
    source_field: str,
    limits: EcosystemInventoryLimits,
) -> dict[str, Any] | None:
    if not isinstance(requirement, str) or not _text_within_limit(requirement, limits):
        return None
    match = _PEP508_NAME.match(requirement)
    if match is None:
        return None
    raw_name = match.group(1)
    extras = match.group(2)
    if extras is not None and not _valid_pep508_extras(extras):
        return None
    remainder = requirement[match.end() :].strip()
    requirement_part, separator, raw_marker = remainder.partition(";")
    marker = raw_marker.strip() if separator else None
    if separator and (not marker or not _valid_pep508_marker(marker)):
        return None
    requirement_part = requirement_part.strip()
    if requirement_part:
        if requirement_part.startswith("@"):
            reference = requirement_part[1:].strip()
            if not _DIRECT_REFERENCE.fullmatch(reference):
                return None
        elif not _valid_pep440_specifier(requirement_part):
            return None
    try:
        ecosystem, canonical_name = canonical_package_name("PyPI", raw_name)
    except ValueError:
        return None
    conditional = marker is not None
    mentions_extra = marker is not None and _marker_mentions_extra(marker)
    extra_only = marker is not None and _marker_is_extra_only(marker)
    rendered_scope = scope
    rendered_optional = optional
    if extra_only and scope == "runtime":
        rendered_scope = "optional:extra-marker"
        rendered_optional = True
    elif conditional:
        rendered_scope = f"{scope}:conditional"
    projected_requirement, redacted = _sanitize_semantic_text(requirement)
    return {
        "ecosystem": ecosystem,
        "raw_name": raw_name,
        "canonical_name": canonical_name,
        "purl": package_purl(ecosystem, canonical_name),
        "scope": rendered_scope,
        "declaration": projected_requirement,
        "declaration_sha256": hashlib.sha256(requirement.encode()).hexdigest(),
        "sensitive_values_redacted": redacted,
        "resolved_version": None,
        "direct": True,
        "optional": rendered_optional,
        "conditional": conditional,
        "marker": marker,
        "mentions_extra": mentions_extra,
        "source_field": source_field,
    }


def _valid_pep508_extras(value: str) -> bool:
    extras = [item.strip() for item in value.split(",")]
    return bool(extras) and all(
        item and _PEP508_EXTRA.fullmatch(item) for item in extras
    )


def _valid_pep440_specifier(value: str) -> bool:
    rendered = value.strip()
    if rendered.startswith("(") and rendered.endswith(")"):
        rendered = rendered[1:-1].strip()
    clauses = [item.strip() for item in rendered.split(",")]
    return bool(clauses) and all(
        item and _PEP440_CLAUSE.fullmatch(item) for item in clauses
    )


def _valid_pep508_marker(value: str) -> bool:
    tokens: list[tuple[str, str]] = []
    offset = 0
    while offset < len(value):
        match = _MARKER_TOKEN.match(value, offset)
        if match is None:
            return False
        kind = str(match.lastgroup)
        tokens.append((kind, match.group(kind)))
        offset = match.end()
    position = 0

    def consume(kind: str, text: str | None = None) -> bool:
        nonlocal position
        if position >= len(tokens) or tokens[position][0] != kind:
            return False
        if text is not None and tokens[position][1].casefold() != text:
            return False
        position += 1
        return True

    def operand() -> bool:
        nonlocal position
        if consume("string"):
            return True
        if position < len(tokens) and tokens[position][0] == "word":
            if tokens[position][1].casefold() not in _MARKER_VARIABLES:
                return False
            position += 1
            return True
        return False

    def operator() -> bool:
        nonlocal position
        if consume("operator") or consume("word", "in"):
            return True
        checkpoint = position
        if consume("word", "not") and consume("word", "in"):
            return True
        position = checkpoint
        return False

    def atom() -> bool:
        if consume("lparen"):
            if not expression() or not consume("rparen"):
                return False
            return True
        return operand() and operator() and operand()

    def expression() -> bool:
        nonlocal position
        if not atom():
            return False
        while position < len(tokens) and (
            tokens[position][0] == "word"
            and tokens[position][1].casefold() in {"and", "or"}
        ):
            position += 1
            if not atom():
                return False
        return True

    try:
        valid = expression()
    except RecursionError:
        return False
    return valid and position == len(tokens)


def _marker_mentions_extra(value: str) -> bool:
    return any(
        kind == "word" and text.casefold() == "extra"
        for kind, text in _tokenize_marker(value)
    )


def _marker_is_extra_only(value: str) -> bool:
    tokens = _tokenize_marker(value)
    if not tokens or not _valid_pep508_marker(value):
        return False
    atoms = [
        token
        for token in tokens
        if token[0] not in {"lparen", "rparen"}
        and not (token[0] == "word" and token[1].casefold() in {"and", "or"})
    ]
    if not atoms or len(atoms) % 3:
        return False
    for offset in range(0, len(atoms), 3):
        left, operator, right = atoms[offset : offset + 3]
        if operator != ("operator", "=="):
            return False
        operands = (left, right)
        if (
            sum(
                kind == "word" and text.casefold() == "extra" for kind, text in operands
            )
            != 1
        ):
            return False
        string = next((text for kind, text in operands if kind == "string"), None)
        if string is None or string in {"''", '""'}:
            return False
    return True


def _tokenize_marker(value: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    offset = 0
    while offset < len(value):
        match = _MARKER_TOKEN.match(value, offset)
        if match is None:
            return []
        kind = str(match.lastgroup)
        tokens.append((kind, match.group(kind)))
        offset = match.end()
    return tokens


def _field_text(
    value: Any,
    field_name: str,
    record: dict[str, Any],
    limits: EcosystemInventoryLimits,
    budget: _SemanticBudget,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _text_within_limit(value, limits):
        _add_diagnostic(
            record["diagnostics"],
            budget,
            "invalid-field-text",
            field_name,
            f"{field_name} must be bounded text",
        )
        return None
    return value


def _text_within_limit(value: str, limits: EcosystemInventoryLimits) -> bool:
    if not value or "\x00" in value:
        return False
    try:
        return len(value.encode("utf-8")) <= limits.max_text_bytes
    except UnicodeEncodeError:
        return False


def _sanitize_optional_semantic_text(
    value: str | None,
) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    return _sanitize_semantic_text(value)


def _sanitize_semantic_text(value: str) -> tuple[str, bool]:
    """Remove clear credentials before text reaches summaries or graph facts."""

    redacted = False

    def sanitize_url(match: re.Match[str]) -> str:
        nonlocal redacted
        projected, changed = _sanitize_url_reference(match.group(0))
        redacted = redacted or changed
        return projected

    projected = _URL_IN_TEXT.sub(sanitize_url, value)

    def sanitize_assignment(match: re.Match[str]) -> str:
        nonlocal redacted
        key = match.group("key")
        if not _is_sensitive_key(key):
            return match.group(0)
        redacted = True
        return f"{key}{match.group('separator')}{_REDACTED_VALUE}"

    projected = _ASSIGNMENT_IN_TEXT.sub(sanitize_assignment, projected)

    def sanitize_flag(match: re.Match[str]) -> str:
        nonlocal redacted
        flag = match.group("flag")
        if _normalise_flag(flag) not in _SENSITIVE_FLAGS:
            return match.group(0)
        redacted = True
        return f"{flag}{match.group('separator')}{_REDACTED_VALUE}"

    projected = _INLINE_FLAG_IN_TEXT.sub(sanitize_flag, projected)
    projected = _FOLLOWING_FLAG_IN_TEXT.sub(sanitize_flag, projected)
    return projected, redacted


def _sanitize_url_reference(value: str) -> tuple[str, bool]:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (UnicodeError, ValueError):
        return "url-sha256:" + hashlib.sha256(value.encode()).hexdigest(), True
    if not parsed.scheme or parsed.hostname is None:
        return "url-sha256:" + hashlib.sha256(value.encode()).hexdigest(), True
    host = parsed.hostname
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"
    changed = parsed.username is not None or parsed.password is not None
    path, path_changed = _sanitize_url_path(parsed.path)
    changed = changed or path_changed or bool(parsed.query) or bool(parsed.fragment)
    safe_query_parts: list[str] = []
    if parsed.username is not None or parsed.password is not None:
        userinfo = value.split("//", 1)[1].split("@", 1)[0]
        safe_query_parts.append(
            "userinfo-sha256=" + hashlib.sha256(userinfo.encode()).hexdigest()
        )
    if parsed.query:
        safe_query_parts.append(
            "query-sha256=" + hashlib.sha256(parsed.query.encode()).hexdigest()
        )
    fragment = (
        "fragment-sha256=" + hashlib.sha256(parsed.fragment.encode()).hexdigest()
        if parsed.fragment
        else ""
    )
    return (
        urlunsplit(
            (parsed.scheme, authority, path, "&".join(safe_query_parts), fragment)
        ),
        changed,
    )


def _sanitize_url_path(value: str) -> tuple[str, bool]:
    parts = value.split("/")
    changed = False
    redact_next = False
    projected: list[str] = []
    for part in parts:
        if redact_next and part:
            projected.append(_URL_REDACTED_VALUE)
            changed = True
            redact_next = False
            continue
        key, separator, _candidate = part.partition("=")
        if separator and _is_sensitive_key(key):
            projected.append(f"{key}={_URL_REDACTED_VALUE}")
            changed = True
            continue
        projected.append(part)
        redact_next = part.casefold().replace("_", "-") in {
            "access-key",
            "api-key",
            "auth-token",
            "client-secret",
            "credential",
            "credentials",
            "password",
            "private-key",
            "secret",
            "token",
        }
    return "/".join(projected), changed


def _is_sensitive_key(value: str) -> bool:
    normalised = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    compact = normalised.replace("_", "")
    exact = {item.replace("_", "") for item in _SENSITIVE_KEYS}
    suffixes = tuple(item.replace("_", "") for item in _SENSITIVE_KEY_SUFFIXES)
    return compact in exact or compact.endswith(suffixes)


def _normalise_flag(value: str) -> str:
    return value.casefold().replace("_", "-")


def _record_sensitive_redaction(
    record: dict[str, Any],
    budget: _SemanticBudget,
    field: str,
) -> None:
    record["status"] = "partial"
    _add_diagnostic(
        record["diagnostics"],
        budget,
        "sensitive-value-redacted",
        field,
        "credential-shaped semantic value was replaced; raw artifact hash retained",
    )


def _bounded_pair(
    name: Any,
    target: Any,
    limits: EcosystemInventoryLimits,
) -> bool:
    return (
        isinstance(name, str)
        and isinstance(target, str)
        and _text_within_limit(name, limits)
        and _text_within_limit(target, limits)
    )


def _npm_workspaces(value: Any, limits: EcosystemInventoryLimits) -> list[str]:
    if isinstance(value, dict):
        value = value.get("packages")
    if not isinstance(value, list):
        return []
    return sorted(
        {
            item
            for item in value
            if isinstance(item, str) and _text_within_limit(item, limits)
        }
    )[:256]


def _add_diagnostic(
    diagnostics: list[dict[str, Any]],
    budget: _SemanticBudget,
    code: str,
    field_name: str | None,
    message: str,
) -> None:
    if not budget.allow("diagnostics"):
        return
    diagnostic = {
        "code": code,
        "field": field_name,
        "message": message,
    }
    if diagnostic not in diagnostics:
        diagnostics.append(diagnostic)


def _has_limit_diagnostic(diagnostics: Iterable[Mapping[str, Any]]) -> bool:
    return any(str(item.get("code", "")).endswith("-limit") for item in diagnostics)


def _dependency_sort_key(record: Mapping[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(record["ecosystem"]),
        str(record["canonical_name"]),
        str(record["scope"]),
        str(record.get("declaration") or ""),
    )


def _locked_sort_key(record: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(record["canonical_name"]),
        str(record["install_path"]),
        str(record.get("version") or ""),
    )


def _script_sort_key(record: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        str(record["group"]),
        str(record["name"]),
        str(record["target"]),
    )


def _technology_signals(
    manifests: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    signals: dict[str, dict[str, Any]] = {}
    for manifest in manifests:
        manifest_id = str(manifest["id"])
        for dependency in manifest["dependencies"]:
            key = (
                str(dependency["ecosystem"]),
                str(dependency["canonical_name"]),
            )
            technology = _TECHNOLOGIES.get(key)
            if technology is None:
                continue
            name, category = technology
            record = {
                "technology": name,
                "category": category,
                "basis": "declared-dependency",
                "manifest_id": manifest_id,
                "package": dependency["canonical_name"],
                "ecosystem": dependency["ecosystem"],
                "scope": dependency["scope"],
                "declaration": dependency["declaration"],
            }
            signals[stable_digest(record)] = record
        attributes = manifest["attributes"]
        package_manager = attributes.get("package_manager")
        if isinstance(package_manager, str):
            manager = package_manager.split("@", 1)[0].casefold()
            if manager in {"npm", "pnpm", "yarn", "bun"}:
                record = {
                    "technology": manager,
                    "category": "package-manager",
                    "basis": "declared-package-manager",
                    "manifest_id": manifest_id,
                    "package": None,
                    "ecosystem": "npm",
                    "scope": None,
                    "declaration": package_manager,
                }
                signals[stable_digest(record)] = record
        build_backend = attributes.get("build_backend")
        if isinstance(build_backend, str):
            record = {
                "technology": build_backend,
                "category": "python-build-backend",
                "basis": "declared-build-backend",
                "manifest_id": manifest_id,
                "package": None,
                "ecosystem": "PyPI",
                "scope": "build",
                "declaration": build_backend,
            }
            signals[stable_digest(record)] = record
    return sorted(
        signals.values(),
        key=lambda item: (
            str(item["technology"]),
            str(item["basis"]),
            str(item["manifest_id"]),
            str(item.get("scope") or ""),
        ),
    )


__all__ = [
    "ECOSYSTEM_ANALYZER_NAME",
    "ECOSYSTEM_ANALYZER_VERSION",
    "ECOSYSTEM_INVENTORY_SCHEMA",
    "ECOSYSTEM_LIMITS_SCHEMA",
    "EcosystemInventoryLimits",
    "EcosystemInventoryResult",
    "ManifestInput",
    "analyse_ecosystem_artifact",
    "archive_member_path_rejection",
    "classify_direct_source_name",
    "classify_manifest_path",
]
