"""Bounded metadata analysis for Docker-save and OCI image-layout archives.

The analyzer treats archive paths and JSON documents as untrusted evidence.  It
never extracts a member, opens a layer filesystem, executes an image, or derives
an installed-package inventory.  Only the layout, manifest, and configuration
documents needed for container metadata are read.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import tarfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from resurgam._json import stable_digest, strict_json_loads


CONTAINER_INVENTORY_SCHEMA = "resurgam.container-inventory.v1"
CONTAINER_LIMITS_SCHEMA = "resurgam.container-inventory-limits.v1"
CONTAINER_ANALYZER_NAME = "resurgam.container-metadata"
CONTAINER_ANALYZER_VERSION = "1"

ContainerFormat = Literal["docker_image_archive", "oci_image_archive"]
ContainerStatus = Literal["complete", "partial", "failed"]

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")
_ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ENV_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z", re.DOTALL)
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_REDACTED_ARGUMENT = "<redacted>"
_SENSITIVE_ASSIGNMENT_KEYS = frozenset(
    {
        "ACCESS_KEY",
        "APIKEY",
        "API_KEY",
        "AUTHORIZATION",
        "AUTH_TOKEN",
        "CLIENT_SECRET",
        "CREDENTIAL",
        "CREDENTIALS",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "PRIVATE_KEY",
        "SECRET",
        "TOKEN",
    }
)
_SENSITIVE_ASSIGNMENT_SUFFIXES = (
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
_OCI_MANIFEST_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
_OCI_INDEX_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
_GAPS = (
    "installed-package-inventory-not-derived",
    "layer-content-digest-not-verified",
    "rootfs-filesystem-not-projected",
)
_TAR_BLOCK_SIZE = 512
_TAR_ZERO_BLOCK = bytes(_TAR_BLOCK_SIZE)
_TAR_EXTENDED_METADATA_TYPES = frozenset({b"x", b"g", b"L", b"K"})


@dataclass(frozen=True, slots=True)
class ContainerInventoryLimits:
    """Hard resource and output limits for one container archive."""

    timeout_seconds: float = 10.0
    max_archive_bytes: int = 64 * 1024 * 1024 * 1024
    max_archive_entries: int = 200_000
    max_archive_declared_bytes: int = 512 * 1024 * 1024 * 1024
    max_archive_metadata_bytes: int = 32 * 1024 * 1024
    max_path_bytes: int = 4_096
    max_json_documents: int = 1_024
    max_json_bytes: int = 4 * 1024 * 1024
    max_total_json_bytes: int = 32 * 1024 * 1024
    max_document_depth: int = 64
    max_document_nodes: int = 200_000
    max_aggregate_text_bytes: int = 8 * 1024 * 1024
    max_text_bytes: int = 16 * 1024
    max_images: int = 512
    max_layers_per_image: int = 10_000
    max_references_per_image: int = 256
    max_runtime_items: int = 4_096
    max_descriptor_depth: int = 8
    max_diagnostics: int = 1_024

    schema_version: str = field(default=CONTAINER_LIMITS_SCHEMA, init=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(float(self.timeout_seconds))
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        for name in (
            "max_archive_bytes",
            "max_archive_entries",
            "max_archive_declared_bytes",
            "max_archive_metadata_bytes",
            "max_path_bytes",
            "max_json_documents",
            "max_json_bytes",
            "max_total_json_bytes",
            "max_document_depth",
            "max_document_nodes",
            "max_aggregate_text_bytes",
            "max_text_bytes",
            "max_images",
            "max_layers_per_image",
            "max_references_per_image",
            "max_runtime_items",
            "max_descriptor_depth",
            "max_diagnostics",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_path_bytes > 4_096:
            raise ValueError("max_path_bytes cannot exceed the hard 4096-byte cap")
        if self.max_json_bytes > self.max_total_json_bytes:
            raise ValueError("max_json_bytes cannot exceed max_total_json_bytes")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, int | float | str]:
        return {
            "schema_version": self.schema_version,
            "timeout_seconds": float(self.timeout_seconds),
            "max_archive_bytes": self.max_archive_bytes,
            "max_archive_entries": self.max_archive_entries,
            "max_archive_declared_bytes": self.max_archive_declared_bytes,
            "max_archive_metadata_bytes": self.max_archive_metadata_bytes,
            "max_path_bytes": self.max_path_bytes,
            "max_json_documents": self.max_json_documents,
            "max_json_bytes": self.max_json_bytes,
            "max_total_json_bytes": self.max_total_json_bytes,
            "max_document_depth": self.max_document_depth,
            "max_document_nodes": self.max_document_nodes,
            "max_aggregate_text_bytes": self.max_aggregate_text_bytes,
            "max_text_bytes": self.max_text_bytes,
            "max_images": self.max_images,
            "max_layers_per_image": self.max_layers_per_image,
            "max_references_per_image": self.max_references_per_image,
            "max_runtime_items": self.max_runtime_items,
            "max_descriptor_depth": self.max_descriptor_depth,
            "max_diagnostics": self.max_diagnostics,
        }


@dataclass(frozen=True, slots=True)
class ContainerLayerMetadata:
    ordinal: int
    digest: str | None
    digest_basis: str | None
    media_type: str | None
    declared_size: int | None
    archive_member_size: int | None
    archive_path: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "digest": self.digest,
            "digest_basis": self.digest_basis,
            "media_type": self.media_type,
            "declared_size": self.declared_size,
            "archive_member_size": self.archive_member_size,
            "archive_path": self.archive_path,
        }


@dataclass(frozen=True, slots=True)
class ContainerImageMetadata:
    id: str
    layout: str
    references: tuple[str, ...]
    image_digest: str | None
    digest_basis: str | None
    manifest_media_type: str | None
    config_digest: str | None
    architecture: str | None
    os: str | None
    variant: str | None
    platform_basis: str | None
    created: str | None
    entrypoint: tuple[str, ...]
    cmd: tuple[str, ...]
    env_keys: tuple[str, ...]
    working_dir: str | None
    user: str | None
    ports: tuple[str, ...]
    volumes: tuple[str, ...]
    layers: tuple[ContainerLayerMetadata, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "layout": self.layout,
            "references": list(self.references),
            "image_digest": self.image_digest,
            "digest_basis": self.digest_basis,
            "manifest_media_type": self.manifest_media_type,
            "config_digest": self.config_digest,
            "platform": {
                "architecture": self.architecture,
                "os": self.os,
                "variant": self.variant,
                "basis": self.platform_basis,
            },
            "created": self.created,
            "runtime": {
                "entrypoint": list(self.entrypoint),
                "cmd": list(self.cmd),
                "env_keys": list(self.env_keys),
                "working_dir": self.working_dir,
                "user": self.user,
                "ports": list(self.ports),
                "volumes": list(self.volumes),
            },
            "layers": [layer.to_dict() for layer in self.layers],
        }


@dataclass(frozen=True, slots=True)
class ContainerDiagnostic:
    code: str
    location: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "location": self.location,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class ContainerInventoryResult:
    root_artifact_sha256: str
    artifact_format: ContainerFormat
    status: ContainerStatus
    limits: ContainerInventoryLimits
    archive_entries_seen: int
    archive_declared_bytes: int
    archive_metadata_bytes: int
    json_documents_read: int
    json_bytes_read: int
    layout_version: str | None
    images: tuple[ContainerImageMetadata, ...]
    diagnostics: tuple[ContainerDiagnostic, ...] = ()
    limits_hit: tuple[str, ...] = ()
    stop_reason: str | None = None

    @property
    def applicable(self) -> bool:
        return True

    @property
    def counts(self) -> dict[str, int]:
        return {
            "archive_entries_seen": self.archive_entries_seen,
            "archive_declared_bytes": self.archive_declared_bytes,
            "archive_metadata_bytes": self.archive_metadata_bytes,
            "json_documents_read": self.json_documents_read,
            "json_bytes_read": self.json_bytes_read,
            "images": len(self.images),
            "references": sum(len(image.references) for image in self.images),
            "layers": sum(len(image.layers) for image in self.images),
            "environment_keys": sum(len(image.env_keys) for image in self.images),
            "redacted_command_values": sum(
                item.code == "command-secret-redacted" for item in self.diagnostics
            ),
        }

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTAINER_INVENTORY_SCHEMA,
            "root_artifact_sha256": self.root_artifact_sha256,
            "artifact_format": self.artifact_format,
            "generator": {
                "name": CONTAINER_ANALYZER_NAME,
                "version": CONTAINER_ANALYZER_VERSION,
            },
            "status": self.status,
            "applicable": self.applicable,
            "limits": self.limits.to_dict(),
            "counts": self.counts,
            "layout_version": self.layout_version,
            "images": [image.to_dict() for image in self.images],
            "gaps": list(_GAPS),
            "diagnostics": [item.to_dict() for item in self.diagnostics],
            "limits_hit": list(self.limits_hit),
            "stop_reason": self.stop_reason,
        }


@dataclass(slots=True)
class _Budget:
    limits: ContainerInventoryLimits
    deadline: float
    monotonic: Callable[[], float]
    json_documents: int = 0
    json_bytes: int = 0
    images: int = 0
    diagnostics: list[ContainerDiagnostic] = field(default_factory=list)
    limits_hit: set[str] = field(default_factory=set)
    archive_entries: int = 0
    archive_declared_bytes: int = 0
    archive_metadata_bytes: int = 0

    def check_deadline(self) -> None:
        if self.monotonic() > self.deadline:
            self.limits_hit.add("timeout_seconds")
            raise _ContainerLimit("timeout")

    def diagnostic(self, code: str, location: str, message: str) -> None:
        if len(self.diagnostics) >= self.limits.max_diagnostics:
            self.limits_hit.add("max_diagnostics")
            return
        self.diagnostics.append(ContainerDiagnostic(code, location, message))


@dataclass(frozen=True, slots=True)
class _ArchiveIndex:
    members: Mapping[str, tarfile.TarInfo]
    duplicates: frozenset[str]
    entries_seen: int
    declared_bytes: int


@dataclass(frozen=True, slots=True)
class _RuntimeMetadata:
    architecture: str | None
    os: str | None
    variant: str | None
    created: str | None
    entrypoint: tuple[str, ...]
    cmd: tuple[str, ...]
    env_keys: tuple[str, ...]
    working_dir: str | None
    user: str | None
    ports: tuple[str, ...]
    volumes: tuple[str, ...]
    diff_ids: tuple[str, ...]


class _ContainerLimit(ValueError):
    pass


class _InvalidDocument(ValueError):
    pass


class _InvalidInput(ValueError):
    pass


class _DeadlineFile:
    def __init__(
        self,
        stream: Any,
        *,
        budget: _Budget,
    ) -> None:
        self._stream = stream
        self._budget = budget

    def _perform(self, operation: Callable[..., Any], *args: Any) -> Any:
        self._budget.check_deadline()
        value = operation(*args)
        self._budget.check_deadline()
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


def _preflight_uncompressed_tar(
    stream: Any,
    *,
    archive_size: int,
    budget: _Budget,
) -> None:
    """Bound raw TAR headers before ``tarfile`` interprets extensions.

    PAX, global-PAX, and GNU long-name/link records carry attacker-controlled
    metadata payloads that ``tarfile`` consumes while constructing ``TarInfo``.
    This raw pass bounds those payloads, all header records, and all declared
    member bytes first.  The input is intentionally limited to uncompressed TAR.
    """

    stream.seek(0)
    saw_header = False
    while True:
        budget.check_deadline()
        header_offset = stream.tell()
        header = stream.read(_TAR_BLOCK_SIZE)
        if not header:
            if not saw_header:
                raise _InvalidDocument("TAR archive contains no headers")
            break
        if len(header) != _TAR_BLOCK_SIZE:
            raise _InvalidDocument("TAR archive ends in a partial header")
        if header == _TAR_ZERO_BLOCK:
            break
        saw_header = True
        _validate_tar_checksum(header)
        size = _parse_tar_number(header[124:136])
        if size is None:
            raise _InvalidDocument("TAR member size is malformed or negative")
        budget.archive_entries += 1
        if budget.archive_entries > budget.limits.max_archive_entries:
            budget.limits_hit.add("max_archive_entries")
            raise _ContainerLimit("archive-entry-limit")
        budget.archive_declared_bytes += size
        if (
            budget.archive_declared_bytes
            > budget.limits.max_archive_declared_bytes
        ):
            budget.limits_hit.add("max_archive_declared_bytes")
            raise _ContainerLimit("archive-declared-byte-limit")
        type_flag = header[156:157] or b"\0"
        if type_flag in _TAR_EXTENDED_METADATA_TYPES:
            budget.archive_metadata_bytes += size
            if (
                budget.archive_metadata_bytes
                > budget.limits.max_archive_metadata_bytes
            ):
                budget.limits_hit.add("max_archive_metadata_bytes")
                raise _ContainerLimit("archive-metadata-byte-limit")
        padded_size = ((size + _TAR_BLOCK_SIZE - 1) // _TAR_BLOCK_SIZE) * _TAR_BLOCK_SIZE
        next_offset = header_offset + _TAR_BLOCK_SIZE + padded_size
        if next_offset > archive_size:
            raise _InvalidDocument("TAR member extends beyond the artifact")
        stream.seek(padded_size, os.SEEK_CUR)
    stream.seek(0)


def _validate_tar_checksum(header: bytes) -> None:
    stored = _parse_tar_number(header[148:156])
    if stored is None:
        raise _InvalidDocument("TAR header checksum is malformed")
    calculated = sum(header[:148]) + (8 * ord(" ")) + sum(header[156:])
    if stored != calculated:
        raise _InvalidDocument("TAR header checksum does not match")


def _parse_tar_number(field: bytes) -> int | None:
    if not field:
        return None
    if field[0] & 0x80:
        if field[0] & 0x40:
            return None
        return int.from_bytes(bytes((field[0] & 0x7F,)) + field[1:], "big")
    stripped = field.strip(b"\0 ")
    if not stripped:
        return 0
    if any(character not in b"01234567" for character in stripped):
        return None
    return int(stripped, 8)


def analyse_container_archive(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    artifact_format: ContainerFormat,
    limits: ContainerInventoryLimits | None = None,
    monotonic: Callable[[], float] | None = None,
) -> ContainerInventoryResult:
    """Read bounded image metadata from one Docker-save or OCI-layout tar."""

    selected_limits = limits or ContainerInventoryLimits()
    if not isinstance(selected_limits, ContainerInventoryLimits):
        raise TypeError("limits must be ContainerInventoryLimits")
    if not _SHA256.fullmatch(artifact_sha256):
        raise ValueError("artifact_sha256 must be lowercase SHA-256")
    if artifact_format not in {"docker_image_archive", "oci_image_archive"}:
        raise ValueError("artifact_format must be a supported container archive")
    source = Path(artifact_path)
    timer = monotonic or time.monotonic
    budget = _Budget(
        limits=selected_limits,
        deadline=timer() + selected_limits.timeout_seconds,
        monotonic=timer,
    )
    entries_seen = 0
    declared_bytes = 0
    metadata_bytes = 0
    images: tuple[ContainerImageMetadata, ...] = ()
    layout_version: str | None = None
    status: ContainerStatus = "complete"
    stop_reason: str | None = None
    try:
        source_status = source.lstat()
        if not stat.S_ISREG(source_status.st_mode):
            budget.diagnostic(
                "input-not-regular",
                "$artifact",
                "container analysis requires a non-symlink regular file",
            )
            raise _InvalidInput("input-not-regular")
        if source_status.st_size > selected_limits.max_archive_bytes:
            budget.limits_hit.add("max_archive_bytes")
            raise _ContainerLimit("archive-byte-limit")
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(source, open_flags)
        with os.fdopen(descriptor, "rb") as raw_stream:
            opened_status = os.fstat(raw_stream.fileno())
            if (
                not stat.S_ISREG(opened_status.st_mode)
                or opened_status.st_dev != source_status.st_dev
                or opened_status.st_ino != source_status.st_ino
                or opened_status.st_size != source_status.st_size
            ):
                budget.diagnostic(
                    "input-changed",
                    "$artifact",
                    "container artifact changed between validation and opening",
                )
                raise _InvalidInput("input-changed")
            _preflight_uncompressed_tar(
                raw_stream,
                archive_size=opened_status.st_size,
                budget=budget,
            )
            entries_seen = budget.archive_entries
            declared_bytes = budget.archive_declared_bytes
            metadata_bytes = budget.archive_metadata_bytes
            raw_stream.seek(0)
            bounded_stream = _DeadlineFile(raw_stream, budget=budget)
            with tarfile.open(fileobj=bounded_stream, mode="r:") as archive:
                index = _index_archive(archive, budget)
                if artifact_format == "docker_image_archive":
                    images = _analyse_docker_archive(archive, index, budget)
                else:
                    layout_version, images = _analyse_oci_archive(
                        archive, index, budget
                    )
        if artifact_format == "oci_image_archive" and not images:
            if not any(item.code == "no-valid-images" for item in budget.diagnostics):
                budget.diagnostic(
                    "no-valid-images",
                    "index.json",
                    "OCI layout did not yield a valid supported image",
                )
            status = "failed"
            stop_reason = "no-valid-container-images"
        elif budget.diagnostics or budget.limits_hit:
            status = "partial"
            stop_reason = _first_limit_reason(budget) or _diagnostic_stop_reason(budget)
    except _ContainerLimit as error:
        status = "partial" if images else "failed"
        stop_reason = str(error)
    except _InvalidDocument:
        status = "failed"
        stop_reason = "invalid-container-metadata"
        budget.diagnostic(
            "invalid-container-metadata",
            "$artifact",
            "required container layout metadata is missing, ambiguous, or invalid",
        )
    except _InvalidInput as error:
        status = "failed"
        stop_reason = str(error)
    except (OSError, tarfile.TarError) as error:
        status = "failed"
        stop_reason = f"archive-read-error:{type(error).__name__}"
        budget.diagnostic(
            "archive-read-error",
            "$artifact",
            "the artifact is not a readable uncompressed tar archive",
        )
    return ContainerInventoryResult(
        root_artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        status=status,
        limits=selected_limits,
        archive_entries_seen=budget.archive_entries or entries_seen,
        archive_declared_bytes=budget.archive_declared_bytes or declared_bytes,
        archive_metadata_bytes=budget.archive_metadata_bytes or metadata_bytes,
        json_documents_read=budget.json_documents,
        json_bytes_read=budget.json_bytes,
        layout_version=layout_version,
        images=tuple(sorted(images, key=lambda item: item.id)),
        diagnostics=tuple(budget.diagnostics),
        limits_hit=tuple(sorted(budget.limits_hit)),
        stop_reason=stop_reason,
    )


def _index_archive(archive: tarfile.TarFile, budget: _Budget) -> _ArchiveIndex:
    members: dict[str, tarfile.TarInfo] = {}
    duplicates: set[str] = set()
    seen_paths: set[str] = set()
    entries_seen = 0
    declared_bytes = 0
    for ordinal, member in enumerate(archive):
        budget.check_deadline()
        entries_seen += 1
        if entries_seen > budget.limits.max_archive_entries:
            budget.limits_hit.add("max_archive_entries")
            raise _ContainerLimit("archive-entry-limit")
        if member.size < 0:
            budget.diagnostic(
                "invalid-member-size",
                f"archive-member:{ordinal}",
                "archive member declares a negative size",
            )
            continue
        declared_bytes += member.size
        if declared_bytes > budget.limits.max_archive_declared_bytes:
            budget.limits_hit.add("max_archive_declared_bytes")
            raise _ContainerLimit("archive-declared-byte-limit")
        canonical = _canonical_archive_path(
            member.name,
            max_path_bytes=budget.limits.max_path_bytes,
        )
        if canonical is None:
            budget.diagnostic(
                "unsafe-member-path",
                f"archive-member:{ordinal}",
                "archive member path was rejected; path_sha256="
                + _unsafe_text_digest(member.name),
            )
            continue
        if canonical in seen_paths:
            duplicates.add(canonical)
            members.pop(canonical, None)
            budget.diagnostic(
                "duplicate-member-path",
                canonical,
                "archive member path is ambiguous because it appears more than once",
            )
            continue
        seen_paths.add(canonical)
        if member.isfile():
            members[canonical] = member
    return _ArchiveIndex(
        members=members,
        duplicates=frozenset(duplicates),
        entries_seen=entries_seen,
        declared_bytes=declared_bytes,
    )


def _analyse_docker_archive(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    budget: _Budget,
) -> tuple[ContainerImageMetadata, ...]:
    manifest_value, _ = _read_json_member(archive, index, "manifest.json", budget)
    if not isinstance(manifest_value, list):
        raise _InvalidDocument("Docker manifest.json must be an array")
    images: list[ContainerImageMetadata] = []
    for ordinal, raw_image in enumerate(manifest_value):
        budget.check_deadline()
        if not _allow_image(budget):
            break
        if not isinstance(raw_image, dict):
            budget.diagnostic(
                "invalid-image-record",
                f"manifest.json[{ordinal}]",
                "Docker image record must be an object",
            )
            continue
        image = _docker_image(archive, index, raw_image, ordinal, budget)
        if image is not None:
            images.append(image)
    return tuple(images)


def _docker_image(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    value: Mapping[str, Any],
    ordinal: int,
    budget: _Budget,
) -> ContainerImageMetadata | None:
    location = f"manifest.json[{ordinal}]"
    config_path = _bounded_text(value.get("Config"), budget, location + ".Config")
    if config_path is None:
        budget.diagnostic(
            "missing-config-reference",
            location,
            "Docker image record lacks a bounded Config path",
        )
        return None
    canonical_config = _canonical_archive_path(
        config_path, max_path_bytes=budget.limits.max_path_bytes
    )
    if canonical_config is None:
        budget.diagnostic(
            "unsafe-config-reference",
            location + ".Config",
            "Docker configuration path is unsafe",
        )
        return None
    try:
        config, config_payload = _read_json_member(
            archive, index, canonical_config, budget
        )
    except _InvalidDocument:
        budget.diagnostic(
            "invalid-config-document",
            location + ".Config",
            "Docker configuration is missing or invalid",
        )
        return None
    if not isinstance(config, dict):
        budget.diagnostic(
            "invalid-config-document",
            location + ".Config",
            "Docker configuration must be an object",
        )
        return None
    config_digest = "sha256:" + hashlib.sha256(config_payload).hexdigest()
    expected_from_path = _digest_from_docker_config_path(canonical_config)
    if expected_from_path is not None and expected_from_path != config_digest:
        budget.diagnostic(
            "config-digest-mismatch",
            location + ".Config",
            "Docker configuration content does not match its digest filename",
        )
    runtime = _runtime_metadata(config, budget, location + ".Config")
    references = _bounded_string_collection(
        value.get("RepoTags"),
        budget,
        location + ".RepoTags",
        budget.limits.max_references_per_image,
    )
    repo_digests = _bounded_string_collection(
        value.get("RepoDigests"),
        budget,
        location + ".RepoDigests",
        budget.limits.max_references_per_image,
    )
    combined_references = sorted(set((*references, *repo_digests)))
    if len(combined_references) > budget.limits.max_references_per_image:
        budget.limits_hit.add("max_references_per_image")
        combined_references = combined_references[
            : budget.limits.max_references_per_image
        ]
    references = tuple(combined_references)
    raw_layers = value.get("Layers")
    if not isinstance(raw_layers, list):
        budget.diagnostic(
            "invalid-layer-list",
            location + ".Layers",
            "Docker Layers must be an array",
        )
        raw_layers = []
    layers: list[ContainerLayerMetadata] = []
    for layer_ordinal, layer_path in enumerate(raw_layers):
        if layer_ordinal >= budget.limits.max_layers_per_image:
            budget.limits_hit.add("max_layers_per_image")
            break
        canonical_layer = (
            _canonical_archive_path(
                layer_path, max_path_bytes=budget.limits.max_path_bytes
            )
            if isinstance(layer_path, str)
            else None
        )
        if canonical_layer is None:
            budget.diagnostic(
                "invalid-layer-reference",
                f"{location}.Layers[{layer_ordinal}]",
                "Docker layer path is not bounded and safe",
            )
            continue
        member = index.members.get(canonical_layer)
        if member is None:
            budget.diagnostic(
                "missing-layer",
                f"{location}.Layers[{layer_ordinal}]",
                "referenced Docker layer is absent or ambiguous",
            )
        diff_id = (
            runtime.diff_ids[layer_ordinal]
            if layer_ordinal < len(runtime.diff_ids)
            else None
        )
        layers.append(
            ContainerLayerMetadata(
                ordinal=layer_ordinal,
                digest=diff_id,
                digest_basis="rootfs-diff-id" if diff_id is not None else None,
                media_type="application/vnd.docker.image.rootfs.diff.tar",
                declared_size=None,
                archive_member_size=member.size if member is not None else None,
                archive_path=canonical_layer,
            )
        )
    anchor = {
        "layout": "docker-save",
        "ordinal": ordinal,
        "config_digest": config_digest,
        "references": references,
    }
    return _image_from_runtime(
        image_id=stable_digest(anchor),
        layout="docker-save",
        references=references,
        image_digest=config_digest,
        digest_basis="configuration-content",
        manifest_media_type=None,
        config_digest=config_digest,
        runtime=runtime,
        platform_fallback=None,
        layers=tuple(layers),
    )


def _analyse_oci_archive(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    budget: _Budget,
) -> tuple[str | None, tuple[ContainerImageMetadata, ...]]:
    layout, _ = _read_required_layout_document(
        archive, index, "oci-layout", budget, role="layout"
    )
    if not isinstance(layout, dict):
        raise _InvalidDocument("oci-layout must be an object")
    layout_version = _bounded_text(
        layout.get("imageLayoutVersion"), budget, "oci-layout.imageLayoutVersion"
    )
    if layout_version is None:
        budget.diagnostic(
            "missing-layout-version",
            "oci-layout",
            "OCI layout lacks a bounded imageLayoutVersion",
        )
    root_index, _ = _read_required_layout_document(
        archive, index, "index.json", budget, role="index"
    )
    if not isinstance(root_index, dict):
        raise _InvalidDocument("index.json must be an object")
    images: list[ContainerImageMetadata] = []
    _walk_oci_index(
        archive,
        index,
        root_index,
        budget,
        images,
        inherited_references=(),
        depth=0,
        location="index.json",
    )
    return layout_version, tuple(images)


def _walk_oci_index(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    value: Mapping[str, Any],
    budget: _Budget,
    images: list[ContainerImageMetadata],
    *,
    inherited_references: tuple[str, ...],
    depth: int,
    location: str,
) -> None:
    if depth > budget.limits.max_descriptor_depth:
        budget.limits_hit.add("max_descriptor_depth")
        return
    manifests = value.get("manifests")
    if not isinstance(manifests, list):
        budget.diagnostic(
            "invalid-descriptor-list",
            location + ".manifests",
            "OCI index manifests must be an array",
        )
        return
    for ordinal, descriptor in enumerate(manifests):
        budget.check_deadline()
        descriptor_location = f"{location}.manifests[{ordinal}]"
        if not isinstance(descriptor, dict):
            budget.diagnostic(
                "invalid-descriptor",
                descriptor_location,
                "OCI descriptor must be an object",
            )
            continue
        digest = _descriptor_digest(descriptor, budget, descriptor_location)
        media_type = _bounded_text(
            descriptor.get("mediaType"), budget, descriptor_location + ".mediaType"
        )
        references = tuple(
            sorted(
                set(
                    (*inherited_references, *_descriptor_references(descriptor, budget))
                )
            )
        )
        if digest is None:
            continue
        if media_type not in _OCI_INDEX_MEDIA_TYPES | _OCI_MANIFEST_MEDIA_TYPES:
            budget.diagnostic(
                "unsupported-descriptor-media-type",
                descriptor_location,
                "OCI descriptor is not a supported image manifest or image index",
            )
            continue
        try:
            document, payload = _read_oci_blob(
                archive,
                index,
                descriptor,
                digest,
                budget,
                descriptor_location,
                role="index" if media_type in _OCI_INDEX_MEDIA_TYPES else "manifest",
            )
        except _InvalidDocument:
            continue
        if not isinstance(document, dict):
            budget.diagnostic(
                "invalid-descriptor-document",
                descriptor_location,
                "referenced OCI JSON document must be an object",
            )
            continue
        if media_type in _OCI_INDEX_MEDIA_TYPES:
            _walk_oci_index(
                archive,
                index,
                document,
                budget,
                images,
                inherited_references=references,
                depth=depth + 1,
                location=f"blob:{digest}",
            )
            continue
        if not _allow_image(budget):
            return
        image = _oci_image(
            archive,
            index,
            document,
            payload,
            descriptor,
            digest,
            references,
            budget,
            descriptor_location,
        )
        if image is not None:
            images.append(image)


def _oci_image(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    manifest: Mapping[str, Any],
    manifest_payload: bytes,
    manifest_descriptor: Mapping[str, Any],
    manifest_digest: str,
    references: tuple[str, ...],
    budget: _Budget,
    location: str,
) -> ContainerImageMetadata | None:
    if hashlib.sha256(manifest_payload).hexdigest() != manifest_digest.split(":", 1)[1]:
        return None
    raw_config_descriptor = manifest.get("config")
    if not isinstance(raw_config_descriptor, dict):
        budget.diagnostic(
            "invalid-config-descriptor",
            location + ".config",
            "OCI image manifest lacks a configuration descriptor",
        )
        return None
    config_digest = _descriptor_digest(
        raw_config_descriptor, budget, location + ".config"
    )
    if config_digest is None:
        return None
    try:
        config, _ = _read_oci_blob(
            archive,
            index,
            raw_config_descriptor,
            config_digest,
            budget,
            location + ".config",
            role="config",
        )
    except _InvalidDocument:
        return None
    if not isinstance(config, dict):
        budget.diagnostic(
            "invalid-config-document",
            location + ".config",
            "OCI image configuration must be an object",
        )
        return None
    runtime = _runtime_metadata(config, budget, location + ".config")
    layers_value = manifest.get("layers")
    if not isinstance(layers_value, list):
        budget.diagnostic(
            "invalid-layer-list",
            location + ".layers",
            "OCI image layers must be an array",
        )
        layers_value = []
    layers: list[ContainerLayerMetadata] = []
    for ordinal, descriptor in enumerate(layers_value):
        if ordinal >= budget.limits.max_layers_per_image:
            budget.limits_hit.add("max_layers_per_image")
            break
        layer_location = f"{location}.layers[{ordinal}]"
        if not isinstance(descriptor, dict):
            budget.diagnostic(
                "invalid-layer-descriptor",
                layer_location,
                "OCI layer descriptor must be an object",
            )
            continue
        digest = _descriptor_digest(descriptor, budget, layer_location)
        media_type = _bounded_text(
            descriptor.get("mediaType"), budget, layer_location + ".mediaType"
        )
        declared_size = _nonnegative_integer(descriptor.get("size"))
        if descriptor.get("size") is not None and declared_size is None:
            budget.diagnostic(
                "invalid-descriptor-size",
                layer_location + ".size",
                "OCI descriptor size must be a non-negative integer",
            )
        archive_path = _blob_path(digest) if digest is not None else None
        member = index.members.get(archive_path) if archive_path is not None else None
        if archive_path is not None and member is None:
            budget.diagnostic(
                "missing-layer",
                layer_location,
                "referenced OCI layer blob is absent or ambiguous",
            )
        layers.append(
            ContainerLayerMetadata(
                ordinal=ordinal,
                digest=digest,
                digest_basis="descriptor" if digest is not None else None,
                media_type=media_type,
                declared_size=declared_size,
                archive_member_size=member.size if member is not None else None,
                archive_path=archive_path,
            )
        )
    raw_platform = manifest_descriptor.get("platform")
    platform: Mapping[str, Any] | None = None
    if isinstance(raw_platform, dict):
        platform = {
            key: bounded
            for key in ("architecture", "os", "variant")
            if (
                bounded := _bounded_text(
                    raw_platform.get(key), budget, location + f".platform.{key}"
                )
            )
            is not None
        }
    manifest_media_type = _bounded_text(
        manifest_descriptor.get("mediaType"), budget, location + ".mediaType"
    )
    anchor = {
        "layout": "oci-image-layout",
        "manifest_digest": manifest_digest,
        "references": references,
    }
    return _image_from_runtime(
        image_id=stable_digest(anchor),
        layout="oci-image-layout",
        references=references,
        image_digest=manifest_digest,
        digest_basis="manifest-descriptor",
        manifest_media_type=manifest_media_type,
        config_digest=config_digest,
        runtime=runtime,
        platform_fallback=platform,
        layers=tuple(layers),
    )


def _image_from_runtime(
    *,
    image_id: str,
    layout: str,
    references: tuple[str, ...],
    image_digest: str | None,
    digest_basis: str | None,
    manifest_media_type: str | None,
    config_digest: str | None,
    runtime: _RuntimeMetadata,
    platform_fallback: Mapping[str, Any] | None,
    layers: tuple[ContainerLayerMetadata, ...],
) -> ContainerImageMetadata:
    fallback_architecture = _plain_bounded_text(
        platform_fallback.get("architecture") if platform_fallback else None
    )
    fallback_os = _plain_bounded_text(
        platform_fallback.get("os") if platform_fallback else None
    )
    fallback_variant = _plain_bounded_text(
        platform_fallback.get("variant") if platform_fallback else None
    )
    architecture = runtime.architecture or fallback_architecture
    operating_system = runtime.os or fallback_os
    variant = runtime.variant or fallback_variant
    platform_basis = None
    if runtime.architecture or runtime.os or runtime.variant:
        platform_basis = "configuration"
    elif architecture or operating_system or variant:
        platform_basis = "manifest-descriptor"
    return ContainerImageMetadata(
        id=image_id,
        layout=layout,
        references=references,
        image_digest=image_digest,
        digest_basis=digest_basis,
        manifest_media_type=manifest_media_type,
        config_digest=config_digest,
        architecture=architecture,
        os=operating_system,
        variant=variant,
        platform_basis=platform_basis,
        created=runtime.created,
        entrypoint=runtime.entrypoint,
        cmd=runtime.cmd,
        env_keys=runtime.env_keys,
        working_dir=runtime.working_dir,
        user=runtime.user,
        ports=runtime.ports,
        volumes=runtime.volumes,
        layers=layers,
    )


def _runtime_metadata(
    document: Mapping[str, Any],
    budget: _Budget,
    location: str,
) -> _RuntimeMetadata:
    config = document.get("config")
    if not isinstance(config, dict):
        if config is not None:
            budget.diagnostic(
                "invalid-runtime-config",
                location + ".config",
                "image runtime configuration must be an object",
            )
        config = {}
    architecture = _bounded_text(
        document.get("architecture"), budget, location + ".architecture"
    )
    operating_system = _bounded_text(document.get("os"), budget, location + ".os")
    variant = _bounded_text(document.get("variant"), budget, location + ".variant")
    created = _bounded_text(document.get("created"), budget, location + ".created")
    entrypoint = _command_arguments(
        config.get("Entrypoint"),
        budget,
        location + ".config.Entrypoint",
    )
    cmd = _command_arguments(
        config.get("Cmd"),
        budget,
        location + ".config.Cmd",
    )
    env_keys = _environment_keys(
        config.get("Env"), budget, location + ".config.Env"
    )
    working_dir = _bounded_text(
        config.get("WorkingDir"), budget, location + ".config.WorkingDir"
    )
    user = _bounded_text(config.get("User"), budget, location + ".config.User")
    ports = _bounded_mapping_keys(
        config.get("ExposedPorts"), budget, location + ".config.ExposedPorts"
    )
    volumes = _bounded_mapping_keys(
        config.get("Volumes"), budget, location + ".config.Volumes"
    )
    rootfs = document.get("rootfs")
    diff_ids: tuple[str, ...] = ()
    if isinstance(rootfs, dict):
        raw_diff_ids = rootfs.get("diff_ids")
        if isinstance(raw_diff_ids, list):
            accepted = [item for item in raw_diff_ids if _valid_digest(item)]
            if len(accepted) != len(raw_diff_ids):
                budget.diagnostic(
                    "invalid-rootfs-diff-id",
                    location + ".rootfs.diff_ids",
                    "one or more rootfs diff IDs were invalid",
                )
            if len(accepted) > budget.limits.max_layers_per_image:
                budget.limits_hit.add("max_layers_per_image")
                accepted = accepted[: budget.limits.max_layers_per_image]
            diff_ids = tuple(accepted)
        elif raw_diff_ids is not None:
            budget.diagnostic(
                "invalid-rootfs-diff-ids",
                location + ".rootfs.diff_ids",
                "rootfs diff_ids must be an array",
            )
    return _RuntimeMetadata(
        architecture=architecture,
        os=operating_system,
        variant=variant,
        created=created,
        entrypoint=entrypoint,
        cmd=cmd,
        env_keys=env_keys,
        working_dir=working_dir,
        user=user,
        ports=ports,
        volumes=volumes,
        diff_ids=diff_ids,
    )


def _read_oci_blob(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    descriptor: Mapping[str, Any],
    digest: str,
    budget: _Budget,
    location: str,
    *,
    role: str,
) -> tuple[Any, bytes]:
    path = _blob_path(digest)
    assert path is not None
    if path in index.duplicates:
        budget.diagnostic(
            f"ambiguous-{role}-blob",
            location,
            f"referenced OCI {role} blob path is duplicated",
        )
        raise _InvalidDocument(f"ambiguous OCI {role} blob")
    if path not in index.members:
        budget.diagnostic(
            f"missing-{role}-blob",
            location,
            f"referenced OCI {role} blob is absent or not a regular file",
        )
        raise _InvalidDocument(f"missing OCI {role} blob")
    try:
        payload = _read_member_payload(archive, index, path, budget)
    except _InvalidDocument as error:
        budget.diagnostic(
            f"malformed-{role}-blob",
            location,
            f"referenced OCI {role} blob cannot be read as bounded JSON",
        )
        raise _InvalidDocument(f"malformed OCI {role} blob") from error
    actual_digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    if actual_digest != digest:
        budget.diagnostic(
            f"{role}-digest-mismatch",
            location,
            f"OCI {role} blob content does not match its descriptor digest",
        )
        raise _InvalidDocument(f"OCI {role} blob digest mismatch")
    declared_size = _nonnegative_integer(descriptor.get("size"))
    if declared_size is None:
        budget.diagnostic(
            f"invalid-{role}-size",
            location + ".size",
            f"OCI {role} descriptor size must be a non-negative integer",
        )
        raise _InvalidDocument(f"invalid OCI {role} descriptor size")
    elif declared_size is not None and declared_size != len(payload):
        budget.diagnostic(
            f"{role}-size-mismatch",
            location,
            f"OCI {role} blob size does not match its descriptor",
        )
        raise _InvalidDocument(f"OCI {role} blob size mismatch")
    try:
        value = _parse_json_payload(payload, budget.limits)
    except _InvalidDocument as error:
        budget.diagnostic(
            f"malformed-{role}-blob",
            location,
            f"referenced OCI {role} blob is not bounded strict JSON",
        )
        raise _InvalidDocument(f"malformed OCI {role} blob") from error
    return value, payload


def _read_required_layout_document(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    path: str,
    budget: _Budget,
    *,
    role: str,
) -> tuple[Any, bytes]:
    if path in index.duplicates:
        budget.diagnostic(
            f"ambiguous-{role}-document",
            path,
            f"required OCI {role} document path is duplicated",
        )
        raise _InvalidDocument(f"ambiguous OCI {role} document")
    if path not in index.members:
        budget.diagnostic(
            f"missing-{role}-document",
            path,
            f"required OCI {role} document is absent or not a regular file",
        )
        raise _InvalidDocument(f"missing OCI {role} document")
    try:
        return _read_json_member(archive, index, path, budget)
    except _InvalidDocument as error:
        budget.diagnostic(
            f"malformed-{role}-document",
            path,
            f"required OCI {role} document is not bounded strict JSON",
        )
        raise _InvalidDocument(f"malformed OCI {role} document") from error


def _read_json_member(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    path: str,
    budget: _Budget,
) -> tuple[Any, bytes]:
    payload = _read_member_payload(archive, index, path, budget)
    return _parse_json_payload(payload, budget.limits), payload


def _read_member_payload(
    archive: tarfile.TarFile,
    index: _ArchiveIndex,
    path: str,
    budget: _Budget,
) -> bytes:
    budget.check_deadline()
    if path in index.duplicates:
        raise _InvalidDocument("JSON member path is ambiguous")
    member = index.members.get(path)
    if member is None:
        raise _InvalidDocument("required JSON member is missing or not regular")
    if member.size > budget.limits.max_json_bytes:
        budget.limits_hit.add("max_json_bytes")
        raise _ContainerLimit("json-document-byte-limit")
    if budget.json_documents >= budget.limits.max_json_documents:
        budget.limits_hit.add("max_json_documents")
        raise _ContainerLimit("json-document-count-limit")
    if budget.json_bytes + member.size > budget.limits.max_total_json_bytes:
        budget.limits_hit.add("max_total_json_bytes")
        raise _ContainerLimit("total-json-byte-limit")
    handle = archive.extractfile(member)
    if handle is None:
        raise _InvalidDocument("required JSON member cannot be read")
    with handle:
        payload = handle.read(member.size + 1)
    budget.check_deadline()
    if len(payload) != member.size:
        raise _InvalidDocument("JSON member is truncated")
    budget.json_documents += 1
    budget.json_bytes += len(payload)
    return payload


def _parse_json_payload(payload: bytes, limits: ContainerInventoryLimits) -> Any:
    try:
        value = strict_json_loads(payload)
        _validate_document_shape(value, limits)
    except (RecursionError, UnicodeDecodeError, ValueError) as error:
        raise _InvalidDocument("JSON member is invalid") from error
    return value


def _validate_document_shape(value: Any, limits: ContainerInventoryLimits) -> None:
    nodes = 0
    aggregate_text_bytes = 0
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if nodes > limits.max_document_nodes:
            raise _InvalidDocument("JSON document node limit exceeded")
        if depth > limits.max_document_depth:
            raise _InvalidDocument("JSON document depth limit exceeded")
        if isinstance(current, str):
            encoded_size = len(current.encode("utf-8"))
            if encoded_size > limits.max_text_bytes:
                raise _InvalidDocument("JSON text value limit exceeded")
            aggregate_text_bytes += encoded_size
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, dict):
            for key, item in current.items():
                encoded_size = len(key.encode("utf-8"))
                if encoded_size > limits.max_text_bytes:
                    raise _InvalidDocument("JSON object key limit exceeded")
                aggregate_text_bytes += encoded_size
                pending.append((item, depth + 1))
        if aggregate_text_bytes > limits.max_aggregate_text_bytes:
            raise _InvalidDocument("JSON aggregate text limit exceeded")


def _descriptor_digest(
    descriptor: Mapping[str, Any], budget: _Budget, location: str
) -> str | None:
    digest = descriptor.get("digest")
    if not _valid_digest(digest):
        budget.diagnostic(
            "unsupported-descriptor-digest",
            location + ".digest",
            "only lowercase sha256 OCI descriptor digests are supported",
        )
        return None
    return digest


def _descriptor_references(
    descriptor: Mapping[str, Any], budget: _Budget
) -> tuple[str, ...]:
    annotations = descriptor.get("annotations")
    if not isinstance(annotations, dict):
        return ()
    reference = annotations.get("org.opencontainers.image.ref.name")
    if not isinstance(reference, str):
        return ()
    bounded = _bounded_text(reference, budget, "descriptor.annotations.ref.name")
    return (bounded,) if bounded is not None else ()


def _environment_keys(value: Any, budget: _Budget, location: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        budget.diagnostic(
            "invalid-environment",
            location,
            "environment metadata must be an array of KEY=value strings",
        )
        return ()
    keys: set[str] = set()
    for ordinal, item in enumerate(value):
        if ordinal >= budget.limits.max_runtime_items:
            budget.limits_hit.add("max_runtime_items")
            break
        if not isinstance(item, str):
            budget.diagnostic(
                "invalid-environment-entry",
                f"{location}[{ordinal}]",
                "environment entry must be text; its value was not retained",
            )
            continue
        key = item.partition("=")[0]
        if (
            not _ENV_KEY.fullmatch(key)
            or len(key.encode("utf-8")) > budget.limits.max_text_bytes
        ):
            budget.diagnostic(
                "invalid-environment-key",
                f"{location}[{ordinal}]",
                "environment key is invalid; its value was not retained",
            )
            continue
        keys.add(key)
    return tuple(sorted(keys))


def _command_arguments(
    value: Any,
    budget: _Budget,
    location: str,
) -> tuple[str, ...]:
    """Project command arguments while removing clear credential-shaped values."""

    arguments = _bounded_string_collection(
        value,
        budget,
        location,
        budget.limits.max_runtime_items,
    )
    projected: list[str] = []
    redact_next = False
    for ordinal, argument in enumerate(arguments):
        if redact_next:
            projected.append(_REDACTED_ARGUMENT)
            _record_command_redaction(budget, location, ordinal)
            redact_next = False
            continue
        assignment = _ENV_ASSIGNMENT.fullmatch(argument)
        if assignment is not None and _is_sensitive_assignment_key(
            assignment.group(1)
        ):
            projected.append(f"{assignment.group(1)}={_REDACTED_ARGUMENT}")
            _record_command_redaction(budget, location, ordinal)
            continue
        flag, separator, _ = argument.partition("=")
        normalised_flag = flag.casefold().replace("_", "-")
        if normalised_flag in _SENSITIVE_FLAGS:
            if separator:
                projected.append(f"{flag}={_REDACTED_ARGUMENT}")
                _record_command_redaction(budget, location, ordinal)
            else:
                projected.append(argument)
                redact_next = True
            continue
        projected.append(argument)
    return tuple(projected)


def _is_sensitive_assignment_key(value: str) -> bool:
    normalised = value.upper()
    return normalised in _SENSITIVE_ASSIGNMENT_KEYS or normalised.endswith(
        _SENSITIVE_ASSIGNMENT_SUFFIXES
    )


def _record_command_redaction(
    budget: _Budget,
    location: str,
    ordinal: int,
) -> None:
    budget.diagnostic(
        "command-secret-redacted",
        f"{location}[{ordinal}]",
        "credential-shaped command value was replaced; command metadata is partial",
    )


def _bounded_mapping_keys(
    value: Any, budget: _Budget, location: str
) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, dict):
        budget.diagnostic(
            "invalid-runtime-map",
            location,
            "runtime metadata field must be an object",
        )
        return ()
    keys = sorted(value)
    if len(keys) > budget.limits.max_runtime_items:
        budget.limits_hit.add("max_runtime_items")
        keys = keys[: budget.limits.max_runtime_items]
    accepted: list[str] = []
    for key in keys:
        bounded = _bounded_text(key, budget, location)
        if bounded is not None:
            accepted.append(bounded)
    return tuple(accepted)


def _bounded_string_collection(
    value: Any,
    budget: _Budget,
    location: str,
    limit: int,
) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        budget.diagnostic(
            "invalid-string-list", location, "metadata field must be an array of text"
        )
        return ()
    if len(value) > limit:
        if limit == budget.limits.max_references_per_image:
            budget.limits_hit.add("max_references_per_image")
        else:
            budget.limits_hit.add("max_runtime_items")
        value = value[:limit]
    accepted: list[str] = []
    for ordinal, item in enumerate(value):
        bounded = _bounded_text(item, budget, f"{location}[{ordinal}]")
        if bounded is not None:
            accepted.append(bounded)
    return tuple(accepted)


def _bounded_text(
    value: Any, budget: _Budget, location: str
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        budget.diagnostic(
            "invalid-text-field", location, "metadata field must be non-empty text"
        )
        return None
    if len(value.encode("utf-8")) > budget.limits.max_text_bytes:
        budget.diagnostic(
            "text-field-limit", location, "metadata field exceeds the text byte limit"
        )
        return None
    return value


def _plain_bounded_text(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    if len(value.encode("utf-8")) > 16 * 1024:
        return None
    return value


def _allow_image(budget: _Budget) -> bool:
    if budget.images >= budget.limits.max_images:
        budget.limits_hit.add("max_images")
        return False
    budget.images += 1
    return True


def _canonical_archive_path(value: Any, *, max_path_bytes: int) -> str | None:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    if "\\" in value or value.startswith("/") or _WINDOWS_DRIVE.match(value):
        return None
    try:
        if len(value.encode("utf-8")) > max_path_bytes:
            return None
    except UnicodeEncodeError:
        return None
    parts: list[str] = []
    for part in value.split("/"):
        if part in {"", "."}:
            continue
        if part == ".." or any(ord(character) < 32 for character in part):
            return None
        parts.append(part)
    if not parts:
        return None
    canonical = "/".join(parts)
    if len(canonical.encode("utf-8")) > max_path_bytes:
        return None
    return canonical


def _unsafe_text_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def _valid_digest(value: Any) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _blob_path(digest: str | None) -> str | None:
    if digest is None:
        return None
    match = _DIGEST.fullmatch(digest)
    if match is None:
        return None
    return "blobs/sha256/" + match.group(1)


def _digest_from_docker_config_path(path: str) -> str | None:
    basename = path.rsplit("/", 1)[-1]
    stem = basename[:-5] if basename.endswith(".json") else basename
    return "sha256:" + stem if _SHA256.fullmatch(stem) else None


def _nonnegative_integer(value: Any) -> int | None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > (2**63 - 1)
    ):
        return None
    return value


def _first_limit_reason(budget: _Budget) -> str | None:
    if not budget.limits_hit:
        return None
    return "configured-limit:" + sorted(budget.limits_hit)[0]


def _diagnostic_stop_reason(budget: _Budget) -> str:
    if budget.diagnostics and all(
        item.code == "command-secret-redacted" for item in budget.diagnostics
    ):
        return "sensitive-command-redaction"
    return "invalid-container-metadata"
