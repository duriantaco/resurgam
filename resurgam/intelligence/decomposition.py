"""Bounded archive decomposition into immutable case artifacts.

Archive member names are retained only as evidence data.  They are never used
as filesystem destinations, and extracted bytes stream directly into the
content-addressed artifact store.
"""

from __future__ import annotations

import math
import re
import stat
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Literal

from resurgam.intelligence.artifacts import Artifact, ArtifactStore


DecompositionStatus = Literal["complete", "partial", "unavailable", "failed"]

_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_ZIP_METHODS = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
    }
)
_ZIP_FORMATS = frozenset(
    {
        "android_apk",
        "android_app_bundle",
        "ios_ipa",
        "java_archive",
        "python_wheel",
        "zip",
    }
)
_TAR_FORMATS = frozenset({"docker_image_archive", "oci_image_archive", "tar"})


@dataclass(frozen=True)
class DecompositionLimits:
    """Global limits for one decomposition invocation."""

    max_depth: int = 1
    max_entries: int = 10_000
    max_member_bytes: int = 128 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024
    max_path_bytes: int = 4096
    max_expansion_ratio: float = 100.0
    timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        for name in (
            "max_depth",
            "max_entries",
            "max_member_bytes",
            "max_total_bytes",
            "max_path_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("max_expansion_ratio", "timeout_seconds"):
            value = getattr(self, name)
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not math.isfinite(float(value))
                or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")

    def to_dict(self) -> dict[str, int | float]:
        return {
            "max_depth": self.max_depth,
            "max_entries": self.max_entries,
            "max_member_bytes": self.max_member_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_path_bytes": self.max_path_bytes,
            "max_expansion_ratio": float(self.max_expansion_ratio),
            "timeout_seconds": float(self.timeout_seconds),
        }


@dataclass(frozen=True)
class DecomposedChild:
    """One regular archive member stored as an immutable child artifact."""

    ordinal: int
    member_path: str
    depth: int
    declared_size: int
    compressed_size: int | None
    artifact: Artifact = field(repr=False)
    object_created: bool = field(default=False, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "member_path": self.member_path,
            "depth": self.depth,
            "declared_size": self.declared_size,
            "compressed_size": self.compressed_size,
            "artifact": {
                "sha256": self.artifact.sha256,
                "size": self.artifact.size,
                "format": self.artifact.format,
                "media_type": self.artifact.media_type,
                "architecture": self.artifact.architecture,
                "identification": dict(self.artifact.properties),
            },
        }


@dataclass(frozen=True)
class SkippedMember:
    ordinal: int
    member_path: str
    reason: str
    declared_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "member_path": self.member_path,
            "reason": self.reason,
            "declared_size": self.declared_size,
        }


@dataclass(frozen=True)
class DecompositionResult:
    schema_version: str
    root_sha256: str
    analyzer: str
    analyzer_version: str
    archive_kind: str | None
    status: DecompositionStatus
    limits: DecompositionLimits
    entries_seen: int
    regular_entries_seen: int
    total_emitted_bytes: int
    children: tuple[DecomposedChild, ...] = ()
    skipped: tuple[SkippedMember, ...] = ()
    warnings: tuple[str, ...] = ()
    stop_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "root_sha256": self.root_sha256,
            "analyzer": {
                "name": self.analyzer,
                "version": self.analyzer_version,
            },
            "archive_kind": self.archive_kind,
            "status": self.status,
            "limits": self.limits.to_dict(),
            "counts": {
                "entries_seen": self.entries_seen,
                "regular_entries_seen": self.regular_entries_seen,
                "children_emitted": len(self.children),
                "members_skipped": len(self.skipped),
                "total_emitted_bytes": self.total_emitted_bytes,
            },
            "children": [child.to_dict() for child in self.children],
            "skipped": [member.to_dict() for member in self.skipped],
            "warnings": list(self.warnings),
            "stop_reason": self.stop_reason,
        }


class _ReadLimitExceeded(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class DecompositionBudget:
    """Mutable accounting shared by a bounded recursive decomposition run.

    The ordinary one-level API does not need to construct this object.  A
    recursive orchestrator supplies one budget to every layer so entry,
    expanded-byte, ratio, and deadline limits cannot reset at archive
    boundaries.
    """

    max_entries: int
    max_expanded_bytes: int
    deadline: float
    expanded_stop_reason: str = "total-expanded-byte-limit"
    entries_consumed: int = 0
    expanded_bytes_consumed: int = 0

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_entries, int)
            or isinstance(self.max_entries, bool)
            or self.max_entries < 1
        ):
            raise ValueError("max_entries must be a positive integer")
        if (
            not isinstance(self.max_expanded_bytes, int)
            or isinstance(self.max_expanded_bytes, bool)
            or self.max_expanded_bytes < 0
        ):
            raise ValueError("max_expanded_bytes must be a non-negative integer")
        if (
            not isinstance(self.deadline, (int, float))
            or isinstance(self.deadline, bool)
            or not math.isfinite(float(self.deadline))
        ):
            raise ValueError("deadline must be finite")
        if (
            not isinstance(self.expanded_stop_reason, str)
            or not self.expanded_stop_reason.strip()
            or "\x00" in self.expanded_stop_reason
        ):
            raise ValueError("expanded_stop_reason must be non-empty safe text")
        if self.entries_consumed != 0 or self.expanded_bytes_consumed != 0:
            raise ValueError("new decomposition budgets must start unconsumed")

    @property
    def entries_remaining(self) -> int:
        return self.max_entries - self.entries_consumed

    @property
    def expanded_bytes_remaining(self) -> int:
        return self.max_expanded_bytes - self.expanded_bytes_consumed

    def consume_entry(self) -> bool:
        if self.entries_remaining < 1:
            return False
        self.entries_consumed += 1
        return True

    def consume_expanded_bytes(self, count: int) -> None:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("expanded byte count must be a non-negative integer")
        if count > self.expanded_bytes_remaining:
            self.expanded_bytes_consumed = self.max_expanded_bytes
            raise _ReadLimitExceeded(self.expanded_stop_reason)
        self.expanded_bytes_consumed += count


class _BoundedMemberReader:
    def __init__(
        self,
        stream: BinaryIO,
        *,
        byte_limit: int,
        deadline: float,
        monotonic: Callable[[], float],
        on_bytes_read: Callable[[int], None] | None = None,
        precharged_bytes: int = 0,
    ) -> None:
        if precharged_bytes < 0:
            raise ValueError("precharged_bytes cannot be negative")
        self._stream = stream
        self._byte_limit = byte_limit
        self._deadline = deadline
        self._monotonic = monotonic
        self._on_bytes_read = on_bytes_read
        self._precharged_bytes = precharged_bytes
        self._read = 0

    def read(self, size: int = -1) -> bytes:
        if self._monotonic() > self._deadline:
            raise _ReadLimitExceeded("timeout")
        remaining_with_probe = self._byte_limit - self._read + 1
        requested = (
            remaining_with_probe if size < 0 else min(size, remaining_with_probe)
        )
        try:
            chunk = self._stream.read(requested)
        except Exception as error:
            if self._monotonic() > self._deadline:
                raise _ReadLimitExceeded("timeout") from error
            raise
        if self._monotonic() > self._deadline:
            raise _ReadLimitExceeded("timeout")
        if not isinstance(chunk, bytes):
            raise TypeError("archive member stream must return bytes")
        if self._on_bytes_read is not None:
            previously_unreserved = max(0, self._read - self._precharged_bytes)
            now_unreserved = max(
                0,
                self._read + len(chunk) - self._precharged_bytes,
            )
            self._on_bytes_read(now_unreserved - previously_unreserved)
        self._read += len(chunk)
        if self._read > self._byte_limit:
            raise _ReadLimitExceeded("expanded-byte-limit")
        return chunk


class _DeadlineFile:
    """Check a cooperative deadline around archive-container file operations."""

    def __init__(
        self,
        stream: BinaryIO,
        *,
        deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._stream = stream
        self._deadline = deadline
        self._monotonic = monotonic

    def _check(self) -> None:
        if self._monotonic() > self._deadline:
            raise _ReadLimitExceeded("timeout")

    def _perform(self, operation: Callable[..., Any], *args: Any) -> Any:
        self._check()
        try:
            value = operation(*args)
        except Exception as error:
            try:
                self._check()
            except _ReadLimitExceeded as timeout:
                raise timeout from error
            raise
        self._check()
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

    @property
    def name(self) -> str:
        return str(getattr(self._stream, "name", "<archive>"))


def decompose_artifact(
    artifact: Artifact,
    store: ArtifactStore,
    *,
    limits: DecompositionLimits | None = None,
    monotonic: Callable[[], float] | None = None,
    budget: DecompositionBudget | None = None,
) -> DecompositionResult:
    """Decompose one ZIP or TAR layer without executing or writing member paths."""

    selected_limits = limits or DecompositionLimits()
    timer = monotonic or time.monotonic
    if budget is not None and not isinstance(budget, DecompositionBudget):
        raise TypeError("budget must be a DecompositionBudget")
    deadline = (
        budget.deadline
        if budget is not None
        else timer() + selected_limits.timeout_seconds
    )
    if budget is None:
        ratio_limit = math.floor(artifact.size * selected_limits.max_expansion_ratio)
        expanded_limit = min(selected_limits.max_total_bytes, ratio_limit)
        budget = DecompositionBudget(
            max_entries=selected_limits.max_entries,
            max_expanded_bytes=expanded_limit,
            deadline=deadline,
            expanded_stop_reason=(
                "expansion-ratio-limit"
                if ratio_limit < selected_limits.max_total_bytes
                else "total-expanded-byte-limit"
            ),
        )
    if artifact.format in _ZIP_FORMATS:
        return _decompose_zip(
            artifact,
            store,
            limits=selected_limits,
            deadline=deadline,
            monotonic=timer,
            budget=budget,
        )
    if artifact.format in _TAR_FORMATS or artifact.format == "gzip":
        return _decompose_tar(
            artifact,
            store,
            limits=selected_limits,
            deadline=deadline,
            monotonic=timer,
            budget=budget,
        )
    return DecompositionResult(
        schema_version="resurgam.decomposition.v1",
        root_sha256=artifact.sha256,
        analyzer="archive.structure",
        analyzer_version="1",
        archive_kind=None,
        status="unavailable",
        limits=selected_limits,
        entries_seen=0,
        regular_entries_seen=0,
        total_emitted_bytes=0,
        stop_reason="not-a-supported-archive",
    )


def _decompose_zip(
    artifact: Artifact,
    store: ArtifactStore,
    *,
    limits: DecompositionLimits,
    deadline: float,
    monotonic: Callable[[], float],
    budget: DecompositionBudget,
) -> DecompositionResult:
    children: list[DecomposedChild] = []
    skipped: list[SkippedMember] = []
    warnings: list[str] = []
    entries_seen = 0
    regular_seen = 0
    total_bytes = 0
    attempted_bytes = 0
    stop_reason: str | None = None
    seen_names: dict[str, int] = {}
    try:
        with artifact.stored_path.open("rb") as archive_stream:
            bounded_archive = _DeadlineFile(
                archive_stream,
                deadline=deadline,
                monotonic=monotonic,
            )
            with zipfile.ZipFile(bounded_archive) as archive:
                infos = archive.infolist()
                for ordinal, info in enumerate(infos):
                    if ordinal >= limits.max_entries:
                        stop_reason = "entry-limit"
                        break
                    if monotonic() > deadline:
                        stop_reason = "timeout"
                        break
                    if not budget.consume_entry():
                        stop_reason = "entry-limit"
                        break
                    entries_seen += 1
                    path_reason = _unsafe_member_path(
                        info.filename,
                        limits.max_path_bytes,
                    )
                    if path_reason is not None:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.filename,
                                path_reason,
                                info.file_size,
                            )
                        )
                        continue
                    if info.is_dir():
                        continue
                    previous = seen_names.get(info.filename)
                    if previous is not None:
                        warnings.append(
                            f"duplicate member path at ordinals {previous} and "
                            f"{ordinal}: {info.filename}"
                        )
                    else:
                        seen_names[info.filename] = ordinal
                    reason = _zip_member_rejection(info, limits, attempted_bytes)
                    if reason not in {"symlink-member", "special-file-member"}:
                        regular_seen += 1
                    shared_rejection = False
                    if reason is None:
                        reason = _shared_budget_member_rejection(
                            budget,
                            info.file_size,
                        )
                        shared_rejection = reason is not None
                    if reason is not None:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.filename,
                                reason,
                                info.file_size,
                            )
                        )
                        if reason == "total-expanded-byte-limit" or shared_rejection:
                            stop_reason = reason
                            break
                        continue
                    remaining = limits.max_total_bytes - attempted_bytes
                    remaining = min(
                        remaining,
                        budget.expanded_bytes_remaining,
                    )
                    budget.consume_expanded_bytes(info.file_size)
                    attempted_bytes += info.file_size
                    try:
                        with archive.open(info, "r") as member:
                            bounded = _BoundedMemberReader(
                                member,
                                byte_limit=min(
                                    info.file_size,
                                    limits.max_member_bytes,
                                    remaining,
                                ),
                                deadline=deadline,
                                monotonic=monotonic,
                                on_bytes_read=budget.consume_expanded_bytes,
                                precharged_bytes=info.file_size,
                            )
                            ingested = store.ingest_stream_with_status(
                                bounded,
                                source_name=info.filename,
                                expected_size=info.file_size,
                                max_bytes=max(
                                    1,
                                    min(
                                        info.file_size,
                                        limits.max_member_bytes,
                                        remaining,
                                    ),
                                ),
                            )
                    except _ReadLimitExceeded as error:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.filename,
                                error.reason,
                                info.file_size,
                            )
                        )
                        stop_reason = error.reason
                        break
                    except (
                        EOFError,
                        NotImplementedError,
                        OSError,
                        RuntimeError,
                        ValueError,
                        zipfile.BadZipFile,
                    ) as error:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.filename,
                                f"member-read-error:{type(error).__name__}",
                                info.file_size,
                            )
                        )
                        continue
                    child = DecomposedChild(
                        ordinal=ordinal,
                        member_path=info.filename,
                        depth=1,
                        declared_size=info.file_size,
                        compressed_size=info.compress_size,
                        artifact=ingested.artifact,
                        object_created=ingested.created,
                    )
                    children.append(child)
                    total_bytes += child.artifact.size
    except _ReadLimitExceeded as error:
        return _stopped_result(
            artifact,
            limits,
            archive_kind="zip",
            reason=error.reason,
            children=tuple(children),
            skipped=tuple(skipped),
            entries_seen=entries_seen,
            regular_seen=regular_seen,
            total_bytes=total_bytes,
            warnings=tuple(warnings),
        )
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        return _failed_result(
            artifact,
            limits,
            archive_kind="zip",
            reason=f"archive-read-error:{type(error).__name__}",
            children=tuple(children),
            skipped=tuple(skipped),
            entries_seen=entries_seen,
            regular_seen=regular_seen,
            total_bytes=total_bytes,
            warnings=tuple(warnings),
        )
    status: DecompositionStatus = (
        "partial" if skipped or stop_reason is not None else "complete"
    )
    return DecompositionResult(
        schema_version="resurgam.decomposition.v1",
        root_sha256=artifact.sha256,
        analyzer="archive.structure",
        analyzer_version="1",
        archive_kind="zip",
        status=status,
        limits=limits,
        entries_seen=entries_seen,
        regular_entries_seen=regular_seen,
        total_emitted_bytes=total_bytes,
        children=tuple(children),
        skipped=tuple(skipped),
        warnings=tuple(warnings),
        stop_reason=stop_reason,
    )


def _decompose_tar(
    artifact: Artifact,
    store: ArtifactStore,
    *,
    limits: DecompositionLimits,
    deadline: float,
    monotonic: Callable[[], float],
    budget: DecompositionBudget,
) -> DecompositionResult:
    children: list[DecomposedChild] = []
    skipped: list[SkippedMember] = []
    warnings: list[str] = []
    entries_seen = 0
    regular_seen = 0
    total_bytes = 0
    attempted_bytes = 0
    stop_reason: str | None = None
    seen_names: dict[str, int] = {}
    try:
        with artifact.stored_path.open("rb") as archive_stream:
            bounded_archive = _DeadlineFile(
                archive_stream,
                deadline=deadline,
                monotonic=monotonic,
            )
            with tarfile.open(fileobj=bounded_archive, mode="r:*") as archive:
                for ordinal, info in enumerate(archive):
                    if ordinal >= limits.max_entries:
                        stop_reason = "entry-limit"
                        break
                    if monotonic() > deadline:
                        stop_reason = "timeout"
                        break
                    if not budget.consume_entry():
                        stop_reason = "entry-limit"
                        break
                    entries_seen += 1
                    path_reason = _unsafe_member_path(info.name, limits.max_path_bytes)
                    if path_reason is not None:
                        skipped.append(
                            SkippedMember(ordinal, info.name, path_reason, info.size)
                        )
                        continue
                    if info.isdir():
                        continue
                    previous = seen_names.get(info.name)
                    if previous is not None:
                        warnings.append(
                            f"duplicate member path at ordinals {previous} and "
                            f"{ordinal}: {info.name}"
                        )
                    else:
                        seen_names[info.name] = ordinal
                    if not info.isreg():
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                _tar_special_reason(info),
                                info.size,
                            )
                        )
                        continue
                    if info.issparse():
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                "sparse-member",
                                info.size,
                            )
                        )
                        continue
                    regular_seen += 1
                    if info.size > limits.max_member_bytes:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                "member-expanded-byte-limit",
                                info.size,
                            )
                        )
                        continue
                    budget_reason = _shared_budget_member_rejection(
                        budget,
                        info.size,
                    )
                    if budget_reason is not None:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                budget_reason,
                                info.size,
                            )
                        )
                        stop_reason = budget_reason
                        break
                    remaining = limits.max_total_bytes - attempted_bytes
                    remaining = min(
                        remaining,
                        budget.expanded_bytes_remaining,
                    )
                    ratio_remaining = _remaining_ratio_bytes(
                        artifact,
                        limits,
                        emitted_bytes=attempted_bytes,
                    )
                    if info.size > ratio_remaining:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                "expansion-ratio-limit",
                                info.size,
                            )
                        )
                        stop_reason = "expansion-ratio-limit"
                        break
                    if info.size > remaining:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                "total-expanded-byte-limit",
                                info.size,
                            )
                        )
                        stop_reason = "total-expanded-byte-limit"
                        break
                    budget.consume_expanded_bytes(info.size)
                    attempted_bytes += info.size
                    member = archive.extractfile(info)
                    if member is None:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                "member-unavailable",
                                info.size,
                            )
                        )
                        continue
                    try:
                        with member:
                            bounded = _BoundedMemberReader(
                                member,
                                byte_limit=min(
                                    info.size,
                                    limits.max_member_bytes,
                                    remaining,
                                    ratio_remaining,
                                ),
                                deadline=deadline,
                                monotonic=monotonic,
                                on_bytes_read=budget.consume_expanded_bytes,
                                precharged_bytes=info.size,
                            )
                            ingested = store.ingest_stream_with_status(
                                bounded,
                                source_name=info.name,
                                expected_size=info.size,
                                max_bytes=max(
                                    1,
                                    min(
                                        info.size,
                                        limits.max_member_bytes,
                                        remaining,
                                        ratio_remaining,
                                    ),
                                ),
                            )
                    except _ReadLimitExceeded as error:
                        skipped.append(
                            SkippedMember(ordinal, info.name, error.reason, info.size)
                        )
                        stop_reason = error.reason
                        break
                    except (EOFError, OSError, ValueError) as error:
                        skipped.append(
                            SkippedMember(
                                ordinal,
                                info.name,
                                f"member-read-error:{type(error).__name__}",
                                info.size,
                            )
                        )
                        continue
                    child = DecomposedChild(
                        ordinal=ordinal,
                        member_path=info.name,
                        depth=1,
                        declared_size=info.size,
                        compressed_size=None,
                        artifact=ingested.artifact,
                        object_created=ingested.created,
                    )
                    children.append(child)
                    total_bytes += child.artifact.size
    except _ReadLimitExceeded as error:
        return _stopped_result(
            artifact,
            limits,
            archive_kind="tar",
            reason=error.reason,
            children=tuple(children),
            skipped=tuple(skipped),
            entries_seen=entries_seen,
            regular_seen=regular_seen,
            total_bytes=total_bytes,
            warnings=tuple(warnings),
        )
    except (EOFError, OSError, tarfile.TarError, ValueError) as error:
        return _failed_result(
            artifact,
            limits,
            archive_kind="tar",
            reason=f"archive-read-error:{type(error).__name__}",
            children=tuple(children),
            skipped=tuple(skipped),
            entries_seen=entries_seen,
            regular_seen=regular_seen,
            total_bytes=total_bytes,
            warnings=tuple(warnings),
        )
    status: DecompositionStatus = (
        "partial" if skipped or stop_reason is not None else "complete"
    )
    return DecompositionResult(
        schema_version="resurgam.decomposition.v1",
        root_sha256=artifact.sha256,
        analyzer="archive.structure",
        analyzer_version="1",
        archive_kind="tar",
        status=status,
        limits=limits,
        entries_seen=entries_seen,
        regular_entries_seen=regular_seen,
        total_emitted_bytes=total_bytes,
        children=tuple(children),
        skipped=tuple(skipped),
        warnings=tuple(warnings),
        stop_reason=stop_reason,
    )


def _zip_member_rejection(
    info: zipfile.ZipInfo,
    limits: DecompositionLimits,
    emitted_bytes: int,
) -> str | None:
    if info.flag_bits & 0x1:
        return "encrypted-member"
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        return "symlink-member"
    file_type = stat.S_IFMT(mode)
    if file_type and not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
        return "special-file-member"
    if info.compress_type not in _ZIP_METHODS:
        return "unsupported-compression"
    if info.file_size > limits.max_member_bytes:
        return "member-expanded-byte-limit"
    if info.file_size > limits.max_total_bytes - emitted_bytes:
        return "total-expanded-byte-limit"
    compressed = info.compress_size
    ratio = (
        1.0
        if info.file_size == 0
        else float("inf")
        if compressed == 0
        else info.file_size / compressed
    )
    if ratio > limits.max_expansion_ratio:
        return "expansion-ratio-limit"
    return None


def _unsafe_member_path(value: str, maximum_bytes: int) -> str | None:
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
    parts = logical.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return "ambiguous-member-path"
    return None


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


def _remaining_ratio_bytes(
    artifact: Artifact,
    limits: DecompositionLimits,
    *,
    emitted_bytes: int,
) -> int:
    ratio_limit = math.floor(artifact.size * limits.max_expansion_ratio)
    return max(0, ratio_limit - emitted_bytes)


def _shared_budget_member_rejection(
    budget: DecompositionBudget,
    declared_size: int,
) -> str | None:
    if declared_size > budget.expanded_bytes_remaining:
        return budget.expanded_stop_reason
    return None


def _stopped_result(
    artifact: Artifact,
    limits: DecompositionLimits,
    *,
    archive_kind: str,
    reason: str,
    children: tuple[DecomposedChild, ...],
    skipped: tuple[SkippedMember, ...],
    entries_seen: int,
    regular_seen: int,
    total_bytes: int,
    warnings: tuple[str, ...],
) -> DecompositionResult:
    return DecompositionResult(
        schema_version="resurgam.decomposition.v1",
        root_sha256=artifact.sha256,
        analyzer="archive.structure",
        analyzer_version="1",
        archive_kind=archive_kind,
        status="partial",
        limits=limits,
        entries_seen=entries_seen,
        regular_entries_seen=regular_seen,
        total_emitted_bytes=total_bytes,
        children=children,
        skipped=skipped,
        warnings=warnings,
        stop_reason=reason,
    )


def _failed_result(
    artifact: Artifact,
    limits: DecompositionLimits,
    *,
    archive_kind: str | None,
    reason: str,
    children: tuple[DecomposedChild, ...] = (),
    skipped: tuple[SkippedMember, ...] = (),
    entries_seen: int = 0,
    regular_seen: int = 0,
    total_bytes: int = 0,
    warnings: tuple[str, ...] = (),
) -> DecompositionResult:
    return DecompositionResult(
        schema_version="resurgam.decomposition.v1",
        root_sha256=artifact.sha256,
        analyzer="archive.structure",
        analyzer_version="1",
        archive_kind=archive_kind,
        status="failed",
        limits=limits,
        entries_seen=entries_seen,
        regular_entries_seen=regular_seen,
        total_emitted_bytes=total_bytes,
        children=children,
        skipped=skipped,
        warnings=warnings,
        stop_reason=reason,
    )


def created_object_paths(result: DecompositionResult) -> tuple[Path, ...]:
    """Return newly published CAS objects so a failed graph commit can clean up."""

    return tuple(
        child.artifact.stored_path for child in result.children if child.object_created
    )


__all__ = [
    "DecomposedChild",
    "DecompositionBudget",
    "DecompositionLimits",
    "DecompositionResult",
    "SkippedMember",
    "created_object_paths",
    "decompose_artifact",
]
