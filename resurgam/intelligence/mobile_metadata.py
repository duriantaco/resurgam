"""Bounded, dependency-free metadata inventory for mobile app archives.

The analyzer treats every archive member as untrusted evidence.  It never
extracts members, executes app code, imports package code, validates a signing
identity, or infers runtime behaviour.  IPA ``Info.plist`` documents are
decoded with the Python standard library.  Android manifests and resources are
reported as opaque files because APK binary XML and AAB protobuf decoding need
a dedicated parser.
"""

from __future__ import annotations

import hashlib
import math
import plistlib
import re
import stat
import struct
import time
import zipfile
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from resurgam._json import stable_digest


MOBILE_METADATA_SCHEMA = "resurgam.mobile-metadata.v1"
MOBILE_METADATA_LIMITS_SCHEMA = "resurgam.mobile-metadata-limits.v1"
MOBILE_METADATA_ANALYZER_NAME = "resurgam.mobile-metadata"
MOBILE_METADATA_ANALYZER_VERSION = "1"

MobileArtifactFormat = Literal["ios_ipa", "android_apk", "android_app_bundle"]
MobileStatus = Literal["complete", "partial", "failed"]

_FORMATS = frozenset({"ios_ipa", "android_apk", "android_app_bundle"})
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_TOP_LEVEL_IOS_PLIST = re.compile(r"^Payload/[^/]+\.app/Info\.plist\Z")
_IOS_EXTENSION_PLIST = re.compile(
    r"^Payload/[^/]+\.app/PlugIns/(?:[^/]+/)*[^/]+\.appex/Info\.plist\Z"
)
_APK_NATIVE_LIBRARY = re.compile(r"^lib/([^/]+)/([^/]+\.so)\Z")
_AAB_NATIVE_LIBRARY = re.compile(r"^([^/]+)/lib/([^/]+)/([^/]+\.so)\Z")
_APK_DEX = re.compile(r"^classes(?:[2-9]|[1-9][0-9]+)?\.dex\Z")
_AAB_DEX = re.compile(
    r"^([^/]+)/dex/(classes(?:[2-9]|[1-9][0-9]+)?\.dex)\Z"
)
_AAB_MANIFEST = re.compile(r"^([^/]+)/manifest/AndroidManifest\.xml\Z")
_ANDROID_SIGNATURE = re.compile(
    r"^META-INF/[^/]+\.(?:RSA|DSA|EC|SF)\Z", re.IGNORECASE
)
_ZIP_METHODS = frozenset(
    {
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
    }
)
_APK_SIGNING_MAGIC = b"APK Sig Block 42"
_APPLE_PLIST_DOCTYPE = (
    b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
)
_MACHO_MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xfe\xed\xfa\xcf": (">", True),
    b"\xcf\xfa\xed\xfe": ("<", True),
}
_LC_ENCRYPTION_INFO = 0x21
_LC_ENCRYPTION_INFO_64 = 0x2C


@dataclass(frozen=True, slots=True)
class MobileMetadataLimits:
    """Resource limits for one archive analysis invocation."""

    timeout_seconds: float = 10.0
    max_archive_entries: int = 10_000
    max_archive_metadata_bytes: int = 32 * 1024 * 1024
    max_archive_traversal_bytes: int = 1024 * 1024 * 1024
    max_member_bytes: int = 64 * 1024 * 1024
    max_metadata_document_bytes: int = 4 * 1024 * 1024
    max_total_read_bytes: int = 256 * 1024 * 1024
    max_path_bytes: int = 4_096
    max_expansion_ratio: float = 200.0
    max_reported_paths: int = 4_096
    max_skipped_records: int = 2_048
    max_metadata_documents: int = 256
    max_metadata_depth: int = 64
    max_metadata_nodes: int = 100_000
    max_text_bytes: int = 16 * 1024
    max_metadata_values: int = 4_096
    max_macho_load_commands: int = 4_096
    max_macho_command_bytes: int = 8 * 1024 * 1024

    schema_version: str = field(default=MOBILE_METADATA_LIMITS_SCHEMA, init=False)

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
            "max_member_bytes",
            "max_metadata_document_bytes",
            "max_total_read_bytes",
            "max_path_bytes",
            "max_reported_paths",
            "max_skipped_records",
            "max_metadata_documents",
            "max_metadata_depth",
            "max_metadata_nodes",
            "max_text_bytes",
            "max_metadata_values",
            "max_macho_load_commands",
            "max_macho_command_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_path_bytes > 4_096:
            raise ValueError("max_path_bytes cannot exceed the hard 4096-byte cap")
        if self.max_metadata_document_bytes > self.max_member_bytes:
            raise ValueError(
                "max_metadata_document_bytes cannot exceed max_member_bytes"
            )
        if self.max_macho_command_bytes > self.max_member_bytes:
            raise ValueError("max_macho_command_bytes cannot exceed max_member_bytes")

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
            "max_member_bytes": self.max_member_bytes,
            "max_metadata_document_bytes": self.max_metadata_document_bytes,
            "max_total_read_bytes": self.max_total_read_bytes,
            "max_path_bytes": self.max_path_bytes,
            "max_expansion_ratio": float(self.max_expansion_ratio),
            "max_reported_paths": self.max_reported_paths,
            "max_skipped_records": self.max_skipped_records,
            "max_metadata_documents": self.max_metadata_documents,
            "max_metadata_depth": self.max_metadata_depth,
            "max_metadata_nodes": self.max_metadata_nodes,
            "max_text_bytes": self.max_text_bytes,
            "max_metadata_values": self.max_metadata_values,
            "max_macho_load_commands": self.max_macho_load_commands,
            "max_macho_command_bytes": self.max_macho_command_bytes,
        }


@dataclass(frozen=True, slots=True)
class MobileMetadataResult:
    root_artifact_sha256: str
    artifact_format: MobileArtifactFormat
    platform: Literal["ios", "android"]
    packaging: Literal["ipa", "apk", "aab"]
    status: MobileStatus
    limits: MobileMetadataLimits
    entries_seen: int
    relevant_members_seen: int
    bytes_read: int
    application: Mapping[str, Any]
    metadata_documents: tuple[Mapping[str, Any], ...]
    extensions: tuple[Mapping[str, Any], ...]
    frameworks: tuple[Mapping[str, Any], ...]
    native_libraries: tuple[Mapping[str, Any], ...]
    dex_files: tuple[Mapping[str, Any], ...]
    android_modules: tuple[Mapping[str, Any], ...]
    security: Mapping[str, Any]
    gaps: tuple[str, ...]
    skipped: tuple[Mapping[str, Any], ...] = ()
    skipped_records_omitted: int = 0
    limits_hit: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    stop_reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "application", _freeze_json(self.application))
        for name in (
            "metadata_documents",
            "extensions",
            "frameworks",
            "native_libraries",
            "dex_files",
            "android_modules",
            "skipped",
        ):
            object.__setattr__(self, name, _freeze_json(getattr(self, name)))
        object.__setattr__(self, "security", _freeze_json(self.security))
        object.__setattr__(self, "gaps", tuple(self.gaps))
        object.__setattr__(self, "limits_hit", tuple(sorted(set(self.limits_hit))))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        if (
            not isinstance(self.skipped_records_omitted, int)
            or isinstance(self.skipped_records_omitted, bool)
            or self.skipped_records_omitted < 0
        ):
            raise ValueError("skipped_records_omitted must be a non-negative integer")

    @property
    def applicable(self) -> bool:
        return True

    @property
    def counts(self) -> dict[str, int]:
        return {
            "entries_seen": self.entries_seen,
            "relevant_members_seen": self.relevant_members_seen,
            "metadata_documents": len(self.metadata_documents),
            "extensions": len(self.extensions),
            "frameworks": len(self.frameworks),
            "native_libraries": len(self.native_libraries),
            "dex_files": len(self.dex_files),
            "android_modules": len(self.android_modules),
            "members_skipped": len(self.skipped),
            "skipped_records_omitted": self.skipped_records_omitted,
            "bytes_read": self.bytes_read,
        }

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MOBILE_METADATA_SCHEMA,
            "root_artifact_sha256": self.root_artifact_sha256,
            "artifact_format": self.artifact_format,
            "platform": self.platform,
            "packaging": self.packaging,
            "generator": {
                "name": MOBILE_METADATA_ANALYZER_NAME,
                "version": MOBILE_METADATA_ANALYZER_VERSION,
            },
            "status": self.status,
            "applicable": self.applicable,
            "limits": self.limits.to_dict(),
            "counts": self.counts,
            "application": _thaw_json(self.application),
            "metadata_documents": _thaw_json(self.metadata_documents),
            "extensions": _thaw_json(self.extensions),
            "frameworks": _thaw_json(self.frameworks),
            "native_libraries": _thaw_json(self.native_libraries),
            "dex_files": _thaw_json(self.dex_files),
            "android_modules": _thaw_json(self.android_modules),
            "security": _thaw_json(self.security),
            "gaps": list(self.gaps),
            "skipped": _thaw_json(self.skipped),
            "skipped_records_omitted": self.skipped_records_omitted,
            "limits_hit": list(self.limits_hit),
            "warnings": list(self.warnings),
            "stop_reason": self.stop_reason,
        }


@dataclass(frozen=True, slots=True)
class _Member:
    ordinal: int
    info: zipfile.ZipInfo = field(repr=False)

    @property
    def path(self) -> str:
        return self.info.filename


@dataclass(frozen=True, slots=True)
class _MemberRead:
    sha256: str
    payload: bytes
    retained_bytes: int


@dataclass(slots=True)
class _Budget:
    limits: MobileMetadataLimits
    deadline: float
    monotonic: Callable[[], float]
    bytes_read: int = 0
    paths_reported: int = 0
    metadata_documents: int = 0
    metadata_values: int = 0
    skipped_records_omitted: int = 0
    limits_hit: set[str] = field(default_factory=set)

    def check_deadline(self) -> None:
        if self.monotonic() > self.deadline:
            self.limits_hit.add("timeout")
            raise _DeadlineExceeded("timeout")

    def allow_path(self) -> bool:
        if self.paths_reported >= self.limits.max_reported_paths:
            self.limits_hit.add("reported-path-limit")
            return False
        self.paths_reported += 1
        return True

    def allow_document(self) -> bool:
        if self.metadata_documents >= self.limits.max_metadata_documents:
            self.limits_hit.add("metadata-document-limit")
            return False
        self.metadata_documents += 1
        return True

    def allow_value(self) -> bool:
        if self.metadata_values >= self.limits.max_metadata_values:
            self.limits_hit.add("metadata-value-limit")
            return False
        self.metadata_values += 1
        return True

    def record_skip(
        self,
        records: list[dict[str, Any]],
        record: dict[str, Any],
    ) -> None:
        if len(records) >= self.limits.max_skipped_records:
            self.skipped_records_omitted += 1
            self.limits_hit.add("skipped-record-limit")
            return
        records.append(record)


class _DeadlineExceeded(ValueError):
    pass


class _ArchiveLimit(ValueError):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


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

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._perform(self._stream.seek, offset, whence)

    def tell(self) -> int:
        return self._perform(self._stream.tell)

    def seekable(self) -> bool:
        return self._stream.seekable()

    def readable(self) -> bool:
        return self._stream.readable()


def analyse_mobile_artifact(
    artifact_path: Path,
    *,
    artifact_sha256: str,
    artifact_format: MobileArtifactFormat,
    limits: MobileMetadataLimits | None = None,
    monotonic: Callable[[], float] | None = None,
) -> MobileMetadataResult:
    """Inventory one IPA, APK, or AAB without extracting or executing it."""

    selected_limits = limits or MobileMetadataLimits()
    if not isinstance(selected_limits, MobileMetadataLimits):
        raise TypeError("limits must be MobileMetadataLimits")
    if not _SHA256.fullmatch(artifact_sha256):
        raise ValueError("artifact_sha256 must be lowercase SHA-256")
    if artifact_format not in _FORMATS:
        raise ValueError("artifact_format is outside the mobile analyzer route")
    source = Path(artifact_path)
    try:
        source_status = source.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect mobile analyzer input: {error}") from error
    if stat.S_ISLNK(source_status.st_mode) or not stat.S_ISREG(source_status.st_mode):
        raise ValueError("mobile analyzer input must be a regular file")

    timer = monotonic or time.monotonic
    budget = _Budget(
        selected_limits,
        timer() + selected_limits.timeout_seconds,
        timer,
    )
    platform: Literal["ios", "android"] = (
        "ios" if artifact_format == "ios_ipa" else "android"
    )
    packaging: Literal["ipa", "apk", "aab"] = {
        "ios_ipa": "ipa",
        "android_apk": "apk",
        "android_app_bundle": "aab",
    }[artifact_format]
    application = _empty_application(platform)
    metadata_documents: list[dict[str, Any]] = []
    extensions: list[dict[str, Any]] = []
    frameworks: list[dict[str, Any]] = []
    native_libraries: list[dict[str, Any]] = []
    dex_files: list[dict[str, Any]] = []
    android_modules: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    warnings: list[str] = []
    gaps = set(_base_gaps(artifact_format))
    status: MobileStatus = "complete"
    stop_reason: str | None = None
    entries_seen = 0
    relevant_members_seen = 0
    signing_evidence: list[dict[str, Any]] = []
    encrypted_member_evidence: list[dict[str, Any]] = []
    executable_encryption: dict[str, Any] = {
        "status": "unknown",
        "basis": None,
        "evidence": None,
    }

    try:
        budget.check_deadline()
        declared_entries, central_bytes, central_offset = _zip_directory_metadata(
            source,
            limits=selected_limits,
            budget=budget,
        )
        budget.check_deadline()
    except _DeadlineExceeded:
        return _failed_result(
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            platform=platform,
            packaging=packaging,
            limits=selected_limits,
            application=application,
            gaps=gaps,
            warning="mobile archive preflight exceeded its deadline",
            stop_reason="timeout",
            limits_hit=("timeout",),
        )
    except _ArchiveLimit as error:
        budget.limits_hit.add(error.reason)
        return _failed_or_partial_preflight(
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            platform=platform,
            packaging=packaging,
            limits=selected_limits,
            application=application,
            gaps=gaps,
            warning=error.message,
            stop_reason=error.reason,
            limits_hit=tuple(sorted(budget.limits_hit)),
        )
    except (OSError, ValueError) as error:
        return _failed_result(
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            platform=platform,
            packaging=packaging,
            limits=selected_limits,
            application=application,
            gaps=gaps,
            warning=f"ZIP preflight failed: {type(error).__name__}",
            stop_reason=f"archive-preflight-error:{type(error).__name__}",
            limits_hit=tuple(sorted(budget.limits_hit)),
        )
    if declared_entries > selected_limits.max_archive_entries:
        return _failed_or_partial_preflight(
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            platform=platform,
            packaging=packaging,
            limits=selected_limits,
            application=application,
            gaps=gaps,
            warning=(
                "ZIP entry count exceeds the configured archive-entry limit "
                f"({declared_entries} > {selected_limits.max_archive_entries})"
            ),
            stop_reason="archive-entry-limit",
            limits_hit=("archive-entry-limit",),
        )
    if central_bytes > selected_limits.max_archive_metadata_bytes:
        return _failed_or_partial_preflight(
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            platform=platform,
            packaging=packaging,
            limits=selected_limits,
            application=application,
            gaps=gaps,
            warning=(
                "ZIP central directory exceeds the configured metadata limit "
                f"({central_bytes} > {selected_limits.max_archive_metadata_bytes})"
            ),
            stop_reason="archive-metadata-byte-limit",
            limits_hit=("archive-metadata-byte-limit",),
        )

    try:
        with source.open("rb") as raw:
            bounded_source = _DeadlineFile(
                raw,
                deadline=budget.deadline,
                monotonic=timer,
            )
            with zipfile.ZipFile(bounded_source) as archive:
                infos = archive.infolist()
                if len(infos) != declared_entries:
                    raise ValueError("ZIP entry count changed after preflight")
                members, entries_seen, traversal_stop = _discover_members(
                    infos,
                    budget,
                    skipped,
                )
                if traversal_stop is not None:
                    status = "partial"
                    stop_reason = traversal_stop

                member_by_path = {member.path: member for member in members}
                metadata_candidates = _metadata_candidates(members, artifact_format)
                structural = _structural_candidates(members, artifact_format)
                if artifact_format == "android_apk" and not any(
                    role == "android-manifest"
                    for _member, role in metadata_candidates
                ):
                    status = "partial"
                    warnings.append("APK has no unambiguous AndroidManifest.xml")
                    gaps.add("android-manifest-member-unavailable")
                if artifact_format == "android_app_bundle" and not any(
                    role == "android-module-manifest"
                    for _member, role in metadata_candidates
                ):
                    status = "partial"
                    warnings.append("AAB has no module AndroidManifest.xml")
                    gaps.add("android-module-manifests-unavailable")
                relevant_ordinals = {
                    member.ordinal for member, _role in metadata_candidates
                }
                for collection in structural.values():
                    relevant_ordinals.update(member.ordinal for member in collection)
                relevant_members_seen = len(relevant_ordinals)

                read_cache: dict[int, _MemberRead | str] = {}
                main_plists = [
                    member
                    for member, role in metadata_candidates
                    if role == "ios-main-info-plist"
                ]
                if artifact_format == "ios_ipa":
                    if len(main_plists) != 1:
                        status = "partial"
                        if not main_plists:
                            warnings.append("IPA has no unambiguous top-level Info.plist")
                            gaps.add("main-info-plist-unavailable")
                        else:
                            warnings.append(
                                "IPA has multiple top-level app Info.plist documents"
                            )
                            gaps.add("main-app-selection-ambiguous")

                for member, role in metadata_candidates:
                    if not budget.allow_document():
                        status = "partial"
                        stop_reason = stop_reason or "metadata-document-limit"
                        budget.record_skip(
                            skipped,
                            _skipped_member(member, "metadata-document-limit"),
                        )
                        continue
                    if not budget.allow_path():
                        status = "partial"
                        stop_reason = stop_reason or "reported-path-limit"
                        budget.record_skip(
                            skipped,
                            _skipped_member(member, "reported-path-limit"),
                        )
                        continue
                    if (
                        member.info.file_size
                        > selected_limits.max_metadata_document_bytes
                    ):
                        status = "partial"
                        stop_reason = stop_reason or "metadata-document-byte-limit"
                        budget.record_skip(
                            skipped,
                            _skipped_member(
                                member,
                                "metadata-document-byte-limit",
                            ),
                        )
                        continue
                    retained = _read_member(
                        archive,
                        member,
                        budget=budget,
                        archive_size=max(1, source_status.st_size),
                        retain_limit=selected_limits.max_metadata_document_bytes,
                        cache=read_cache,
                    )
                    if isinstance(retained, str):
                        status = "partial"
                        stop_reason = stop_reason or _limit_stop_reason(retained)
                        budget.record_skip(
                            skipped,
                            _skipped_member(member, retained),
                        )
                        continue
                    evidence = _member_evidence(member, retained)
                    document: dict[str, Any] = {
                        "role": role,
                        "parsed": False,
                        "encoding": "opaque",
                        "evidence": evidence,
                    }
                    if role.startswith("ios-"):
                        parsed, diagnostic, parser = _parse_plist(
                            retained.payload,
                            limits=selected_limits,
                            budget=budget,
                        )
                        document["parser"] = parser
                        if parser["encoding"] == "xml-plist":
                            gaps.add("xml-plist-not-schema-validated")
                        if parsed is None:
                            status = "partial"
                            document["diagnostic"] = diagnostic
                        else:
                            document["parsed"] = True
                            document["encoding"] = _plist_encoding(retained.payload)
                            if role == "ios-main-info-plist" and len(main_plists) == 1:
                                application = _ios_application(parsed, budget)
                                document["selected_as_main"] = True
                            elif role == "ios-extension-info-plist":
                                extensions.append(
                                    _ios_extension(parsed, evidence, budget)
                                )
                    else:
                        document["diagnostic"] = (
                            "Android manifest/config retained as opaque bytes; "
                            "binary XML/protobuf decoding is not implemented"
                        )
                    metadata_documents.append(document)

                if artifact_format == "ios_ipa" and main_plists and not any(
                    document["role"] == "ios-main-info-plist"
                    and document["parsed"]
                    for document in metadata_documents
                ):
                    gaps.add("main-info-plist-not-decoded")

                main_root = _main_app_root(main_plists)
                executable_member: _Member | None = None
                if main_root is not None and isinstance(
                    application.get("executable"), str
                ):
                    application["executable_path"] = (
                        f"{main_root}/{application['executable']}"
                    )
                executable_path = application.get("executable_path")
                if isinstance(executable_path, str):
                    executable_member = member_by_path.get(executable_path)
                    if executable_member is None:
                        gaps.add("declared-main-executable-member-not-found")
                    elif executable_member.ordinal not in relevant_ordinals:
                        relevant_ordinals.add(executable_member.ordinal)
                        relevant_members_seen = len(relevant_ordinals)

                frameworks = _framework_records(
                    members,
                    main_root=main_root,
                    budget=budget,
                )
                extensions = _merge_extension_paths(
                    extensions,
                    members,
                    main_root=main_root,
                    budget=budget,
                )

                fingerprint_members = sorted(
                    {
                        member.ordinal: member
                        for key in (
                            "native_libraries",
                            "dex_files",
                            "signing",
                            "encrypted",
                        )
                        for member in structural[key]
                    }.values(),
                    key=lambda item: (item.path, item.ordinal),
                )
                if executable_member is not None:
                    fingerprint_members.append(executable_member)
                    fingerprint_members.sort(key=lambda item: (item.path, item.ordinal))

                fingerprint_records: dict[int, dict[str, Any]] = {}
                content_prefixes: dict[int, bytes] = {}
                native_ordinals = {
                    member.ordinal for member in structural["native_libraries"]
                }
                dex_ordinals = {
                    member.ordinal for member in structural["dex_files"]
                }
                for member in fingerprint_members:
                    retained_limit = (
                        selected_limits.max_macho_command_bytes + 32
                        if member == executable_member
                        else 8
                        if member.ordinal in native_ordinals | dex_ordinals
                        else 0
                    )
                    member_read = _read_member(
                        archive,
                        member,
                        budget=budget,
                        archive_size=max(1, source_status.st_size),
                        retain_limit=retained_limit,
                        cache=read_cache,
                    )
                    if isinstance(member_read, str):
                        status = "partial"
                        stop_reason = stop_reason or _limit_stop_reason(member_read)
                        fingerprint_records[member.ordinal] = _member_evidence(
                            member,
                            None,
                            unavailable_reason=member_read,
                        )
                        continue
                    fingerprint_records[member.ordinal] = _member_evidence(
                        member,
                        member_read,
                    )
                    content_prefixes[member.ordinal] = member_read.payload

                native_libraries = _native_records(
                    structural["native_libraries"],
                    artifact_format,
                    fingerprint_records,
                    content_prefixes,
                    budget,
                )
                dex_files = _dex_records(
                    structural["dex_files"],
                    artifact_format,
                    fingerprint_records,
                    content_prefixes,
                    budget,
                )
                android_modules = _android_module_records(
                    metadata_candidates,
                    metadata_documents,
                    artifact_format,
                    budget,
                )

                for member in structural["signing"]:
                    if not budget.allow_path():
                        status = "partial"
                        stop_reason = stop_reason or "reported-path-limit"
                        break
                    signing_evidence.append(
                        {
                            "kind": _signing_kind(member.path, artifact_format),
                            "evidence": fingerprint_records.get(
                                member.ordinal,
                                _member_evidence(member, None),
                            ),
                        }
                    )
                if artifact_format == "android_apk":
                    marker = _apk_signing_block_evidence(
                        source,
                        central_offset=central_offset,
                        budget=budget,
                    )
                    if marker is not None:
                        signing_evidence.append(marker)

                for member in structural["encrypted"]:
                    if not budget.allow_path():
                        status = "partial"
                        stop_reason = stop_reason or "reported-path-limit"
                        break
                    encrypted_member_evidence.append(
                        _member_evidence(
                            member,
                            None,
                            unavailable_reason="encrypted-member",
                        )
                    )

                if executable_member is not None:
                    executable_read = read_cache.get(executable_member.ordinal)
                    if isinstance(executable_read, _MemberRead):
                        executable_encryption = _macho_encryption_posture(
                            executable_read.payload,
                            evidence=fingerprint_records[executable_member.ordinal],
                            limits=selected_limits,
                        )
                        if executable_encryption["status"] == "unknown":
                            gaps.add("main-executable-encryption-not-determined")
    except _DeadlineExceeded:
        status = "partial" if entries_seen else "failed"
        stop_reason = stop_reason or "timeout"
        warnings.append("mobile archive analysis exceeded its deadline")
    except (EOFError, OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        status = "partial" if entries_seen else "failed"
        stop_reason = stop_reason or f"archive-read-error:{type(error).__name__}"
        warnings.append(f"mobile archive analysis failed: {type(error).__name__}")

    if budget.limits_hit:
        status = "partial" if status != "failed" else status
        stop_reason = stop_reason or sorted(budget.limits_hit)[0]
    if skipped and status == "complete":
        status = "partial"
    signing_evidence.sort(key=_security_evidence_sort_key)
    encrypted_member_evidence.sort(key=lambda item: (item["path"], item["ordinal"]))
    security = {
        "signing": {
            "status": "evidence-present" if signing_evidence else "unknown",
            "validation": "not-performed",
            "evidence": signing_evidence,
        },
        "archive_member_encryption": {
            "status": "evidence-present" if encrypted_member_evidence else "unknown",
            "evidence": encrypted_member_evidence,
        },
        "main_executable_encryption": executable_encryption,
    }
    if not signing_evidence:
        gaps.add("signing-status-not-determined")
    if not encrypted_member_evidence:
        gaps.add("archive-member-encryption-not-evidenced")
    if artifact_format == "ios_ipa" and executable_encryption["status"] == "unknown":
        gaps.add("main-executable-encryption-not-determined")

    return MobileMetadataResult(
        root_artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        platform=platform,
        packaging=packaging,
        status=status,
        limits=selected_limits,
        entries_seen=entries_seen,
        relevant_members_seen=relevant_members_seen,
        bytes_read=budget.bytes_read,
        application=application,
        metadata_documents=tuple(
            sorted(
                metadata_documents,
                key=lambda item: (
                    item["evidence"]["path"],
                    item["evidence"]["ordinal"],
                ),
            )
        ),
        extensions=tuple(sorted(extensions, key=lambda item: item["path"])),
        frameworks=tuple(sorted(frameworks, key=lambda item: item["path"])),
        native_libraries=tuple(
            sorted(native_libraries, key=lambda item: item["path"])
        ),
        dex_files=tuple(sorted(dex_files, key=lambda item: item["path"])),
        android_modules=tuple(
            sorted(android_modules, key=lambda item: item["name"])
        ),
        security=security,
        gaps=tuple(sorted(gaps)),
        skipped=tuple(sorted(skipped, key=_skipped_sort_key)),
        skipped_records_omitted=budget.skipped_records_omitted,
        limits_hit=tuple(sorted(budget.limits_hit)),
        warnings=tuple(warnings),
        stop_reason=stop_reason,
    )


def _empty_application(platform: str) -> dict[str, Any]:
    return {
        "bundle_id": None,
        "name": None,
        "display_name": None,
        "version": None,
        "build_version": None,
        "minimum_os": None,
        "minimum_os_key": None,
        "executable": None,
        "executable_path": None,
        "url_schemes": [],
        "permissions": {
            "status": "unknown" if platform == "android" else "none-observed",
            "usage_description_keys": [],
            "note": (
                "Usage-description keys express requested purpose, not a granted "
                "runtime permission or signed entitlement."
            ),
        },
        "ats": {
            "status": "not-applicable" if platform == "android" else "not-declared",
            "allows_arbitrary_loads": None,
            "allows_arbitrary_loads_for_media": None,
            "allows_arbitrary_loads_in_web_content": None,
            "allows_local_networking": None,
            "exception_domains": [],
        },
        "background_modes": [],
        "device_families": [],
    }


def _base_gaps(artifact_format: str) -> tuple[str, ...]:
    common = {
        "cryptographic-signature-validity-not-verified",
        "runtime-behavior-not-observed",
        "reachability-and-exploitability-not-assessed",
    }
    if artifact_format == "ios_ipa":
        common.update(
            {
                "code-signing-entitlements-not-decoded",
                "provisioning-profile-not-decoded",
            }
        )
    else:
        common.update(
            {
                "android-manifest-permissions-and-components-not-decoded",
                "compiled-android-resources-not-decoded",
                "dex-bytecode-not-decompiled",
            }
        )
        if artifact_format == "android_app_bundle":
            common.add("aab-protobuf-metadata-not-decoded")
    return tuple(sorted(common))


def _zip_directory_metadata(
    path: Path,
    *,
    limits: MobileMetadataLimits,
    budget: _Budget,
) -> tuple[int, int, int]:
    size = path.stat().st_size
    tail_size = min(size, 65_557)
    with path.open("rb") as stream:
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
    if directory_bytes > limits.max_archive_metadata_bytes:
        raise _ArchiveLimit(
            "archive-metadata-byte-limit",
            "ZIP central directory exceeds the configured metadata limit "
            f"({directory_bytes} > {limits.max_archive_metadata_bytes})",
        )
    eocd_absolute_offset = size - tail_size + offset
    if directory_offset + directory_bytes != eocd_absolute_offset:
        raise ValueError("ZIP central directory does not end at the EOCD record")

    raw_entries = _scan_central_directory(
        path,
        directory_offset=directory_offset,
        directory_bytes=directory_bytes,
        limits=limits,
        budget=budget,
    )
    if raw_entries != total_entries or raw_entries != entries_on_disk:
        raise ValueError("ZIP EOCD entry count disagrees with the central directory")
    return raw_entries, directory_bytes, directory_offset


def _scan_central_directory(
    path: Path,
    *,
    directory_offset: int,
    directory_bytes: int,
    limits: MobileMetadataLimits,
    budget: _Budget,
) -> int:
    """Count central records from fixed headers before ``zipfile`` allocates."""

    consumed = 0
    entries = 0
    with path.open("rb") as stream:
        stream.seek(directory_offset)
        while consumed < directory_bytes:
            budget.check_deadline()
            remaining = directory_bytes - consumed
            if remaining < 46:
                raise ValueError("truncated ZIP central-directory record")
            header = stream.read(46)
            budget.check_deadline()
            if len(header) != 46 or header[:4] != b"PK\x01\x02":
                raise ValueError("unexpected ZIP central-directory record")
            filename_bytes, extra_bytes, comment_bytes = struct.unpack_from(
                "<HHH", header, 28
            )
            record_bytes = 46 + filename_bytes + extra_bytes + comment_bytes
            if record_bytes > remaining:
                raise ValueError("ZIP central-directory record exceeds its boundary")
            entries += 1
            if entries > limits.max_archive_entries:
                raise _ArchiveLimit(
                    "archive-entry-limit",
                    "ZIP central-directory entry count exceeds the configured "
                    f"archive-entry limit ({entries} > {limits.max_archive_entries})",
                )
            stream.seek(record_bytes - 46, 1)
            consumed += record_bytes
    if consumed != directory_bytes:
        raise ValueError("ZIP central-directory byte count is inconsistent")
    return entries


def _discover_members(
    infos: list[zipfile.ZipInfo],
    budget: _Budget,
    skipped: list[dict[str, Any]],
) -> tuple[list[_Member], int, str | None]:
    grouped: dict[str, list[_Member]] = defaultdict(list)
    traversal_bytes = 0
    entries_seen = 0
    stop_reason: str | None = None
    for ordinal, info in enumerate(infos):
        budget.check_deadline()
        entries_seen += 1
        if info.file_size < 0 or info.file_size > (
            budget.limits.max_archive_traversal_bytes - traversal_bytes
        ):
            stop_reason = "archive-traversal-byte-limit"
            budget.limits_hit.add(stop_reason)
            break
        traversal_bytes += info.file_size
        reason = _path_rejection(info.filename, budget.limits.max_path_bytes)
        if reason is not None:
            budget.record_skip(
                skipped,
                _unsafe_skipped(info.filename, ordinal, reason, info.file_size),
            )
            continue
        logical_path = info.filename[:-1] if info.filename.endswith("/") else info.filename
        grouped[logical_path].append(_Member(ordinal, info))

    members: list[_Member] = []
    for _logical_path, occurrences in sorted(grouped.items()):
        if len(occurrences) > 1:
            for member in occurrences:
                budget.record_skip(
                    skipped,
                    _skipped_member(member, "duplicate-member-path"),
                )
            continue
        member = occurrences[0]
        mode = (member.info.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)
        reason = None
        if member.info.is_dir() or stat.S_ISDIR(mode):
            continue
        if stat.S_ISLNK(mode):
            reason = "symlink-member"
        elif file_type and not stat.S_ISREG(mode):
            reason = "special-file-member"
        if reason is not None:
            budget.record_skip(skipped, _skipped_member(member, reason))
            continue
        members.append(member)
    members.sort(key=lambda item: (item.path, item.ordinal))
    return members, entries_seen, stop_reason


def _path_rejection(value: str, maximum_bytes: int) -> str | None:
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


def _metadata_candidates(
    members: list[_Member],
    artifact_format: str,
) -> list[tuple[_Member, str]]:
    candidates: list[tuple[_Member, str]] = []
    for member in members:
        path = member.path
        role: str | None = None
        if artifact_format == "ios_ipa":
            if _TOP_LEVEL_IOS_PLIST.fullmatch(path):
                role = "ios-main-info-plist"
            elif _IOS_EXTENSION_PLIST.fullmatch(path):
                role = "ios-extension-info-plist"
        elif artifact_format == "android_apk" and path == "AndroidManifest.xml":
            role = "android-manifest"
        elif artifact_format == "android_app_bundle":
            if _AAB_MANIFEST.fullmatch(path):
                role = "android-module-manifest"
            elif path == "BundleConfig.pb":
                role = "android-bundle-config"
        if role is not None:
            candidates.append((member, role))
    return sorted(candidates, key=lambda item: (item[0].path, item[0].ordinal))


def _structural_candidates(
    members: list[_Member],
    artifact_format: str,
) -> dict[str, list[_Member]]:
    result: dict[str, list[_Member]] = {
        "native_libraries": [],
        "dex_files": [],
        "signing": [],
        "encrypted": [],
    }
    for member in members:
        path = member.path
        if member.info.flag_bits & 0x1:
            result["encrypted"].append(member)
        if artifact_format == "ios_ipa":
            if path.endswith(".dylib") or _is_framework_binary(path):
                result["native_libraries"].append(member)
            if path.endswith("/_CodeSignature/CodeResources"):
                result["signing"].append(member)
            elif path.endswith("/embedded.mobileprovision"):
                result["signing"].append(member)
        else:
            native_match = (
                _APK_NATIVE_LIBRARY.fullmatch(path)
                if artifact_format == "android_apk"
                else _AAB_NATIVE_LIBRARY.fullmatch(path)
            )
            dex_match = (
                _APK_DEX.fullmatch(path)
                if artifact_format == "android_apk"
                else _AAB_DEX.fullmatch(path)
            )
            if native_match:
                result["native_libraries"].append(member)
            if dex_match:
                result["dex_files"].append(member)
            if _ANDROID_SIGNATURE.fullmatch(path):
                result["signing"].append(member)
    return result


def _read_member(
    archive: zipfile.ZipFile,
    member: _Member,
    *,
    budget: _Budget,
    archive_size: int,
    retain_limit: int,
    cache: dict[int, _MemberRead | str],
) -> _MemberRead | str:
    cached = cache.get(member.ordinal)
    if cached is not None:
        return cached
    info = member.info
    if info.flag_bits & 0x1:
        return "encrypted-member"
    if info.compress_type not in _ZIP_METHODS:
        return "unsupported-compression"
    if info.file_size > budget.limits.max_member_bytes:
        return "member-byte-limit"
    if info.file_size > budget.limits.max_total_read_bytes - budget.bytes_read:
        budget.limits_hit.add("total-read-byte-limit")
        return "total-read-byte-limit"
    if info.file_size > math.floor(archive_size * budget.limits.max_expansion_ratio):
        return "expansion-ratio-limit"
    ratio = (
        1.0
        if info.file_size == 0
        else float("inf")
        if info.compress_size == 0
        else info.file_size / info.compress_size
    )
    if ratio > budget.limits.max_expansion_ratio:
        return "expansion-ratio-limit"
    # Reserve the full declared output before decompression.  A corrupt stream,
    # CRC failure, or timeout cannot reclaim the invocation budget.
    budget.bytes_read += info.file_size
    digest = hashlib.sha256()
    retained = bytearray()
    read = 0
    try:
        budget.check_deadline()
        with archive.open(info, "r") as stream:
            while True:
                budget.check_deadline()
                chunk = stream.read(min(64 * 1024, info.file_size - read + 1))
                if not chunk:
                    break
                read += len(chunk)
                if read > info.file_size or read > budget.limits.max_member_bytes:
                    cache[member.ordinal] = "declared-size-mismatch"
                    return cache[member.ordinal]
                digest.update(chunk)
                if len(retained) < retain_limit:
                    retained.extend(chunk[: retain_limit - len(retained)])
        if read != info.file_size:
            cache[member.ordinal] = "declared-size-mismatch"
            return cache[member.ordinal]
    except _DeadlineExceeded:
        raise
    except (EOFError, OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        cache[member.ordinal] = f"member-read-error:{type(error).__name__}"
        return cache[member.ordinal]
    result = _MemberRead(digest.hexdigest(), bytes(retained), len(retained))
    cache[member.ordinal] = result
    return result


def _parse_plist(
    payload: bytes,
    *,
    limits: MobileMetadataLimits,
    budget: _Budget,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    diagnostic, parser = _plist_preflight(payload, limits=limits, budget=budget)
    if diagnostic is not None:
        return None, diagnostic, parser
    try:
        document = plistlib.loads(payload)
    except (OverflowError, TypeError, ValueError, plistlib.InvalidFileException):
        return None, "invalid-plist", parser
    if not isinstance(document, dict):
        return None, "plist-root-is-not-a-dictionary", parser
    try:
        _validate_metadata_tree(document, limits=limits, budget=budget)
    except (RecursionError, ValueError) as error:
        return None, str(error), parser
    return document, None, parser


def _plist_preflight(
    payload: bytes,
    *,
    limits: MobileMetadataLimits,
    budget: _Budget,
) -> tuple[str | None, dict[str, Any]]:
    budget.check_deadline()
    if payload.startswith(b"bplist00"):
        parser = {
            "implementation": "python-stdlib-plistlib",
            "encoding": "binary-plist",
            "preflight": "binary-trailer-and-offset-table-bounds",
            "schema_validation": "not-performed",
            "preparse_tree_limit": "binary-object-count-only",
            "postparse_limits": "depth-node-and-text-bounds",
        }
        if len(payload) < 40:
            return "truncated-binary-plist", parser
        trailer = payload[-32:]
        offset_width = trailer[6]
        reference_width = trailer[7]
        object_count = int.from_bytes(trailer[8:16], "big")
        top_object = int.from_bytes(trailer[16:24], "big")
        offset_table = int.from_bytes(trailer[24:32], "big")
        if offset_width not in {1, 2, 4, 8}:
            return "invalid-binary-plist-offset-width", parser
        if reference_width not in {1, 2, 4, 8}:
            return "invalid-binary-plist-reference-width", parser
        if object_count < 1 or object_count > limits.max_metadata_nodes:
            return "binary-plist-object-count-limit", parser
        if top_object >= object_count:
            return "invalid-binary-plist-top-object", parser
        if object_count - 1 >= 1 << (8 * reference_width):
            return "binary-plist-reference-width-too-small", parser
        table_bytes = object_count * offset_width
        trailer_offset = len(payload) - 32
        if (
            offset_table < 8
            or offset_table > trailer_offset
            or table_bytes > trailer_offset - offset_table
        ):
            return "invalid-binary-plist-offset-table", parser
        for index in range(object_count):
            start = offset_table + index * offset_width
            object_offset = int.from_bytes(
                payload[start : start + offset_width],
                "big",
            )
            if object_offset < 8 or object_offset >= offset_table:
                return "invalid-binary-plist-object-offset", parser
        return None, parser

    stripped = payload.lstrip()
    parser = {
        "implementation": "python-stdlib-plistlib",
        "encoding": "xml-plist",
        "preflight": (
            "bounded-bytes-only-canonical-apple-doctype-allowed-"
            "entity-declarations-rejected"
        ),
        "schema_validation": "not-performed",
        "preparse_tree_limit": "unavailable-in-stdlib-plistlib",
        "postparse_limits": "depth-node-and-text-bounds",
    }
    if not (stripped.startswith(b"<?xml") or stripped.startswith(b"<plist")):
        parser["encoding"] = "unknown"
        parser["preflight"] = "unsupported-encoding"
        return "unsupported-plist-encoding", parser
    without_standard_doctype = payload.replace(_APPLE_PLIST_DOCTYPE, b"", 1)
    folded = without_standard_doctype.upper()
    if b"<!DOCTYPE" in folded or b"<!ENTITY" in folded:
        return "xml-plist-declarations-unsupported", parser
    return None, parser


def _validate_metadata_tree(
    document: Any,
    *,
    limits: MobileMetadataLimits,
    budget: _Budget,
) -> None:
    nodes = 0
    stack: list[tuple[Any, int]] = [(document, 0)]
    while stack:
        budget.check_deadline()
        value, depth = stack.pop()
        nodes += 1
        if nodes > limits.max_metadata_nodes:
            budget.limits_hit.add("metadata-node-limit")
            raise ValueError("metadata-node-limit")
        if depth > limits.max_metadata_depth:
            budget.limits_hit.add("metadata-depth-limit")
            raise ValueError("metadata-depth-limit")
        if isinstance(value, str):
            try:
                encoded = value.encode("utf-8")
            except UnicodeEncodeError as error:
                raise ValueError("invalid-unicode-metadata-text") from error
            if len(encoded) > limits.max_text_bytes:
                raise ValueError("metadata-text-byte-limit")
        elif isinstance(value, Mapping):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ValueError("non-text-plist-key")
                stack.append((key, depth + 1))
                stack.append((item, depth + 1))
        elif isinstance(value, (list, tuple)):
            stack.extend((item, depth + 1) for item in value)


def _ios_application(document: Mapping[str, Any], budget: _Budget) -> dict[str, Any]:
    result = _empty_application("ios")
    result["bundle_id"] = _safe_text(document.get("CFBundleIdentifier"), budget)
    result["name"] = _safe_text(document.get("CFBundleName"), budget)
    result["display_name"] = _safe_text(
        document.get("CFBundleDisplayName"), budget
    )
    result["version"] = _safe_text(
        document.get("CFBundleShortVersionString"), budget
    )
    result["build_version"] = _safe_text(document.get("CFBundleVersion"), budget)
    minimum_key = None
    minimum_value = None
    for key in ("MinimumOSVersion", "LSMinimumSystemVersion"):
        candidate = _safe_text(document.get(key), budget)
        if candidate is not None:
            minimum_key = key
            minimum_value = candidate
            break
    result["minimum_os"] = minimum_value
    result["minimum_os_key"] = minimum_key
    executable = _safe_executable_name(document.get("CFBundleExecutable"), budget)
    result["executable"] = executable
    # Filled after the selected Info.plist source establishes the app root.
    result["executable_path"] = None
    result["url_schemes"] = _url_schemes(document.get("CFBundleURLTypes"), budget)
    usage_keys = []
    for key in sorted(document):
        if not isinstance(key, str):
            continue
        if key.endswith("UsageDescription"):
            if budget.allow_value():
                usage_keys.append(key)
    result["permissions"] = {
        "status": "declaration-keys-observed" if usage_keys else "none-observed",
        "usage_description_keys": usage_keys,
        "note": (
            "Usage-description keys express requested purpose, not a granted "
            "runtime permission or signed entitlement."
        ),
    }
    result["ats"] = _ats_posture(document.get("NSAppTransportSecurity"), budget)
    result["background_modes"] = _text_list(
        document.get("UIBackgroundModes"), budget
    )
    result["device_families"] = _device_families(
        document.get("UIDeviceFamily"), budget
    )
    return result


def _ios_extension(
    document: Mapping[str, Any],
    evidence: dict[str, Any],
    budget: _Budget,
) -> dict[str, Any]:
    return {
        "path": evidence["path"].rsplit("/Info.plist", 1)[0],
        "kind": "ios-extension-bundle",
        "classification_basis": "parsed-info-plist-and-archive-path",
        "bundle_id": _safe_text(document.get("CFBundleIdentifier"), budget),
        "name": _safe_text(document.get("CFBundleDisplayName"), budget)
        or _safe_text(document.get("CFBundleName"), budget),
        "version": _safe_text(document.get("CFBundleShortVersionString"), budget),
        "build_version": _safe_text(document.get("CFBundleVersion"), budget),
        "executable": _safe_executable_name(
            document.get("CFBundleExecutable"), budget
        ),
        "evidence": evidence,
    }


def _safe_text(value: Any, budget: _Budget) -> str | None:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(encoded) > budget.limits.max_text_bytes or not budget.allow_value():
        return None
    return value


def _safe_executable_name(value: Any, budget: _Budget) -> str | None:
    rendered = _safe_text(value, budget)
    if rendered is None:
        return None
    if rendered in {".", ".."} or "/" in rendered or "\\" in rendered:
        return None
    return rendered


def _text_list(value: Any, budget: _Budget) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    result: set[str] = set()
    for item in value:
        rendered = _safe_text(item, budget)
        if rendered is not None:
            result.add(rendered)
    return sorted(result)


def _url_schemes(value: Any, budget: _Budget) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    schemes: set[str] = set()
    for record in value:
        if not isinstance(record, Mapping):
            continue
        for scheme in _text_list(record.get("CFBundleURLSchemes"), budget):
            schemes.add(scheme)
    return sorted(schemes)


def _ats_posture(value: Any, budget: _Budget) -> dict[str, Any]:
    result = _empty_application("ios")["ats"]
    if not isinstance(value, Mapping):
        return result
    result["status"] = "declared"
    for source_key, output_key in (
        ("NSAllowsArbitraryLoads", "allows_arbitrary_loads"),
        ("NSAllowsArbitraryLoadsForMedia", "allows_arbitrary_loads_for_media"),
        (
            "NSAllowsArbitraryLoadsInWebContent",
            "allows_arbitrary_loads_in_web_content",
        ),
        ("NSAllowsLocalNetworking", "allows_local_networking"),
    ):
        candidate = value.get(source_key)
        result[output_key] = candidate if isinstance(candidate, bool) else None
    domains = value.get("NSExceptionDomains")
    if isinstance(domains, Mapping):
        result["exception_domains"] = sorted(
            rendered
            for domain in domains
            if (rendered := _safe_text(domain, budget)) is not None
        )
    return result


def _device_families(value: Any, budget: _Budget) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    labels = {
        1: "iphone-ipod",
        2: "ipad",
        3: "apple-tv",
        4: "apple-watch",
        6: "mac",
    }
    codes: set[int] = set()
    for item in value:
        if isinstance(item, int) and not isinstance(item, bool) and item >= 0:
            if budget.allow_value():
                codes.add(item)
    return [{"code": code, "label": labels.get(code, "unknown")} for code in sorted(codes)]


def _plist_encoding(payload: bytes) -> str:
    if payload.startswith(b"bplist00"):
        return "binary-plist"
    if payload.lstrip().startswith(b"<?xml"):
        return "xml-plist"
    return "plist"


def _main_app_root(main_plists: list[_Member]) -> str | None:
    if len(main_plists) != 1:
        return None
    return main_plists[0].path.rsplit("/Info.plist", 1)[0]


def _framework_records(
    members: list[_Member],
    *,
    main_root: str | None,
    budget: _Budget,
) -> list[dict[str, Any]]:
    roots: dict[str, _Member] = {}
    if main_root is None:
        return []
    prefix = f"{main_root}/"
    for member in members:
        if not member.path.startswith(prefix):
            continue
        parts = member.path.split("/")
        for index, part in enumerate(parts):
            if part.endswith(".framework"):
                root = "/".join(parts[: index + 1])
                roots.setdefault(root, member)
                break
    records = []
    for root, member in sorted(roots.items()):
        if not budget.allow_path():
            break
        records.append(
            {
                "path": root,
                "kind": "ios-framework-directory-candidate",
                "classification_basis": "archive-path-segment",
                "evidence": _member_evidence(member, None),
            }
        )
    return records


def _merge_extension_paths(
    parsed_extensions: list[dict[str, Any]],
    members: list[_Member],
    *,
    main_root: str | None,
    budget: _Budget,
) -> list[dict[str, Any]]:
    by_path = {item["path"]: item for item in parsed_extensions}
    if main_root is None:
        return list(by_path.values())
    prefix = f"{main_root}/"
    for member in members:
        if not member.path.startswith(prefix):
            continue
        parts = member.path.split("/")
        for index, part in enumerate(parts):
            if part.endswith(".appex"):
                root = "/".join(parts[: index + 1])
                if root not in by_path and budget.allow_path():
                    by_path[root] = {
                        "path": root,
                        "kind": "ios-extension-bundle-candidate",
                        "classification_basis": "archive-path-segment",
                        "bundle_id": None,
                        "name": None,
                        "version": None,
                        "build_version": None,
                        "executable": None,
                        "evidence": _member_evidence(member, None),
                    }
                break
    return list(by_path.values())


def _is_framework_binary(path: str) -> bool:
    parts = path.split("/")
    for index, part in enumerate(parts[:-1]):
        if part.endswith(".framework"):
            return parts[index + 1] == part[: -len(".framework")] and index + 2 == len(parts)
    return False


def _native_records(
    members: list[_Member],
    artifact_format: str,
    fingerprints: Mapping[int, dict[str, Any]],
    content_prefixes: Mapping[int, bytes],
    budget: _Budget,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for member in members:
        if not budget.allow_path():
            break
        prefix = content_prefixes.get(member.ordinal, b"")
        record: dict[str, Any] = {
            "path": member.path,
            "abi": None,
            "kind": "ios-native-library-path-candidate",
            "classification_basis": "canonical-archive-path",
            "evidence": fingerprints.get(
                member.ordinal,
                _member_evidence(member, None),
            ),
        }
        if artifact_format == "android_apk":
            match = _APK_NATIVE_LIBRARY.fullmatch(member.path)
            record["abi"] = match.group(1) if match else None
            if prefix.startswith(b"\x7fELF"):
                record["kind"] = "android-elf-shared-library"
                record["classification_basis"] = "elf-magic-and-canonical-path"
            else:
                record["kind"] = "android-native-library-path-candidate"
        elif artifact_format == "android_app_bundle":
            match = _AAB_NATIVE_LIBRARY.fullmatch(member.path)
            record["module"] = match.group(1) if match else None
            record["abi"] = match.group(2) if match else None
            if prefix.startswith(b"\x7fELF"):
                record["kind"] = "android-elf-shared-library"
                record["classification_basis"] = "elf-magic-and-canonical-path"
            else:
                record["kind"] = "android-native-library-path-candidate"
        elif _is_macho_or_fat_magic(prefix):
            record["kind"] = (
                "ios-framework-binary"
                if _is_framework_binary(member.path)
                else "ios-dynamic-library"
            )
            record["classification_basis"] = "mach-o-magic-and-canonical-path"
        records.append(record)
    return records


def _dex_records(
    members: list[_Member],
    artifact_format: str,
    fingerprints: Mapping[int, dict[str, Any]],
    content_prefixes: Mapping[int, bytes],
    budget: _Budget,
) -> list[dict[str, Any]]:
    records = []
    for member in members:
        if not budget.allow_path():
            break
        record: dict[str, Any] = {
            "path": member.path,
            "module": None,
            "kind": (
                "android-dex"
                if _is_dex_magic(content_prefixes.get(member.ordinal, b""))
                else "android-dex-path-candidate"
            ),
            "classification_basis": (
                "dex-magic-and-canonical-path"
                if _is_dex_magic(content_prefixes.get(member.ordinal, b""))
                else "canonical-archive-path"
            ),
            "evidence": fingerprints.get(
                member.ordinal,
                _member_evidence(member, None),
            ),
        }
        if artifact_format == "android_app_bundle":
            match = _AAB_DEX.fullmatch(member.path)
            record["module"] = match.group(1) if match else None
        records.append(record)
    return records


def _is_macho_or_fat_magic(prefix: bytes) -> bool:
    return prefix[:4] in _MACHO_MAGICS or prefix[:4] in {
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }


def _is_dex_magic(prefix: bytes) -> bool:
    return (
        len(prefix) >= 8
        and prefix.startswith(b"dex\n")
        and prefix[4:7].isdigit()
        and prefix[7:8] == b"\x00"
    )


def _android_module_records(
    candidates: list[tuple[_Member, str]],
    documents: list[dict[str, Any]],
    artifact_format: str,
    budget: _Budget,
) -> list[dict[str, Any]]:
    if artifact_format != "android_app_bundle":
        return []
    evidence_by_path = {
        document["evidence"]["path"]: document["evidence"]
        for document in documents
    }
    records = []
    for member, role in candidates:
        if role != "android-module-manifest":
            continue
        match = _AAB_MANIFEST.fullmatch(member.path)
        if match is None or not budget.allow_path():
            continue
        records.append(
            {
                "name": match.group(1),
                "manifest": evidence_by_path.get(
                    member.path,
                    _member_evidence(member, None),
                ),
            }
        )
    return records


def _member_evidence(
    member: _Member,
    member_read: _MemberRead | None,
    *,
    unavailable_reason: str | None = None,
) -> dict[str, Any]:
    return {
        "path": member.path,
        "ordinal": member.ordinal,
        "declared_size": member.info.file_size,
        "compressed_size": member.info.compress_size,
        "crc32": f"{member.info.CRC:08x}",
        "sha256": member_read.sha256 if member_read is not None else None,
        "digest_scope": "full-member" if member_read is not None else None,
        "digest_unavailable_reason": unavailable_reason,
    }


def _skipped_member(member: _Member, reason: str) -> dict[str, Any]:
    return {
        "path": member.path,
        "path_sha256": hashlib.sha256(member.path.encode("utf-8")).hexdigest(),
        "ordinal": member.ordinal,
        "reason": reason,
        "declared_size": member.info.file_size,
    }


def _unsafe_skipped(
    path: str,
    ordinal: int,
    reason: str,
    declared_size: int,
) -> dict[str, Any]:
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError:
        encoded = path.encode("utf-8", "backslashreplace")
    return {
        "path": None,
        "path_sha256": hashlib.sha256(encoded).hexdigest(),
        "ordinal": ordinal,
        "reason": reason,
        "declared_size": declared_size,
    }


def _skipped_sort_key(item: Mapping[str, Any]) -> tuple[str, int, str]:
    return (
        item.get("path") or item.get("path_sha256") or "",
        int(item["ordinal"]),
        str(item["reason"]),
    )


def _signing_kind(path: str, artifact_format: str) -> str:
    if artifact_format == "ios_ipa":
        if path.endswith("/embedded.mobileprovision"):
            return "embedded-provisioning-profile"
        return "code-resources-manifest"
    return "jar-signature-member"


def _apk_signing_block_evidence(
    path: Path,
    *,
    central_offset: int,
    budget: _Budget,
) -> dict[str, Any] | None:
    if central_offset < 32:
        return None
    budget.check_deadline()
    with path.open("rb") as stream:
        stream.seek(central_offset - 24)
        footer = stream.read(24)
        budget.check_deadline()
        if len(footer) != 24 or footer[8:] != _APK_SIGNING_MAGIC:
            return None
        block_size = int.from_bytes(footer[:8], "little")
        total_size = block_size + 8
        if block_size < 24 or total_size > central_offset:
            return None
        block_offset = central_offset - total_size
        stream.seek(block_offset)
        header_size = stream.read(8)
        budget.check_deadline()
        if len(header_size) != 8 or int.from_bytes(header_size, "little") != block_size:
            return None
    return {
        "kind": "apk-signing-block-marker",
        "validation": "structure-only",
        "evidence": {
            "offset": block_offset,
            "declared_size": total_size,
            "marker_sha256": hashlib.sha256(_APK_SIGNING_MAGIC).hexdigest(),
            "digest_scope": "signing-block-magic",
        },
    }


def _macho_encryption_posture(
    prefix: bytes,
    *,
    evidence: dict[str, Any],
    limits: MobileMetadataLimits,
) -> dict[str, Any]:
    base = {"status": "unknown", "basis": None, "evidence": evidence}
    if len(prefix) < 28:
        return base
    magic = _MACHO_MAGICS.get(prefix[:4])
    if magic is None:
        return base
    endian, is_64 = magic
    header_size = 32 if is_64 else 28
    try:
        ncmds, command_bytes = struct.unpack_from(f"{endian}II", prefix, 16)
    except struct.error:
        return base
    if (
        ncmds > limits.max_macho_load_commands
        or command_bytes > limits.max_macho_command_bytes
        or header_size + command_bytes > len(prefix)
    ):
        return base
    offset = header_size
    cryptids: list[int] = []
    for _index in range(ncmds):
        if offset + 8 > header_size + command_bytes:
            return base
        try:
            command, command_size = struct.unpack_from(f"{endian}II", prefix, offset)
        except struct.error:
            return base
        if command_size < 8 or offset + command_size > header_size + command_bytes:
            return base
        if command in {_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64}:
            if command_size < 20:
                return base
            try:
                cryptid = struct.unpack_from(f"{endian}I", prefix, offset + 16)[0]
            except struct.error:
                return base
            cryptids.append(cryptid)
        offset += command_size
    if not cryptids:
        return base
    return {
        "status": "encrypted" if any(cryptids) else "not-encrypted",
        "basis": "mach-o-encryption-load-command",
        "evidence": evidence,
    }


def _security_evidence_sort_key(item: Mapping[str, Any]) -> tuple[str, str, int]:
    evidence = item.get("evidence")
    if not isinstance(evidence, Mapping):
        return str(item.get("kind", "")), "", -1
    return (
        str(item.get("kind", "")),
        str(evidence.get("path", "")),
        int(evidence.get("ordinal", -1)),
    )


def _limit_stop_reason(reason: str) -> str | None:
    if reason in {
        "member-byte-limit",
        "total-read-byte-limit",
        "expansion-ratio-limit",
    }:
        return reason
    return None


def _freeze_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze_json(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    return value


def _thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _failed_result(
    *,
    artifact_sha256: str,
    artifact_format: MobileArtifactFormat,
    platform: Literal["ios", "android"],
    packaging: Literal["ipa", "apk", "aab"],
    limits: MobileMetadataLimits,
    application: dict[str, Any],
    gaps: set[str],
    warning: str,
    stop_reason: str,
    limits_hit: tuple[str, ...] = (),
) -> MobileMetadataResult:
    return MobileMetadataResult(
        root_artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        platform=platform,
        packaging=packaging,
        status="failed",
        limits=limits,
        entries_seen=0,
        relevant_members_seen=0,
        bytes_read=0,
        application=application,
        metadata_documents=(),
        extensions=(),
        frameworks=(),
        native_libraries=(),
        dex_files=(),
        android_modules=(),
        security={
            "signing": {
                "status": "unknown",
                "validation": "not-performed",
                "evidence": [],
            },
            "archive_member_encryption": {
                "status": "unknown",
                "evidence": [],
            },
            "main_executable_encryption": {
                "status": "unknown",
                "basis": None,
                "evidence": None,
            },
        },
        gaps=tuple(sorted(gaps | {"archive-structure-not-inventoried"})),
        limits_hit=limits_hit,
        warnings=(warning,),
        stop_reason=stop_reason,
    )


def _failed_or_partial_preflight(**kwargs: Any) -> MobileMetadataResult:
    result = _failed_result(**kwargs)
    return MobileMetadataResult(
        root_artifact_sha256=result.root_artifact_sha256,
        artifact_format=result.artifact_format,
        platform=result.platform,
        packaging=result.packaging,
        status="partial",
        limits=result.limits,
        entries_seen=result.entries_seen,
        relevant_members_seen=result.relevant_members_seen,
        bytes_read=result.bytes_read,
        application=result.application,
        metadata_documents=result.metadata_documents,
        extensions=result.extensions,
        frameworks=result.frameworks,
        native_libraries=result.native_libraries,
        dex_files=result.dex_files,
        android_modules=result.android_modules,
        security=result.security,
        gaps=result.gaps,
        skipped=result.skipped,
        skipped_records_omitted=result.skipped_records_omitted,
        limits_hit=result.limits_hit,
        warnings=result.warnings,
        stop_reason=result.stop_reason,
    )
