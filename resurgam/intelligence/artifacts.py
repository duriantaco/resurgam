"""Content-addressed storage and dependency-free artifact identification."""

from __future__ import annotations

import hashlib
import os
import plistlib
import stat
import struct
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, BinaryIO, Mapping


_MACHINE_TYPES = {
    0x03: "x86",
    0x08: "mips",
    0x14: "powerpc",
    0x28: "arm",
    0x3E: "x86-64",
    0xB7: "aarch64",
    0xF3: "riscv",
}
_PE_MACHINES = {
    0x014C: "x86",
    0x01C0: "arm",
    0x01C4: "armv7",
    0x8664: "x86-64",
    0xAA64: "aarch64",
}
_MACHO_CPUS = {
    7: "x86",
    12: "arm",
    0x01000007: "x86-64",
    0x0100000C: "aarch64",
}
_MAX_HEADER_BYTES = 1024 * 1024
_MAX_ZIP_ENTRIES = 100_000
_MAX_ZIP_DIRECTORY_BYTES = 32 * 1024 * 1024
_MAX_ZIP_METADATA_BYTES = 1024 * 1024
_TAR_BLOCK_BYTES = 512
_TAR_EXTENSION_TYPES = {b"g", b"x", b"K", b"L"}


@dataclass(frozen=True)
class Artifact:
    """An immutable artifact descriptor backed by content-addressed bytes."""

    sha256: str
    size: int
    format: str
    media_type: str
    stored_path: Path
    source_name: str
    architecture: str | None = None
    properties: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if len(self.sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.sha256
        ):
            raise ValueError("artifact sha256 must be a lowercase SHA-256 digest")
        if self.size < 0:
            raise ValueError("artifact size cannot be negative")
        object.__setattr__(self, "stored_path", Path(self.stored_path))
        object.__setattr__(
            self,
            "properties",
            MappingProxyType(dict(self.properties)),
        )

    @property
    def uri(self) -> str:
        return f"sha256:{self.sha256}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "resurgam.artifact.v1",
            "uri": self.uri,
            "sha256": self.sha256,
            "size": self.size,
            "format": self.format,
            "media_type": self.media_type,
            "architecture": self.architecture,
            "source_name": self.source_name,
            "stored_path": str(self.stored_path),
            "properties": dict(self.properties),
        }


@dataclass(frozen=True)
class ArtifactIngestResult:
    """An ingested artifact plus whether this operation published its object."""

    artifact: Artifact
    created: bool


class ArtifactStore:
    """Store supplied or collected artifacts without trusting their filenames."""

    def __init__(
        self,
        root: Path,
        *,
        max_artifact_bytes: int = 2 * 1024 * 1024 * 1024,
    ) -> None:
        _validate_max_artifact_bytes(max_artifact_bytes)
        self.root = Path(root)
        self.max_artifact_bytes = max_artifact_bytes
        _prepare_private_directory(self.root)
        self._incoming = self.root / ".incoming"
        _prepare_private_directory(self._incoming)
        self._objects = self.root / "sha256"
        _prepare_private_directory(self._objects)

    @classmethod
    def open_existing(
        cls,
        root: Path,
        *,
        max_artifact_bytes: int = 2 * 1024 * 1024 * 1024,
    ) -> "ArtifactStore":
        """Open an existing store without creating or chmodding anything."""

        _validate_max_artifact_bytes(max_artifact_bytes)
        instance = cls.__new__(cls)
        instance.root = Path(root)
        instance.max_artifact_bytes = max_artifact_bytes
        instance._incoming = instance.root / ".incoming"
        instance._objects = instance.root / "sha256"
        _verify_existing_directory(instance.root, "artifact store")
        _verify_existing_directory(instance._incoming, "artifact incoming directory")
        _verify_existing_directory(instance._objects, "artifact object directory")
        return instance

    def ingest(
        self,
        source: Path,
        *,
        structural_identification: bool = True,
    ) -> Artifact:
        """Snapshot one regular file and return its content-addressed descriptor."""

        source = Path(source)
        if type(structural_identification) is not bool:
            raise TypeError("structural_identification must be a boolean")
        resolved, source_descriptor = _open_stable_source(source)
        digest = hashlib.sha256()
        copied = 0
        temporary_descriptor, temporary_name = tempfile.mkstemp(
            prefix="artifact-",
            suffix=".tmp",
            dir=self._incoming,
        )
        temporary = Path(temporary_name)
        published = False
        try:
            before = os.fstat(source_descriptor)
            if before.st_size > self.max_artifact_bytes:
                raise ValueError(
                    "artifact exceeds the configured byte limit "
                    f"({self.max_artifact_bytes})"
                )
            while True:
                chunk = os.read(source_descriptor, 1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > self.max_artifact_bytes:
                    raise ValueError(
                        "artifact grew beyond the configured byte limit "
                        f"({self.max_artifact_bytes})"
                    )
                digest.update(chunk)
                _write_all(temporary_descriptor, chunk)
            after = os.fstat(source_descriptor)
            if _file_identity(before) != _file_identity(after):
                raise ValueError(f"artifact changed while being ingested: {source}")
            os.fsync(temporary_descriptor)
            os.fchmod(temporary_descriptor, 0o400)
            os.close(temporary_descriptor)
            temporary_descriptor = -1

            sha256 = digest.hexdigest()
            destination_directory = self._objects / sha256[:2]
            _prepare_private_directory(destination_directory)
            destination = destination_directory / sha256
            try:
                os.link(temporary, destination)
            except FileExistsError:
                _verify_existing_object(
                    destination,
                    sha256,
                    copied,
                    max_bytes=self.max_artifact_bytes,
                )
            else:
                published = True
                _sync_directory(destination_directory)

            artifact = inspect_artifact(
                destination,
                sha256=sha256,
                size=copied,
                source_name=resolved.name,
                structural=structural_identification,
            )
            return artifact
        finally:
            os.close(source_descriptor)
            if temporary_descriptor >= 0:
                os.close(temporary_descriptor)
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            if published:
                _sync_directory(self._incoming)

    def resolve(self, digest: str, *, expected_size: int | None = None) -> Path:
        if len(digest) != 64 or any(
            character not in "0123456789abcdef" for character in digest
        ):
            raise ValueError("artifact digest must be lowercase SHA-256")
        if expected_size is not None and (
            not isinstance(expected_size, int)
            or isinstance(expected_size, bool)
            or expected_size < 0
        ):
            raise ValueError("expected_size must be a non-negative integer")
        if expected_size is not None and expected_size > self.max_artifact_bytes:
            raise ValueError(
                "artifact exceeds the configured byte limit "
                f"({self.max_artifact_bytes})"
            )
        bucket = self._objects / digest[:2]
        _verify_existing_directory(bucket, "artifact object bucket")
        path = bucket / digest
        _verify_existing_object(
            path,
            digest,
            expected_size,
            max_bytes=self.max_artifact_bytes,
        )
        return path

    def ingest_stream(
        self,
        stream: BinaryIO,
        *,
        source_name: str,
        expected_size: int | None = None,
        max_bytes: int | None = None,
        structural_identification: bool = False,
    ) -> Artifact:
        """Stream untrusted derived bytes into the content-addressed store.

        Derived bytes use shallow, magic-only identification by default so a
        nested archive cannot force unbudgeted structural parsing merely by
        being stored.  Callers may explicitly request structural inspection
        when they have already established an appropriate execution budget.
        """

        return self.ingest_stream_with_status(
            stream,
            source_name=source_name,
            expected_size=expected_size,
            max_bytes=max_bytes,
            structural_identification=structural_identification,
        ).artifact

    def ingest_stream_with_status(
        self,
        stream: BinaryIO,
        *,
        source_name: str,
        expected_size: int | None = None,
        max_bytes: int | None = None,
        structural_identification: bool = False,
    ) -> ArtifactIngestResult:
        """Stream derived bytes and report whether a new object was published."""

        if not isinstance(source_name, str) or not source_name or "\x00" in source_name:
            raise ValueError("source_name must be non-empty text without NUL bytes")
        if type(structural_identification) is not bool:
            raise TypeError("structural_identification must be a boolean")
        if expected_size is not None and (
            not isinstance(expected_size, int)
            or isinstance(expected_size, bool)
            or expected_size < 0
        ):
            raise ValueError("expected_size must be a non-negative integer")
        effective_limit = self.max_artifact_bytes
        if max_bytes is not None:
            if (
                not isinstance(max_bytes, int)
                or isinstance(max_bytes, bool)
                or max_bytes < 1
            ):
                raise ValueError("max_bytes must be a positive integer")
            effective_limit = min(effective_limit, max_bytes)
        if expected_size is not None and expected_size > effective_limit:
            raise ValueError(
                f"artifact exceeds the configured byte limit ({effective_limit})"
            )

        digest = hashlib.sha256()
        copied = 0
        descriptor, temporary_name = tempfile.mkstemp(
            prefix="artifact-",
            suffix=".tmp",
            dir=self._incoming,
        )
        temporary = Path(temporary_name)
        created = False
        try:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise TypeError("artifact stream must return bytes")
                copied += len(chunk)
                if copied > effective_limit:
                    raise ValueError(
                        "artifact grew beyond the configured byte limit "
                        f"({effective_limit})"
                    )
                digest.update(chunk)
                _write_all(descriptor, chunk)
            if expected_size is not None and copied != expected_size:
                raise ValueError(
                    "artifact stream size does not match its declared size: "
                    f"expected {expected_size}, observed {copied}"
                )
            os.fsync(descriptor)
            os.fchmod(descriptor, 0o400)
            os.close(descriptor)
            descriptor = -1

            sha256 = digest.hexdigest()
            destination_directory = self._objects / sha256[:2]
            _prepare_private_directory(destination_directory)
            destination = destination_directory / sha256
            try:
                os.link(temporary, destination)
            except FileExistsError:
                _verify_existing_object(
                    destination,
                    sha256,
                    copied,
                    max_bytes=effective_limit,
                )
            else:
                created = True
                _sync_directory(destination_directory)
            artifact = inspect_artifact(
                destination,
                sha256=sha256,
                size=copied,
                # Member names are provenance carried by the decomposition
                # receipt, not artifact identity.  Using the content digest
                # here prevents identical derived bytes with different names
                # from receiving different extension-based formats.
                source_name=sha256,
                structural=structural_identification,
            )
            return ArtifactIngestResult(artifact=artifact, created=created)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def inspect_artifact(
    path: Path,
    *,
    sha256: str | None = None,
    size: int | None = None,
    source_name: str | None = None,
    structural: bool = True,
) -> Artifact:
    """Identify common software artifacts without executing or extracting them."""

    path = Path(path)
    if sha256 is None or size is None:
        sha256, size, _ = _hash_regular_file(path)
    name = source_name or path.name
    with path.open("rb") as handle:
        header = handle.read(_MAX_HEADER_BYTES)
    return inspect_artifact_header(
        path,
        header,
        sha256=sha256,
        size=size,
        source_name=name,
        structural=structural,
    )


def inspect_artifact_header(
    path: Path,
    header: bytes,
    *,
    sha256: str,
    size: int,
    source_name: str,
    structural: bool = False,
) -> Artifact:
    """Identify an artifact from header bytes already read from a stable file.

    Structural archive identification may reopen ``path`` and is therefore
    deliberately disabled by default.  Security-sensitive callers that hold a
    verified descriptor should leave ``structural`` false.
    """

    path = Path(path)
    if not isinstance(header, bytes):
        raise TypeError("artifact header must be bytes")
    if len(header) > _MAX_HEADER_BYTES:
        raise ValueError(f"artifact header cannot exceed {_MAX_HEADER_BYTES} bytes")
    artifact_format, media_type, architecture, properties = _identify(
        path,
        header,
        source_name=source_name,
        structural=structural,
    )
    return Artifact(
        sha256=sha256,
        size=size,
        format=artifact_format,
        media_type=media_type,
        architecture=architecture,
        stored_path=path,
        source_name=source_name,
        properties=properties,
    )


def _identify(
    path: Path,
    header: bytes,
    *,
    source_name: str,
    structural: bool,
) -> tuple[str, str, str | None, dict[str, Any]]:
    lowered = source_name.lower()
    if header.startswith(b"\x7fELF"):
        return _identify_elf(header)
    if header.startswith(b"MZ"):
        pe = _identify_pe(header)
        if pe is not None:
            return pe
    macho = _identify_macho(header)
    if macho is not None:
        return macho
    if header.startswith(b"\x00asm"):
        version = int.from_bytes(header[4:8], "little") if len(header) >= 8 else None
        return (
            "wasm",
            "application/wasm",
            "wasm32",
            {"wasm_version": version},
        )
    if header.startswith(b"dex\n"):
        version = header[4:7].decode("ascii", errors="replace")
        return (
            "android_dex",
            "application/vnd.android.dex",
            "dalvik",
            {"dex_version": version},
        )
    if header.startswith(b"!<arch>\n"):
        return ("ar_archive", "application/x-archive", None, {})
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("png", "image/png", None, {})
    if header.startswith(b"%PDF-"):
        return ("pdf", "application/pdf", None, {})
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        if structural:
            return _identify_zip(path, lowered)
        return (
            "zip",
            "application/zip",
            None,
            {"classification_incomplete": True, "inspection": "shallow"},
        )
    if structural and zipfile.is_zipfile(path):
        return _identify_zip(path, lowered)
    if header.startswith(b"\x1f\x8b"):
        return ("gzip", "application/gzip", None, {})
    if len(header) >= 262 and header[257:262] == b"ustar":
        if not structural:
            return (
                "tar",
                "application/x-tar",
                None,
                {"classification_incomplete": True, "inspection": "shallow"},
            )
        return _identify_tar(path)
    if lowered.endswith((".js", ".mjs", ".cjs")):
        return ("javascript", "text/javascript", None, {})
    if lowered.endswith(".json"):
        return ("json", "application/json", None, {})
    if lowered.endswith((".img", ".rom", ".fw", ".firmware")):
        return ("firmware_image", "application/octet-stream", None, {})
    if _looks_like_text(header):
        return ("text", "text/plain", None, {})
    return ("binary", "application/octet-stream", None, {})


def _identify_elf(
    header: bytes,
) -> tuple[str, str, str | None, dict[str, Any]]:
    bits = {1: 32, 2: 64}.get(header[4]) if len(header) > 4 else None
    byte_order = {1: "little", 2: "big"}.get(header[5]) if len(header) > 5 else None
    machine: int | None = None
    if len(header) >= 20 and byte_order is not None:
        machine = int.from_bytes(header[18:20], byte_order)
    properties: dict[str, Any] = {
        "bits": bits,
        "endianness": byte_order,
        "machine": machine,
    }
    return (
        "elf",
        "application/x-elf",
        _MACHINE_TYPES.get(machine),
        properties,
    )


def _identify_pe(
    header: bytes,
) -> tuple[str, str, str | None, dict[str, Any]] | None:
    if len(header) < 64:
        return None
    offset = int.from_bytes(header[60:64], "little")
    if offset < 0 or offset + 6 > len(header):
        return None
    if header[offset : offset + 4] != b"PE\x00\x00":
        return None
    machine = int.from_bytes(header[offset + 4 : offset + 6], "little")
    return (
        "pe",
        "application/vnd.microsoft.portable-executable",
        _PE_MACHINES.get(machine),
        {"machine": machine},
    )


def _identify_macho(
    header: bytes,
) -> tuple[str, str, str | None, dict[str, Any]] | None:
    if len(header) < 8:
        return None
    magic = header[:4]
    byte_order: str
    bits: int | str
    if magic == b"\xfe\xed\xfa\xce":
        byte_order, bits = "big", 32
    elif magic == b"\xce\xfa\xed\xfe":
        byte_order, bits = "little", 32
    elif magic == b"\xfe\xed\xfa\xcf":
        byte_order, bits = "big", 64
    elif magic == b"\xcf\xfa\xed\xfe":
        byte_order, bits = "little", 64
    elif magic in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}:
        return (
            "macho_universal",
            "application/x-mach-binary",
            "universal",
            {},
        )
    else:
        return None
    cpu = int.from_bytes(header[4:8], byte_order)
    return (
        "macho",
        "application/x-mach-binary",
        _MACHO_CPUS.get(cpu),
        {"bits": bits, "endianness": byte_order, "cpu_type": cpu},
    )


def _identify_zip(
    path: Path,
    lowered_name: str,
) -> tuple[str, str, str | None, dict[str, Any]]:
    try:
        declared_entries, _directory_bytes = _zip_directory_preflight(path)
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) != declared_entries:
                raise ValueError("ZIP entry count changed after preflight")
            names = {info.filename for info in infos}
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        return (
            "zip",
            "application/zip",
            None,
            {
                "classification_incomplete": True,
                "inspection": "structural",
                "classification_reason": str(error),
            },
        )

    properties: dict[str, Any] = {"entry_count": len(names)}
    if "AndroidManifest.xml" in names and any(
        name.startswith("classes") and name.endswith(".dex") for name in names
    ):
        dex_files = sorted(
            name
            for name in names
            if name.startswith("classes") and name.endswith(".dex")
        )
        native_libraries = sorted(
            name for name in names if name.startswith("lib/") and name.endswith(".so")
        )
        signing_files = sorted(
            name
            for name in names
            if name.upper().startswith("META-INF/")
            and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
        )
        return (
            "android_apk",
            "application/vnd.android.package-archive",
            None,
            {
                **properties,
                "dex_file_count": len(dex_files),
                "dex_files": dex_files[:256],
                "native_abis": _archive_abis(
                    native_libraries,
                    prefix="lib",
                )[:256],
                "native_library_count": len(native_libraries),
                "v1_signature_file_count": len(signing_files),
                "metadata_truncated": len(dex_files) > 256,
            },
        )
    if "BundleConfig.pb" in names or (
        "base/manifest/AndroidManifest.xml" in names
        and any(name.startswith("base/dex/") for name in names)
    ):
        dex_files = sorted(
            name for name in names if "/dex/" in name and name.endswith(".dex")
        )
        native_libraries = sorted(
            name for name in names if "/lib/" in name and name.endswith(".so")
        )
        return (
            "android_app_bundle",
            "application/x-authorware-bin",
            None,
            {
                **properties,
                "modules": sorted(
                    {
                        name.split("/", 1)[0]
                        for name in names
                        if "/" in name and not name.startswith("META-INF/")
                    }
                )[:256],
                "dex_file_count": len(dex_files),
                "native_abis": _archive_abis(
                    native_libraries,
                    prefix="lib",
                )[:256],
                "native_library_count": len(native_libraries),
            },
        )
    ipa_plists = sorted(
        name
        for name in names
        if (
            name.startswith("Payload/")
            and ".app/" in name
            and name.endswith("Info.plist")
        )
    )
    if ipa_plists:
        frameworks = {
            name.split(".framework/", 1)[0] + ".framework"
            for name in names
            if ".framework/" in name
        }
        extensions = {
            name.split(".appex/", 1)[0] + ".appex"
            for name in names
            if ".appex/" in name
        }
        metadata = _read_ipa_metadata(path, ipa_plists[0])
        return (
            "ios_ipa",
            "application/x-ios-app",
            None,
            {
                **properties,
                "app_bundle_count": len(ipa_plists),
                "framework_count": len(frameworks),
                "extension_count": len(extensions),
                "bundle_metadata": metadata,
            },
        )
    if "index.json" in names and any(
        name.startswith("blobs/sha256/") for name in names
    ):
        return (
            "zip",
            "application/zip",
            None,
            {
                **properties,
                "archive_layout_candidate": "oci",
                "specialized_analysis_supported": False,
                "classification_reason": (
                    "container metadata analysis currently requires an "
                    "uncompressed TAR carrier"
                ),
            },
        )
    if "manifest.json" in names and any(name.endswith("/layer.tar") for name in names):
        return (
            "zip",
            "application/zip",
            None,
            {
                **properties,
                "archive_layout_candidate": "docker",
                "specialized_analysis_supported": False,
                "classification_reason": (
                    "container metadata analysis currently requires an "
                    "uncompressed TAR carrier"
                ),
            },
        )
    if lowered_name.endswith(".whl") or any(
        name.endswith(".dist-info/WHEEL") for name in names
    ):
        metadata_names = sorted(
            name for name in names if name.endswith(".dist-info/METADATA")
        )
        wheel_names = sorted(
            name for name in names if name.endswith(".dist-info/WHEEL")
        )
        return (
            "python_wheel",
            "application/zip",
            None,
            {
                **properties,
                **_read_wheel_metadata(
                    path,
                    metadata_names[0] if metadata_names else None,
                    wheel_names[0] if wheel_names else None,
                ),
            },
        )
    if (
        lowered_name.endswith((".jar", ".war", ".ear"))
        or "META-INF/MANIFEST.MF" in names
    ):
        return (
            "java_archive",
            "application/java-archive",
            "jvm",
            {
                **properties,
                "class_count": sum(1 for name in names if name.endswith(".class")),
                "native_library_count": sum(
                    1 for name in names if name.endswith((".so", ".dll", ".dylib"))
                ),
            },
        )
    return ("zip", "application/zip", None, properties)


def _zip_directory_preflight(path: Path) -> tuple[int, int]:
    """Validate and count central records before ``zipfile`` allocates them."""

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
    if directory_bytes > _MAX_ZIP_DIRECTORY_BYTES:
        raise ValueError(
            "ZIP central directory exceeds the structural inspection byte limit"
        )

    eocd_offset = size - tail_size + offset
    prefix_bytes = eocd_offset - (directory_offset + directory_bytes)
    if prefix_bytes < 0:
        raise ValueError("ZIP central-directory offset is inconsistent")
    actual_directory_offset = directory_offset + prefix_bytes
    if actual_directory_offset + directory_bytes != eocd_offset:
        raise ValueError("ZIP central-directory boundary is inconsistent")

    counted_entries = _count_zip_central_records(
        path,
        directory_offset=actual_directory_offset,
        directory_bytes=directory_bytes,
    )
    if counted_entries != total_entries:
        raise ValueError("ZIP EOCD entry count disagrees with the central directory")
    if total_entries > _MAX_ZIP_ENTRIES:
        raise ValueError("ZIP entry count exceeds the structural inspection limit")
    return total_entries, directory_bytes


def _count_zip_central_records(
    path: Path,
    *,
    directory_offset: int,
    directory_bytes: int,
) -> int:
    consumed = 0
    entries = 0
    with path.open("rb") as stream:
        stream.seek(directory_offset)
        while consumed < directory_bytes:
            remaining = directory_bytes - consumed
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
                stream.seek(record_bytes - 46, os.SEEK_CUR)
                consumed += record_bytes
                entries += 1
                if entries > _MAX_ZIP_ENTRIES:
                    raise ValueError(
                        "ZIP central-directory record count exceeds the "
                        "structural inspection limit"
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
                stream.seek(payload_bytes, os.SEEK_CUR)
                consumed += record_bytes
                continue
            raise ValueError("ZIP central directory contains an invalid record")
    return entries


def _archive_abis(names: list[str], *, prefix: str) -> list[str]:
    result: set[str] = set()
    marker = f"/{prefix}/"
    for name in names:
        parts = name.split("/")
        if len(parts) >= 3 and parts[0] == prefix:
            result.add(parts[1])
            continue
        if marker in name:
            remainder = name.split(marker, 1)[1]
            if "/" in remainder:
                result.add(remainder.split("/", 1)[0])
    return sorted(result)


def _read_ipa_metadata(path: Path, member_name: str) -> dict[str, Any]:
    payload = _read_zip_metadata_member(path, member_name)
    if payload is None:
        return {"available": False}
    try:
        value = plistlib.loads(payload)
    except (ValueError, plistlib.InvalidFileException):
        return {"available": False}
    if not isinstance(value, dict):
        return {"available": False}
    keys = (
        "CFBundleIdentifier",
        "CFBundleDisplayName",
        "CFBundleName",
        "CFBundleShortVersionString",
        "CFBundleVersion",
        "MinimumOSVersion",
        "DTPlatformName",
        "LSRequiresIPhoneOS",
        "UIDeviceFamily",
        "UIRequiredDeviceCapabilities",
    )
    metadata = {
        key: _simple_metadata_value(value[key])
        for key in keys
        if key in value and _simple_metadata_value(value[key]) is not None
    }
    return {"available": True, **metadata}


def _read_wheel_metadata(
    path: Path,
    metadata_name: str | None,
    wheel_name: str | None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "metadata_available": False,
        "requires_dist": [],
        "tags": [],
    }
    if metadata_name is not None:
        payload = _read_zip_metadata_member(path, metadata_name)
        if payload is not None:
            fields = _header_fields(payload)
            result.update(
                {
                    "metadata_available": True,
                    "name": _first_header(fields, "name"),
                    "version": _first_header(fields, "version"),
                    "requires_python": _first_header(
                        fields,
                        "requires-python",
                    ),
                    "requires_dist": fields.get("requires-dist", [])[:1000],
                }
            )
    if wheel_name is not None:
        payload = _read_zip_metadata_member(path, wheel_name)
        if payload is not None:
            fields = _header_fields(payload)
            result["wheel_version"] = _first_header(
                fields,
                "wheel-version",
            )
            result["tags"] = fields.get("tag", [])[:256]
    return result


def _read_zip_metadata_member(path: Path, member_name: str) -> bytes | None:
    try:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo(member_name)
            if info.flag_bits & 0x1 or info.file_size > _MAX_ZIP_METADATA_BYTES:
                return None
            with archive.open(info, "r") as handle:
                payload = handle.read(_MAX_ZIP_METADATA_BYTES + 1)
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
        return None
    return payload if len(payload) <= _MAX_ZIP_METADATA_BYTES else None


def _header_fields(payload: bytes) -> dict[str, list[str]]:
    text = payload.decode("utf-8", errors="replace")
    fields: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and current is not None:
            fields[current][-1] += line[1:]
            continue
        if ":" not in line:
            current = None
            continue
        name, value = line.split(":", 1)
        current = name.strip().lower()
        fields.setdefault(current, []).append(value.strip())
    return fields


def _first_header(
    fields: dict[str, list[str]],
    name: str,
) -> str | None:
    values = fields.get(name)
    return values[0] if values else None


def _simple_metadata_value(value: Any) -> Any:
    if value is None or type(value) in {str, int, bool}:
        return value
    if isinstance(value, list) and all(
        type(item) in {str, int, bool} for item in value
    ):
        return value
    return None


def _identify_tar(
    path: Path,
) -> tuple[str, str, str | None, dict[str, Any]]:
    try:
        names = _tar_names_preflight(path)
    except (OSError, ValueError) as error:
        return (
            "tar",
            "application/x-tar",
            None,
            {
                "classification_incomplete": True,
                "inspection": "structural",
                "classification_reason": str(error),
            },
        )
    properties: dict[str, Any] = {
        "entry_count": len(names),
        "classification_incomplete": False,
    }
    if (
        "oci-layout" in names
        and "index.json" in names
        and any(name.startswith("blobs/sha256/") for name in names)
    ):
        return (
            "oci_image_archive",
            "application/vnd.oci.image.layout.v1.tar",
            None,
            properties,
        )
    if "manifest.json" in names and any(name.endswith("/layer.tar") for name in names):
        return (
            "docker_image_archive",
            "application/x-tar",
            None,
            properties,
        )
    return ("tar", "application/x-tar", None, properties)


def _tar_names_preflight(path: Path) -> set[str]:
    """Read fixed TAR headers without interpreting PAX or GNU extensions."""

    artifact_bytes = path.stat().st_size
    names: set[str] = set()
    entries = 0
    offset = 0
    with path.open("rb") as stream:
        while offset < artifact_bytes:
            if artifact_bytes - offset < _TAR_BLOCK_BYTES:
                raise ValueError("TAR archive ends with a partial header block")
            stream.seek(offset)
            header = stream.read(_TAR_BLOCK_BYTES)
            if len(header) != _TAR_BLOCK_BYTES:
                raise ValueError("TAR header is truncated")
            if not any(header):
                return names
            if not _tar_checksum_is_valid(header):
                raise ValueError("TAR header checksum is invalid")

            member_bytes = _parse_tar_octal(header[124:136], field="size")
            padded_member_bytes = (
                (member_bytes + _TAR_BLOCK_BYTES - 1) // _TAR_BLOCK_BYTES
            ) * _TAR_BLOCK_BYTES
            next_offset = offset + _TAR_BLOCK_BYTES + padded_member_bytes
            if next_offset > artifact_bytes:
                raise ValueError("TAR member exceeds the artifact boundary")

            type_flag = header[156:157]
            if type_flag in _TAR_EXTENSION_TYPES:
                raise ValueError(
                    "TAR PAX/GNU extension metadata is not structurally inspected"
                )

            entries += 1
            if entries > _MAX_ZIP_ENTRIES:
                raise ValueError(
                    "TAR entry count exceeds the structural inspection limit"
                )
            name = _decode_tar_text(header[0:100])
            prefix = _decode_tar_text(header[345:500])
            if prefix:
                name = f"{prefix}/{name}" if name else prefix
            names.add(name.removeprefix("./"))
            offset = next_offset
    return names


def _tar_checksum_is_valid(header: bytes) -> bool:
    try:
        expected = _parse_tar_octal(header[148:156], field="checksum")
    except ValueError:
        return False
    observed = sum(header[:148]) + (ord(" ") * 8) + sum(header[156:])
    return observed == expected


def _parse_tar_octal(value: bytes, *, field: str) -> int:
    if value and value[0] & 0x80:
        raise ValueError(f"TAR base-256 {field} fields are unsupported")
    cleaned = value.rstrip(b"\x00 ").lstrip(b" ")
    if not cleaned:
        return 0
    if any(character not in b"01234567" for character in cleaned):
        raise ValueError(f"TAR {field} field is malformed")
    return int(cleaned, 8)


def _decode_tar_text(value: bytes) -> str:
    return value.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _open_stable_source(path: Path) -> tuple[Path, int]:
    candidate = path.expanduser()
    try:
        candidate_status = candidate.lstat()
        if stat.S_ISLNK(candidate_status.st_mode):
            raise ValueError(f"artifact path cannot be a symlink: {path}")
        resolved = candidate.resolve(strict=True)
        resolved_status = resolved.lstat()
    except OSError as error:
        raise ValueError(f"artifact does not exist: {path}") from error
    if not stat.S_ISREG(resolved_status.st_mode):
        raise ValueError(f"artifact is not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(resolved, flags)
    except OSError as error:
        raise ValueError(f"cannot open artifact {path}: {error}") from error
    status = os.fstat(descriptor)
    if not stat.S_ISREG(status.st_mode):
        os.close(descriptor)
        raise ValueError(f"artifact is not a regular file: {path}")
    return resolved, descriptor


def _verify_existing_object(
    path: Path,
    digest: str,
    expected_size: int | None,
    *,
    max_bytes: int | None = None,
) -> None:
    try:
        status = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect artifact object {path}: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    if status.st_nlink != 1:
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    if stat.S_IMODE(status.st_mode) != 0o400:
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    if max_bytes is not None and status.st_size > max_bytes:
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    if expected_size is not None and status.st_size != expected_size:
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    observed_digest, observed_size, opened_status = _hash_regular_file(
        path,
        max_bytes=max_bytes,
    )
    try:
        after = path.lstat()
    except OSError as error:
        raise ValueError(f"artifact object changed while reading: {path}") from error
    if (
        _file_identity(status) != _file_identity(opened_status)
        or _file_identity(status) != _file_identity(after)
        or after.st_nlink != 1
        or stat.S_IMODE(after.st_mode) != 0o400
    ):
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )
    if observed_digest != digest or (
        expected_size is not None and observed_size != expected_size
    ):
        raise ValueError(
            f"content-addressed artifact object failed integrity check: {path}"
        )


def _validate_max_artifact_bytes(value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("max_artifact_bytes must be a positive integer")


def _verify_existing_directory(path: Path, description: str) -> None:
    try:
        status = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect {description}: {path}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"{description} must be a real directory: {path}")
    if stat.S_IMODE(status.st_mode) != 0o700:
        raise ValueError(f"{description} must have private mode 0700: {path}")


def _hash_regular_file(
    path: Path,
    *,
    max_bytes: int | None = None,
) -> tuple[str, int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"cannot open artifact object {path}: {error}") from error
    digest = hashlib.sha256()
    size = 0
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise ValueError(f"artifact object is not a regular file: {path}")
        if max_bytes is not None and status.st_size > max_bytes:
            raise ValueError(f"artifact object exceeds its byte limit: {path}")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            if max_bytes is not None and size > max_bytes:
                raise ValueError(f"artifact object exceeds its byte limit: {path}")
    finally:
        os.close(descriptor)
    return digest.hexdigest(), size, status


def _prepare_private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"artifact store path is not a real directory: {path}")
    path.chmod(0o700, follow_symlinks=False)


def _write_all(descriptor: int, value: bytes) -> None:
    view = memoryview(value)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short write while ingesting artifact")
        view = view[written:]


def _file_identity(status: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )


def _sync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _looks_like_text(value: bytes) -> bool:
    if not value:
        return True
    sample = value[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


__all__ = [
    "Artifact",
    "ArtifactIngestResult",
    "ArtifactStore",
    "inspect_artifact",
]
