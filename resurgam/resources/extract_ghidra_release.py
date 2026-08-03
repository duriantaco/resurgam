"""Safely extract the one digest-pinned Ghidra release during image build."""

from __future__ import annotations

import argparse
import hashlib
import stat
import zipfile
from pathlib import Path, PurePosixPath


_COPY_BYTES = 1024 * 1024
_MAX_ENTRIES = 250_000
_MAX_FILE_BYTES = 1024 * 1024 * 1024
_MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
_MAX_PATH_BYTES = 4096


def extract_release(
    archive: Path,
    destination: Path,
    *,
    expected_sha256: str,
    expected_root: str,
) -> None:
    """Extract regular files below one expected root without ``extractall``."""

    if len(expected_sha256) != 64 or any(
        character not in "0123456789abcdef" for character in expected_sha256
    ):
        raise ValueError("expected SHA-256 must be lowercase hexadecimal")
    if PurePosixPath(expected_root).name != expected_root or not expected_root:
        raise ValueError("expected root must be one safe path component")
    if _sha256_file(archive) != expected_sha256:
        raise ValueError("Ghidra release archive failed its SHA-256 check")
    if destination.exists() or destination.is_symlink():
        raise ValueError("Ghidra extraction destination must not already exist")
    destination.mkdir(mode=0o755, parents=True)

    seen: set[str] = set()
    directories: set[Path] = {destination}
    total_bytes = 0
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        if len(entries) > _MAX_ENTRIES:
            raise ValueError("Ghidra release archive exceeds the entry bound")
        for entry in entries:
            relative, is_directory, executable = _entry_path(
                entry,
                expected_root=expected_root,
            )
            if relative is None:
                continue
            rendered = relative.as_posix()
            if rendered in seen:
                raise ValueError(f"duplicate Ghidra release path: {rendered}")
            seen.add(rendered)
            if len(rendered.encode("utf-8")) > _MAX_PATH_BYTES:
                raise ValueError("Ghidra release path exceeds the byte bound")
            target = destination.joinpath(*relative.parts)
            if is_directory:
                target.mkdir(mode=0o755, parents=True, exist_ok=False)
                directories.add(target)
                continue
            if entry.file_size > _MAX_FILE_BYTES:
                raise ValueError(f"Ghidra release file exceeds the bound: {rendered}")
            total_bytes += entry.file_size
            if total_bytes > _MAX_TOTAL_BYTES:
                raise ValueError("Ghidra release exceeds the aggregate byte bound")
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            directories.add(target.parent)
            copied = 0
            with source.open(entry, "r") as input_file, target.open("xb") as output:
                while True:
                    chunk = input_file.read(_COPY_BYTES)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > entry.file_size:
                        raise ValueError(
                            f"Ghidra release member expanded past its size: {rendered}"
                        )
                    output.write(chunk)
            if copied != entry.file_size:
                raise ValueError(f"truncated Ghidra release member: {rendered}")
            target.chmod(0o555 if executable else 0o444)

    # Validate the documented binary-distribution layout. The upstream source
    # tree has a NOTICE file, but the official public release archive does not.
    required = (
        destination / "LICENSE",
        destination / "bom.json",
        destination / "support" / "analyzeHeadless",
        destination / "Ghidra" / "application.properties",
    )
    if not all(path.is_file() for path in required):
        raise ValueError(
            "Ghidra release lacks required runtime, license, or SBOM files"
        )
    if not (destination / "licenses").is_dir() or not (
        destination / "GPL"
    ).is_dir():
        raise ValueError("Ghidra release lacks bundled third-party licence material")
    for directory in sorted(directories, key=lambda value: len(value.parts), reverse=True):
        directory.chmod(0o555)


def _entry_path(
    entry: zipfile.ZipInfo,
    *,
    expected_root: str,
) -> tuple[PurePosixPath | None, bool, bool]:
    name = entry.filename
    if not name or "\x00" in name or "\\" in name:
        raise ValueError("Ghidra release contains an unsafe ZIP path")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError(f"unsafe Ghidra release path: {name!r}")
    if path.parts[0] != expected_root:
        raise ValueError(f"Ghidra release entry is outside {expected_root!r}")
    relative = PurePosixPath(*path.parts[1:])
    if not relative.parts:
        if not entry.is_dir():
            raise ValueError("Ghidra release root must be a directory")
        return None, True, False
    unix_mode = (entry.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(unix_mode)
    is_directory = entry.is_dir() or file_type == stat.S_IFDIR
    if is_directory:
        if file_type not in {0, stat.S_IFDIR}:
            raise ValueError(f"unsafe Ghidra release member type: {name!r}")
        return relative, True, False
    if file_type not in {0, stat.S_IFREG}:
        raise ValueError(f"unsafe Ghidra release member type: {name!r}")
    if entry.compress_size == 0 and entry.file_size > 0:
        raise ValueError(f"invalid Ghidra release compression metadata: {name!r}")
    executable = bool(unix_mode & 0o111)
    return relative, False, executable


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_COPY_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--root", required=True)
    args = parser.parse_args()
    extract_release(
        args.archive,
        args.destination,
        expected_sha256=args.sha256,
        expected_root=args.root,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
