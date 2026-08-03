"""Safe fixture materialisation and deterministic filesystem diffs."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Mapping

from resurgam.sandbox.observations import FileEffect, FileMetadata


class FilesystemObservationError(RuntimeError):
    pass


@dataclass(frozen=True)
class _SnapshotEntry:
    metadata: FileMetadata
    mtime_ns: int


def validate_relative_path(value: str) -> PurePosixPath:
    if not isinstance(value, str):
        raise TypeError("fixture paths must be strings")
    if "\x00" in value:
        raise ValueError("fixture paths cannot contain NUL bytes")
    path = PurePosixPath(value)
    if not value or value == "." or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"unsafe fixture path: {value!r}")
    if path.as_posix() != value:
        raise ValueError(f"fixture path must be canonical POSIX form: {value!r}")
    return path


def materialize_files(
    root: Path,
    files: Mapping[str, bytes],
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_file_bytes: int,
) -> None:
    if len(files) > max_files:
        raise ValueError(f"too many input files (maximum {max_files})")

    total_bytes = 0
    for name, content in files.items():
        if not isinstance(content, bytes):
            raise TypeError(f"fixture {name!r} must contain bytes")
        total_bytes += len(content)
    if total_bytes > max_total_file_bytes:
        raise ValueError(
            f"input files exceed the {max_total_file_bytes}-byte aggregate limit"
        )

    root.mkdir(parents=True, exist_ok=True)
    for name in sorted(files):
        relative = validate_relative_path(name)
        content = files[name]
        if len(content) > max_file_bytes:
            raise ValueError(
                f"fixture {name!r} exceeds the {max_file_bytes}-byte limit"
            )

        destination = root.joinpath(*relative.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() and destination.is_dir():
            raise ValueError(f"fixture path collides with a directory: {name!r}")
        destination.write_bytes(content)
        destination.chmod(0o666)

    # A numeric Docker user must be able to traverse fixture directories.  The
    # container is still restricted to this otherwise-private temporary tree.
    root.chmod(0o777)
    for directory, directory_names, _ in os.walk(root):
        Path(directory).chmod(0o777)
        directory_names.sort()


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    original_mode: int | None = None
    try:
        descriptor = os.open(path, flags)
    except PermissionError:
        status = os.lstat(path)
        original_mode = stat.S_IMODE(status.st_mode)
        os.chmod(path, original_mode | stat.S_IRUSR, follow_symlinks=False)
        descriptor = os.open(path, flags)
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    finally:
        os.close(descriptor)
        if original_mode is not None:
            os.chmod(path, original_mode, follow_symlinks=False)
    return digest.hexdigest()


def _metadata(path: Path, status: os.stat_result) -> FileMetadata:
    mode = stat.S_IMODE(status.st_mode)
    if stat.S_ISREG(status.st_mode):
        return FileMetadata(
            kind="file",
            mode=mode,
            size=status.st_size,
            sha256=_hash_file(path),
        )
    if stat.S_ISDIR(status.st_mode):
        return FileMetadata(kind="directory", mode=mode)
    if stat.S_ISLNK(status.st_mode):
        return FileMetadata(
            kind="symlink",
            mode=mode,
            link_target=os.readlink(path),
        )
    if stat.S_ISFIFO(status.st_mode):
        kind = "fifo"
    elif stat.S_ISSOCK(status.st_mode):
        kind = "socket"
    elif stat.S_ISCHR(status.st_mode):
        kind = "character_device"
    elif stat.S_ISBLK(status.st_mode):
        kind = "block_device"
    else:
        kind = "other"
    return FileMetadata(kind=kind, mode=mode, size=status.st_size)


def snapshot_tree(
    root: Path,
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_file_bytes: int,
) -> dict[str, _SnapshotEntry]:
    """Snapshot ``root`` without following symlinks."""

    snapshot: dict[str, _SnapshotEntry] = {}
    pending = [PurePosixPath(".")]
    total_file_bytes = 0

    while pending:
        relative_directory = pending.pop()
        directory = (
            root
            if relative_directory == PurePosixPath(".")
            else root.joinpath(*relative_directory.parts)
        )
        original_mode: int | None = None
        try:
            try:
                entries = sorted(
                    os.scandir(directory),
                    key=lambda entry: entry.name,
                )
            except PermissionError:
                status = os.lstat(directory)
                original_mode = stat.S_IMODE(status.st_mode)
                os.chmod(
                    directory,
                    original_mode | stat.S_IRUSR | stat.S_IXUSR,
                    follow_symlinks=False,
                )
                entries = sorted(
                    os.scandir(directory),
                    key=lambda entry: entry.name,
                )
        except OSError as error:
            raise FilesystemObservationError(
                f"cannot inspect {relative_directory.as_posix()}: {error}"
            ) from error
        try:
            for entry in entries:
                relative = (
                    PurePosixPath(entry.name)
                    if relative_directory == PurePosixPath(".")
                    else relative_directory / entry.name
                )
                if len(snapshot) >= max_files:
                    raise FilesystemObservationError(
                        f"filesystem entry limit exceeded ({max_files})"
                    )
                try:
                    status = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(status.st_mode):
                        if status.st_size > max_file_bytes:
                            raise FilesystemObservationError(
                                f"{relative.as_posix()} exceeds the "
                                f"{max_file_bytes}-byte file limit"
                            )
                        total_file_bytes += status.st_size
                        if total_file_bytes > max_total_file_bytes:
                            raise FilesystemObservationError(
                                "filesystem contents exceed the "
                                f"{max_total_file_bytes}-byte aggregate limit"
                            )
                    metadata = _metadata(Path(entry.path), status)
                except FilesystemObservationError:
                    raise
                except OSError as error:
                    raise FilesystemObservationError(
                        f"cannot inspect {relative.as_posix()}: {error}"
                    ) from error
                snapshot[relative.as_posix()] = _SnapshotEntry(
                    metadata=metadata,
                    mtime_ns=status.st_mtime_ns,
                )
                if metadata.kind == "directory":
                    pending.append(relative)
        finally:
            if original_mode is not None:
                os.chmod(
                    directory,
                    original_mode,
                    follow_symlinks=False,
                )

    return snapshot


def diff_snapshots(
    before: Mapping[str, _SnapshotEntry],
    after: Mapping[str, _SnapshotEntry],
) -> tuple[FileEffect, ...]:
    effects: list[FileEffect] = []
    for path in sorted(set(before) | set(after)):
        old = before.get(path)
        new = after.get(path)
        if old is None:
            effects.append(FileEffect(path=path, effect="created", after=new.metadata))
        elif new is None:
            effects.append(FileEffect(path=path, effect="deleted", before=old.metadata))
        elif old != new:
            effects.append(
                FileEffect(
                    path=path,
                    effect="modified",
                    before=old.metadata,
                    after=new.metadata,
                )
            )
    return tuple(effects)


def input_file_manifest(files: Mapping[str, bytes]) -> tuple[dict[str, object], ...]:
    return tuple(
        {
            "path": name,
            "size": len(files[name]),
            "sha256": hashlib.sha256(files[name]).hexdigest(),
        }
        for name in sorted(files)
    )


__all__ = [
    "FilesystemObservationError",
    "diff_snapshots",
    "input_file_manifest",
    "materialize_files",
    "snapshot_tree",
    "validate_relative_path",
]
