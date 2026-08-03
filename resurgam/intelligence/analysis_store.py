"""Immutable, content-addressed publication of analyser output trees."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from resurgam._json import stable_digest


ANALYSIS_TREE_MANIFEST_SCHEMA = "resurgam.analysis-tree-manifest.v1"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class AnalysisOutputLimits:
    """Filesystem budgets for one staged analyser result."""

    max_entries: int = 100_000
    max_file_bytes: int = 128 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024
    max_path_bytes: int = 4096

    def __post_init__(self) -> None:
        for name in (
            "max_entries",
            "max_file_bytes",
            "max_total_bytes",
            "max_path_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_entries": self.max_entries,
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_path_bytes": self.max_path_bytes,
        }


@dataclass(frozen=True, slots=True)
class AnalysisTreeEntry:
    """One path bound into an immutable analysis-tree manifest."""

    path: str
    kind: Literal["directory", "file"]
    size: int | None = None
    sha256: str | None = None

    def __post_init__(self) -> None:
        _validate_relative_path(self.path, maximum_bytes=4096)
        if self.kind == "file":
            if self.size is None or self.size < 0:
                raise ValueError("file manifest entries require a non-negative size")
            if self.sha256 is None or not _SHA256.fullmatch(self.sha256):
                raise ValueError("file manifest entries require a SHA-256 digest")
        elif self.kind == "directory":
            if self.size is not None or self.sha256 is not None:
                raise ValueError("directory manifest entries cannot carry file data")
        else:
            raise ValueError("analysis tree entry kind must be directory or file")

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True)
class AnalysisTreeManifest:
    """Canonical inventory of every directory and regular output file."""

    entries: tuple[AnalysisTreeEntry, ...]
    total_bytes: int
    schema_version: str = ANALYSIS_TREE_MANIFEST_SCHEMA

    def __post_init__(self) -> None:
        if self.schema_version != ANALYSIS_TREE_MANIFEST_SCHEMA:
            raise ValueError("unsupported analysis tree manifest schema")
        entries = tuple(self.entries)
        paths = [entry.path for entry in entries]
        if paths != sorted(paths) or len(paths) != len(set(paths)):
            raise ValueError("analysis tree entries must have unique sorted paths")
        observed = sum(
            int(entry.size or 0) for entry in entries if entry.kind == "file"
        )
        if self.total_bytes != observed:
            raise ValueError("analysis tree total does not match its file entries")
        object.__setattr__(self, "entries", entries)

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "entries": [entry.to_dict() for entry in self.entries],
            "counts": {
                "entries": len(self.entries),
                "files": sum(entry.kind == "file" for entry in self.entries),
                "directories": sum(entry.kind == "directory" for entry in self.entries),
                "total_bytes": self.total_bytes,
            },
        }


@dataclass(frozen=True, slots=True)
class AnalysisPublication:
    """One verified immutable output tree and its publication ownership."""

    path: Path
    result_sha256: str
    manifest: AnalysisTreeManifest
    created: bool
    device: int
    inode: int


class AnalysisStore:
    """Stage, verify, and atomically publish analyser output trees."""

    def __init__(
        self,
        root: Path,
        *,
        limits: AnalysisOutputLimits | None = None,
    ) -> None:
        self.root = Path(root)
        self.limits = limits or AnalysisOutputLimits()
        if not isinstance(self.limits, AnalysisOutputLimits):
            raise TypeError("limits must be AnalysisOutputLimits")
        _prepare_private_directory(self.root)
        self.staging_root = self.root / ".staging"
        self.objects_root = self.root / "sha256"
        _prepare_private_directory(self.staging_root)
        _prepare_private_directory(self.objects_root)
        self.lock_path = self.root / ".publication.lock"

    @contextmanager
    def stage(self) -> Iterator[Path]:
        """Yield a fresh private tree and remove it unless it was published."""

        path = Path(tempfile.mkdtemp(prefix="analysis-", dir=self.staging_root))
        path.chmod(0o700, follow_symlinks=False)
        try:
            yield path
        finally:
            if path.exists() or path.is_symlink():
                _remove_tree(path)

    @contextmanager
    def publication_lock(self) -> Iterator[None]:
        """Acquire the non-blocking per-store publication and rollback lock."""

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as error:
            raise ValueError(
                f"cannot open analysis publication lock: {error}"
            ) from error
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode):
                raise ValueError("analysis publication lock must be a regular file")
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno in {errno.EACCES, errno.EAGAIN}:
                    raise RuntimeError(
                        "another analysis publication is in progress"
                    ) from error
                raise
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def manifest(self, root: Path) -> AnalysisTreeManifest:
        """Hash a staged or published tree without following filesystem links."""

        tree = Path(root)
        status = tree.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise ValueError("analysis output root must be a real directory")

        entries: list[AnalysisTreeEntry] = []
        total_bytes = 0
        pending = [tree]
        while pending:
            directory = pending.pop()
            try:
                children: list[os.DirEntry[str]] = []
                with os.scandir(directory) as iterator:
                    for child in iterator:
                        # Bound the directory listing before sorting it. Calling
                        # ``sorted(os.scandir(...))`` first would let an attacker
                        # consume unbounded host memory with directory entries
                        # before the configured manifest limit was checked.
                        if len(entries) + len(children) >= self.limits.max_entries:
                            raise ValueError("analysis output exceeds entry limit")
                        children.append(child)
                children.sort(key=lambda item: item.name)
            except OSError as error:
                raise ValueError(f"cannot inspect analysis output: {error}") from error
            directories: list[Path] = []
            for child in children:
                candidate = Path(child.path)
                relative = candidate.relative_to(tree).as_posix()
                _validate_relative_path(
                    relative,
                    maximum_bytes=self.limits.max_path_bytes,
                )
                child_status = child.stat(follow_symlinks=False)
                if stat.S_ISLNK(child_status.st_mode):
                    raise ValueError(
                        f"analysis output cannot contain symlinks: {relative}"
                    )
                if stat.S_ISDIR(child_status.st_mode):
                    entries.append(AnalysisTreeEntry(relative, "directory"))
                    directories.append(candidate)
                elif stat.S_ISREG(child_status.st_mode):
                    if child_status.st_nlink != 1:
                        raise ValueError(
                            f"analysis output cannot contain hard-linked files: {relative}"
                        )
                    if child_status.st_size > self.limits.max_file_bytes:
                        raise ValueError(
                            f"analysis output file exceeds byte limit: {relative}"
                        )
                    digest, size = _hash_stable_file(candidate, child_status)
                    total_bytes += size
                    if total_bytes > self.limits.max_total_bytes:
                        raise ValueError("analysis output exceeds total byte limit")
                    entries.append(AnalysisTreeEntry(relative, "file", size, digest))
                else:
                    raise ValueError(
                        f"analysis output contains a special file: {relative}"
                    )
                if len(entries) > self.limits.max_entries:
                    raise ValueError("analysis output exceeds entry limit")
            pending.extend(reversed(directories))

        return AnalysisTreeManifest(
            entries=tuple(sorted(entries, key=lambda entry: entry.path)),
            total_bytes=total_bytes,
        )

    def publish(
        self,
        stage: Path,
        result_sha256: str,
        *,
        expected_manifest: AnalysisTreeManifest,
    ) -> AnalysisPublication:
        """Publish a verified stage at its immutable result-digest path."""

        if not _SHA256.fullmatch(result_sha256):
            raise ValueError("analysis result digest must be lowercase SHA-256")
        if not isinstance(expected_manifest, AnalysisTreeManifest):
            raise TypeError("expected_manifest must be AnalysisTreeManifest")
        stage = Path(stage)
        if stage.parent != self.staging_root:
            raise ValueError("analysis stage does not belong to this store")
        observed = self.manifest(stage)
        if observed != expected_manifest:
            raise ValueError("analysis stage changed after its manifest was created")

        destination_directory = self.objects_root / result_sha256[:2]
        _prepare_private_directory(destination_directory)
        destination = destination_directory / result_sha256
        existing = _existing_directory(destination)
        if existing is not None:
            self._verify_publication(destination, expected_manifest)
            return AnalysisPublication(
                path=destination,
                result_sha256=result_sha256,
                manifest=expected_manifest,
                created=False,
                device=existing.st_dev,
                inode=existing.st_ino,
            )

        _make_tree_immutable(stage)
        # macOS requires the moved directory itself to remain owner-writable
        # during rename. Children are already immutable; the root is sealed
        # immediately after successful publication while the lock is held.
        stage.chmod(0o700, follow_symlinks=False)
        created = False
        try:
            try:
                os.rename(stage, destination)
            except FileExistsError:
                existing = _existing_directory(destination)
                if existing is None:
                    raise
            except OSError as error:
                if error.errno not in {errno.EEXIST, errno.ENOTEMPTY}:
                    raise
                existing = _existing_directory(destination)
                if existing is None:
                    raise
            else:
                created = True
                destination.chmod(0o500, follow_symlinks=False)
                _sync_directory(destination_directory)
                existing = destination.lstat()
            assert existing is not None
            self._verify_publication(destination, expected_manifest)
            return AnalysisPublication(
                path=destination,
                result_sha256=result_sha256,
                manifest=expected_manifest,
                created=created,
                device=existing.st_dev,
                inode=existing.st_ino,
            )
        except BaseException:
            if created:
                _remove_tree(destination)
            raise

    def cleanup(self, publication: AnalysisPublication) -> bool:
        """Remove only a tree created by this still-verified publication."""

        if not isinstance(publication, AnalysisPublication):
            raise TypeError("publication must be AnalysisPublication")
        if not publication.created:
            return False
        expected = (
            self.objects_root
            / publication.result_sha256[:2]
            / publication.result_sha256
        )
        if publication.path != expected:
            raise ValueError("analysis publication path does not belong to this store")
        status = publication.path.lstat()
        if (status.st_dev, status.st_ino) != (
            publication.device,
            publication.inode,
        ):
            raise ValueError("analysis publication identity changed before cleanup")
        self._verify_publication(publication.path, publication.manifest)
        _remove_tree(publication.path)
        _sync_directory(publication.path.parent)
        return True

    def _verify_publication(
        self,
        path: Path,
        expected_manifest: AnalysisTreeManifest,
    ) -> None:
        status = path.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise ValueError("analysis publication must be a real directory")
        if stat.S_IMODE(status.st_mode) != 0o500:
            raise ValueError("analysis publication root is not immutable")
        observed = self.manifest(path)
        if observed != expected_manifest:
            raise ValueError("existing analysis publication failed integrity check")
        for entry in observed.entries:
            candidate = path / Path(entry.path)
            mode = stat.S_IMODE(candidate.lstat().st_mode)
            expected_mode = 0o400 if entry.kind == "file" else 0o500
            if mode != expected_mode:
                raise ValueError(
                    f"analysis publication has unsafe mode for {entry.path}"
                )


def _validate_relative_path(value: str, *, maximum_bytes: int) -> None:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("analysis output paths must be non-empty text without NUL")
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError("analysis output paths cannot contain Unicode surrogates")
    if value.startswith("/") or "\\" in value:
        raise ValueError("analysis output paths must be portable and relative")
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise ValueError("analysis output paths cannot be ambiguous")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise ValueError("analysis output path exceeds byte limit")


def _hash_stable_file(path: Path, before: os.stat_result) -> tuple[str, int]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    digest = hashlib.sha256()
    size = 0
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(
            before
        ):
            raise ValueError(f"analysis output changed before hashing: {path}")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        after = os.fstat(descriptor)
        if _file_identity(opened) != _file_identity(after) or size != after.st_size:
            raise ValueError(f"analysis output changed while hashing: {path}")
    finally:
        os.close(descriptor)
    return digest.hexdigest(), size


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _existing_directory(path: Path) -> os.stat_result | None:
    try:
        status = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"analysis publication path is not a real directory: {path}")
    return status


def _prepare_private_directory(path: Path) -> None:
    try:
        status = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700, parents=True)
        status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"analysis store path must be a real directory: {path}")
    path.chmod(0o700, follow_symlinks=False)


def _make_tree_immutable(root: Path) -> None:
    directories = [root]
    pending = [root]
    while pending:
        directory = pending.pop()
        for child in os.scandir(directory):
            candidate = Path(child.path)
            status = child.stat(follow_symlinks=False)
            if stat.S_ISDIR(status.st_mode):
                directories.append(candidate)
                pending.append(candidate)
            elif stat.S_ISREG(status.st_mode):
                candidate.chmod(0o400, follow_symlinks=False)
            else:
                raise ValueError("analysis tree changed before publication")
    for directory in reversed(directories):
        directory.chmod(0o500, follow_symlinks=False)


def _remove_tree(root: Path) -> None:
    status = root.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        root.unlink()
        return
    root.chmod(0o700, follow_symlinks=False)
    for child in os.scandir(root):
        candidate = Path(child.path)
        child_status = child.stat(follow_symlinks=False)
        if stat.S_ISDIR(child_status.st_mode) and not stat.S_ISLNK(
            child_status.st_mode
        ):
            _remove_tree(candidate)
        else:
            candidate.unlink()
    root.rmdir()


def _sync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno in {errno.EACCES, errno.EINVAL, errno.ENOTSUP}:
            return
        raise
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


__all__ = [
    "ANALYSIS_TREE_MANIFEST_SCHEMA",
    "AnalysisOutputLimits",
    "AnalysisPublication",
    "AnalysisStore",
    "AnalysisTreeEntry",
    "AnalysisTreeManifest",
]
