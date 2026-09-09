"""Build the packaged native extension against a caller-owned Ghidra install."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import zipfile
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path, PurePosixPath
from typing import Any

from resurgam._subprocess import ProcessCaptureError, run_bounded_process
from resurgam.tooling.ghidra_v1 import SUPPORTED_GHIDRA_VERSION


EXTENSION_NAME = "Resurgam"
EXTENSION_BUILD_SCHEMA = "resurgam.ghidra-extension-build.v1"
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
_MAX_ARCHIVE_ENTRIES = 2_000
_MAX_DIAGNOSTIC_BYTES = 1024 * 1024
_MAX_PROPERTIES_BYTES = 128 * 1024
_SOURCE_ENTRIES = (
    "build.gradle",
    "extension.properties",
    "Module.manifest",
    "README.md",
    "src",
)


def build_ghidra_extension(
    ghidra_home: Path,
    output_directory: Path,
    *,
    gradle_executable: Path | None = None,
) -> dict[str, Any]:
    """Build and validate an installable extension ZIP without modifying Ghidra."""

    home = _ghidra_home(ghidra_home)
    output = _output_directory(output_directory)
    gradle = _gradle_executable(home, gradle_executable)
    with tempfile.TemporaryDirectory(prefix="resurgam-ghidra-extension-") as directory:
        source = Path(directory) / EXTENSION_NAME
        source.mkdir(mode=0o700)
        package = files("resurgam.ghidra_extension")
        for name in _SOURCE_ENTRIES:
            _copy_resource(package.joinpath(name), source / name)
        environment = os.environ.copy()
        environment["GHIDRA_INSTALL_DIR"] = str(home)
        try:
            process = run_bounded_process(
                [
                    str(gradle),
                    "--no-daemon",
                    f"-PGHIDRA_INSTALL_DIR={home}",
                    "buildExtension",
                ],
                cwd=source,
                env=environment,
                timeout=600,
                max_capture_bytes=_MAX_DIAGNOSTIC_BYTES,
            )
        except (OSError, ProcessCaptureError) as error:
            raise ValueError("the Ghidra extension build could not be started") from error
        if process.timed_out:
            raise ValueError("the Ghidra extension build timed out")
        if process.returncode != 0:
            diagnostic = _diagnostic(process.stderr.prefix or process.stdout.prefix)
            suffix = f": {diagnostic}" if diagnostic else ""
            raise ValueError(f"the Ghidra extension build failed{suffix}")
        archives = tuple(sorted((source / "dist").glob("*.zip")))
        if len(archives) != 1:
            raise ValueError("the Ghidra extension build did not produce exactly one ZIP")
        size, sha256 = _validate_archive(archives[0])
        destination = output / archives[0].name
        _copy_archive(archives[0], destination)
        copied_size, copied_sha256 = _validate_archive(destination)
        if (copied_size, copied_sha256) != (size, sha256):
            raise ValueError("the copied Ghidra extension archive changed")
    return {
        "schema_version": EXTENSION_BUILD_SCHEMA,
        "extension": EXTENSION_NAME,
        "ghidra_version": SUPPORTED_GHIDRA_VERSION,
        "archive": str(destination),
        "size": size,
        "sha256": sha256,
    }


def _ghidra_home(value: Path) -> Path:
    try:
        home = Path(value).expanduser().resolve(strict=True)
    except OSError as error:
        raise ValueError("Ghidra home does not exist") from error
    if not home.is_dir():
        raise ValueError("Ghidra home must be a directory")
    build_script = home / "support" / "buildExtension.gradle"
    properties = home / "Ghidra" / "application.properties"
    for path, description in (
        (build_script, "extension build script"),
        (properties, "application properties"),
    ):
        status = path.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise ValueError(f"Ghidra {description} must be a regular file")
    version = _application_version(properties)
    if version != SUPPORTED_GHIDRA_VERSION:
        raise ValueError(
            f"extension requires Ghidra {SUPPORTED_GHIDRA_VERSION}, "
            f"but {version} was found"
        )
    return home


def _application_version(path: Path) -> str:
    try:
        status = path.stat()
        if not 1 <= status.st_size <= _MAX_PROPERTIES_BYTES:
            raise ValueError("Ghidra application properties has an invalid size")
        rendered = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError("Ghidra application properties cannot be read") from error
    versions = []
    for line in rendered.splitlines():
        selected = line.strip()
        if selected and not selected.startswith("#") and "=" in selected:
            key, value = selected.split("=", 1)
            if key.strip() == "application.version":
                versions.append(value.strip())
    if versions != [SUPPORTED_GHIDRA_VERSION]:
        if len(versions) != 1 or not versions[0]:
            raise ValueError("Ghidra application version is unavailable")
    return versions[0]


def _output_directory(value: Path) -> Path:
    selected = Path(value).expanduser()
    if not selected.is_absolute():
        selected = Path.cwd() / selected
    try:
        selected.mkdir(mode=0o700, parents=True, exist_ok=True)
        resolved = selected.resolve(strict=True)
    except OSError as error:
        raise ValueError("extension output directory cannot be prepared") from error
    status = selected.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError("extension output must be a real directory")
    return resolved


def _gradle_executable(home: Path, requested: Path | None) -> Path:
    if requested is not None:
        selected = Path(requested).expanduser()
    else:
        wrapper = home / "support" / "gradle" / "gradlew"
        if wrapper.exists():
            selected = wrapper
        else:
            system_gradle = shutil.which("gradle")
            if system_gradle is None:
                raise ValueError("Gradle was not found; pass --gradle")
            selected = Path(system_gradle)
    try:
        resolved = selected.resolve(strict=True)
    except OSError as error:
        raise ValueError("Gradle executable does not exist") from error
    status = resolved.lstat()
    if not stat.S_ISREG(status.st_mode) or not os.access(resolved, os.X_OK):
        raise ValueError("Gradle executable must be an executable regular file")
    return resolved


def _copy_resource(source: Traversable, destination: Path) -> None:
    if source.is_dir():
        destination.mkdir(mode=0o700)
        for child in source.iterdir():
            _copy_resource(child, destination / child.name)
        return
    if not source.is_file():
        raise ValueError(f"packaged extension resource is unavailable: {source.name}")
    data = source.read_bytes()
    destination.write_bytes(data)
    destination.chmod(0o600)


def _validate_archive(path: Path) -> tuple[int, str]:
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError("Ghidra extension archive must be a regular file")
    if not 1 <= status.st_size <= _MAX_ARCHIVE_BYTES:
        raise ValueError("Ghidra extension archive has an invalid size")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if not 1 <= len(entries) <= _MAX_ARCHIVE_ENTRIES:
                raise ValueError("Ghidra extension archive has an invalid entry count")
            names: set[str] = set()
            uncompressed_bytes = 0
            for entry in entries:
                name = PurePosixPath(entry.filename)
                normalized = name.as_posix().rstrip("/")
                if (
                    not entry.filename
                    or "\\" in entry.filename
                    or name.is_absolute()
                    or any(part in {"", ".", ".."} for part in name.parts)
                    or normalized != entry.filename.rstrip("/")
                ):
                    raise ValueError("Ghidra extension archive has an unsafe path")
                if normalized in names:
                    raise ValueError("Ghidra extension archive has a duplicate path")
                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError("Ghidra extension archive contains a symlink")
                if entry.file_size < 0:
                    raise ValueError("Ghidra extension archive has an invalid entry size")
                uncompressed_bytes += entry.file_size
                if uncompressed_bytes > _MAX_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        "Ghidra extension archive exceeds its expanded byte bound"
                    )
                names.add(normalized)
    except zipfile.BadZipFile as error:
        raise ValueError("Ghidra extension archive is not a valid ZIP") from error
    required = {
        f"{EXTENSION_NAME}/extension.properties",
        f"{EXTENSION_NAME}/Module.manifest",
    }
    if not required.issubset(names) or not any(
        name.startswith(f"{EXTENSION_NAME}/lib/") and name.endswith(".jar")
        for name in names
    ):
        raise ValueError("Ghidra extension archive is missing required files")
    return status.st_size, digest


def _copy_archive(source: Path, destination: Path) -> None:
    try:
        status = destination.lstat()
    except FileNotFoundError:
        status = None
    if status is not None and (
        stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode)
    ):
        raise ValueError("extension output archive must be a regular file")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
    )
    temporary = Path(temporary_name)
    published = False
    try:
        os.fchmod(descriptor, 0o600)
        with source.open("rb") as reader, os.fdopen(descriptor, "wb") as writer:
            descriptor = -1
            shutil.copyfileobj(reader, writer, length=1024 * 1024)
            writer.flush()
            os.fsync(writer.fileno())
        os.replace(temporary, destination)
        published = True
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if not published:
            temporary.unlink(missing_ok=True)


def _diagnostic(value: bytes) -> str:
    return " ".join(value[:4096].decode("utf-8", errors="replace").split())


__all__ = [
    "EXTENSION_BUILD_SCHEMA",
    "EXTENSION_NAME",
    "build_ghidra_extension",
]
