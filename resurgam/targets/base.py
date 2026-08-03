"""Target and interface descriptions shared by all pipeline stages."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Mapping


class InputTransport(str, Enum):
    STDIN_JSON = "stdin_json"
    ARGV_JSON = "argv_json"
    CLI_FLAGS = "cli_flags"
    STRUCTURED_FILE = "structured_file"


@dataclass(frozen=True)
class ProbePayload:
    stdin: bytes = b""
    arguments: tuple[str, ...] = ()
    files: Mapping[str, bytes] = field(default_factory=dict)


_FLAG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class InterfaceSpec:
    """How a JSON-compatible probe is presented to a command-line target."""

    input_transport: InputTransport = InputTransport.STDIN_JSON
    output_json: bool = True
    file_name: str = "input.json"
    json_newline: bool = True

    def encode(self, value: Any) -> ProbePayload:
        rendered = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        encoded = rendered.encode("utf-8") + (b"\n" if self.json_newline else b"")

        if self.input_transport is InputTransport.STDIN_JSON:
            return ProbePayload(stdin=encoded)
        if self.input_transport is InputTransport.ARGV_JSON:
            return ProbePayload(arguments=(rendered,))
        if self.input_transport is InputTransport.STRUCTURED_FILE:
            path = PurePosixPath(self.file_name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("structured input file must be a safe relative path")
            return ProbePayload(
                arguments=(self.file_name,),
                files={self.file_name: encoded},
            )
        if self.input_transport is InputTransport.CLI_FLAGS:
            if not isinstance(value, dict):
                raise TypeError("cli_flags transport requires a JSON object")
            arguments: list[str] = []
            for key in sorted(value):
                if not _FLAG_NAME.fullmatch(str(key)):
                    raise ValueError(f"unsafe CLI flag name: {key!r}")
                item = value[key]
                flag = "--" + str(key).replace("_", "-")
                if item is True:
                    arguments.append(flag)
                elif item is False or item is None:
                    continue
                elif isinstance(item, list):
                    for member in item:
                        arguments.extend((flag, _scalar_argument(member)))
                else:
                    arguments.extend((flag, _scalar_argument(item)))
            return ProbePayload(arguments=tuple(arguments))
        raise AssertionError(f"unsupported input transport: {self.input_transport}")


def _scalar_argument(value: Any) -> str:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return str(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class TargetSpec:
    path: Path
    interface: InterfaceSpec = field(default_factory=InterfaceSpec)
    arguments: tuple[str, ...] = ()
    environment: Mapping[str, str] = field(default_factory=dict)
    expected_sha256: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", Path(self.path))
        object.__setattr__(self, "arguments", tuple(self.arguments))
        object.__setattr__(
            self,
            "environment",
            MappingProxyType(dict(self.environment)),
        )
        if self.expected_sha256 is not None and not _SHA256.fullmatch(
            self.expected_sha256
        ):
            raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")

    def validated_path(self) -> Path:
        try:
            resolved = self.path.expanduser().resolve(strict=True)
        except OSError as error:
            raise ValueError(f"target does not exist: {self.path}") from error
        try:
            status = resolved.stat()
        except OSError as error:
            raise ValueError(f"cannot inspect target: {self.path}") from error
        if not stat.S_ISREG(status.st_mode):
            raise ValueError(f"target is not a regular file: {self.path}")
        return resolved

    def pinned(self) -> "TargetSpec":
        """Bind subsequent analysis/execution to the bytes present now."""

        resolved, digest = _hash_regular_file(self.path)
        if self.expected_sha256 is not None and digest != self.expected_sha256:
            raise ValueError(
                "target changed after it was pinned: "
                f"expected {self.expected_sha256}, observed {digest}"
            )
        return replace(self, path=resolved, expected_sha256=digest)

    def sha256(self) -> str:
        _, digest = _hash_regular_file(self.path)
        if self.expected_sha256 is not None and digest != self.expected_sha256:
            raise ValueError(
                "target changed after it was pinned: "
                f"expected {self.expected_sha256}, observed {digest}"
            )
        return digest


def _hash_regular_file(path: Path) -> tuple[Path, str]:
    try:
        resolved = path.expanduser().resolve(strict=True)
    except OSError as error:
        raise ValueError(f"target does not exist: {path}") from error
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(resolved, flags)
    except OSError as error:
        raise ValueError(f"cannot open target {path}: {error}") from error

    digest = hashlib.sha256()
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"target is not a regular file: {path}")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if identity_before != identity_after:
            raise ValueError(f"target changed while it was being hashed: {path}")
    finally:
        os.close(descriptor)
    return resolved, digest.hexdigest()
