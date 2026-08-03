"""Bounded, shell-free subprocess diagnostics capture.

This is an internal execution primitive for trusted tool commands.  It does
not make an arbitrary command safe to run: callers remain responsible for
choosing a fixed executable and validated arguments.
"""

from __future__ import annotations

import hashlib
import math
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import IO, Mapping, Sequence


_CAPTURE_SCHEMA = "resurgam.process-capture.v1"
_READ_CHUNK_BYTES = 64 * 1024
_KILL_DRAIN_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class CapturedStream:
    """A bounded prefix plus integrity metadata for the complete byte stream."""

    prefix: bytes
    total_bytes: int
    sha256: str
    truncated: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "prefix", bytes(self.prefix))
        if self.total_bytes < len(self.prefix):
            raise ValueError("captured stream total cannot be smaller than its prefix")
        if len(self.sha256) != 64 or any(
            character not in "0123456789abcdef" for character in self.sha256
        ):
            raise ValueError("captured stream digest must be lowercase SHA-256")
        if self.truncated != (self.total_bytes > len(self.prefix)):
            raise ValueError("captured stream truncation metadata is inconsistent")

    @classmethod
    def from_bytes(cls, value: bytes, *, max_capture_bytes: int) -> CapturedStream:
        _validate_capture_limit(max_capture_bytes)
        data = bytes(value)
        prefix = data[:max_capture_bytes]
        return cls(
            prefix=prefix,
            total_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            truncated=len(data) > len(prefix),
        )

    def text(self, *, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.prefix.decode(encoding, errors)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": _CAPTURE_SCHEMA,
            "retained_bytes": len(self.prefix),
            "total_bytes": self.total_bytes,
            "sha256": self.sha256,
            "truncated": self.truncated,
        }


@dataclass(frozen=True, slots=True)
class BoundedProcessResult:
    """Termination and complete-stream metadata from one fixed command."""

    command: tuple[str, ...]
    returncode: int
    timed_out: bool
    stdout: CapturedStream
    stderr: CapturedStream

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": _CAPTURE_SCHEMA,
            "command": list(self.command),
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "stdout": self.stdout.to_dict(),
            "stderr": self.stderr.to_dict(),
        }


class ProcessCaptureError(RuntimeError):
    """A process stream could not be drained completely."""


class _Accumulator:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.prefix = bytearray()
        self.total = 0
        self.digest = hashlib.sha256()
        self.error: BaseException | None = None

    def drain(self, stream: IO[bytes]) -> None:
        try:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise TypeError("subprocess diagnostic streams must yield bytes")
                self.total += len(chunk)
                self.digest.update(chunk)
                remaining = self.maximum - len(self.prefix)
                if remaining > 0:
                    self.prefix.extend(chunk[:remaining])
        except BaseException as error:
            self.error = error
        finally:
            stream.close()

    def result(self) -> CapturedStream:
        if self.error is not None:
            raise ProcessCaptureError(
                f"could not drain subprocess diagnostic stream: {self.error}"
            ) from self.error
        return CapturedStream(
            prefix=bytes(self.prefix),
            total_bytes=self.total,
            sha256=self.digest.hexdigest(),
            truncated=self.total > len(self.prefix),
        )


def run_bounded_process(
    argv: Sequence[str | os.PathLike[str]],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    max_capture_bytes: int = 64 * 1024,
) -> BoundedProcessResult:
    """Run fixed argv and drain both diagnostic streams within strict bounds."""

    command = _normalise_command(argv)
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(float(timeout))
        or timeout <= 0
    ):
        raise ValueError("process timeout must be a finite positive number")
    _validate_capture_limit(max_capture_bytes)
    environment = None if env is None else dict(env)
    working_directory = None if cwd is None else os.fspath(cwd)

    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=working_directory,
        env=environment,
        shell=False,
        start_new_session=True,
    )
    if process.stdout is None or process.stderr is None:
        _kill_process_group(process)
        process.wait()
        raise ProcessCaptureError("subprocess diagnostic pipes were not created")

    stdout = _Accumulator(max_capture_bytes)
    stderr = _Accumulator(max_capture_bytes)
    stdout_thread = threading.Thread(
        target=stdout.drain,
        args=(process.stdout,),
        name="resurgam-stdout-drain",
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=stderr.drain,
        args=(process.stderr,),
        name="resurgam-stderr-drain",
        daemon=True,
    )
    threads = (stdout_thread, stderr_thread)
    deadline = time.monotonic() + float(timeout)
    for thread in threads:
        thread.start()

    timed_out = False
    try:
        remaining = max(0.0, deadline - time.monotonic())
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            timed_out = True
        if not timed_out:
            for thread in threads:
                thread.join(max(0.0, deadline - time.monotonic()))
            timed_out = any(thread.is_alive() for thread in threads)
        if timed_out:
            _kill_process_group(process)
            process.wait()
            for thread in threads:
                thread.join(_KILL_DRAIN_SECONDS)
            if any(thread.is_alive() for thread in threads):
                raise ProcessCaptureError(
                    "subprocess diagnostic pipes remained open after group termination"
                )
    except BaseException:
        _kill_process_group(process)
        process.wait()
        for thread in threads:
            thread.join(_KILL_DRAIN_SECONDS)
        raise

    return BoundedProcessResult(
        command=command,
        returncode=int(process.returncode if process.returncode is not None else -1),
        timed_out=timed_out,
        stdout=stdout.result(),
        stderr=stderr.result(),
    )


def _normalise_command(
    argv: Sequence[str | os.PathLike[str]],
) -> tuple[str, ...]:
    if isinstance(argv, (str, bytes, os.PathLike)):
        raise TypeError("process argv must be a sequence of arguments")
    command = tuple(os.fspath(argument) for argument in argv)
    if not command or not command[0]:
        raise ValueError("process argv must contain an executable")
    if any(not isinstance(argument, str) for argument in command):
        raise TypeError("process arguments must be text or path-like values")
    if any("\x00" in argument for argument in command):
        raise ValueError("process arguments cannot contain NUL bytes")
    return command


def _validate_capture_limit(value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("max_capture_bytes must be a positive integer")


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    """Kill the isolated process group, tolerating an already-finished group."""

    try:
        os.killpg(process.pid, signal.SIGKILL)
        return
    except ProcessLookupError:
        return
    except (AttributeError, OSError):
        pass
    try:
        process.kill()
    except ProcessLookupError:
        pass


__all__ = [
    "BoundedProcessResult",
    "CapturedStream",
    "ProcessCaptureError",
    "run_bounded_process",
]
