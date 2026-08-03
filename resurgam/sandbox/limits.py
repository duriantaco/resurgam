"""Resource limits shared by the Docker and explicitly unsafe local runners."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ExecutionLimits:
    """Conservative limits for one target execution.

    Docker enforces the container-wide limits.  The local backend applies the
    POSIX limits that are available on the current host, but is intentionally
    not presented as an isolation boundary.
    """

    timeout_seconds: float = 5.0
    termination_grace_seconds: float = 0.25
    cpu_seconds: int = 5
    memory_bytes: int = 256 * 1024 * 1024
    pids: int = 64
    open_files: int = 128
    max_stdin_bytes: int = 1024 * 1024
    max_output_bytes: int = 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    max_total_file_bytes: int = 128 * 1024 * 1024
    max_files: int = 4096
    cpus: float = 1.0

    def __post_init__(self) -> None:
        positive_numbers = {
            "timeout_seconds": self.timeout_seconds,
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "pids": self.pids,
            "open_files": self.open_files,
            "max_stdin_bytes": self.max_stdin_bytes,
            "max_output_bytes": self.max_output_bytes,
            "max_file_bytes": self.max_file_bytes,
            "max_total_file_bytes": self.max_total_file_bytes,
            "max_files": self.max_files,
            "cpus": self.cpus,
        }
        for name, value in positive_numbers.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{name} must be a number")
            if not math.isfinite(float(value)) or value <= 0:
                raise ValueError(f"{name} must be greater than zero")

        if isinstance(self.termination_grace_seconds, bool) or not isinstance(
            self.termination_grace_seconds, (int, float)
        ):
            raise TypeError("termination_grace_seconds must be a number")
        if (
            not math.isfinite(float(self.termination_grace_seconds))
            or self.termination_grace_seconds < 0
        ):
            raise ValueError("termination_grace_seconds must be non-negative")

        integer_fields = (
            "cpu_seconds",
            "memory_bytes",
            "pids",
            "open_files",
            "max_stdin_bytes",
            "max_output_bytes",
            "max_file_bytes",
            "max_total_file_bytes",
            "max_files",
        )
        for name in integer_fields:
            if not isinstance(getattr(self, name), int):
                raise TypeError(f"{name} must be an integer")

        if self.memory_bytes < 16 * 1024 * 1024:
            raise ValueError("memory_bytes must be at least 16 MiB")
        if self.open_files < 16:
            raise ValueError("open_files must be at least 16")
        if self.max_total_file_bytes < self.max_file_bytes:
            raise ValueError(
                "max_total_file_bytes cannot be smaller than max_file_bytes"
            )

    @property
    def docker_memory(self) -> str:
        return str(self.memory_bytes)

    @property
    def docker_cpus(self) -> str:
        return format(self.cpus, "g")
