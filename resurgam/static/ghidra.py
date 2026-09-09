"""Fail-closed compatibility surface for the retired host Ghidra backend.

Ghidra is now executed only by :class:`resurgam.tooling.ToolExecutor` in the
reviewed, network-disabled ``ghidra-export-v2`` container profile.  These names
remain temporarily importable so older callers receive a precise migration
error instead of silently regaining host execution.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import NoReturn


GHIDRA_ARTIFACT_VERSION = 1
GHIDRA_GENERATOR = "resurgam.ghidra"
DEFAULT_SCRIPT_NAME = "ExportProgram.java"
DEFAULT_SCRIPT_DIRECTORY = Path(__file__).resolve().parents[2] / "ghidra_scripts"

_REMOVED_MESSAGE = (
    "host-side Ghidra execution has been removed; use the isolated "
    "`resurgam analyse --ghidra` or `resurgam artifact analyse REF "
    "--case CASE --ghidra` route"
)


class GhidraError(RuntimeError):
    """Base class retained for pre-1.0 compatibility."""


class GhidraUnavailableError(GhidraError):
    """The retired host-side backend was selected."""


class GhidraExecutionError(GhidraError):
    """Compatibility name for former host execution failures."""


class GhidraTimeoutError(GhidraExecutionError):
    """Compatibility name for former host execution timeouts."""


class GhidraArtifactError(GhidraExecutionError):
    """Compatibility name for former host-output validation failures."""


def _removed() -> NoReturn:
    raise GhidraUnavailableError(_REMOVED_MESSAGE)


def discover_analyze_headless(
    explicit: str | os.PathLike[str] | None = None,
    **_: object,
) -> Path:
    """Reject host executable discovery; the isolated image owns this path."""

    _ = explicit
    _removed()


find_analyze_headless = discover_analyze_headless


def ghidra_available(
    explicit: str | os.PathLike[str] | None = None,
    **_: object,
) -> bool:
    """Return false for the removed host backend."""

    _ = explicit
    return False


def build_headless_command(**_: object) -> tuple[str, ...]:
    """Reject construction of a host Ghidra command."""

    _removed()


build_command = build_headless_command


def validate_ghidra_artifacts(
    output: str | os.PathLike[str],
) -> tuple[dict[str, Path], dict[str, object]]:
    """Reject legacy host output; isolated bundles have a separate contract."""

    _ = output
    _removed()


class GhidraHeadlessBackend:
    """Compatibility tombstone which can never start a host process."""

    def __init__(self, *_: object, **__: object) -> None:
        _removed()

    def analyse(self, *_: object, **__: object) -> NoReturn:
        _removed()

    analyze = analyse


GhidraBackend = GhidraHeadlessBackend


__all__ = [
    "DEFAULT_SCRIPT_DIRECTORY",
    "DEFAULT_SCRIPT_NAME",
    "GHIDRA_ARTIFACT_VERSION",
    "GHIDRA_GENERATOR",
    "GhidraArtifactError",
    "GhidraBackend",
    "GhidraError",
    "GhidraExecutionError",
    "GhidraHeadlessBackend",
    "GhidraTimeoutError",
    "GhidraUnavailableError",
    "build_command",
    "build_headless_command",
    "discover_analyze_headless",
    "find_analyze_headless",
    "ghidra_available",
    "validate_ghidra_artifacts",
]
