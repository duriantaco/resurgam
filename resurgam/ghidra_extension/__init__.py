"""Packaged source and builder for Resurgam's native Ghidra extension."""

from resurgam.ghidra_extension.builder import (
    EXTENSION_NAME,
    build_ghidra_extension,
)

__all__ = ["EXTENSION_NAME", "build_ghidra_extension"]
