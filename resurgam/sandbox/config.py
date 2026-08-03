from __future__ import annotations

from resurgam import __version__


DEFAULT_SANDBOX_IMAGE = f"resurgam-sandbox:{__version__}"
SUPPORTED_GHIDRA_VERSION = "12.1.2"
DEFAULT_GHIDRA_IMAGE = f"resurgam-ghidra:{SUPPORTED_GHIDRA_VERSION}"
GHIDRA_OPEN_FILE_LIMIT = 4096
SANDBOX_PLATFORM = "linux/amd64"
