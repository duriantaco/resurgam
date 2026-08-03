"""Stable, dependency-free binary inventory.

This is deliberately an inventory layer, not a home-grown decompiler.  A
Ghidra headless backend can enrich the emitted artifact tree when installed.

The parser is shared with the isolated native-inventory adapter.  Keeping the
fallback on that same reviewed implementation prevents host ``file``/``nm``
availability and version differences from changing evidence.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from resurgam._json import write_json
from resurgam.tooling.contracts import NativeInventoryConfiguration
from resurgam.tooling.native_inventory_v1 import analyse_path


_WORKER_RESULT_SCHEMA = "resurgam.native-inventory-result.v1"
_WORKER_GENERATOR = "resurgam.native-inventory"
_BINARY_FIELDS = frozenset(
    {
        "schema_version",
        "path",
        "sha256",
        "size",
        "format",
        "architecture",
        "bits",
        "byte_order",
        "binary_type",
        "entry_point",
        "executable",
        "initial_scope_supported",
        "identification",
        "capabilities",
    }
)


@dataclass(frozen=True)
class BinaryAnalysis:
    schema_version: int
    path: str
    sha256: str
    size: int
    format: str
    architecture: str
    bits: int | None
    byte_order: str | None
    binary_type: str | None
    entry_point: int | None
    executable: bool
    initial_scope_supported: bool
    identification: str
    capabilities: dict[str, bool] = field(default_factory=dict)


class StaticAnalyzer:
    """Create a deterministic machine-readable map without executing a target."""

    def __init__(self, *, max_strings: int = 20_000, min_string_length: int = 4):
        configuration = NativeInventoryConfiguration(
            max_strings=max_strings,
            min_string_length=min_string_length,
        )
        self.max_strings = configuration.max_strings
        self.min_string_length = configuration.min_string_length

    def analyse(
        self,
        target: Path,
        output: Path,
        *,
        source_reference: str | None = None,
    ) -> BinaryAnalysis:
        _validate_source_reference(source_reference, optional=True)
        path = target.expanduser().resolve()
        if not path.is_file():
            raise ValueError(f"target is not a regular file: {target}")

        rendered_source = str(path) if source_reference is None else source_reference
        configuration = NativeInventoryConfiguration(
            max_strings=self.max_strings,
            min_string_length=self.min_string_length,
        )
        result = analyse_path(path, configuration.request(source_reference=rendered_source))
        return materialise_inventory_result(
            result,
            output,
            source_reference=rendered_source,
            executable=os.access(path, os.X_OK),
        )


def materialise_inventory_result(
    value: Mapping[str, Any],
    output: Path,
    *,
    source_reference: str,
    executable: bool = False,
) -> BinaryAnalysis:
    """Write one validated worker result without reading the analysed artifact."""

    _validate_source_reference(source_reference, optional=False)
    if not isinstance(executable, bool):
        raise TypeError("executable must be a boolean")
    output = Path(output)
    inventory, documents = _validate_worker_result(value)
    report_record = {name: inventory[name] for name in _BINARY_FIELDS}
    # Source paths and mode are orchestration context, not parser findings.
    # Never retain a container path or staged read-only mode returned by an
    # isolated invocation.
    report_record["path"] = source_reference
    report_record["executable"] = executable
    report_record["capabilities"] = dict(report_record["capabilities"])
    report = BinaryAnalysis(**report_record)

    output.mkdir(parents=True, exist_ok=True)
    (output / "cfg").mkdir(exist_ok=True)
    (output / "decompiled").mkdir(exist_ok=True)
    (output / "pcode").mkdir(exist_ok=True)
    write_json(output / "binary.json", report)
    write_json(output / "inventory.json", report)
    for relative in ("strings.json", "imports.json", "functions.json", "exports.json"):
        write_json(output / relative, documents[relative])
    unavailable = {
        "schema_version": 1,
        "generator": _WORKER_GENERATOR,
        "status": "unavailable",
        "reason": (
            "The selected inventory analyser does not produce a semantic "
            "call graph for this artifact."
        ),
    }
    write_json(output / "callgraph.json", {**unavailable, "edges": []})
    write_json(output / "cfg" / "index.json", {**unavailable, "functions": []})
    write_json(
        output / "decompiled" / "index.json",
        {**unavailable, "functions": []},
    )
    write_json(output / "pcode" / "index.json", {**unavailable, "functions": []})
    return report


def _validate_source_reference(value: str | None, *, optional: bool) -> None:
    if value is None and optional:
        return
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("source_reference must be non-empty text without NUL bytes")


def _validate_worker_result(
    value: Mapping[str, Any],
) -> tuple[Mapping[str, Any], dict[str, Mapping[str, Any]]]:
    if not isinstance(value, Mapping):
        raise TypeError("native inventory worker result must be an object")
    if value.get("schema_version") != _WORKER_RESULT_SCHEMA:
        raise ValueError("native inventory worker returned an unsupported schema")
    if value.get("generator") != _WORKER_GENERATOR:
        raise ValueError("native inventory worker returned an unknown generator")
    if value.get("status") != "complete":
        raise ValueError("native inventory worker did not complete")

    inventory = value.get("inventory")
    if not isinstance(inventory, Mapping):
        raise ValueError("native inventory worker result lacks an inventory object")
    missing = sorted(_BINARY_FIELDS - set(inventory))
    if missing:
        raise ValueError(
            "native inventory worker inventory lacks: " + ", ".join(missing)
        )
    if not isinstance(inventory.get("capabilities"), Mapping):
        raise ValueError("native inventory capabilities must be an object")

    raw_documents = value.get("documents")
    if not isinstance(raw_documents, Mapping):
        raise ValueError("native inventory worker result lacks documents")
    expected = {
        "strings.json": "strings",
        "imports.json": "imports",
        "functions.json": "functions",
        "exports.json": "exports",
    }
    documents: dict[str, Mapping[str, Any]] = {}
    for relative, list_key in expected.items():
        document = raw_documents.get(relative)
        if not isinstance(document, Mapping):
            raise ValueError(f"native inventory worker lacks {relative}")
        if document.get("status") != "complete":
            raise ValueError(f"native inventory worker did not complete {relative}")
        if document.get("generator") != _WORKER_GENERATOR:
            raise ValueError(f"native inventory worker returned foreign {relative}")
        if not isinstance(document.get(list_key), list):
            raise ValueError(f"native inventory worker {relative} lacks {list_key}")
        documents[relative] = dict(document)
    return inventory, documents
