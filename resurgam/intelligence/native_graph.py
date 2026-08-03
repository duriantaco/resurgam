"""Deterministic case-graph normalisation for native analyser output.

This module translates immutable static-inventory and Ghidra result trees into
ordinary technical-intelligence :class:`Entity` and :class:`Relationship`
records.  It deliberately does not import, extend, or make claims in the
Behaviour Evidence Graph: analyser output is static evidence, not observed
runtime behaviour.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, ClassVar

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam.intelligence.analysis_store import (
    AnalysisTreeEntry,
    AnalysisTreeManifest,
)
from resurgam.intelligence.model import Entity, Relationship


NATIVE_GRAPH_SCHEMA = "resurgam.native-analysis-graph.v1"
NATIVE_GRAPH_PROVENANCE_SCHEMA = "resurgam.native-graph-provenance.v1"
NATIVE_GRAPH_SOURCE_SCHEMA = "resurgam.native-graph-source.v1"
NATIVE_GRAPH_LIMITS_SCHEMA = "resurgam.native-graph-limits.v1"

_STATIC_GENERATOR = "resurgam.native-inventory"
_GHIDRA_GENERATOR = "resurgam.ghidra"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_GHIDRA_ID = re.compile(r"[A-Za-z0-9_.:-]+\Z")
_HEX_ADDRESS = re.compile(r"(?:0[xX])?([0-9a-fA-F]+)\Z")
_GHIDRA_RAM_ADDRESS = re.compile(r"ram:0[xX]([0-9a-fA-F]+)\Z", re.IGNORECASE)


class NativeGraphError(ValueError):
    """An analyser tree could not be safely normalised."""


@dataclass(frozen=True, slots=True)
class NativeGraphProvenance:
    """Immutable analyser identity bound into every derived graph object."""

    artifact_sha256: str
    tool_name: str
    tool_version: str
    tool_sha256: str
    configuration_sha256: str
    run_receipt_sha256: str
    output_manifest_sha256: str
    analysis_result_sha256: str

    schema_version: ClassVar[str] = NATIVE_GRAPH_PROVENANCE_SCHEMA

    def __post_init__(self) -> None:
        for name in (
            "artifact_sha256",
            "tool_sha256",
            "configuration_sha256",
            "run_receipt_sha256",
            "output_manifest_sha256",
            "analysis_result_sha256",
        ):
            _sha256(getattr(self, name), name)
        _text(self.tool_name, "tool_name", maximum_bytes=256)
        _text(self.tool_version, "tool_version", maximum_bytes=256)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_sha256": self.artifact_sha256,
            "tool": {
                "name": self.tool_name,
                "version": self.tool_version,
                "sha256": self.tool_sha256,
            },
            "configuration_sha256": self.configuration_sha256,
            "run_receipt_sha256": self.run_receipt_sha256,
            "output_manifest_sha256": self.output_manifest_sha256,
            "analysis_result_sha256": self.analysis_result_sha256,
        }


@dataclass(frozen=True, slots=True)
class NativeGraphLimits:
    """Hard parsing and graph-size bounds for one normalisation operation."""

    timeout_seconds: float = 15.0
    max_source_file_bytes: int = 64 * 1024 * 1024
    max_text_bytes: int = 16 * 1024
    max_functions: int = 25_000
    max_imports: int = 25_000
    max_strings: int = 20_000
    max_call_edges: int = 100_000
    max_cfg_files: int = 25_000
    max_cfg_blocks: int = 100_000
    max_cfg_flows: int = 250_000
    max_parameters_per_function: int = 1_024
    max_entities: int = 200_000
    max_relationships: int = 400_000

    schema_version: ClassVar[str] = NATIVE_GRAPH_LIMITS_SCHEMA

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(float(self.timeout_seconds))
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        for name in (
            "max_source_file_bytes",
            "max_text_bytes",
            "max_functions",
            "max_imports",
            "max_strings",
            "max_call_edges",
            "max_cfg_files",
            "max_cfg_blocks",
            "max_cfg_flows",
            "max_parameters_per_function",
            "max_entities",
            "max_relationships",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "timeout_seconds": float(self.timeout_seconds),
            "max_source_file_bytes": self.max_source_file_bytes,
            "max_text_bytes": self.max_text_bytes,
            "max_functions": self.max_functions,
            "max_imports": self.max_imports,
            "max_strings": self.max_strings,
            "max_call_edges": self.max_call_edges,
            "max_cfg_files": self.max_cfg_files,
            "max_cfg_blocks": self.max_cfg_blocks,
            "max_cfg_flows": self.max_cfg_flows,
            "max_parameters_per_function": self.max_parameters_per_function,
            "max_entities": self.max_entities,
            "max_relationships": self.max_relationships,
        }


@dataclass(frozen=True, slots=True)
class NativeGraphSourceFile:
    """One manifest-verified analyser file consumed by the normaliser."""

    tool_name: str
    path: str
    size: int
    sha256: str
    manifest_sha256: str

    schema_version: ClassVar[str] = NATIVE_GRAPH_SOURCE_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool_name": self.tool_name,
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "manifest_sha256": self.manifest_sha256,
        }


@dataclass(frozen=True, slots=True)
class NativeGraphResult:
    """A deterministic native-analysis projection ready for a case store."""

    entities: tuple[Entity, ...]
    relationships: tuple[Relationship, ...]
    source_files: tuple[NativeGraphSourceFile, ...]
    warnings: tuple[str, ...] = ()
    schema_version: str = NATIVE_GRAPH_SCHEMA

    def __post_init__(self) -> None:
        if self.schema_version != NATIVE_GRAPH_SCHEMA:
            raise ValueError("unsupported native graph schema")
        entities = tuple(sorted(self.entities, key=lambda item: item.id))
        relationships = tuple(sorted(self.relationships, key=lambda item: item.id))
        source_files = tuple(
            sorted(self.source_files, key=lambda item: (item.tool_name, item.path))
        )
        warnings = tuple(sorted(set(self.warnings)))
        if len({item.id for item in entities}) != len(entities):
            raise ValueError("native graph contains duplicate entities")
        if len({item.id for item in relationships}) != len(relationships):
            raise ValueError("native graph contains duplicate relationships")
        if len({(item.tool_name, item.path) for item in source_files}) != len(
            source_files
        ):
            raise ValueError("native graph contains duplicate source files")
        object.__setattr__(self, "entities", entities)
        object.__setattr__(self, "relationships", relationships)
        object.__setattr__(self, "source_files", source_files)
        object.__setattr__(self, "warnings", warnings)

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "entities": [item.to_dict() for item in self.entities],
            "relationships": [item.to_dict() for item in self.relationships],
            "source_files": [item.to_dict() for item in self.source_files],
            "warnings": list(self.warnings),
        }


@dataclass
class _Node:
    kind: str
    key: str
    labels: set[str] = field(default_factory=set)
    records: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    sources: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    coordinate: str | None = None

    def add(
        self,
        *,
        label: str,
        record: Mapping[str, Any],
        source: Mapping[str, Any],
    ) -> None:
        self.labels.add(label)
        self.records[stable_digest(record)] = dict(record)
        self.sources[stable_digest(source)] = dict(source)

    def entity(self, artifact_sha256: str) -> Entity:
        labels = tuple(sorted(self.labels))
        properties: dict[str, Any] = {
            "artifact_sha256": artifact_sha256,
            "names": labels,
            "records": tuple(self.records[key] for key in sorted(self.records)),
            "provenance": tuple(self.sources[key] for key in sorted(self.sources)),
        }
        if self.coordinate is not None:
            properties["coordinate"] = self.coordinate
        label = labels[0] if labels else self.key.rsplit(":", 1)[-1]
        return Entity(self.kind, self.key, label, properties)


@dataclass(frozen=True)
class _PendingRelationship:
    source_key: str
    predicate: str
    target_key: str
    properties: Mapping[str, Any]
    sources: tuple[Mapping[str, Any], ...]


@dataclass(frozen=True, slots=True)
class _Deadline:
    end: float
    monotonic: Callable[[], float]

    def check(self) -> None:
        observed = self.monotonic()
        if not isinstance(observed, (int, float)) or isinstance(observed, bool):
            raise NativeGraphError("monotonic clock returned a non-number")
        if not math.isfinite(float(observed)):
            raise NativeGraphError("monotonic clock returned a non-finite value")
        if observed >= self.end:
            raise NativeGraphError("native graph normalisation exceeded its deadline")


class _TreeReader:
    def __init__(
        self,
        root: Path,
        manifest: AnalysisTreeManifest,
        provenance: NativeGraphProvenance,
        limits: NativeGraphLimits,
        deadline: _Deadline,
    ) -> None:
        if not isinstance(manifest, AnalysisTreeManifest):
            raise TypeError("analysis manifest must be AnalysisTreeManifest")
        if not isinstance(provenance, NativeGraphProvenance):
            raise TypeError("provenance must be NativeGraphProvenance")
        if manifest.digest != provenance.output_manifest_sha256:
            raise NativeGraphError(
                f"{provenance.tool_name} provenance does not match its output manifest"
            )
        selected = Path(root)
        try:
            root_status = selected.lstat()
        except OSError as error:
            raise NativeGraphError(f"cannot inspect analyser root: {error}") from error
        if stat.S_ISLNK(root_status.st_mode) or not stat.S_ISDIR(root_status.st_mode):
            raise NativeGraphError("analyser root must be a real directory")
        self.root = selected.resolve()
        self.manifest = manifest
        self.provenance = provenance
        self.limits = limits
        self.deadline = deadline
        self.entries = {entry.path: entry for entry in manifest.entries}
        self.sources: dict[str, NativeGraphSourceFile] = {}

    def document(self, relative: str) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
        self.deadline.check()
        _safe_relative(relative)
        entry = self.entries.get(relative)
        if entry is None or entry.kind != "file":
            raise NativeGraphError(
                f"{self.provenance.tool_name} manifest lacks {relative}"
            )
        assert entry.size is not None
        assert entry.sha256 is not None
        if entry.size > self.limits.max_source_file_bytes:
            raise NativeGraphError(f"analyser source file exceeds bound: {relative}")
        payload = self._read_verified(relative, entry)
        try:
            parsed = strict_json_loads(payload)
        except (UnicodeError, ValueError) as error:
            raise NativeGraphError(f"invalid analyser JSON {relative}: {error}") from error
        if not isinstance(parsed, Mapping):
            raise NativeGraphError(f"analyser document {relative} must be an object")
        source = NativeGraphSourceFile(
            tool_name=self.provenance.tool_name,
            path=relative,
            size=entry.size,
            sha256=entry.sha256,
            manifest_sha256=self.manifest.digest,
        )
        self.sources[relative] = source
        return parsed, self._source_provenance(source)

    def _read_verified(self, relative: str, entry: AnalysisTreeEntry) -> bytes:
        candidate = self.root / relative
        try:
            candidate.relative_to(self.root)
            before = candidate.lstat()
        except (OSError, ValueError) as error:
            raise NativeGraphError(f"cannot inspect analyser file {relative}: {error}") from error
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise NativeGraphError(f"analyser source must be a regular file: {relative}")
        if before.st_nlink != 1:
            raise NativeGraphError(f"analyser source cannot be hard linked: {relative}")
        if before.st_size != entry.size:
            raise NativeGraphError(f"analyser source size changed: {relative}")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(candidate, flags)
        except OSError as error:
            raise NativeGraphError(f"cannot open analyser file {relative}: {error}") from error
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or _identity(opened) != _identity(before):
                raise NativeGraphError(f"analyser source changed before read: {relative}")
            chunks: list[bytes] = []
            digest = hashlib.sha256()
            total = 0
            while True:
                self.deadline.check()
                chunk = os.read(descriptor, min(1024 * 1024, self.limits.max_source_file_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                digest.update(chunk)
                total += len(chunk)
                if total > self.limits.max_source_file_bytes:
                    raise NativeGraphError(f"analyser source file exceeds bound: {relative}")
            after = os.fstat(descriptor)
            if _identity(opened) != _identity(after) or total != after.st_size:
                raise NativeGraphError(f"analyser source changed during read: {relative}")
        finally:
            os.close(descriptor)
        if digest.hexdigest() != entry.sha256:
            raise NativeGraphError(f"analyser source digest changed: {relative}")
        return b"".join(chunks)

    def _source_provenance(
        self, source: NativeGraphSourceFile
    ) -> Mapping[str, Any]:
        return {
            **self.provenance.to_dict(),
            "normaliser": {
                "schema_version": NATIVE_GRAPH_SCHEMA,
                "limits_sha256": self.limits.digest,
            },
            "source": source.to_dict(),
        }


def normalise_native_graph(
    *,
    static_root: Path,
    static_manifest: AnalysisTreeManifest,
    static_provenance: NativeGraphProvenance,
    ghidra_root: Path | None = None,
    ghidra_manifest: AnalysisTreeManifest | None = None,
    ghidra_provenance: NativeGraphProvenance | None = None,
    artifact_entity_id: str | None = None,
    analysis_entity_id: str | None = None,
    limits: NativeGraphLimits | None = None,
    monotonic: Callable[[], float] | None = None,
) -> NativeGraphResult:
    """Normalise verified static and optional Ghidra trees into case records.

    Optional Ghidra arguments are all-or-none.  ``artifact_entity_id`` may be
    supplied by case orchestration to add evidence-bound containment edges;
    the existing artifact entity itself is never recreated or modified here.
    """

    selected_limits = limits or NativeGraphLimits()
    if not isinstance(selected_limits, NativeGraphLimits):
        raise TypeError("limits must be NativeGraphLimits")
    selected_monotonic = time.monotonic if monotonic is None else monotonic
    if not callable(selected_monotonic):
        raise TypeError("monotonic must be callable")
    started = selected_monotonic()
    if (
        not isinstance(started, (int, float))
        or isinstance(started, bool)
        or not math.isfinite(float(started))
    ):
        raise ValueError("monotonic clock must return a finite number")
    deadline = _Deadline(
        float(started) + float(selected_limits.timeout_seconds),
        selected_monotonic,
    )
    optional = (ghidra_root, ghidra_manifest, ghidra_provenance)
    if any(item is not None for item in optional) and not all(
        item is not None for item in optional
    ):
        raise ValueError("Ghidra root, manifest, and provenance are all-or-none")
    if not isinstance(static_provenance, NativeGraphProvenance):
        raise TypeError("static_provenance must be NativeGraphProvenance")
    if ghidra_provenance is not None and not isinstance(
        ghidra_provenance, NativeGraphProvenance
    ):
        raise TypeError("ghidra_provenance must be NativeGraphProvenance")
    if artifact_entity_id is not None:
        _entity_id(artifact_entity_id, "artifact_entity_id")
    if analysis_entity_id is not None:
        _entity_id(analysis_entity_id, "analysis_entity_id")
    if ghidra_provenance is not None and (
        ghidra_provenance.artifact_sha256 != static_provenance.artifact_sha256
    ):
        raise ValueError("static and Ghidra provenance must identify the same input")
    if ghidra_provenance is not None and (
        ghidra_provenance.analysis_result_sha256
        != static_provenance.analysis_result_sha256
    ):
        raise ValueError(
            "static and Ghidra provenance must identify the same analysis result"
        )

    static_reader = _TreeReader(
        static_root,
        static_manifest,
        static_provenance,
        selected_limits,
        deadline,
    )
    ghidra_reader = (
        _TreeReader(
            Path(ghidra_root),
            ghidra_manifest,
            ghidra_provenance,
            selected_limits,
            deadline,
        )
        if ghidra_root is not None
        and ghidra_manifest is not None
        and ghidra_provenance is not None
        else None
    )

    artifact_sha256 = static_provenance.artifact_sha256
    analysis_result_sha256 = static_provenance.analysis_result_sha256
    nodes: dict[str, _Node] = {}
    pending: list[_PendingRelationship] = []
    warnings: list[str] = []
    ghidra_functions: dict[str, str] = {}
    imports_by_address: dict[str, str] = {}
    functions_by_address: dict[str, str] = {}
    blocks_by_function: dict[tuple[str, str], str] = {}

    _read_static(
        static_reader,
        artifact_sha256,
        nodes,
        functions_by_address,
        imports_by_address,
        selected_limits,
        deadline,
    )
    if ghidra_reader is not None:
        _read_ghidra_symbols(
            ghidra_reader,
            artifact_sha256,
            nodes,
            ghidra_functions,
            functions_by_address,
            imports_by_address,
            selected_limits,
            deadline,
        )
        _read_ghidra_cfg(
            ghidra_reader,
            artifact_sha256,
            nodes,
            pending,
            ghidra_functions,
            functions_by_address,
            blocks_by_function,
            selected_limits,
            deadline,
        )
        _read_ghidra_calls(
            ghidra_reader,
            artifact_sha256,
            nodes,
            pending,
            ghidra_functions,
            functions_by_address,
            imports_by_address,
            selected_limits,
            deadline,
        )

    if len(nodes) > selected_limits.max_entities:
        raise NativeGraphError("native graph exceeds entity bound")
    entities_by_key: dict[str, Entity] = {}
    for key, node in sorted(nodes.items()):
        deadline.check()
        entities_by_key[key] = node.entity(artifact_sha256)
    relationships: list[Relationship] = []
    for item in pending:
        deadline.check()
        try:
            source = entities_by_key[item.source_key]
            target = entities_by_key[item.target_key]
        except KeyError as error:
            raise NativeGraphError("native graph has a dangling semantic reference") from error
        relationships.append(
            Relationship(
                source.id,
                item.predicate,
                target.id,
                {
                    **dict(item.properties),
                    "provenance": tuple(item.sources),
                },
            )
        )

    if artifact_entity_id is not None:
        for key, entity in sorted(entities_by_key.items()):
            deadline.check()
            predicate = {
                "native-function": "defines-function",
                "native-import": "imports-symbol",
                "native-string": "contains-native-string",
            }.get(entity.kind)
            if predicate is None:
                continue
            relationships.append(
                Relationship(
                    artifact_entity_id,
                    predicate,
                    entity.id,
                    {
                        "artifact_sha256": artifact_sha256,
                        "provenance": tuple(
                            nodes[key].sources[source]
                            for source in sorted(nodes[key].sources)
                        ),
                    },
                )
            )
    if analysis_entity_id is not None:
        for key, entity in sorted(entities_by_key.items()):
            deadline.check()
            predicate = {
                "native-function": "reports-function",
                "native-import": "reports-import",
                "native-string": "reports-string",
            }.get(entity.kind)
            if predicate is None:
                continue
            relationships.append(
                Relationship(
                    analysis_entity_id,
                    predicate,
                    entity.id,
                    {
                        "artifact_sha256": artifact_sha256,
                        "analysis_result_sha256": analysis_result_sha256,
                        "provenance": tuple(
                            nodes[key].sources[source]
                            for source in sorted(nodes[key].sources)
                        ),
                    },
                )
            )
    if len(relationships) > selected_limits.max_relationships:
        raise NativeGraphError("native graph exceeds relationship bound")

    source_files = list(static_reader.sources.values())
    if ghidra_reader is not None:
        source_files.extend(ghidra_reader.sources.values())
    return NativeGraphResult(
        entities=tuple(entities_by_key.values()),
        relationships=tuple(relationships),
        source_files=tuple(source_files),
        warnings=tuple(warnings),
    )


def _read_static(
    reader: _TreeReader,
    artifact_sha256: str,
    nodes: dict[str, _Node],
    functions_by_address: dict[str, str],
    imports_by_address: dict[str, str],
    limits: NativeGraphLimits,
    deadline: _Deadline,
) -> None:
    binary, _binary_source = reader.document("binary.json")
    _static_binary(binary, artifact_sha256, limits)
    functions, function_source = _list_document(
        reader, "functions.json", _STATIC_GENERATOR, "functions"
    )
    imports, import_source = _list_document(
        reader, "imports.json", _STATIC_GENERATOR, "imports"
    )
    strings, string_source = _list_document(
        reader, "strings.json", _STATIC_GENERATOR, "strings"
    )
    _bound(functions, limits.max_functions, "static functions")
    _bound(imports, limits.max_imports, "static imports")
    _bound(strings, limits.max_strings, "static strings")

    seen: set[str] = set()
    for index, value in enumerate(functions):
        deadline.check()
        record = _record(value, {"name", "type", "address"}, f"functions[{index}]")
        name = _text(record["name"], "function name", limits.max_text_bytes)
        symbol_type = _text(record["type"], "function type", 32)
        address = _integer_address(record["address"], "function address")
        duplicate = canonical_json(record)
        if duplicate in seen:
            raise NativeGraphError("static functions contain a duplicate entry")
        seen.add(duplicate)
        key = _semantic_key(
            "native-function", artifact_sha256, reader.provenance.analysis_result_sha256, address
        )
        node = nodes.setdefault(
            key, _Node("native-function", key, coordinate=address)
        )
        node.add(
            label=name,
            record={"source": "static", "name": name, "type": symbol_type, "address": address},
            source=function_source,
        )
        functions_by_address[address] = key

    seen.clear()
    for index, value in enumerate(imports):
        deadline.check()
        record = _record(value, {"name", "type", "address"}, f"imports[{index}]")
        name = _text(record["name"], "import name", limits.max_text_bytes)
        symbol_type = _text(record["type"], "import type", 32)
        address = _optional_integer_address(record["address"], "import address")
        duplicate = canonical_json(record)
        if duplicate in seen:
            raise NativeGraphError("static imports contain a duplicate entry")
        seen.add(duplicate)
        identity = address or f"name:{name}"
        key = _semantic_key(
            "native-import", artifact_sha256, reader.provenance.analysis_result_sha256, identity
        )
        node = nodes.setdefault(key, _Node("native-import", key, coordinate=address))
        node.add(
            label=name,
            record={"source": "static", "name": name, "type": symbol_type, "address": address},
            source=import_source,
        )
        if address is not None:
            imports_by_address[address] = key

    seen.clear()
    for index, value in enumerate(strings):
        deadline.check()
        record = _record(
            value,
            {"offset", "value", "total_length", "sha256", "truncated"},
            f"strings[{index}]",
        )
        offset = _nonnegative_int(record["offset"], "string offset")
        text = _ascii_text(record["value"], "string value", limits.max_text_bytes)
        total_length = _nonnegative_int(record["total_length"], "string total_length")
        value_sha256 = _sha256(record["sha256"], "string sha256")
        truncated = _boolean(record["truncated"], "string truncated")
        encoded_text = text.encode("ascii")
        if total_length < len(encoded_text):
            raise NativeGraphError("static string length is inconsistent")
        if truncated != (total_length > len(encoded_text)):
            raise NativeGraphError("static string truncation is inconsistent")
        if not truncated and hashlib.sha256(encoded_text).hexdigest() != value_sha256:
            raise NativeGraphError("static string digest is inconsistent")
        coordinate = f"file-offset:{offset}"
        duplicate = canonical_json(record)
        if duplicate in seen:
            raise NativeGraphError("static strings contain a duplicate entry")
        seen.add(duplicate)
        key = _semantic_key(
            "native-string", artifact_sha256, reader.provenance.analysis_result_sha256, coordinate
        )
        label = text if text.strip() else f"string at offset {offset}"
        node = nodes.setdefault(key, _Node("native-string", key, coordinate=coordinate))
        node.add(
            label=label,
            record={
                "source": "static",
                "value": text,
                "total_length": total_length,
                "sha256": value_sha256,
                "truncated": truncated,
                "offset": offset,
            },
            source=string_source,
        )


def _read_ghidra_symbols(
    reader: _TreeReader,
    artifact_sha256: str,
    nodes: dict[str, _Node],
    ghidra_functions: dict[str, str],
    functions_by_address: dict[str, str],
    imports_by_address: dict[str, str],
    limits: NativeGraphLimits,
    deadline: _Deadline,
) -> None:
    binary, _source = reader.document("binary.json")
    _ghidra_binary(binary, artifact_sha256, limits)
    functions, function_source = _list_document(
        reader, "functions.json", _GHIDRA_GENERATOR, "functions"
    )
    imports, import_source = _list_document(
        reader, "imports.json", _GHIDRA_GENERATOR, "imports"
    )
    strings, string_source = _list_document(
        reader, "strings.json", _GHIDRA_GENERATOR, "strings"
    )
    _bound(functions, limits.max_functions, "Ghidra functions")
    _bound(imports, limits.max_imports, "Ghidra imports")
    _bound(strings, limits.max_strings, "Ghidra strings")

    for index, value in enumerate(
        _unique_records(functions, "Ghidra functions", deadline)
    ):
        deadline.check()
        record = _record(
            value,
            {
                "id", "name", "entry", "namespace", "signature",
                "calling_convention", "return_type", "body_address_count",
                "is_thunk", "has_varargs", "has_no_return", "parameters",
            },
            f"functions[{index}]",
        )
        function_id = _ghidra_id(record["id"], "function id")
        name = _text(record["name"], "function name", limits.max_text_bytes)
        entry = _address(record["entry"], "function entry", limits)
        parameters = _parameters(record["parameters"], limits, deadline)
        normalised = {
            "source": "ghidra",
            "id": function_id,
            "name": name,
            "entry": entry,
            "namespace": _text(record["namespace"], "function namespace", limits.max_text_bytes),
            "signature": _text(record["signature"], "function signature", limits.max_text_bytes),
            "calling_convention": _optional_text(record["calling_convention"], "calling convention", limits.max_text_bytes),
            "return_type": _text(record["return_type"], "return type", limits.max_text_bytes),
            "body_address_count": _nonnegative_int(record["body_address_count"], "body address count"),
            "is_thunk": _boolean(record["is_thunk"], "is_thunk"),
            "has_varargs": _boolean(record["has_varargs"], "has_varargs"),
            "has_no_return": _boolean(record["has_no_return"], "has_no_return"),
            "parameters": parameters,
        }
        key = _semantic_key(
            "native-function", artifact_sha256, reader.provenance.analysis_result_sha256, entry
        )
        if function_id in ghidra_functions:
            raise NativeGraphError(f"duplicate Ghidra function id: {function_id}")
        ghidra_functions[function_id] = key
        functions_by_address[entry] = key
        node = nodes.setdefault(key, _Node("native-function", key, coordinate=entry))
        node.add(label=name, record=normalised, source=function_source)

    for index, value in enumerate(
        _unique_records(imports, "Ghidra imports", deadline)
    ):
        deadline.check()
        record = _record(
            value,
            {"name", "qualified_name", "library", "symbol_type", "address"},
            f"imports[{index}]",
        )
        name = _text(record["name"], "import name", limits.max_text_bytes)
        qualified = _text(record["qualified_name"], "qualified import name", limits.max_text_bytes)
        library = _text(record["library"], "import library", limits.max_text_bytes)
        address = _optional_address(record["address"], "import address", limits)
        identity = address or f"{library}:{qualified}"
        key = _semantic_key(
            "native-import", artifact_sha256, reader.provenance.analysis_result_sha256, identity
        )
        node = nodes.setdefault(key, _Node("native-import", key, coordinate=address))
        node.add(
            label=name,
            record={
                "source": "ghidra", "name": name, "qualified_name": qualified,
                "library": library,
                "symbol_type": _text(record["symbol_type"], "symbol type", limits.max_text_bytes),
                "address": address,
            },
            source=import_source,
        )
        if address is not None:
            imports_by_address[address] = key

    for index, value in enumerate(
        _unique_records(strings, "Ghidra strings", deadline)
    ):
        deadline.check()
        record = _record(
            value, {"address", "value", "length", "data_type"}, f"strings[{index}]"
        )
        address = _address(record["address"], "string address", limits)
        text = _possibly_empty_text(record["value"], "string value", limits.max_text_bytes)
        length = _nonnegative_int(record["length"], "string length")
        coordinate = f"virtual-address:{address}"
        key = _semantic_key(
            "native-string", artifact_sha256, reader.provenance.analysis_result_sha256, coordinate
        )
        label = text if text.strip() else f"string at {address}"
        node = nodes.setdefault(key, _Node("native-string", key, coordinate=coordinate))
        node.add(
            label=label,
            record={
                "source": "ghidra", "address": address, "value": text,
                "length": length,
                "data_type": _text(record["data_type"], "string data type", limits.max_text_bytes),
            },
            source=string_source,
        )


def _read_ghidra_cfg(
    reader: _TreeReader,
    artifact_sha256: str,
    nodes: dict[str, _Node],
    pending: list[_PendingRelationship],
    ghidra_functions: Mapping[str, str],
    functions_by_address: Mapping[str, str],
    blocks_by_function: dict[tuple[str, str], str],
    limits: NativeGraphLimits,
    deadline: _Deadline,
) -> None:
    index_values, _index_source = _list_document(
        reader, "cfg/index.json", _GHIDRA_GENERATOR, "functions"
    )
    _bound(index_values, limits.max_cfg_files, "Ghidra CFG files")
    flow_records: list[tuple[str, str, Mapping[str, Any], Mapping[str, Any]]] = []
    total_blocks = 0
    total_flows = 0
    seen_ids: set[str] = set()
    for index, value in enumerate(index_values):
        deadline.check()
        entry = _record(
            value, {"id", "name", "entry", "file", "block_count"},
            f"cfg/index functions[{index}]",
        )
        function_id = _ghidra_id(entry["id"], "CFG function id")
        if function_id in seen_ids:
            raise NativeGraphError(f"duplicate CFG function id: {function_id}")
        seen_ids.add(function_id)
        function_key = ghidra_functions.get(function_id)
        if function_key is None:
            raise NativeGraphError(f"CFG refers to unknown function: {function_id}")
        relative = f"cfg/{_safe_leaf(entry['file'], 'CFG file')}"
        document, source = reader.document(relative)
        document = _record(
            document,
            {"schema_version", "generator", "status", "id", "name", "entry", "blocks"},
            relative,
        )
        _document_header(document, _GHIDRA_GENERATOR, relative)
        if _ghidra_id(document["id"], "CFG document id") != function_id:
            raise NativeGraphError(f"CFG document identity mismatch: {relative}")
        doc_entry = _address(document["entry"], "CFG function entry", limits)
        indexed_entry = _address(entry["entry"], "CFG index entry", limits)
        if doc_entry != indexed_entry or functions_by_address.get(doc_entry) != function_key:
            raise NativeGraphError(f"CFG function entry mismatch: {relative}")
        _text(document["name"], "CFG function name", limits.max_text_bytes)
        _text(entry["name"], "CFG index function name", limits.max_text_bytes)
        blocks = _array(document["blocks"], f"{relative} blocks")
        block_count = _nonnegative_int(entry["block_count"], "CFG block count")
        if block_count != len(blocks):
            raise NativeGraphError(f"CFG block count mismatch: {relative}")
        total_blocks += len(blocks)
        _bound_count(total_blocks, limits.max_cfg_blocks, "Ghidra CFG blocks")
        seen_blocks: set[str] = set()
        for block_index, raw_block in enumerate(blocks):
            deadline.check()
            block = _record(
                raw_block,
                {"name", "start", "end", "address_count", "flow_type", "destinations"},
                f"{relative} blocks[{block_index}]",
            )
            start = _address(block["start"], "CFG block start", limits)
            if start in seen_blocks:
                raise NativeGraphError(f"duplicate CFG block start in {relative}: {start}")
            seen_blocks.add(start)
            end = _address(block["end"], "CFG block end", limits)
            name = _text(block["name"], "CFG block name", limits.max_text_bytes)
            flow_type = _text(block["flow_type"], "CFG block flow type", limits.max_text_bytes)
            address_count = _nonnegative_int(block["address_count"], "CFG address count")
            block_identity = f"{function_key}:{start}"
            block_key = _semantic_key(
                "native-cfg-block",
                artifact_sha256,
                reader.provenance.analysis_result_sha256,
                block_identity,
            )
            blocks_by_function[(function_key, start)] = block_key
            node = nodes.setdefault(
                block_key, _Node("native-cfg-block", block_key, coordinate=start)
            )
            node.add(
                label=name,
                record={
                    "source": "ghidra", "function_entry": doc_entry,
                    "start": start, "end": end, "address_count": address_count,
                    "flow_type": flow_type,
                },
                source=source,
            )
            pending.append(
                _PendingRelationship(
                    function_key, "contains-cfg-block", block_key,
                    {"function_entry": doc_entry}, (source,),
                )
            )
            destinations = _array(block["destinations"], "CFG destinations")
            total_flows += len(destinations)
            _bound_count(total_flows, limits.max_cfg_flows, "Ghidra CFG flows")
            seen_destinations: set[str] = set()
            for destination_index, raw_destination in enumerate(destinations):
                deadline.check()
                destination = _record(
                    raw_destination, {"address", "referent", "flow_type"},
                    f"{relative} destination[{destination_index}]",
                )
                address = _address(destination["address"], "CFG destination", limits)
                referent = _address(destination["referent"], "CFG referent", limits)
                destination_flow = _text(
                    destination["flow_type"], "CFG destination flow type", limits.max_text_bytes
                )
                identity = canonical_json(
                    {"address": address, "referent": referent, "flow_type": destination_flow}
                )
                if identity in seen_destinations:
                    raise NativeGraphError(f"duplicate CFG destination in {relative}")
                seen_destinations.add(identity)
                flow_records.append(
                    (
                        block_key,
                        function_key,
                        {"address": address, "referent": referent, "flow_type": destination_flow},
                        source,
                    )
                )

    for source_key, function_key, flow, source in flow_records:
        deadline.check()
        address = str(flow["address"])
        target_key = blocks_by_function.get((function_key, address))
        if target_key is None:
            target_key = functions_by_address.get(address)
        if target_key is None:
            identity = f"virtual-address:{address}"
            target_key = _semantic_key(
                "native-address",
                artifact_sha256,
                reader.provenance.analysis_result_sha256,
                identity,
            )
            node = nodes.setdefault(
                target_key, _Node("native-address", target_key, coordinate=address)
            )
            node.add(
                label=f"address {address}",
                record={"source": "ghidra", "address": address},
                source=source,
            )
        pending.append(
            _PendingRelationship(
                source_key,
                "flows-to",
                target_key,
                dict(flow),
                (source,),
            )
        )


def _read_ghidra_calls(
    reader: _TreeReader,
    artifact_sha256: str,
    nodes: dict[str, _Node],
    pending: list[_PendingRelationship],
    ghidra_functions: Mapping[str, str],
    functions_by_address: Mapping[str, str],
    imports_by_address: Mapping[str, str],
    limits: NativeGraphLimits,
    deadline: _Deadline,
) -> None:
    edges, source = _list_document(
        reader, "callgraph.json", _GHIDRA_GENERATOR, "edges"
    )
    _bound(edges, limits.max_call_edges, "Ghidra call edges")
    for index, value in enumerate(
        _unique_records(edges, "Ghidra call edges", deadline)
    ):
        deadline.check()
        edge = _record(
            value,
            {"source", "source_entry", "target", "target_entry", "target_name", "target_external"},
            f"callgraph edges[{index}]",
        )
        source_id = _ghidra_id(edge["source"], "call source")
        target_id = _ghidra_id(edge["target"], "call target")
        source_key = ghidra_functions.get(source_id)
        if source_key is None:
            raise NativeGraphError(f"call graph refers to unknown source: {source_id}")
        source_entry = _address(edge["source_entry"], "call source entry", limits)
        if functions_by_address.get(source_entry) != source_key:
            raise NativeGraphError(f"call source entry does not match {source_id}")
        target_entry = _address(edge["target_entry"], "call target entry", limits)
        target_name = _text(edge["target_name"], "call target name", limits.max_text_bytes)
        target_external = _boolean(edge["target_external"], "call target_external")
        target_key = ghidra_functions.get(target_id)
        if target_key is None:
            target_key = imports_by_address.get(target_entry)
        if target_key is None and not target_external:
            raise NativeGraphError(f"call graph refers to unknown internal target: {target_id}")
        if target_key is None:
            target_key = _semantic_key(
                "native-import",
                artifact_sha256,
                reader.provenance.analysis_result_sha256,
                target_entry,
            )
            node = nodes.setdefault(
                target_key, _Node("native-import", target_key, coordinate=target_entry)
            )
            node.add(
                label=target_name,
                record={
                    "source": "ghidra-callgraph", "id": target_id,
                    "name": target_name, "address": target_entry,
                    "external": True,
                },
                source=source,
            )
        pending.append(
            _PendingRelationship(
                source_key,
                "calls",
                target_key,
                {
                    "source_entry": source_entry,
                    "target_entry": target_entry,
                    "target_external": target_external,
                },
                (source,),
            )
        )


def _list_document(
    reader: _TreeReader,
    relative: str,
    generator: str,
    key: str,
) -> tuple[list[Any], Mapping[str, Any]]:
    document, source = reader.document(relative)
    record = _record(
        document, {"schema_version", "generator", "status", key}, relative
    )
    _document_header(record, generator, relative)
    return _array(record[key], f"{relative} {key}"), source


def _document_header(
    value: Mapping[str, Any], generator: str, description: str
) -> None:
    if value.get("schema_version") != 1:
        raise NativeGraphError(f"unsupported schema in {description}")
    if value.get("generator") != generator or value.get("status") != "complete":
        raise NativeGraphError(f"invalid analyser provenance or status in {description}")


def _static_binary(
    value: Mapping[str, Any], artifact_sha256: str, limits: NativeGraphLimits
) -> None:
    fields = {
        "schema_version", "path", "sha256", "size", "format", "architecture",
        "bits", "byte_order", "binary_type", "entry_point", "executable",
        "initial_scope_supported", "identification", "capabilities",
    }
    record = _record(value, fields, "static binary.json")
    if record["schema_version"] != 1 or record["sha256"] != artifact_sha256:
        raise NativeGraphError("static binary.json does not match the input artifact")
    _text(record["path"], "binary source reference", limits.max_text_bytes)
    _nonnegative_int(record["size"], "binary size")
    for name in ("format", "architecture"):
        _text(record[name], f"binary {name}", limits.max_text_bytes)
    for name in ("byte_order", "binary_type"):
        _optional_text(record[name], f"binary {name}", limits.max_text_bytes)
    if record["bits"] is not None:
        _nonnegative_int(record["bits"], "binary bits")
    if record["entry_point"] is not None:
        _nonnegative_int(record["entry_point"], "binary entry point")
    _boolean(record["executable"], "binary executable")
    _boolean(record["initial_scope_supported"], "binary initial_scope_supported")
    _possibly_empty_text(record["identification"], "binary identification", limits.max_text_bytes)
    capabilities = record["capabilities"]
    expected_capabilities = {
        "binary_inventory",
        "strings",
        "symbols",
        "ghidra",
        "decompiler",
        "pcode",
        "control_flow",
    }
    if (
        not isinstance(capabilities, Mapping)
        or set(capabilities) != expected_capabilities
        or any(
        not isinstance(name, str) or type(enabled) is not bool
        for name, enabled in capabilities.items()
        )
    ):
        raise NativeGraphError("static binary capabilities must be a boolean object")


def _ghidra_binary(
    value: Mapping[str, Any], artifact_sha256: str, limits: NativeGraphLimits
) -> None:
    record = _record(
        value,
        {
            "schema_version", "generator", "status", "name", "format", "md5",
            "sha256", "language_id", "processor", "byte_order", "pointer_size",
            "compiler_spec", "image_base", "min_address", "max_address",
        },
        "Ghidra binary.json",
    )
    _document_header(record, _GHIDRA_GENERATOR, "Ghidra binary.json")
    if record["sha256"] != artifact_sha256:
        raise NativeGraphError("Ghidra binary.json does not match the input artifact")
    for name in (
        "name", "format", "language_id", "processor", "byte_order", "compiler_spec"
    ):
        _text(record[name], f"Ghidra binary {name}", limits.max_text_bytes)
    _optional_text(record["md5"], "Ghidra binary md5", 32)
    _nonnegative_int(record["pointer_size"], "Ghidra pointer size")
    for name in ("image_base", "min_address", "max_address"):
        _address(record[name], f"Ghidra {name}", limits)


def _parameters(
    value: Any,
    limits: NativeGraphLimits,
    deadline: _Deadline,
) -> tuple[Mapping[str, Any], ...]:
    parameters = _array(value, "function parameters")
    _bound(
        parameters,
        limits.max_parameters_per_function,
        "Ghidra function parameters",
    )
    result: list[Mapping[str, Any]] = []
    seen: set[int] = set()
    for index, raw in enumerate(parameters):
        deadline.check()
        record = _record(
            raw, {"ordinal", "name", "data_type", "storage"},
            f"parameters[{index}]",
        )
        ordinal = _nonnegative_int(record["ordinal"], "parameter ordinal")
        if ordinal in seen:
            raise NativeGraphError("function parameters contain duplicate ordinals")
        seen.add(ordinal)
        result.append(
            {
                "ordinal": ordinal,
                "name": _text(record["name"], "parameter name", limits.max_text_bytes),
                "data_type": _text(record["data_type"], "parameter data type", limits.max_text_bytes),
                "storage": _text(record["storage"], "parameter storage", limits.max_text_bytes),
            }
        )
    return tuple(sorted(result, key=lambda item: int(item["ordinal"])))


def _semantic_key(
    kind: str,
    artifact_sha256: str,
    analysis_result_sha256: str,
    identity: str,
) -> str:
    suffix = stable_digest(
        {
            "kind": kind,
            "analysis_result_sha256": analysis_result_sha256,
            "identity": identity,
        }
    )
    return (
        f"urn:resurgam:{kind}:sha256:{artifact_sha256}:"
        f"analysis:{analysis_result_sha256}:{suffix}"
    )


def _record(value: Any, fields: set[str], description: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise NativeGraphError(f"{description} must be an object")
    record = dict(value)
    if set(record) != fields:
        missing = sorted(fields - set(record))
        unknown = sorted(set(record) - fields)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if unknown:
            details.append("unknown " + ", ".join(unknown))
        raise NativeGraphError(f"invalid {description} fields: {'; '.join(details)}")
    return record


def _array(value: Any, description: str) -> list[Any]:
    if not isinstance(value, list):
        raise NativeGraphError(f"{description} must be an array")
    return value


def _unique_records(
    values: Sequence[Any],
    description: str,
    deadline: _Deadline,
) -> tuple[Any, ...]:
    seen: set[str] = set()
    result: list[Any] = []
    for value in values:
        deadline.check()
        identity = canonical_json(value)
        if identity in seen:
            raise NativeGraphError(f"{description} contain a duplicate entry")
        seen.add(identity)
        result.append(value)
    return tuple(result)


def _bound(values: Sequence[Any], maximum: int, description: str) -> None:
    _bound_count(len(values), maximum, description)


def _bound_count(value: int, maximum: int, description: str) -> None:
    if value > maximum:
        raise NativeGraphError(f"{description} exceed configured bound {maximum}")


def _text(value: Any, description: str, maximum_bytes: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or _has_surrogate(value)
    ):
        raise NativeGraphError(f"{description} must be non-empty safe text")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise NativeGraphError(f"{description} exceeds its text bound")
    return value


def _possibly_empty_text(value: Any, description: str, maximum_bytes: int) -> str:
    if not isinstance(value, str) or "\x00" in value or _has_surrogate(value):
        raise NativeGraphError(f"{description} must be safe text")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise NativeGraphError(f"{description} exceeds its text bound")
    return value


def _ascii_text(value: Any, description: str, maximum_bytes: int) -> str:
    text = _possibly_empty_text(value, description, maximum_bytes)
    try:
        text.encode("ascii")
    except UnicodeEncodeError as error:
        raise NativeGraphError(f"{description} must contain only ASCII") from error
    return text


def _optional_text(
    value: Any, description: str, maximum_bytes: int
) -> str | None:
    if value is None:
        return None
    return _text(value, description, maximum_bytes)


def _boolean(value: Any, description: str) -> bool:
    if type(value) is not bool:
        raise NativeGraphError(f"{description} must be a boolean")
    return value


def _nonnegative_int(value: Any, description: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise NativeGraphError(f"{description} must be a non-negative integer")
    return value


def _integer_address(value: Any, description: str) -> str:
    return f"0x{_nonnegative_int(value, description):x}"


def _optional_integer_address(value: Any, description: str) -> str | None:
    if value is None:
        return None
    return _integer_address(value, description)


def _address(value: Any, description: str, limits: NativeGraphLimits) -> str:
    text = _text(value, description, min(512, limits.max_text_bytes))
    if any(character.isspace() for character in text):
        raise NativeGraphError(f"{description} cannot contain whitespace")
    match = _HEX_ADDRESS.fullmatch(text)
    if match is not None:
        return f"0x{int(match.group(1), 16):x}"
    # ExportProgram.java prefixes addresses with their Ghidra address space.
    # The default RAM space describes the same virtual coordinate emitted by
    # the dependency-light ELF inventory, so canonicalise it for cross-tool
    # merging. Other spaces (for example EXTERNAL) remain intentionally
    # distinct because their offsets are not program-memory coordinates.
    ram_match = _GHIDRA_RAM_ADDRESS.fullmatch(text)
    if ram_match is not None:
        return f"0x{int(ram_match.group(1), 16):x}"
    if not _GHIDRA_ID.fullmatch(text):
        raise NativeGraphError(f"{description} has an unsafe representation")
    return text


def _optional_address(
    value: Any, description: str, limits: NativeGraphLimits
) -> str | None:
    if value is None:
        return None
    return _address(value, description, limits)


def _ghidra_id(value: Any, description: str) -> str:
    text = _text(value, description, 512)
    if not _GHIDRA_ID.fullmatch(text):
        raise NativeGraphError(f"{description} is not a safe Ghidra identifier")
    return text


def _sha256(value: Any, description: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{description} must be a lowercase SHA-256 digest")
    return value


def _entity_id(value: Any, description: str) -> str:
    if not isinstance(value, str) or not _ENTITY_ID.fullmatch(value):
        raise ValueError(f"{description} must be a deterministic entity identifier")
    return value


def _safe_relative(value: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or "\\" in value
        or Path(value).is_absolute()
        or value != Path(value).as_posix()
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise NativeGraphError(f"unsafe analyser source reference: {value!r}")


def _safe_leaf(value: Any, description: str) -> str:
    text = _text(value, description, 512)
    if (
        text in {".", ".."}
        or "/" in text
        or "\\" in text
        or not _GHIDRA_ID.fullmatch(text)
    ):
        raise NativeGraphError(f"{description} is not a safe file reference")
    return text


def _identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _has_surrogate(value: str) -> bool:
    return any("\ud800" <= character <= "\udfff" for character in value)


__all__ = [
    "NATIVE_GRAPH_LIMITS_SCHEMA",
    "NATIVE_GRAPH_PROVENANCE_SCHEMA",
    "NATIVE_GRAPH_SCHEMA",
    "NATIVE_GRAPH_SOURCE_SCHEMA",
    "NativeGraphError",
    "NativeGraphLimits",
    "NativeGraphProvenance",
    "NativeGraphResult",
    "NativeGraphSourceFile",
    "normalise_native_graph",
]
