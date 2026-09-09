"""Safe, semantic access to immutable case-bound Ghidra documents.

The dashboard never accepts a filesystem path from a client.  An analysis
entity selects a content-addressed publication, and function-specific files
are reachable only through the four validated Ghidra indexes.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from resurgam._json import canonical_json, strict_json_loads
from resurgam.intelligence import CaseStore
from resurgam.intelligence.analysis_store import (
    AnalysisTreeEntry,
    AnalysisTreeManifest,
)


MAX_TREE_ENTRIES = 100_000
MAX_TREE_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_DECOMPILE_CHARACTERS = 65_536
MAX_PAGE_SIZE = 500
MAX_JSON_ENTRIES = 250_000
MAX_JSON_DEPTH = 20

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_FUNCTION_ID = re.compile(r"[A-Za-z0-9_.-]{1,512}\Z")
_GENERATOR = "resurgam.ghidra"
_DECOMPILE_STATUSES = frozenset({"complete", "failed", "timed_out", "cancelled"})
_PROGRAM_ARCHIVE_NAME = "program.gzf"
_PROGRAM_ARCHIVE_FORMAT = "ghidra-program-gzf"
_FIXED_DOCUMENTS = frozenset(
    {
        "binary.json",
        "functions.json",
        "imports.json",
        "strings.json",
        "callgraph.json",
        "cfg/index.json",
        "decompiled/index.json",
        "disassembly/index.json",
        "pcode/index.json",
    }
)
_INDEX_KINDS = ("cfg", "decompiled", "disassembly", "pcode")


class GhidraDocumentError(ValueError):
    """A selected analysis or its Ghidra document tree is unsafe or invalid."""


@dataclass(frozen=True, slots=True)
class _TreeIdentity:
    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int
    mode: int

    @classmethod
    def from_stat(cls, value: os.stat_result) -> "_TreeIdentity":
        return cls(
            value.st_dev,
            value.st_ino,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
            value.st_mode,
        )


@dataclass(frozen=True, slots=True)
class _FunctionReference:
    function_id: str
    name: str
    entry: str
    file: str
    status: str | None = None


class GhidraDocuments:
    """Verified semantic reader for one immutable Ghidra publication."""

    def __init__(
        self,
        *,
        analysis_id: str,
        artifact_sha256: str,
        result_sha256: str,
        output_sha256: str,
        publication_root: Path,
        program_archive: Mapping[str, Any] | None = None,
    ) -> None:
        _digest(artifact_sha256, "analysis artifact_sha256")
        _digest(result_sha256, "analysis result_sha256")
        _digest(output_sha256, "analysis output_sha256")
        if not _ENTITY_ID.fullmatch(analysis_id):
            raise GhidraDocumentError("analysis_id is not a case entity identifier")
        self.analysis_id = analysis_id
        self.artifact_sha256 = artifact_sha256
        self.result_sha256 = result_sha256
        self.output_sha256 = output_sha256
        self.publication_root = Path(publication_root)
        self._program_archive = _program_archive_record(program_archive)
        self._layout_identities: dict[Path, _TreeIdentity] = {}
        self._validate_publication_layout()
        self._identities: dict[str, _TreeIdentity] = {}
        self._manifest = self._scan_publication()
        if self._manifest.digest != self.output_sha256:
            raise GhidraDocumentError(
                "analysis publication does not match its output_sha256"
            )
        self._entries = {entry.path: entry for entry in self._manifest.entries}
        self._functions_document = self._read_document("ghidra/functions.json")
        self._functions = self._validate_functions(self._functions_document)
        self._indexes = {
            kind: self._validate_index(
                kind,
                self._read_document(f"ghidra/{kind}/index.json"),
            )
            for kind in _INDEX_KINDS
        }
        self._validate_ghidra_tree()
        self._validate_binary()

    @classmethod
    def for_analysis(
        cls,
        case: CaseStore,
        analysis_id: str,
    ) -> "GhidraDocuments":
        """Resolve a Ghidra publication from an exact case analysis entity."""

        if not isinstance(case, CaseStore):
            raise TypeError("case must be a CaseStore")
        if not isinstance(analysis_id, str) or not _ENTITY_ID.fullmatch(analysis_id):
            raise GhidraDocumentError("analysis_id is not a case entity identifier")
        entity = case.get_entity(analysis_id)
        if entity is None or entity.kind != "analysis":
            raise GhidraDocumentError("analysis entity is not present in the case")
        properties = entity.to_dict()["properties"]
        if not isinstance(properties, Mapping):
            raise GhidraDocumentError("analysis properties are invalid")
        result_sha256 = _digest(properties.get("result_sha256"), "result_sha256")
        output_sha256 = _digest(properties.get("output_sha256"), "output_sha256")
        artifact_sha256 = _digest(properties.get("artifact_sha256"), "artifact_sha256")
        ghidra = properties.get("ghidra")
        if (
            not isinstance(ghidra, Mapping)
            or ghidra.get("selected") is not True
            or ghidra.get("available") is not True
        ):
            raise GhidraDocumentError("analysis has no completed Ghidra publication")
        root = case.root / "analysis" / "sha256" / result_sha256[:2] / result_sha256
        return cls(
            analysis_id=analysis_id,
            artifact_sha256=artifact_sha256,
            result_sha256=result_sha256,
            output_sha256=output_sha256,
            publication_root=root,
            program_archive=ghidra.get("program_archive"),
        )

    def function_summaries(
        self,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        offset, limit = _page(offset, limit)
        selected = self._functions[offset : offset + limit]
        items = [
            {
                "id": item["id"],
                "name": item["name"],
                "entry": item["entry"],
                "namespace": item["namespace"],
                "signature": item["signature"],
                "calling_convention": item["calling_convention"],
                "return_type": item["return_type"],
                "body_address_count": item["body_address_count"],
                "is_thunk": item["is_thunk"],
                "has_varargs": item["has_varargs"],
                "has_no_return": item["has_no_return"],
                "parameter_count": len(item["parameters"]),
                "decompile_status": self._indexes["decompiled"][item["id"]].status,
            }
            for item in selected
        ]
        return self._response(
            "resurgam.dashboard.ghidra-functions.v1",
            items=items,
            page=_page_record(offset, limit, len(items), len(self._functions)),
        )

    def decompilation(self, function_id: str) -> dict[str, Any]:
        reference = self._reference("decompiled", function_id)
        document = self._function_document("decompiled", reference)
        _exact_keys(
            document,
            {
                "schema_version",
                "generator",
                "status",
                "id",
                "name",
                "entry",
                "decompile_status",
                "signature",
                "code",
            },
            "decompiled function",
        )
        status_value = document.get("decompile_status")
        if status_value != reference.status:
            raise GhidraDocumentError("decompiled document status mismatches its index")
        signature = _optional_text(document.get("signature"), "signature", 65_536)
        code = _optional_text(
            document.get("code"),
            "decompiled code",
            MAX_DOCUMENT_BYTES,
        )
        total = len(code) if code is not None else 0
        rendered = code[:MAX_DECOMPILE_CHARACTERS] if code is not None else None
        return self._response(
            "resurgam.dashboard.ghidra-decompilation.v1",
            function={
                "id": reference.function_id,
                "name": reference.name,
                "entry": reference.entry,
            },
            decompile_status=reference.status,
            signature=signature,
            code=rendered,
            total_characters=total,
            truncated=total > MAX_DECOMPILE_CHARACTERS,
        )

    def control_flow(
        self,
        function_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        offset, limit = _page(offset, limit)
        reference = self._reference("cfg", function_id)
        document = self._function_document("cfg", reference)
        _exact_keys(
            document,
            {
                "schema_version",
                "generator",
                "status",
                "id",
                "name",
                "entry",
                "blocks",
            },
            "CFG document",
        )
        blocks = _object_list(document.get("blocks"), "CFG blocks", 100_000)
        expected = self._index_document("cfg")[function_id].get("block_count")
        if (
            not isinstance(expected, int)
            or isinstance(expected, bool)
            or expected != len(blocks)
        ):
            raise GhidraDocumentError("CFG block count mismatches its index")
        selected = [self._cfg_block(item) for item in blocks[offset : offset + limit]]
        return self._response(
            "resurgam.dashboard.ghidra-cfg.v1",
            function=_identity_record(reference),
            blocks=selected,
            page=_page_record(offset, limit, len(selected), len(blocks)),
        )

    def pcode(
        self,
        function_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        offset, limit = _page(offset, limit)
        reference = self._reference("pcode", function_id)
        document = self._function_document("pcode", reference)
        _exact_keys(
            document,
            {
                "schema_version",
                "generator",
                "status",
                "id",
                "name",
                "entry",
                "instructions",
            },
            "p-code document",
        )
        instructions = _object_list(
            document.get("instructions"), "p-code instructions", 250_000
        )
        selected = [
            self._pcode_instruction(item)
            for item in instructions[offset : offset + limit]
        ]
        return self._response(
            "resurgam.dashboard.ghidra-pcode.v1",
            function=_identity_record(reference),
            instructions=selected,
            page=_page_record(offset, limit, len(selected), len(instructions)),
        )

    def disassembly(
        self,
        function_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        offset, limit = _page(offset, limit)
        reference = self._reference("disassembly", function_id)
        document = self._function_document("disassembly", reference)
        _exact_keys(
            document,
            {
                "schema_version",
                "generator",
                "status",
                "id",
                "name",
                "entry",
                "instructions",
            },
            "disassembly document",
        )
        instructions = _object_list(
            document.get("instructions"), "disassembly instructions", 250_000
        )
        expected = self._index_document("disassembly")[function_id].get(
            "instruction_count"
        )
        if (
            not isinstance(expected, int)
            or isinstance(expected, bool)
            or expected != len(instructions)
        ):
            raise GhidraDocumentError(
                "disassembly instruction count mismatches its index"
            )
        selected = [
            self._disassembly_instruction(item)
            for item in instructions[offset : offset + limit]
        ]
        return self._response(
            "resurgam.dashboard.ghidra-disassembly.v1",
            function=_identity_record(reference),
            instructions=selected,
            page=_page_record(offset, limit, len(selected), len(instructions)),
        )

    def function_publication(self, function_id: str) -> dict[str, Any]:
        """Return a bounded manifest projection for one validated function."""

        references = {
            kind: self._reference(kind, function_id) for kind in _INDEX_KINDS
        }
        function = references["decompiled"]
        sources = []
        for relative in (
            "ghidra/functions.json",
            *(f"ghidra/{kind}/{references[kind].file}" for kind in _INDEX_KINDS),
        ):
            # Re-verify every source at request time. Readers are cached, so
            # constructor-time manifest validation alone is not sufficient.
            self._read_document(relative)
            entry = self._entries[relative]
            if entry.size is None or entry.sha256 is None:
                raise GhidraDocumentError("function source is not a manifested file")
            sources.append(
                {
                    "path": relative,
                    "size": entry.size,
                    "sha256": entry.sha256,
                }
            )
        return self._response(
            "resurgam.dashboard.ghidra-function-publication.v1",
            artifact_sha256=self.artifact_sha256,
            output_sha256=self.output_sha256,
            function=_identity_record(function),
            sources=sources,
        )

    def imports(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._fixed_page(
            relative="imports.json",
            key="imports",
            schema="resurgam.dashboard.ghidra-imports.v1",
            offset=offset,
            limit=limit,
            projector=self._import_record,
        )

    def strings(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._fixed_page(
            relative="strings.json",
            key="strings",
            schema="resurgam.dashboard.ghidra-strings.v1",
            offset=offset,
            limit=limit,
            projector=self._string_record,
        )

    def callgraph(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._fixed_page(
            relative="callgraph.json",
            key="edges",
            schema="resurgam.dashboard.ghidra-callgraph.v1",
            offset=offset,
            limit=limit,
            projector=self._call_edge,
        )

    def _fixed_page(
        self,
        *,
        relative: str,
        key: str,
        schema: str,
        offset: int,
        limit: int,
        projector: Any,
    ) -> dict[str, Any]:
        offset, limit = _page(offset, limit)
        document = self._read_document(f"ghidra/{relative}")
        _document_header(document, relative)
        values = _object_list(document.get(key), f"{relative} {key}", 250_000)
        selected = [projector(item) for item in values[offset : offset + limit]]
        return self._response(
            schema,
            items=selected,
            page=_page_record(offset, limit, len(selected), len(values)),
        )

    def _scan_publication(self) -> AnalysisTreeManifest:
        root = self.publication_root
        try:
            root_status = root.lstat()
        except OSError as error:
            raise GhidraDocumentError("analysis publication is unavailable") from error
        if stat.S_ISLNK(root_status.st_mode) or not stat.S_ISDIR(root_status.st_mode):
            raise GhidraDocumentError("analysis publication must be a real directory")
        if stat.S_IMODE(root_status.st_mode) != 0o500:
            raise GhidraDocumentError("analysis publication root is not immutable")
        self._identities[""] = _TreeIdentity.from_stat(root_status)
        entries: list[AnalysisTreeEntry] = []
        total = 0
        pending: list[tuple[Path, str]] = [(root, "")]
        while pending:
            directory, prefix = pending.pop()
            children: list[os.DirEntry[str]] = []
            try:
                with os.scandir(directory) as iterator:
                    for child in iterator:
                        if len(entries) + len(children) >= MAX_TREE_ENTRIES:
                            raise GhidraDocumentError(
                                "analysis publication exceeds its entry bound"
                            )
                        children.append(child)
            except OSError as error:
                raise GhidraDocumentError(
                    "cannot enumerate analysis publication"
                ) from error
            children.sort(key=lambda item: item.name)
            directories: list[tuple[Path, str]] = []
            for child in children:
                relative = f"{prefix}/{child.name}" if prefix else child.name
                _relative_path(relative)
                try:
                    status_value = child.stat(follow_symlinks=False)
                except OSError as error:
                    raise GhidraDocumentError(
                        "cannot inspect analysis publication entry"
                    ) from error
                identity = _TreeIdentity.from_stat(status_value)
                self._identities[relative] = identity
                candidate = Path(child.path)
                if stat.S_ISLNK(status_value.st_mode):
                    raise GhidraDocumentError(
                        "analysis publication cannot contain symlinks"
                    )
                if stat.S_ISDIR(status_value.st_mode):
                    if stat.S_IMODE(status_value.st_mode) != 0o500:
                        raise GhidraDocumentError(
                            "analysis publication directory is not immutable"
                        )
                    entries.append(AnalysisTreeEntry(relative, "directory"))
                    directories.append((candidate, relative))
                elif stat.S_ISREG(status_value.st_mode):
                    if status_value.st_nlink != 1:
                        raise GhidraDocumentError(
                            "analysis publication cannot contain hard-linked files"
                        )
                    if stat.S_IMODE(status_value.st_mode) != 0o400:
                        raise GhidraDocumentError(
                            "analysis publication file is not immutable"
                        )
                    if status_value.st_size > MAX_FILE_BYTES:
                        raise GhidraDocumentError(
                            "analysis publication file exceeds its byte bound"
                        )
                    digest_value, observed_size = _hash_file(candidate, status_value)
                    total += observed_size
                    if total > MAX_TREE_BYTES:
                        raise GhidraDocumentError(
                            "analysis publication exceeds its total byte bound"
                        )
                    entries.append(
                        AnalysisTreeEntry(
                            relative,
                            "file",
                            observed_size,
                            digest_value,
                        )
                    )
                else:
                    raise GhidraDocumentError(
                        "analysis publication contains a special file"
                    )
            pending.extend(reversed(directories))
        return AnalysisTreeManifest(
            tuple(sorted(entries, key=lambda item: item.path)), total
        )

    def _validate_publication_layout(self) -> None:
        root = self.publication_root
        if (
            root.name != self.result_sha256
            or root.parent.name != self.result_sha256[:2]
            or root.parent.parent.name != "sha256"
            or root.parent.parent.parent.name != "analysis"
        ):
            raise GhidraDocumentError(
                "analysis publication is outside the content-addressed layout"
            )
        for description, candidate in (
            ("analysis store", root.parent.parent.parent),
            ("analysis objects", root.parent.parent),
            ("analysis digest prefix", root.parent),
        ):
            try:
                status_value = candidate.lstat()
            except OSError as error:
                raise GhidraDocumentError(f"{description} is unavailable") from error
            if stat.S_ISLNK(status_value.st_mode) or not stat.S_ISDIR(
                status_value.st_mode
            ):
                raise GhidraDocumentError(f"{description} must be a real directory")
            self._layout_identities[candidate] = _TreeIdentity.from_stat(status_value)

    def _verify_publication_layout(self) -> None:
        for candidate, expected in self._layout_identities.items():
            try:
                status_value = candidate.lstat()
            except OSError as error:
                raise GhidraDocumentError(
                    "analysis publication layout changed after validation"
                ) from error
            if (
                stat.S_ISLNK(status_value.st_mode)
                or not stat.S_ISDIR(status_value.st_mode)
                or _TreeIdentity.from_stat(status_value) != expected
            ):
                raise GhidraDocumentError(
                    "analysis publication layout changed after validation"
                )

    def _validate_ghidra_tree(self) -> None:
        actual_files = {
            path.removeprefix("ghidra/")
            for path, entry in self._entries.items()
            if path.startswith("ghidra/") and entry.kind == "file"
        }
        actual_directories = {
            path
            for path, entry in self._entries.items()
            if path == "ghidra" or path.startswith("ghidra/")
            if entry.kind == "directory"
        }
        expected_files = set(_FIXED_DOCUMENTS)
        if self._program_archive is not None:
            expected_files.add(_PROGRAM_ARCHIVE_NAME)
        for kind, references in self._indexes.items():
            expected_files.update(f"{kind}/{item.file}" for item in references.values())
        if actual_files != expected_files:
            raise GhidraDocumentError(
                "Ghidra publication contains missing or unindexed documents"
            )
        if self._program_archive is not None:
            archive = self._entries.get(f"ghidra/{_PROGRAM_ARCHIVE_NAME}")
            if (
                archive is None
                or archive.kind != "file"
                or archive.size != self._program_archive["size"]
                or archive.sha256 != self._program_archive["sha256"]
            ):
                raise GhidraDocumentError(
                    "Ghidra program archive mismatches its analysis record"
                )
        if actual_directories != {
            "ghidra",
            "ghidra/cfg",
            "ghidra/decompiled",
            "ghidra/disassembly",
            "ghidra/pcode",
        }:
            raise GhidraDocumentError(
                "Ghidra publication contains an unknown directory"
            )

    def _validate_binary(self) -> None:
        document = self._read_document("ghidra/binary.json")
        _document_header(document, "binary.json")
        if _digest(document.get("sha256"), "binary sha256") != self.artifact_sha256:
            raise GhidraDocumentError("binary.json identifies another artifact")

    def _validate_functions(self, document: Mapping[str, Any]) -> list[dict[str, Any]]:
        _document_header(document, "functions.json")
        values = _object_list(document.get("functions"), "functions", 100_000)
        result: list[dict[str, Any]] = []
        seen: set[str] = set()
        for value in values:
            _exact_keys(
                value,
                {
                    "id",
                    "name",
                    "entry",
                    "namespace",
                    "signature",
                    "calling_convention",
                    "return_type",
                    "body_address_count",
                    "is_thunk",
                    "has_varargs",
                    "has_no_return",
                    "parameters",
                },
                "function",
            )
            function_id = _function_id(value.get("id"))
            if function_id in seen:
                raise GhidraDocumentError("functions.json contains duplicate ids")
            seen.add(function_id)
            parameters = value.get("parameters")
            if not isinstance(parameters, list) or len(parameters) > 4096:
                raise GhidraDocumentError("function parameters are not a bounded list")
            result.append(
                {
                    **value,
                    "id": function_id,
                    "name": _text(value.get("name"), "function name", 4096),
                    "entry": _text(value.get("entry"), "function entry", 4096),
                    "namespace": _text(value.get("namespace"), "namespace", 4096),
                    "signature": _text(value.get("signature"), "signature", 65_536),
                    "calling_convention": _optional_text(
                        value.get("calling_convention"), "calling convention", 4096
                    ),
                    "return_type": _text(value.get("return_type"), "return type", 4096),
                    "body_address_count": _nonnegative_int(
                        value.get("body_address_count"), "body address count"
                    ),
                    "is_thunk": _boolean(value.get("is_thunk"), "is_thunk"),
                    "has_varargs": _boolean(value.get("has_varargs"), "has_varargs"),
                    "has_no_return": _boolean(
                        value.get("has_no_return"), "has_no_return"
                    ),
                    "parameters": parameters,
                }
            )
        return result

    def _validate_index(
        self,
        kind: str,
        document: Mapping[str, Any],
    ) -> dict[str, _FunctionReference]:
        _document_header(document, f"{kind}/index.json")
        values = _object_list(document.get("functions"), f"{kind} index", 100_000)
        functions = {str(item["id"]): item for item in self._functions}
        result: dict[str, _FunctionReference] = {}
        files: set[str] = set()
        for value in values:
            required = {"id", "name", "entry", "file"}
            if kind == "cfg":
                required.add("block_count")
            if kind == "disassembly":
                required.add("instruction_count")
            if kind == "decompiled":
                required.add("decompile_status")
            _exact_keys(value, required, f"{kind} index entry")
            function_id = _function_id(value.get("id"))
            function = functions.get(function_id)
            if function is None:
                raise GhidraDocumentError(f"{kind} index refers to an unknown function")
            name = _text(value.get("name"), "indexed function name", 4096)
            entry = _text(value.get("entry"), "indexed function entry", 4096)
            if name != function["name"] or entry != function["entry"]:
                raise GhidraDocumentError(f"{kind} index identity is inconsistent")
            file_name = _index_file(value.get("file"))
            if file_name in files or function_id in result:
                raise GhidraDocumentError(f"{kind} index contains duplicate references")
            files.add(file_name)
            status_value: str | None = None
            if kind == "decompiled":
                status_value = value.get("decompile_status")  # type: ignore[assignment]
                if status_value not in _DECOMPILE_STATUSES:
                    raise GhidraDocumentError("invalid decompile_status in index")
            if kind == "cfg":
                _nonnegative_int(value.get("block_count"), "CFG block count")
            if kind == "disassembly":
                _nonnegative_int(
                    value.get("instruction_count"),
                    "disassembly instruction count",
                )
            result[function_id] = _FunctionReference(
                function_id, name, entry, file_name, status_value
            )
        if set(result) != set(functions):
            raise GhidraDocumentError(f"{kind} index does not cover every function")
        return result

    def _index_document(self, kind: str) -> dict[str, Mapping[str, Any]]:
        document = self._read_document(f"ghidra/{kind}/index.json")
        values = _object_list(document.get("functions"), f"{kind} index", 100_000)
        return {str(item["id"]): item for item in values}

    def _reference(self, kind: str, function_id: str) -> _FunctionReference:
        if not isinstance(function_id, str) or not _FUNCTION_ID.fullmatch(function_id):
            raise GhidraDocumentError("function_id is invalid")
        reference = self._indexes[kind].get(function_id)
        if reference is None:
            raise GhidraDocumentError(
                "function is not present in the selected analysis"
            )
        return reference

    def _function_document(
        self, kind: str, reference: _FunctionReference
    ) -> Mapping[str, Any]:
        document = self._read_document(f"ghidra/{kind}/{reference.file}")
        _document_header(document, f"{kind} function")
        if (
            document.get("id") != reference.function_id
            or document.get("name") != reference.name
            or document.get("entry") != reference.entry
        ):
            raise GhidraDocumentError(f"{kind} document mismatches its validated index")
        return document

    def _read_document(self, relative: str) -> Mapping[str, Any]:
        _relative_path(relative)
        entry = self._entries.get(relative)
        if (
            entry is None
            or entry.kind != "file"
            or entry.size is None
            or entry.sha256 is None
        ):
            raise GhidraDocumentError("required Ghidra document is unavailable")
        if entry.size > MAX_DOCUMENT_BYTES:
            raise GhidraDocumentError(
                "Ghidra document exceeds the dashboard byte bound"
            )
        self._verify_publication_layout()
        self._verify_identity("")
        for parent in PurePosixPath(relative).parents:
            rendered = parent.as_posix()
            if rendered == ".":
                break
            self._verify_identity(rendered)
        self._verify_identity(relative)
        payload = _read_file(self.publication_root / relative, entry.size)
        if hashlib.sha256(payload).hexdigest() != entry.sha256:
            raise GhidraDocumentError("Ghidra document changed after publication")
        try:
            parsed = strict_json_loads(payload)
        except (UnicodeError, ValueError) as error:
            raise GhidraDocumentError("Ghidra document is not strict JSON") from error
        if not isinstance(parsed, Mapping):
            raise GhidraDocumentError("Ghidra document must be a JSON object")
        _validate_json_tree(parsed)
        return parsed

    def _verify_identity(self, relative: str) -> None:
        expected = self._identities.get(relative)
        if expected is None:
            raise GhidraDocumentError("analysis publication path was not manifested")
        candidate = (
            self.publication_root if not relative else self.publication_root / relative
        )
        try:
            observed = candidate.lstat()
        except OSError as error:
            raise GhidraDocumentError(
                "analysis publication changed after validation"
            ) from error
        if _TreeIdentity.from_stat(observed) != expected:
            raise GhidraDocumentError("analysis publication changed after validation")

    def _cfg_block(self, value: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(
            value,
            {"name", "start", "end", "address_count", "flow_type", "destinations"},
            "CFG block",
        )
        destinations = _object_list(
            value.get("destinations"), "CFG destinations", 100_000
        )
        return {
            "name": _text(value.get("name"), "CFG block name", 4096),
            "start": _text(value.get("start"), "CFG block start", 4096),
            "end": _text(value.get("end"), "CFG block end", 4096),
            "address_count": _nonnegative_int(
                value.get("address_count"), "CFG address count"
            ),
            "flow_type": _text(value.get("flow_type"), "CFG flow type", 4096),
            "destinations": [self._cfg_destination(item) for item in destinations],
        }

    def _cfg_destination(self, value: Mapping[str, Any]) -> dict[str, str]:
        _exact_keys(value, {"address", "referent", "flow_type"}, "CFG destination")
        return {
            key: _text(value.get(key), f"CFG destination {key}", 4096)
            for key in ("address", "referent", "flow_type")
        }

    def _pcode_instruction(self, value: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(value, {"address", "mnemonic", "operations"}, "p-code instruction")
        operations = _object_list(value.get("operations"), "p-code operations", 100_000)
        return {
            "address": _text(value.get("address"), "p-code address", 4096),
            "mnemonic": _text(value.get("mnemonic"), "p-code mnemonic", 4096),
            "operations": [self._pcode_operation(item) for item in operations],
        }

    def _disassembly_instruction(self, value: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(
            value,
            {"address", "bytes", "mnemonic", "operands", "length", "flow_type"},
            "disassembly instruction",
        )
        operands = value.get("operands")
        if not isinstance(operands, list) or len(operands) > 64:
            raise GhidraDocumentError("disassembly operands are not a bounded list")
        projected_operands = [
            _text(item, "disassembly operand", 16_384, allow_empty=True)
            for item in operands
        ]
        encoded = _text(value.get("bytes"), "instruction bytes", 8_192, allow_empty=True)
        if len(encoded) % 2 != 0 or any(
            character not in "0123456789abcdef" for character in encoded
        ):
            raise GhidraDocumentError("instruction bytes are not lowercase hexadecimal")
        length = _nonnegative_int(value.get("length"), "instruction length")
        if len(encoded) != length * 2:
            raise GhidraDocumentError("instruction byte length is inconsistent")
        return {
            "address": _text(value.get("address"), "instruction address", 4096),
            "bytes": encoded,
            "mnemonic": _text(value.get("mnemonic"), "instruction mnemonic", 4096),
            "operands": projected_operands,
            "length": length,
            "flow_type": _text(value.get("flow_type"), "instruction flow type", 4096),
        }

    def _pcode_operation(self, value: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(
            value,
            {"sequence", "opcode", "mnemonic", "output", "inputs"},
            "p-code operation",
        )
        inputs = value.get("inputs")
        if not isinstance(inputs, list) or len(inputs) > 4096:
            raise GhidraDocumentError("p-code inputs are not a bounded list")
        return {
            "sequence": _nonnegative_int(value.get("sequence"), "p-code sequence"),
            "opcode": _nonnegative_int(value.get("opcode"), "p-code opcode"),
            "mnemonic": _text(value.get("mnemonic"), "p-code mnemonic", 4096),
            "output": _varnode(value.get("output")),
            "inputs": [_varnode(item) for item in inputs],
        }

    def _import_record(self, value: Mapping[str, Any]) -> dict[str, Any]:
        keys = {"name", "qualified_name", "library", "symbol_type", "address"}
        _exact_keys(value, keys, "import")
        return {
            key: _optional_text(value.get(key), f"import {key}", 16_384)
            if key == "address"
            else _text(value.get(key), f"import {key}", 16_384)
            for key in keys
        }

    def _string_record(self, value: Mapping[str, Any]) -> dict[str, Any]:
        _exact_keys(value, {"address", "value", "length", "data_type"}, "string")
        return {
            "address": _text(value.get("address"), "string address", 4096),
            "value": _text(
                value.get("value"), "string value", 65_536, allow_empty=True
            ),
            "length": _nonnegative_int(value.get("length"), "string length"),
            "data_type": _text(value.get("data_type"), "string data type", 16_384),
        }

    def _call_edge(self, value: Mapping[str, Any]) -> dict[str, Any]:
        keys = {
            "source",
            "source_entry",
            "target",
            "target_entry",
            "target_name",
            "target_external",
        }
        _exact_keys(value, keys, "call graph edge")
        return {
            "source": _function_id(value.get("source")),
            "source_entry": _text(value.get("source_entry"), "source entry", 4096),
            "target": _function_id(value.get("target")),
            "target_entry": _text(value.get("target_entry"), "target entry", 4096),
            "target_name": _text(value.get("target_name"), "target name", 16_384),
            "target_external": _boolean(
                value.get("target_external"), "target_external"
            ),
        }

    def _response(self, schema: str, **values: Any) -> dict[str, Any]:
        result = {
            "schema_version": schema,
            "analysis_id": self.analysis_id,
            "result_sha256": self.result_sha256,
            **values,
        }
        if len(canonical_json(result).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise GhidraDocumentError(
                "Ghidra dashboard response exceeds its byte bound"
            )
        return result


def _identity_record(value: _FunctionReference) -> dict[str, str]:
    return {"id": value.function_id, "name": value.name, "entry": value.entry}


def _page(offset: int, limit: int) -> tuple[int, int]:
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise GhidraDocumentError("offset must be a non-negative integer")
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= MAX_PAGE_SIZE
    ):
        raise GhidraDocumentError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
    return offset, limit


def _page_record(offset: int, limit: int, returned: int, total: int) -> dict[str, Any]:
    following = offset + returned
    return {
        "offset": offset,
        "limit": limit,
        "returned": returned,
        "total": total,
        "next_offset": following if following < total else None,
    }


def _document_header(value: Mapping[str, Any], description: str) -> None:
    if (
        value.get("schema_version") != 1
        or value.get("generator") != _GENERATOR
        or value.get("status") != "complete"
    ):
        raise GhidraDocumentError(f"{description} has invalid provenance or status")


def _exact_keys(value: Mapping[str, Any], expected: set[str], description: str) -> None:
    if set(value) != expected:
        raise GhidraDocumentError(f"{description} has invalid fields")


def _object_list(value: Any, description: str, maximum: int) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or len(value) > maximum:
        raise GhidraDocumentError(f"{description} must be a bounded list")
    if not all(isinstance(item, Mapping) for item in value):
        raise GhidraDocumentError(f"{description} entries must be objects")
    return value


def _function_id(value: Any) -> str:
    if not isinstance(value, str) or not _FUNCTION_ID.fullmatch(value):
        raise GhidraDocumentError("invalid Ghidra function identifier")
    return value


def _index_file(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise GhidraDocumentError("Ghidra index contains an unsafe file reference")
    selected = PurePosixPath(value)
    if (
        selected.is_absolute()
        or len(selected.parts) != 1
        or selected.name in {".", "..", "index.json"}
        or selected.suffix != ".json"
        or len(value.encode("utf-8")) > 1024
    ):
        raise GhidraDocumentError("Ghidra index contains an unsafe file reference")
    return value


def _relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise GhidraDocumentError("analysis publication contains an unsafe path")
    if len(value.encode("utf-8")) > 4096:
        raise GhidraDocumentError("analysis publication path exceeds its byte bound")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise GhidraDocumentError("analysis publication contains an unsafe path")
    return value


def _digest(value: Any, description: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise GhidraDocumentError(f"{description} must be a lowercase SHA-256 digest")
    return value


def _program_archive_record(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping) or set(value) != {
        "format",
        "path",
        "size",
        "sha256",
    }:
        raise GhidraDocumentError("Ghidra program archive record has invalid fields")
    if (
        value.get("format") != _PROGRAM_ARCHIVE_FORMAT
        or value.get("path") != f"ghidra/{_PROGRAM_ARCHIVE_NAME}"
    ):
        raise GhidraDocumentError("Ghidra program archive record is unsupported")
    size = value.get("size")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 1 <= size <= MAX_FILE_BYTES
    ):
        raise GhidraDocumentError("Ghidra program archive size is invalid")
    return {
        "format": _PROGRAM_ARCHIVE_FORMAT,
        "path": f"ghidra/{_PROGRAM_ARCHIVE_NAME}",
        "size": size,
        "sha256": _digest(value.get("sha256"), "Ghidra program archive sha256"),
    }


def _text(
    value: Any,
    description: str,
    maximum_bytes: int,
    *,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str) or "\x00" in value or (not allow_empty and not value):
        raise GhidraDocumentError(f"{description} must be safe text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise GhidraDocumentError(f"{description} must be UTF-8 text") from error
    if len(encoded) > maximum_bytes:
        raise GhidraDocumentError(f"{description} exceeds its byte bound")
    return value


def _optional_text(value: Any, description: str, maximum_bytes: int) -> str | None:
    if value is None:
        return None
    return _text(value, description, maximum_bytes, allow_empty=True)


def _boolean(value: Any, description: str) -> bool:
    if type(value) is not bool:
        raise GhidraDocumentError(f"{description} must be a boolean")
    return value


def _nonnegative_int(value: Any, description: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise GhidraDocumentError(f"{description} must be a non-negative integer")
    return value


def _varnode(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise GhidraDocumentError("p-code varnode must be an object or null")
    _exact_keys(value, {"address", "offset", "size", "kind"}, "p-code varnode")
    return {
        "address": _text(value.get("address"), "varnode address", 4096),
        "offset": _text(value.get("offset"), "varnode offset", 4096),
        "size": _nonnegative_int(value.get("size"), "varnode size"),
        "kind": _text(value.get("kind"), "varnode kind", 4096),
    }


def _validate_json_tree(value: Any) -> None:
    entries = 0
    pending = [(value, 0)]
    while pending:
        selected, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise GhidraDocumentError("Ghidra JSON exceeds its depth bound")
        if selected is None or type(selected) in {bool, int, float, str}:
            continue
        if isinstance(selected, Mapping):
            entries += len(selected)
            pending.extend((item, depth + 1) for item in selected.values())
        elif isinstance(selected, list):
            entries += len(selected)
            pending.extend((item, depth + 1) for item in selected)
        else:
            raise GhidraDocumentError("Ghidra JSON contains an unsupported value")
        if entries > MAX_JSON_ENTRIES:
            raise GhidraDocumentError("Ghidra JSON exceeds its entry bound")


def _hash_file(path: Path, before: os.stat_result) -> tuple[str, int]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise GhidraDocumentError("cannot open analysis publication file") from error
    digest_value = hashlib.sha256()
    observed_size = 0
    try:
        opened = os.fstat(descriptor)
        if (
            _TreeIdentity.from_stat(opened) != _TreeIdentity.from_stat(before)
            or not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
        ):
            raise GhidraDocumentError(
                "analysis publication file changed before hashing"
            )
        while observed_size < opened.st_size:
            chunk = os.read(
                descriptor, min(1024 * 1024, opened.st_size - observed_size)
            )
            if not chunk:
                raise GhidraDocumentError("analysis publication file was truncated")
            digest_value.update(chunk)
            observed_size += len(chunk)
        if os.read(descriptor, 1):
            raise GhidraDocumentError("analysis publication file grew while hashing")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    try:
        path_after = path.lstat()
    except OSError as error:
        raise GhidraDocumentError(
            "analysis publication changed while hashing"
        ) from error
    if _TreeIdentity.from_stat(before) != _TreeIdentity.from_stat(
        after
    ) or _TreeIdentity.from_stat(after) != _TreeIdentity.from_stat(path_after):
        raise GhidraDocumentError("analysis publication changed while hashing")
    return digest_value.hexdigest(), observed_size


def _read_file(path: Path, expected_size: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise GhidraDocumentError("cannot open analysis publication file") from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_size != expected_size
        ):
            raise GhidraDocumentError(
                "analysis publication file changed before reading"
            )
        chunks: list[bytes] = []
        remaining = expected_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise GhidraDocumentError("analysis publication file was truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise GhidraDocumentError("analysis publication file grew while reading")
        after = os.fstat(descriptor)
        if _TreeIdentity.from_stat(opened) != _TreeIdentity.from_stat(after):
            raise GhidraDocumentError("analysis publication file changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


__all__ = [
    "GhidraDocumentError",
    "GhidraDocuments",
    "MAX_DECOMPILE_CHARACTERS",
    "MAX_RESPONSE_BYTES",
]
