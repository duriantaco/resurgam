from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from resurgam._json import canonical_json
from resurgam.dashboard.ghidra_documents import (
    GhidraDocumentError,
    GhidraDocuments,
    MAX_DECOMPILE_CHARACTERS,
    MAX_RESPONSE_BYTES,
)
from resurgam.intelligence import CaseStore, Entity
from resurgam.intelligence.analysis_store import AnalysisStore


ARTIFACT_SHA256 = hashlib.sha256(b"owned dashboard ELF").hexdigest()
RESULT_SHA256 = "2" * 64
PROGRAM_ARCHIVE = b"GZF dashboard fixture\n"


def _document(**values: object) -> dict[str, object]:
    return {
        "schema_version": 1,
        "generator": "resurgam.ghidra",
        "status": "complete",
        **values,
    }


def _function(identity: int) -> dict[str, object]:
    entry = f"ram:0x{identity:x}"
    return {
        "id": f"function_ram_0x{identity:x}",
        "name": f"owned_{identity:x}",
        "entry": entry,
        "namespace": "Global",
        "signature": f"int owned_{identity:x}(void)",
        "calling_convention": "__cdecl",
        "return_type": "int",
        "body_address_count": 4,
        "is_thunk": False,
        "has_varargs": False,
        "has_no_return": False,
        "parameters": [],
    }


def _documents(*, code: str = "int owned(void) { return 7; }\n") -> dict[str, object]:
    functions = [_function(0x1000), _function(0x2000)]
    documents: dict[str, object] = {
        "binary.json": _document(
            name="owned",
            format="Executable and Linking Format (ELF)",
            md5="0" * 32,
            sha256=ARTIFACT_SHA256,
            language_id="x86:LE:64:default",
            processor="x86",
            byte_order="little",
            pointer_size=8,
            compiler_spec="gcc",
            image_base="ram:0x1000",
            min_address="ram:0x1000",
            max_address="ram:0x2003",
        ),
        "functions.json": _document(functions=functions),
        "imports.json": _document(
            imports=[
                {
                    "name": "puts",
                    "qualified_name": "puts",
                    "library": "EXTERNAL",
                    "symbol_type": "Function",
                    "address": None,
                }
            ]
        ),
        "strings.json": _document(
            strings=[
                {
                    "address": "ram:0x3000",
                    "value": "owned string",
                    "length": 13,
                    "data_type": "string",
                }
            ]
        ),
        "callgraph.json": _document(
            edges=[
                {
                    "source": functions[0]["id"],
                    "source_entry": functions[0]["entry"],
                    "target": functions[1]["id"],
                    "target_entry": functions[1]["entry"],
                    "target_name": functions[1]["name"],
                    "target_external": False,
                }
            ]
        ),
    }
    for kind in ("cfg", "decompiled", "disassembly", "pcode"):
        index: list[dict[str, object]] = []
        for function in functions:
            function_id = str(function["id"])
            identity = {
                "id": function_id,
                "name": function["name"],
                "entry": function["entry"],
            }
            file_name = f"{function_id}.json"
            entry = {**identity, "file": file_name}
            if kind == "cfg":
                entry["block_count"] = 1
                body = _document(
                    **identity,
                    blocks=[
                        {
                            "name": function["name"],
                            "start": function["entry"],
                            "end": function["entry"],
                            "address_count": 4,
                            "flow_type": "TERMINATOR",
                            "destinations": [],
                        }
                    ],
                )
            elif kind == "decompiled":
                entry["decompile_status"] = "complete"
                body = _document(
                    **identity,
                    decompile_status="complete",
                    signature=function["signature"],
                    code=code,
                )
            elif kind == "disassembly":
                entry["instruction_count"] = 1
                body = _document(
                    **identity,
                    instructions=[
                        {
                            "address": function["entry"],
                            "bytes": "c3",
                            "mnemonic": "RET",
                            "operands": [],
                            "length": 1,
                            "flow_type": "TERMINATOR",
                        }
                    ],
                )
            else:
                body = _document(
                    **identity,
                    instructions=[
                        {
                            "address": function["entry"],
                            "mnemonic": "RETURN",
                            "operations": [
                                {
                                    "sequence": 0,
                                    "opcode": 10,
                                    "mnemonic": "RETURN",
                                    "output": None,
                                    "inputs": [],
                                }
                            ],
                        }
                    ],
                )
            index.append(entry)
            documents[f"{kind}/{file_name}"] = body
        documents[f"{kind}/index.json"] = _document(functions=index)
    return documents


class DashboardGhidraDocumentTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)

    def _publish(
        self,
        case_name: str,
        documents: dict[str, object],
        *,
        raw_documents: dict[str, str] | None = None,
        output_override: str | None = None,
        include_program_archive: bool = False,
    ) -> tuple[CaseStore, Entity, Path]:
        case = CaseStore.create(self.workspace, case_name)
        self.addCleanup(case.close)
        analysis_store = AnalysisStore(case.root / "analysis")
        with analysis_store.stage() as stage:
            ghidra = stage / "ghidra"
            for relative, document in documents.items():
                destination = ghidra / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                raw = (raw_documents or {}).get(relative)
                destination.write_text(
                    raw if raw is not None else canonical_json(document) + "\n",
                    encoding="utf-8",
                )
            if include_program_archive:
                (ghidra / "program.gzf").write_bytes(PROGRAM_ARCHIVE)
            manifest = analysis_store.manifest(stage)
            publication = analysis_store.publish(
                stage,
                RESULT_SHA256,
                expected_manifest=manifest,
            )
        analysis = Entity(
            kind="analysis",
            key=f"urn:resurgam:analysis:{RESULT_SHA256}",
            label="owned analysis",
            properties={
                "artifact_sha256": ARTIFACT_SHA256,
                "result_sha256": RESULT_SHA256,
                "output_sha256": output_override or manifest.digest,
                "ghidra": {
                    "selected": True,
                    "available": True,
                    "status": "complete",
                    **(
                        {
                            "program_archive": {
                                "format": "ghidra-program-gzf",
                                "path": "ghidra/program.gzf",
                                "size": len(PROGRAM_ARCHIVE),
                                "sha256": hashlib.sha256(PROGRAM_ARCHIVE).hexdigest(),
                            }
                        }
                        if include_program_archive
                        else {}
                    ),
                },
            },
        )
        case.add_entity(analysis)
        return case, analysis, publication.path

    def test_semantic_access_is_paged_and_index_bound(self) -> None:
        case, analysis, _ = self._publish("semantic", _documents())
        reader = GhidraDocuments.for_analysis(case, analysis.id)

        first = reader.function_summaries(limit=1)
        self.assertEqual(first["page"]["next_offset"], 1)
        self.assertEqual(first["items"][0]["id"], "function_ram_0x1000")
        self.assertEqual(
            reader.function_summaries(offset=1, limit=1)["items"][0]["id"],
            "function_ram_0x2000",
        )
        self.assertEqual(
            reader.decompilation("function_ram_0x1000")["decompile_status"],
            "complete",
        )
        self.assertEqual(len(reader.control_flow("function_ram_0x1000")["blocks"]), 1)
        disassembly = reader.disassembly("function_ram_0x1000")
        self.assertEqual(disassembly["instructions"][0]["bytes"], "c3")
        self.assertEqual(disassembly["instructions"][0]["mnemonic"], "RET")
        self.assertEqual(len(reader.pcode("function_ram_0x1000")["instructions"]), 1)
        self.assertEqual(reader.imports()["items"][0]["name"], "puts")
        self.assertEqual(reader.strings()["items"][0]["value"], "owned string")
        self.assertEqual(
            reader.callgraph()["items"][0]["target"], "function_ram_0x2000"
        )

        with self.assertRaisesRegex(GhidraDocumentError, "function_id"):
            reader.decompilation("../../case.sqlite3")
        with self.assertRaisesRegex(GhidraDocumentError, "not present"):
            reader.pcode("function_ram_0x9999")

        publication = reader.function_publication("function_ram_0x1000")
        self.assertEqual(publication["artifact_sha256"], ARTIFACT_SHA256)
        self.assertIn(
            "ghidra/disassembly/function_ram_0x1000.json",
            [source["path"] for source in publication["sources"]],
        )

    def test_native_program_archive_is_allowed_only_when_bound_to_analysis(
        self,
    ) -> None:
        case, analysis, _ = self._publish(
            "native-archive",
            _documents(),
            include_program_archive=True,
        )
        reader = GhidraDocuments.for_analysis(case, analysis.id)
        self.assertEqual(
            reader.function_summaries()["items"][0]["id"],
            "function_ram_0x1000",
        )

    def test_decompilation_is_character_and_response_bounded(self) -> None:
        code = "λ" * (MAX_DECOMPILE_CHARACTERS + 100)
        case, analysis, _ = self._publish("bounded", _documents(code=code))
        response = GhidraDocuments.for_analysis(case, analysis.id).decompilation(
            "function_ram_0x1000"
        )

        self.assertTrue(response["truncated"])
        self.assertEqual(len(response["code"]), MAX_DECOMPILE_CHARACTERS)
        self.assertLessEqual(
            len(canonical_json(response).encode("utf-8")), MAX_RESPONSE_BYTES
        )

    def test_tree_rejects_traversal_unindexed_and_duplicate_json(self) -> None:
        traversal = _documents()
        traversal["cfg/index.json"]["functions"][0]["file"] = "../binary.json"  # type: ignore[index]
        case, analysis, _ = self._publish("traversal", traversal)
        with self.assertRaisesRegex(GhidraDocumentError, "unsafe file"):
            GhidraDocuments.for_analysis(case, analysis.id)

        unindexed = _documents()
        unindexed["rogue.json"] = _document(value=True)
        case, analysis, _ = self._publish("unindexed", unindexed)
        with self.assertRaisesRegex(GhidraDocumentError, "unindexed"):
            GhidraDocuments.for_analysis(case, analysis.id)

        case, analysis, _ = self._publish(
            "duplicate-json",
            _documents(),
            raw_documents={
                "imports.json": (
                    '{"schema_version":1,"schema_version":1,'
                    '"generator":"resurgam.ghidra","status":"complete",'
                    '"imports":[]}\n'
                )
            },
        )
        with self.assertRaisesRegex(GhidraDocumentError, "strict JSON"):
            GhidraDocuments.for_analysis(case, analysis.id).imports()

    def test_tree_rejects_symlinks_hardlinks_and_digest_mismatch(self) -> None:
        case, analysis, publication = self._publish("symlink", _documents())
        ghidra = publication / "ghidra"
        target = ghidra / "imports.json"
        ghidra.chmod(0o700)
        target.unlink()
        try:
            target.symlink_to(ghidra / "strings.json")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable")
        ghidra.chmod(0o500)
        with self.assertRaisesRegex(GhidraDocumentError, "symlink"):
            GhidraDocuments.for_analysis(case, analysis.id)

        case, analysis, publication = self._publish("hardlink", _documents())
        ghidra = publication / "ghidra"
        ghidra.chmod(0o700)
        try:
            os.link(ghidra / "imports.json", ghidra / "rogue.json")
        except (OSError, NotImplementedError):
            self.skipTest("hard links are unavailable")
        ghidra.chmod(0o500)
        with self.assertRaisesRegex(GhidraDocumentError, "hard-linked"):
            GhidraDocuments.for_analysis(case, analysis.id)

        case, analysis, publication = self._publish("special", _documents())
        ghidra = publication / "ghidra"
        ghidra.chmod(0o700)
        try:
            os.mkfifo(ghidra / "rogue.json", 0o400)
        except (OSError, NotImplementedError):
            self.skipTest("special files are unavailable")
        ghidra.chmod(0o500)
        with self.assertRaisesRegex(GhidraDocumentError, "special file"):
            GhidraDocuments.for_analysis(case, analysis.id)

        case, analysis, _ = self._publish(
            "digest-mismatch",
            _documents(),
            output_override="f" * 64,
        )
        with self.assertRaisesRegex(GhidraDocumentError, "output_sha256"):
            GhidraDocuments.for_analysis(case, analysis.id)


if __name__ == "__main__":
    unittest.main()
