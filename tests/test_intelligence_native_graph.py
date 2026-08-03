from __future__ import annotations

import json
import hashlib
import tempfile
import unittest
from pathlib import Path

from resurgam.intelligence.analysis_store import AnalysisStore, AnalysisTreeManifest
from resurgam.intelligence.model import Entity
from resurgam.intelligence.native_graph import (
    NativeGraphError,
    NativeGraphLimits,
    NativeGraphProvenance,
    normalise_native_graph,
)


ARTIFACT_SHA256 = "a" * 64


def _write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def _manifest(root: Path) -> AnalysisTreeManifest:
    return AnalysisStore(root.parent / f".{root.name}-manifest-store").manifest(root)


def _provenance(
    manifest: AnalysisTreeManifest,
    *,
    tool_name: str,
    fill: str,
    analysis_result_sha256: str = "9" * 64,
) -> NativeGraphProvenance:
    return NativeGraphProvenance(
        artifact_sha256=ARTIFACT_SHA256,
        tool_name=tool_name,
        tool_version="1",
        tool_sha256=fill * 64,
        configuration_sha256="c" * 64,
        run_receipt_sha256="d" * 64,
        output_manifest_sha256=manifest.digest,
        analysis_result_sha256=analysis_result_sha256,
    )


def _static_binary() -> dict[str, object]:
    return {
        "schema_version": 1,
        "path": f"sha256:{ARTIFACT_SHA256}",
        "sha256": ARTIFACT_SHA256,
        "size": 1024,
        "format": "ELF",
        "architecture": "x86-64",
        "bits": 64,
        "byte_order": "little",
        "binary_type": "executable",
        "entry_point": 0x1000,
        "executable": True,
        "initial_scope_supported": True,
        "identification": "ELF 64-bit LSB x86-64 executable",
        "capabilities": {
            "binary_inventory": True,
            "strings": True,
            "symbols": True,
            "ghidra": False,
            "decompiler": False,
            "pcode": False,
            "control_flow": False,
        },
    }


def _list_document(name: str, values: list[object]) -> dict[str, object]:
    return {
        "schema_version": 1,
        "generator": "resurgam.native-inventory",
        "status": "complete",
        name: values,
    }


def _write_static(root: Path, *, function_count: int = 1) -> None:
    _write(root / "binary.json", _static_binary())
    _write(
        root / "functions.json",
        _list_document(
            "functions",
            [
                {"name": f"function_{index}", "type": "T", "address": 0x1000 + index}
                for index in range(function_count)
            ],
        ),
    )
    _write(
        root / "imports.json",
        _list_document(
            "imports", [{"name": "puts", "type": "U", "address": None}]
        ),
    )
    _write(
        root / "strings.json",
        _list_document(
            "strings",
            [
                {
                    "offset": 48,
                    "value": "hello native graph",
                    "total_length": 18,
                    "sha256": hashlib.sha256(b"hello native graph").hexdigest(),
                    "truncated": False,
                }
            ],
        ),
    )


def _ghidra_document(**values: object) -> dict[str, object]:
    return {
        "schema_version": 1,
        "generator": "resurgam.ghidra",
        "status": "complete",
        **values,
    }


def _ghidra_function(
    function_id: str,
    name: str,
    entry: str,
) -> dict[str, object]:
    return {
        "id": function_id,
        "name": name,
        "entry": entry,
        "namespace": "Global",
        "signature": f"int {name}(void)",
        "calling_convention": "unknown",
        "return_type": "int",
        "body_address_count": 8,
        "is_thunk": False,
        "has_varargs": False,
        "has_no_return": False,
        "parameters": [],
    }


def _write_ghidra(
    root: Path,
    *,
    cfg_file: str = "function_ram_0x1000.json",
) -> None:
    _write(
        root / "binary.json",
        _ghidra_document(
            name="owned-native",
            format="Executable and Linking Format (ELF)",
            md5="f" * 32,
            sha256=ARTIFACT_SHA256,
            language_id="x86:LE:64:default",
            processor="x86",
            byte_order="little",
            pointer_size=8,
            compiler_spec="gcc",
            image_base="ram:0x1000",
            min_address="ram:0x1000",
            max_address="ram:0x2fff",
        ),
    )
    functions = [
        _ghidra_function("function_ram_0x1000", "function_0", "ram:0x1000"),
        _ghidra_function("function_ram_0x2000", "helper", "ram:0x2000"),
    ]
    _write(root / "functions.json", _ghidra_document(functions=functions))
    _write(
        root / "imports.json",
        _ghidra_document(
            imports=[
                {
                    "name": "puts",
                    "qualified_name": "libc::puts",
                    "library": "libc",
                    "symbol_type": "Function",
                    "address": "EXTERNAL:0x1",
                }
            ]
        ),
    )
    _write(
        root / "strings.json",
        _ghidra_document(
            strings=[
                {
                    "address": "ram:0x1800",
                    "value": "hello native graph",
                    "length": 19,
                    "data_type": "string",
                }
            ]
        ),
    )
    _write(
        root / "callgraph.json",
        _ghidra_document(
            edges=[
                {
                    "source": "function_ram_0x1000",
                    "source_entry": "ram:0x1000",
                    "target": "function_ram_0x2000",
                    "target_entry": "ram:0x2000",
                    "target_name": "helper",
                    "target_external": False,
                },
                {
                    "source": "function_ram_0x1000",
                    "source_entry": "ram:0x1000",
                    "target": "function_external_puts",
                    "target_entry": "EXTERNAL:0x1",
                    "target_name": "puts",
                    "target_external": True,
                },
            ]
        ),
    )
    _write(
        root / "cfg" / "index.json",
        _ghidra_document(
            functions=[
                {
                    "id": "function_ram_0x1000",
                    "name": "function_0",
                    "entry": "ram:0x1000",
                    "file": cfg_file,
                    "block_count": 2,
                }
            ]
        ),
    )
    if "/" not in cfg_file and "\\" not in cfg_file and cfg_file not in {".", ".."}:
        _write(
            root / "cfg" / cfg_file,
            _ghidra_document(
                id="function_ram_0x1000",
                name="function_0",
                entry="ram:0x1000",
                blocks=[
                    {
                        "name": "block_1000",
                        "start": "ram:0x1000",
                        "end": "ram:0x1007",
                        "address_count": 8,
                        "flow_type": "CONDITIONAL_JUMP",
                        "destinations": [
                            {
                                "address": "ram:0x1008",
                                "referent": "ram:0x1006",
                                "flow_type": "FALL_THROUGH",
                            }
                        ],
                    },
                    {
                        "name": "block_1008",
                        "start": "ram:0x1008",
                        "end": "ram:0x100f",
                        "address_count": 8,
                        "flow_type": "TERMINATOR",
                        "destinations": [],
                    },
                ],
            ),
        )


class NativeGraphStaticTests(unittest.TestCase):
    def test_static_projection_is_deterministic_and_fully_provenanced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            static = root / "static"
            static.mkdir()
            _write_static(static)
            manifest = _manifest(static)
            provenance = _provenance(
                manifest, tool_name="resurgam.native-inventory", fill="b"
            )
            artifact = Entity("artifact", f"sha256:{ARTIFACT_SHA256}", "fixture")
            analysis = Entity(
                "analysis", "urn:resurgam:analysis:" + "9" * 64, "analysis"
            )

            first = normalise_native_graph(
                static_root=static,
                static_manifest=manifest,
                static_provenance=provenance,
                artifact_entity_id=artifact.id,
                analysis_entity_id=analysis.id,
            )
            second = normalise_native_graph(
                static_root=static,
                static_manifest=manifest,
                static_provenance=provenance,
                artifact_entity_id=artifact.id,
                analysis_entity_id=analysis.id,
            )

            self.assertEqual(first, second)
            self.assertEqual(first.digest, second.digest)
            self.assertEqual(
                {entity.kind for entity in first.entities},
                {"native-function", "native-import", "native-string"},
            )
            self.assertEqual(
                {edge.predicate for edge in first.relationships},
                {
                    "defines-function",
                    "imports-symbol",
                    "contains-native-string",
                    "reports-function",
                    "reports-import",
                    "reports-string",
                },
            )
            self.assertEqual(
                {source.path for source in first.source_files},
                {"binary.json", "functions.json", "imports.json", "strings.json"},
            )
            for graph_object in (*first.entities, *first.relationships):
                evidence = graph_object.properties["provenance"]
                self.assertTrue(evidence)
                for item in evidence:
                    self.assertEqual(item["artifact_sha256"], ARTIFACT_SHA256)
                    self.assertEqual(item["run_receipt_sha256"], "d" * 64)
                    self.assertEqual(item["analysis_result_sha256"], "9" * 64)
                    self.assertEqual(
                        item["source"]["manifest_sha256"], manifest.digest
                    )

    def test_manifest_digest_and_file_digest_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "static"
            root.mkdir()
            _write_static(root)
            manifest = _manifest(root)
            wrong = NativeGraphProvenance(
                artifact_sha256=ARTIFACT_SHA256,
                tool_name="resurgam.native-inventory",
                tool_version="1",
                tool_sha256="b" * 64,
                configuration_sha256="c" * 64,
                run_receipt_sha256="d" * 64,
                output_manifest_sha256="e" * 64,
                analysis_result_sha256="9" * 64,
            )
            with self.assertRaisesRegex(NativeGraphError, "output manifest"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=manifest,
                    static_provenance=wrong,
                )

            provenance = _provenance(
                manifest, tool_name="resurgam.native-inventory", fill="b"
            )
            (root / "functions.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(NativeGraphError, "size changed|digest changed"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=manifest,
                    static_provenance=provenance,
                )

    def test_strict_schema_and_collection_bounds_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "static"
            root.mkdir()
            _write_static(root, function_count=2)
            manifest = _manifest(root)
            provenance = _provenance(
                manifest, tool_name="resurgam.native-inventory", fill="b"
            )
            with self.assertRaisesRegex(NativeGraphError, "configured bound"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=manifest,
                    static_provenance=provenance,
                    limits=NativeGraphLimits(max_functions=1),
                )

            document = json.loads((root / "functions.json").read_text())
            document["unexpected"] = True
            _write(root / "functions.json", document)
            changed_manifest = _manifest(root)
            changed_provenance = _provenance(
                changed_manifest, tool_name="resurgam.native-inventory", fill="b"
            )
            with self.assertRaisesRegex(NativeGraphError, "unknown unexpected"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=changed_manifest,
                    static_provenance=changed_provenance,
                )

    def test_analysis_result_scopes_semantic_keys_and_deadline_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "static"
            root.mkdir()
            _write_static(root)
            manifest = _manifest(root)
            first = normalise_native_graph(
                static_root=root,
                static_manifest=manifest,
                static_provenance=_provenance(
                    manifest,
                    tool_name="resurgam.native-inventory",
                    fill="b",
                    analysis_result_sha256="1" * 64,
                ),
            )
            second = normalise_native_graph(
                static_root=root,
                static_manifest=manifest,
                static_provenance=_provenance(
                    manifest,
                    tool_name="resurgam.native-inventory",
                    fill="b",
                    analysis_result_sha256="2" * 64,
                ),
            )
            self.assertTrue({item.key for item in first.entities}.isdisjoint(
                {item.key for item in second.entities}
            ))

            ticks = iter((0.0, 0.1, 2.0))
            with self.assertRaisesRegex(NativeGraphError, "deadline"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=manifest,
                    static_provenance=_provenance(
                        manifest,
                        tool_name="resurgam.native-inventory",
                        fill="b",
                    ),
                    limits=NativeGraphLimits(timeout_seconds=1.0),
                    monotonic=lambda: next(ticks),
                )

    def test_surrogate_text_is_rejected_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "static"
            root.mkdir()
            _write_static(root)
            document = json.loads((root / "functions.json").read_text())
            document["functions"][0]["name"] = "bad\ud800name"
            # ensure_ascii preserves the invalid scalar as an escaped JSON value.
            _write(root / "functions.json", document)
            manifest = _manifest(root)
            provenance = _provenance(
                manifest, tool_name="resurgam.native-inventory", fill="b"
            )
            with self.assertRaisesRegex(NativeGraphError, "invalid analyser JSON"):
                normalise_native_graph(
                    static_root=root,
                    static_manifest=manifest,
                    static_provenance=provenance,
                )


class NativeGraphGhidraTests(unittest.TestCase):
    def test_functions_calls_and_cfg_are_normalised_without_behaviour_claims(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            static = root / "static"
            ghidra = root / "ghidra"
            static.mkdir()
            ghidra.mkdir()
            _write_static(static)
            _write_ghidra(ghidra)
            static_manifest = _manifest(static)
            ghidra_manifest = _manifest(ghidra)

            result = normalise_native_graph(
                static_root=static,
                static_manifest=static_manifest,
                static_provenance=_provenance(
                    static_manifest,
                    tool_name="resurgam.native-inventory",
                    fill="b",
                ),
                ghidra_root=ghidra,
                ghidra_manifest=ghidra_manifest,
                ghidra_provenance=_provenance(
                    ghidra_manifest, tool_name="ghidra.headless", fill="f"
                ),
            )

            functions = [
                entity for entity in result.entities if entity.kind == "native-function"
            ]
            # The static and Ghidra records at 0x1000 share one semantic node.
            merged = next(
                entity for entity in functions if entity.properties["coordinate"] == "0x1000"
            )
            self.assertEqual(len(merged.properties["records"]), 2)
            self.assertEqual(len(merged.properties["provenance"]), 2)
            external_import = next(
                entity
                for entity in result.entities
                if entity.kind == "native-import"
                and entity.properties.get("coordinate") == "EXTERNAL:0x1"
            )
            self.assertEqual(external_import.properties["coordinate"], "EXTERNAL:0x1")
            self.assertEqual(
                {edge.predicate for edge in result.relationships},
                {"calls", "contains-cfg-block", "flows-to"},
            )
            self.assertEqual(
                len([edge for edge in result.relationships if edge.predicate == "calls"]),
                2,
            )
            self.assertEqual(
                len(
                    [
                        entity
                        for entity in result.entities
                        if entity.kind == "native-cfg-block"
                    ]
                ),
                2,
            )
            self.assertNotIn("behaviour", result.schema_version.casefold())

    def test_cfg_index_reference_cannot_escape_its_subtree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            static = root / "static"
            ghidra = root / "ghidra"
            static.mkdir()
            ghidra.mkdir()
            _write_static(static)
            _write_ghidra(ghidra, cfg_file="../binary.json")
            static_manifest = _manifest(static)
            ghidra_manifest = _manifest(ghidra)

            with self.assertRaisesRegex(NativeGraphError, "safe file reference"):
                normalise_native_graph(
                    static_root=static,
                    static_manifest=static_manifest,
                    static_provenance=_provenance(
                        static_manifest,
                        tool_name="resurgam.native-inventory",
                        fill="b",
                    ),
                    ghidra_root=ghidra,
                    ghidra_manifest=ghidra_manifest,
                    ghidra_provenance=_provenance(
                        ghidra_manifest, tool_name="ghidra.headless", fill="f"
                    ),
                )


if __name__ == "__main__":
    unittest.main()
