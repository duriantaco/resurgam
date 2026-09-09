from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator
from unittest import mock

import resurgam.tooling.ghidra_v1 as adapter


_PROGRAM_ARCHIVE = b"GZF test program archive\n"


def _document(**values: object) -> dict[str, object]:
    return {
        "schema_version": 1,
        "generator": adapter.GHIDRA_GENERATOR,
        "status": "complete",
        **values,
    }


def _documents(
    artifact_sha256: str,
    *,
    function: bool = True,
    decompile_status: str = "timed_out",
) -> dict[str, dict[str, object]]:
    functions: list[dict[str, object]] = []
    if function:
        functions.append(
            {
                "id": "function_ram_0x1000",
                "name": "owned_function",
                "entry": "ram:0x1000",
                "namespace": "Global",
                "signature": "int owned_function(void)",
                "calling_convention": "__cdecl",
                "return_type": "int",
                "body_address_count": 4,
                "is_thunk": False,
                "has_varargs": False,
                "has_no_return": False,
                "parameters": [],
            }
        )
    result: dict[str, dict[str, object]] = {
        "binary.json": _document(
            name="owned",
            format="Executable and Linking Format (ELF)",
            md5="0" * 32,
            sha256=artifact_sha256,
            language_id="x86:LE:64:default",
            processor="x86",
            byte_order="little",
            pointer_size=8,
            compiler_spec="gcc",
            image_base="ram:0x1000",
            min_address="ram:0x1000",
            max_address="ram:0x1003",
        ),
        "functions.json": _document(functions=functions),
        "imports.json": _document(imports=[]),
        "strings.json": _document(strings=[]),
        "callgraph.json": _document(edges=[]),
        "cfg/index.json": _document(functions=[]),
        "decompiled/index.json": _document(functions=[]),
        "disassembly/index.json": _document(functions=[]),
        "pcode/index.json": _document(functions=[]),
    }
    if function:
        identity = {
            "id": "function_ram_0x1000",
            "name": "owned_function",
            "entry": "ram:0x1000",
        }
        file_name = "function_ram_0x1000.json"
        result["cfg/index.json"] = _document(
            functions=[{**identity, "file": file_name, "block_count": 1}]
        )
        result[f"cfg/{file_name}"] = _document(
            **identity,
            blocks=[
                {
                    "name": "owned_function",
                    "start": "ram:0x1000",
                    "end": "ram:0x1003",
                    "address_count": 4,
                    "flow_type": "TERMINATOR",
                    "destinations": [],
                }
            ],
        )
        result["decompiled/index.json"] = _document(
            functions=[
                {
                    **identity,
                    "file": file_name,
                    "decompile_status": decompile_status,
                }
            ]
        )
        result[f"decompiled/{file_name}"] = _document(
            **identity,
            decompile_status=decompile_status,
            signature=None,
            code=None,
        )
        result["disassembly/index.json"] = _document(
            functions=[{**identity, "file": file_name, "instruction_count": 1}]
        )
        result[f"disassembly/{file_name}"] = _document(
            **identity,
            instructions=[
                {
                    "address": "ram:0x1000",
                    "bytes": "c3",
                    "mnemonic": "RET",
                    "operands": [],
                    "length": 1,
                    "flow_type": "TERMINATOR",
                }
            ],
        )
        result["pcode/index.json"] = _document(
            functions=[{**identity, "file": file_name}]
        )
        result[f"pcode/{file_name}"] = _document(
            **identity,
            instructions=[],
        )
    return result


def _test_archive_path(root: Path) -> Path:
    return root.parent / f".{root.name}-{adapter.PROGRAM_ARCHIVE_NAME}"


def _write_documents(root: Path, documents: dict[str, dict[str, object]]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for relative, document in documents.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(
                document,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
    _test_archive_path(root).write_bytes(_PROGRAM_ARCHIVE)


class _Layout:
    def __init__(self, root: Path, *, target: bytes = b"\x7fELF-owned") -> None:
        self.root = root
        self.input = root / "mounted" / "input"
        self.request_file = root / "mounted" / "request.json"
        self.exporter = root / "mounted" / "ExportProgram.java"
        self.executable = root / "Ghidra home" / "support" / "analyze Headless;safe"
        self.version_file = root / "Ghidra home" / "Ghidra" / "application.properties"
        self.project = root / "work" / "project"
        self.output = root / "work" / "output"
        self.program_archive = root / "work" / "transfer" / adapter.PROGRAM_ARCHIVE_NAME
        self.input.parent.mkdir(parents=True)
        self.executable.parent.mkdir(parents=True)
        self.version_file.parent.mkdir(parents=True)
        self.project.parent.mkdir(parents=True)
        self.program_archive.parent.mkdir(parents=True)
        self.input.write_bytes(target)
        self.exporter.write_text("// reviewed exporter\n", encoding="utf-8")
        self.version_file.write_text(
            "application.name=Ghidra\napplication.version=12.1.2\n",
            encoding="utf-8",
        )
        self.artifact_sha256 = hashlib.sha256(target).hexdigest()
        self.exporter_sha256 = hashlib.sha256(self.exporter.read_bytes()).hexdigest()

    def request(self, **changes: object) -> dict[str, object]:
        values: dict[str, object] = {
            "source_reference": f"sha256:{self.artifact_sha256}",
            "artifact_sha256": self.artifact_sha256,
            "artifact_format": "elf",
            "artifact_size": self.input.stat().st_size,
            "exporter_sha256": self.exporter_sha256,
            "analysis_timeout_seconds": 5,
            "max_artifacts": 100,
            "max_document_bytes": 1024 * 1024,
            "max_total_bytes": 4 * 1024 * 1024,
            "max_path_bytes": 256,
            "max_diagnostic_bytes": 32,
        }
        values.update(changes)
        return adapter.build_request(**values)  # type: ignore[arg-type]

    def install_fake_headless(
        self,
        *,
        decompile_status: str = "timed_out",
        exit_code: int = 0,
    ) -> None:
        documents = _documents(self.artifact_sha256, decompile_status=decompile_status)
        program = f"""#!{sys.executable}
import json
import os
import pathlib
import sys

script_index = sys.argv.index({adapter._EXPORTER_NAME!r})
output = pathlib.Path(sys.argv[script_index + 1])
program_archive = pathlib.Path(sys.argv[script_index + 2])
documents = {documents!r}
for relative, document in documents.items():
    path = output / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\\n")
program_archive.write_bytes({_PROGRAM_ARCHIVE!r})
os.write(1, b"O" * 100)
os.write(2, b"E" * 80)
raise SystemExit({exit_code})
"""
        self.executable.write_text(program, encoding="utf-8")
        self.executable.chmod(self.executable.stat().st_mode | stat.S_IXUSR)

    @contextmanager
    def patched(self) -> Iterator[None]:
        with mock.patch.multiple(
            adapter,
            CONTAINER_INPUT=self.input,
            CONTAINER_REQUEST=self.request_file,
            CONTAINER_EXPORTER=self.exporter,
            ANALYZE_HEADLESS=self.executable,
            GHIDRA_VERSION_FILE=self.version_file,
            PROJECT_ROOT=self.project,
            OUTPUT_ROOT=self.output,
            PROGRAM_ARCHIVE_PATH=self.program_archive,
        ):
            yield


class GhidraRequestAndCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.layout = _Layout(Path(temporary.name))

    def test_request_is_exact_and_pins_the_reviewed_version(self) -> None:
        request = self.layout.request()
        self.assertEqual(request["schema_version"], adapter.REQUEST_SCHEMA)
        self.assertEqual(request["ghidra_version"], "12.1.2")

        with self.assertRaisesRegex(ValueError, "invalid fields"):
            adapter.validate_request_document({**request, "argv": ["--unsafe"]})
        with self.assertRaisesRegex(ValueError, "reviewed version"):
            adapter.validate_request_document({**request, "ghidra_version": "12.1.3"})
        with self.assertRaisesRegex(ValueError, "cannot exceed"):
            adapter.validate_request_document(
                {
                    **request,
                    "max_document_bytes": 1000,
                    "max_total_bytes": 999,
                }
            )

    def test_command_uses_only_fixed_paths_and_the_validated_timeout(self) -> None:
        request = self.layout.request(
            source_reference="sha256:owned; touch /tmp/not-owned"
        )
        command = adapter.build_command(request)

        self.assertEqual(command[0], str(adapter.ANALYZE_HEADLESS))
        self.assertEqual(command[1:3], (str(adapter.PROJECT_ROOT), "resurgam"))
        self.assertEqual(
            command[command.index("-import") + 1], str(adapter.CONTAINER_INPUT)
        )
        self.assertEqual(command[command.index("-analysisTimeoutPerFile") + 1], "5")
        script_index = command.index(adapter._EXPORTER_NAME)
        self.assertEqual(command[script_index + 1], str(adapter.OUTPUT_ROOT))
        self.assertEqual(command[script_index + 2], str(adapter.PROGRAM_ARCHIVE_PATH))
        self.assertEqual(command[-1], "-deleteProject")
        self.assertNotIn(request["source_reference"], command)
        self.assertNotIn("sh", command)


class GhidraAdapterExecutionTests(unittest.TestCase):
    def _execute(self, root: Path, *, status: str = "timed_out") -> dict[str, object]:
        layout = _Layout(root)
        layout.install_fake_headless(decompile_status=status)
        with layout.patched():
            result = adapter.run_adapter(layout.request())
        return result

    def test_fixed_process_produces_deterministic_complete_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as first_directory:
            first = self._execute(Path(first_directory))
        with tempfile.TemporaryDirectory() as second_directory:
            second = self._execute(Path(second_directory))

        self.assertEqual(first, second)
        self.assertEqual(first["adapter_name"], "ghidra.headless")
        self.assertEqual(first["adapter_version"], "1")
        self.assertEqual(first["ghidra_version"], "12.1.2")
        records = first["documents"]
        self.assertEqual(
            [record["path"] for record in records],
            sorted(record["path"] for record in records),
        )
        self.assertEqual(len(records), 13)
        self.assertEqual(
            first["warnings"],
            [
                "Ghidra decompilation status timed_out: 1 function(s)",
                "Ghidra stderr exceeded the configured diagnostic byte bound",
                "Ghidra stdout exceeded the configured diagnostic byte bound",
            ],
        )
        rendered = json.dumps(first, sort_keys=True)
        self.assertNotIn("Ghidra home", rendered)
        self.assertNotIn("diagnostic", " ".join(first.keys()))

    def test_host_validation_and_materialisation_recheck_every_document(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            layout = _Layout(root / "run")
            layout.install_fake_headless(decompile_status="complete")
            request = layout.request()
            with layout.patched():
                result = adapter.run_adapter(request)

            validated = adapter.validate_result_document(
                result,
                expected_sha256=layout.artifact_sha256,
                expected_size=layout.input.stat().st_size,
                expected_source_reference=f"sha256:{layout.artifact_sha256}",
                expected_format="elf",
                expected_exporter_sha256=layout.exporter_sha256,
                expected_ghidra_version="12.1.2",
                expected_limits={
                    name: request[name] for name in adapter._RESULT_LIMIT_FIELDS
                },
            )
            paths = adapter.materialise_result(
                validated,
                root / "published",
                program_archive=layout.program_archive,
            )

            self.assertEqual(
                set(paths),
                {
                    *(item["path"] for item in result["documents"]),
                    adapter.PROGRAM_ARCHIVE_NAME,
                },
            )
            for record in result["documents"]:
                payload = paths[record["path"]].read_bytes()
                self.assertEqual(len(payload), record["size"])
                self.assertEqual(hashlib.sha256(payload).hexdigest(), record["sha256"])

            tampered = copy.deepcopy(result)
            tampered["documents"][0]["document"]["format"] = "tampered"
            tampered["documents"][0]["size"] = len(
                adapter._canonical_document_bytes(tampered["documents"][0]["document"])
            )
            with self.assertRaisesRegex(ValueError, "invalid digest"):
                adapter.validate_result_document(tampered)

    def test_nonzero_exit_is_bounded_and_does_not_publish_a_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            layout = _Layout(Path(directory))
            layout.install_fake_headless(exit_code=7)
            with (
                layout.patched(),
                self.assertRaisesRegex(RuntimeError, "exited with status 7") as raised,
            ):
                adapter.run_adapter(layout.request())
            self.assertLess(len(str(raised.exception).encode("utf-8")), 5000)

    def test_zero_exit_output_failure_retains_sanitised_diagnostic_tails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            layout = _Layout(Path(directory))
            layout.executable.write_text(
                f"""#!{sys.executable}
import os

os.write(1, b"stdout-start " + b"x" * 2000 + b" STDOUT-CAUSE\\r\\n")
os.write(2, b"stderr-start " + b"y" * 2000 + b" STDERR-CAUSE\\x00\\n")
raise SystemExit(0)
""",
                encoding="utf-8",
            )
            layout.executable.chmod(layout.executable.stat().st_mode | stat.S_IXUSR)
            with (
                layout.patched(),
                self.assertRaisesRegex(
                    ValueError,
                    "missing the native program archive",
                ) as raised,
            ):
                adapter.run_adapter(layout.request(max_diagnostic_bytes=4096))

            message = str(raised.exception)
            self.assertIn("Ghidra stderr tail", message)
            self.assertIn("STDERR-CAUSE", message)
            self.assertIn("Ghidra stdout tail", message)
            self.assertIn("STDOUT-CAUSE", message)
            self.assertNotIn("stderr-start", message)
            self.assertNotIn("stdout-start", message)
            self.assertNotIn("\r", message)
            self.assertNotIn("\n", message)
            self.assertNotIn("\x00", message)
            self.assertLess(len(message.encode("utf-8")), 4096)

    def test_worker_timeout_terminates_the_fixed_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            layout = _Layout(Path(directory))
            layout.executable.write_text(
                f"#!{sys.executable}\nimport time\ntime.sleep(10)\n",
                encoding="utf-8",
            )
            layout.executable.chmod(layout.executable.stat().st_mode | stat.S_IXUSR)
            with (
                layout.patched(),
                mock.patch.object(adapter, "_PROCESS_STARTUP_GRACE_SECONDS", 0.0),
                mock.patch.object(adapter, "_PROCESS_EXIT_GRACE_SECONDS", 0.2),
                self.assertRaisesRegex(RuntimeError, "timed out"),
            ):
                adapter.run_adapter(layout.request(analysis_timeout_seconds=1))

    def test_input_exporter_and_version_are_bound_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            layout = _Layout(Path(directory))
            layout.install_fake_headless()
            with layout.patched():
                with self.assertRaisesRegex(ValueError, "artifact digest"):
                    adapter.run_adapter(layout.request(artifact_sha256="0" * 64))
                with self.assertRaisesRegex(ValueError, "artifact format"):
                    adapter.run_adapter(layout.request(artifact_format="pe"))
                with self.assertRaisesRegex(ValueError, "exporter digest"):
                    adapter.run_adapter(layout.request(exporter_sha256="0" * 64))
                layout.version_file.write_text(
                    "application.version=12.1.1\n", encoding="utf-8"
                )
                with self.assertRaisesRegex(ValueError, "installed Ghidra version"):
                    adapter.run_adapter(layout.request())

    def test_symlink_input_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            layout = _Layout(root)
            real_input = layout.input
            link = root / "mounted" / "linked-input"
            try:
                link.symlink_to(real_input)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            layout.input = link
            layout.install_fake_headless()
            with layout.patched(), self.assertRaisesRegex(ValueError, "non-symlink"):
                adapter.run_adapter(layout.request())


class GhidraOutputBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact_sha256 = hashlib.sha256(b"\x7fELF-owned").hexdigest()
        self.layout = _Layout(self.root / "layout")
        self.request = self.layout.request()

    def collect(self, output: Path, request: dict[str, object] | None = None) -> object:
        return adapter._collect_output_documents(
            output,
            self.request if request is None else request,
            artifact_sha256=self.layout.artifact_sha256,
            program_archive_path=_test_archive_path(output),
        )

    def test_unsafe_and_unindexed_outputs_are_rejected(self) -> None:
        for mode in ("traversal", "unindexed"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                documents = _documents(self.layout.artifact_sha256)
                if mode == "traversal":
                    documents["cfg/index.json"]["functions"][0]["file"] = (
                        "../binary.json"
                    )
                _write_documents(output, documents)
                if mode == "unindexed":
                    (output / "rogue.json").write_text(
                        json.dumps(_document(value=True)), encoding="utf-8"
                    )
                with self.assertRaisesRegex(ValueError, "unsafe|unindexed"):
                    self.collect(output)

    def test_symlink_and_special_outputs_are_rejected_without_opening(self) -> None:
        for mode in ("symlink", "special"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                _write_documents(output, _documents(self.layout.artifact_sha256))
                candidate = output / "cfg" / "hostile.json"
                try:
                    if mode == "symlink":
                        candidate.symlink_to(output / "binary.json")
                    else:
                        os.mkfifo(candidate)
                except (OSError, NotImplementedError):
                    self.skipTest(f"{mode} fixture is unavailable")
                with self.assertRaisesRegex(ValueError, "symlink|regular file"):
                    self.collect(output)

    def test_file_byte_and_aggregate_entry_limits_are_enforced(self) -> None:
        output = self.root / "output"
        _write_documents(output, _documents(self.layout.artifact_sha256))

        limited_request = dict(self.request)
        limited_request["max_artifacts"] = 9
        with self.assertRaisesRegex(ValueError, "artifact count"):
            self.collect(output, adapter.validate_request_document(limited_request))

        document_limited = dict(self.request)
        document_limited["max_document_bytes"] = 100
        with self.assertRaisesRegex(ValueError, "byte bound"):
            self.collect(output, adapter.validate_request_document(document_limited))

        with (
            mock.patch.object(adapter, "_HARD_MAX_JSON_ENTRIES", 10),
            self.assertRaisesRegex(ValueError, "entry bound"),
        ):
            self.collect(output)

    def test_directory_enumeration_stops_at_the_artifact_bound(self) -> None:
        class Entries:
            def __init__(self) -> None:
                self.count = 0

            def __enter__(self) -> Entries:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def __iter__(self) -> Entries:
                return self

            def __next__(self) -> object:
                self.count += 1
                if self.count > 100:
                    raise AssertionError("output enumeration was not bounded")
                return SimpleNamespace(name=f"item-{self.count}.json")

        entries = Entries()
        request = dict(self.request)
        request["max_artifacts"] = 9
        with (
            mock.patch.object(adapter.os, "scandir", return_value=entries),
            self.assertRaisesRegex(ValueError, "artifact count"),
        ):
            adapter._scan_output_tree(
                self.root,
                adapter.validate_request_document(request),
            )
        self.assertEqual(entries.count, 14)

    def test_result_requires_decompilation_partial_warning(self) -> None:
        records, warnings, program_archive = self.collect(
            self._write_valid_output(self.root / "valid")
        )
        result = {
            "schema_version": adapter.RESULT_SCHEMA,
            "adapter_name": adapter.ADAPTER_NAME,
            "adapter_version": adapter.ADAPTER_VERSION,
            "status": "complete",
            "artifact": {
                "source_reference": f"sha256:{self.layout.artifact_sha256}",
                "sha256": self.layout.artifact_sha256,
                "format": "elf",
                "size": self.layout.input.stat().st_size,
            },
            "exporter_sha256": self.layout.exporter_sha256,
            "ghidra_version": adapter.SUPPORTED_GHIDRA_VERSION,
            "limits": {
                name: self.request[name] for name in adapter._RESULT_LIMIT_FIELDS
            },
            "documents": records,
            "program_archive": program_archive,
            "warnings": warnings,
        }
        validated = adapter.validate_result_document(result)
        self.assertEqual(validated["warnings"], warnings)

        missing = copy.deepcopy(result)
        missing["warnings"] = []
        with self.assertRaisesRegex(ValueError, "omits"):
            adapter.validate_result_document(missing)

        foreign = copy.deepcopy(result)
        foreign["warnings"].append("arbitrary warning")
        foreign["warnings"].sort()
        with self.assertRaisesRegex(ValueError, "unknown warning"):
            adapter.validate_result_document(foreign)

    def _write_valid_output(self, output: Path) -> Path:
        _write_documents(output, _documents(self.layout.artifact_sha256))
        return output


if __name__ == "__main__":
    unittest.main()
