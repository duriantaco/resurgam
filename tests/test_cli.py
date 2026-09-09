from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from resurgam._json import stable_digest
from resurgam.cli.analyse import _directory_manifest
from resurgam.cli.app import build_parser, main
from resurgam.tooling import (
    GhidraConfiguration,
    GhidraToolRun,
    ToolExecutionLimits,
    ToolIsolationReceipt,
    ToolRunReceipt,
    ToolStreamReceipt,
    ToolUnavailableError,
)
from resurgam.tooling import ghidra_v1


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "shipping_calculator"
_GHIDRA_IMAGE_ID = "sha256:" + ("d" * 64)
_GHIDRA_PROGRAM_ARCHIVE = b"GZF standalone fixture\n"


def _ghidra_tool_run(
    result: dict[str, object] | None,
    *,
    artifact: Path,
    image: str,
    limits: ToolExecutionLimits,
    call: dict[str, object],
    reason: str = "isolated fixture failed",
) -> GhidraToolRun:
    empty_sha256 = hashlib.sha256(b"").hexdigest()
    stream = ToolStreamReceipt(
        retained_bytes=0,
        total_bytes=0,
        sha256=empty_sha256,
        truncated=False,
    )
    complete = result is not None
    if complete:
        archive = call.get("program_archive")
        if not isinstance(archive, Path):
            raise TypeError("fixture expected a program_archive destination")
        archive.write_bytes(_GHIDRA_PROGRAM_ARCHIVE)
    configuration = call["configuration"]
    if not isinstance(configuration, GhidraConfiguration):
        raise TypeError("fixture expected a GhidraConfiguration")
    artifact_sha256 = str(call["expected_sha256"])
    artifact_format = str(call["artifact_format"])
    source_reference = str(call["source_reference"])
    artifact_size = artifact.stat().st_size
    receipt = ToolRunReceipt(
        adapter_name="ghidra.headless",
        adapter_version="1",
        adapter_sha256=hashlib.sha256(
            Path(ghidra_v1.__file__).read_bytes()
        ).hexdigest(),
        artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        artifact_size=artifact_size,
        analysis_request_sha256=str(call["analysis_request_sha256"]),
        analysis_plan_sha256=str(call["analysis_plan_sha256"]),
        analyzer_metadata_sha256=str(call["analyzer_metadata_sha256"]),
        request_sha256=stable_digest(
            configuration.request(
                source_reference=source_reference,
                artifact_sha256=artifact_sha256,
                artifact_format=artifact_format,
                artifact_size=artifact_size,
            )
        ),
        configuration_sha256=configuration.digest,
        limits_sha256=limits.digest,
        status="complete" if complete else "failed",
        timed_out=False,
        stdout=stream,
        stderr=stream,
        isolation=ToolIsolationReceipt(
            image=image,
            image_id=_GHIDRA_IMAGE_ID,
            profile="ghidra-export-v2",
            filesystem_scope=("adapter", "exporter", "input", "output", "request"),
        ),
        returncode=0 if complete else 2,
        output_sha256=stable_digest(result) if complete else None,
        reason=None if complete else reason,
    )
    return GhidraToolRun(result=result, receipt=receipt)


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def invoke(self, arguments: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(arguments)
        return status, stdout.getvalue(), stderr.getvalue()

    def script(self, name: str, source: str) -> Path:
        path = self.root / name
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        return path

    def test_observe_local_requires_opt_in_and_emits_json(self) -> None:
        target = self.script(
            "echo.py",
            """
            import json
            import sys
            value = json.load(sys.stdin)
            print(json.dumps({"result": value["x"] * 2 + 1}))
            """,
        )
        status, _, stderr = self.invoke(
            [
                "observe",
                "--target",
                str(target),
                "--stdin",
                '{"x": 2}',
                "--backend",
                "local",
            ]
        )
        self.assertEqual(status, 2)
        self.assertIn("allow_local=True", stderr)

        status, stdout, stderr = self.invoke(
            [
                "observe",
                "--target",
                str(target),
                "--stdin",
                '{"x": 2}',
                "--backend",
                "local",
                "--allow-local",
                "--replay",
                "2",
            ]
        )
        self.assertEqual((status, stderr), (0, ""))
        observation = json.loads(stdout)
        self.assertEqual(json.loads(observation["stdout"]), {"result": 5})
        self.assertTrue(observation["replay"]["deterministic"])

    def test_reconstruct_verify_explain_and_report(self) -> None:
        target = EXAMPLE / "target.py"
        schema = EXAMPLE / "schema.json"
        output = self.root / "clone"
        workspace = self.root / "workspace"
        common = ["--backend", "local", "--allow-local"]
        status, stdout, stderr = self.invoke(
            [
                "reconstruct",
                str(target),
                "--schema",
                str(schema),
                "--runs",
                "70",
                "--output",
                str(output),
                "--workspace",
                str(workspace),
                *common,
            ]
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Compilation:             passed", stdout)
        self.assertTrue((output / "main.py").is_file())
        self.assertEqual(
            json.loads((output / "input-schema.json").read_text()),
            json.loads(schema.read_text()),
        )

        report_path = self.root / "verification.json"
        status, stdout, stderr = self.invoke(
            [
                "verify",
                str(target),
                str(output / "main.py"),
                "--cases",
                str(EXAMPLE / "cases.json"),
                "--report",
                str(report_path),
                "--workspace",
                str(workspace),
                *common,
            ]
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Known mismatches:         0", stdout)

        source_map = json.loads((output / "source-map.json").read_text())
        mapped_line = next(
            entry["generated_line"]
            for entry in source_map["entries"]
            if entry["evidence_ids"]
        )
        status, stdout, stderr = self.invoke(
            [
                "explain",
                f"{output / 'main.py'}:{mapped_line}",
            ]
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Evidence:", stdout)

        status, stdout, stderr = self.invoke(["report", "--path", str(report_path)])
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Observed agreement:      100.00%", stdout)

    def test_interrupt_has_a_conventional_exit_status(self) -> None:
        with mock.patch(
            "resurgam.cli.observe.run",
            side_effect=KeyboardInterrupt,
        ):
            status, stdout, stderr = self.invoke(
                [
                    "observe",
                    "--target",
                    str(self.root / "not-used"),
                ]
            )
        self.assertEqual(status, 130)
        self.assertEqual(stdout, "")
        self.assertIn("interrupted", stderr)

    def test_standalone_analyse_keeps_inventory_without_host_ghidra(self) -> None:
        target = self.script(
            "inventory.py",
            """
            print("owned fixture")
            """,
        )
        output = self.root / "analysis"

        status, stdout, stderr = self.invoke(
            [
                "analyse",
                str(target),
                "--output",
                str(output),
                "--workspace",
                str(self.root / "workspace"),
                "--json",
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        result = json.loads(stdout)
        self.assertEqual(
            result["ghidra"],
            {"available": False, "selected": False},
        )
        self.assertEqual(result["inventory"]["size"], target.stat().st_size)
        self.assertTrue((output / "binary.json").is_file())

    def test_standalone_ghidra_uses_typed_isolated_route_idempotently(self) -> None:
        target = self.root / "owned-elf"
        target.write_bytes(
            b"\x7fELF"
            + bytes((2, 1, 1, 0))
            + bytes(8)
            + b"\x02\x00\x3e\x00"
            + bytes(44)
        )
        target_sha256 = hashlib.sha256(target.read_bytes()).hexdigest()
        output = self.root / "isolated-analysis"
        image = "registry.example/ghidra@sha256:" + ("a" * 64)
        semantic_result: dict[str, object] = {
            "warnings": [],
            "program_archive": {
                "format": ghidra_v1.PROGRAM_ARCHIVE_FORMAT,
                "path": ghidra_v1.PROGRAM_ARCHIVE_NAME,
                "size": len(_GHIDRA_PROGRAM_ARCHIVE),
                "sha256": hashlib.sha256(_GHIDRA_PROGRAM_ARCHIVE).hexdigest(),
            },
        }
        executors: list[mock.Mock] = []
        tool_runs: list[GhidraToolRun] = []

        def executor_factory(
            *,
            image: str,
            limits: ToolExecutionLimits,
        ) -> mock.Mock:
            executor = mock.Mock()

            def run_ghidra(
                artifact: Path,
                **call: object,
            ) -> GhidraToolRun:
                tool_run = _ghidra_tool_run(
                    semantic_result,
                    artifact=artifact,
                    image=image,
                    limits=limits,
                    call=call,
                )
                tool_runs.append(tool_run)
                return tool_run

            executor.run_ghidra.side_effect = run_ghidra
            executors.append(executor)
            return executor

        def materialise(
            value: object,
            destination: Path,
            **kwargs: object,
        ) -> dict[str, Path]:
            self.assertIs(value, semantic_result)
            self.assertEqual(kwargs["expected_sha256"], target_sha256)
            archive = kwargs["program_archive"]
            self.assertIsInstance(archive, Path)
            destination.mkdir(parents=True)
            binary = destination / "binary.json"
            binary.write_text("{}\n", encoding="utf-8")
            program = destination / ghidra_v1.PROGRAM_ARCHIVE_NAME
            program.write_bytes(Path(archive).read_bytes())
            return {
                "binary.json": binary,
                ghidra_v1.PROGRAM_ARCHIVE_NAME: program,
            }

        arguments = [
            "analyse",
            str(target),
            "--ghidra",
            "--ghidra-image",
            image,
            "--ghidra-timeout",
            "17",
            "--output",
            str(output),
            "--workspace",
            str(self.root / "workspace"),
            "--json",
        ]
        with (
            mock.patch(
                "resurgam.cli.analyse.ToolExecutor",
                side_effect=executor_factory,
            ) as tool_executor,
            mock.patch(
                "resurgam.cli.analyse.ghidra_v1.validate_result_document",
                return_value=semantic_result,
            ),
            mock.patch(
                "resurgam.cli.analyse.ghidra_v1.materialise_result",
                side_effect=materialise,
            ) as materialiser,
        ):
            first_status, first_stdout, first_stderr = self.invoke(arguments)
            second_status, second_stdout, second_stderr = self.invoke(arguments)

        self.assertEqual((first_status, first_stderr), (0, ""))
        self.assertEqual((second_status, second_stderr), (0, ""))
        self.assertEqual(first_stdout, second_stdout)
        result = json.loads(first_stdout)
        self.assertEqual(result["ghidra"]["status"], "complete")
        self.assertTrue(result["ghidra"]["isolated"])
        self.assertEqual(result["ghidra"]["image"], image)
        self.assertEqual(result["ghidra"]["image_id"], _GHIDRA_IMAGE_ID)
        receipt = output / result["ghidra"]["receipt_path"]
        self.assertEqual(
            json.loads(receipt.read_text()),
            tool_runs[-1].receipt.to_dict(),
        )
        artifact = output / result["ghidra"]["artifacts"][0]
        self.assertEqual(artifact.read_text(encoding="utf-8"), "{}\n")
        program_archive = output / result["ghidra"]["program_archive"]["path"]
        self.assertEqual(program_archive.read_bytes(), _GHIDRA_PROGRAM_ARCHIVE)
        self.assertEqual(tool_executor.call_count, 2)
        self.assertEqual(
            tool_executor.call_args.kwargs["limits"].open_files,
            4096,
        )
        self.assertEqual(materialiser.call_count, 2)
        invocation = executors[-1].run_ghidra.call_args
        self.assertEqual(invocation.kwargs["artifact_format"], "elf")
        self.assertEqual(invocation.kwargs["expected_sha256"], target_sha256)
        self.assertIsInstance(
            invocation.kwargs["configuration"],
            GhidraConfiguration,
        )
        self.assertEqual(
            invocation.kwargs["configuration"].analysis_timeout_seconds,
            13,
        )

    def test_standalone_ghidra_reports_unavailable_isolation_cleanly(self) -> None:
        target = self.root / "owned-elf-unavailable"
        target.write_bytes(
            b"\x7fELF"
            + bytes((2, 1, 1, 0))
            + bytes(8)
            + b"\x02\x00\x3e\x00"
            + bytes(44)
        )
        output = self.root / "unavailable-analysis"

        with mock.patch(
            "resurgam.cli.analyse.ToolExecutor",
            side_effect=ToolUnavailableError("Docker isolation is unavailable"),
        ):
            status, stdout, stderr = self.invoke(
                [
                    "analyse",
                    str(target),
                    "--ghidra",
                    "--output",
                    str(output),
                ]
            )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("Docker isolation is unavailable", stderr)
        self.assertFalse((output / "receipts").exists())

    def test_standalone_ghidra_persists_a_failed_tool_receipt(self) -> None:
        target = self.root / "owned-elf-failed"
        target.write_bytes(
            b"\x7fELF"
            + bytes((2, 1, 1, 0))
            + bytes(8)
            + b"\x02\x00\x3e\x00"
            + bytes(44)
        )
        output = self.root / "failed-analysis"
        tool_run: GhidraToolRun | None = None

        def executor_factory(
            *,
            image: str,
            limits: ToolExecutionLimits,
        ) -> mock.Mock:
            executor = mock.Mock()

            def run_ghidra(
                artifact: Path,
                **call: object,
            ) -> GhidraToolRun:
                nonlocal tool_run
                tool_run = _ghidra_tool_run(
                    None,
                    artifact=artifact,
                    image=image,
                    limits=limits,
                    call=call,
                    reason="owned fixture adapter failure",
                )
                return tool_run

            executor.run_ghidra.side_effect = run_ghidra
            return executor

        with mock.patch(
            "resurgam.cli.analyse.ToolExecutor",
            side_effect=executor_factory,
        ):
            status, stdout, stderr = self.invoke(
                [
                    "analyse",
                    str(target),
                    "--ghidra",
                    "--output",
                    str(output),
                ]
            )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("owned fixture adapter failure", stderr)
        receipts = list((output / "receipts").rglob("*.json"))
        self.assertEqual(len(receipts), 1)
        self.assertIsNotNone(tool_run)
        assert tool_run is not None
        self.assertEqual(
            json.loads(receipts[0].read_text(encoding="utf-8")),
            tool_run.receipt.to_dict(),
        )

    def test_standalone_ghidra_rejects_hard_linked_published_files(self) -> None:
        result = self.root / "published-result"
        result.mkdir()
        document = result / "binary.json"
        document.write_text("{}\n", encoding="utf-8")
        os.link(document, self.root / "external-hard-link.json")

        with self.assertRaisesRegex(ValueError, "hard-linked"):
            _directory_manifest(result, max_entries=8, max_bytes=1024)

    def test_analyse_parsers_reject_host_ghidra_executable_selection(self) -> None:
        commands = (
            ["analyse", str(self.root / "owned")],
            [
                "artifact",
                "analyse",
                "a" * 64,
                "--case",
                "owned-case",
            ],
        )
        for command in commands:
            with self.subTest(command=command):
                stderr = io.StringIO()
                with (
                    contextlib.redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as error,
                ):
                    build_parser().parse_args(
                        [
                            *command,
                            "--analyze-headless",
                            "/opt/ghidra/support/analyzeHeadless",
                        ]
                    )

                self.assertEqual(error.exception.code, 2)
                self.assertIn(
                    "unrecognized arguments: --analyze-headless",
                    stderr.getvalue(),
                )


if __name__ == "__main__":
    unittest.main()
