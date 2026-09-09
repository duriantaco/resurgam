from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resurgam._json import canonical_json
from resurgam._subprocess import BoundedProcessResult, CapturedStream
from resurgam.tooling import (
    GhidraConfiguration,
    ToolCleanupError,
    ToolExecutionLimits,
    ToolExecutor,
    ToolExecutorError,
    ToolRunReceipt,
    ToolUnavailableError,
)
from resurgam.tooling import ghidra_v1
from resurgam.tooling.native_inventory_v1 import analyse_path


_IMAGE_ID = "sha256:" + "d" * 64
_CONTAINER_ID = "e" * 64
_MISSING = b"Error: No such container: resurgam-tool-fixture\n"
_PROGRAM_ARCHIVE = b"GZF isolated program archive\n"


def _process(
    command: list[str] | tuple[str, ...],
    *,
    stdout: bytes = b"",
    stderr: bytes = b"",
    returncode: int = 0,
    timed_out: bool = False,
    stdout_limit: int | None = None,
) -> BoundedProcessResult:
    return BoundedProcessResult(
        command=tuple(command),
        returncode=returncode,
        timed_out=timed_out,
        stdout=CapturedStream.from_bytes(
            stdout,
            max_capture_bytes=len(stdout) + 1 if stdout_limit is None else stdout_limit,
        ),
        stderr=CapturedStream.from_bytes(
            stderr,
            max_capture_bytes=max(1, len(stderr) + 1),
        ),
    )


def _mount_sources(command: list[str]) -> dict[str, Path]:
    mounts: dict[str, Path] = {}
    for index, value in enumerate(command):
        if value != "--mount":
            continue
        fields = dict(
            item.split("=", 1) for item in command[index + 1].split(",") if "=" in item
        )
        if fields.get("type") != "bind":
            continue
        mounts[fields["dst"]] = Path(fields["src"])
    return mounts


def _ghidra_result(
    artifact: Path,
    request: dict[str, object],
) -> dict[str, object]:
    artifact_sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
    header = {
        "schema_version": 1,
        "generator": ghidra_v1.GHIDRA_GENERATOR,
        "status": "complete",
    }
    documents: dict[str, dict[str, object]] = {
        "binary.json": {
            **header,
            "format": "Executable and Linking Format (ELF)",
            "language_id": "x86:LE:64:default",
            "processor": "x86",
            "sha256": artifact_sha256,
        },
        "functions.json": {**header, "functions": []},
        "imports.json": {**header, "imports": []},
        "strings.json": {**header, "strings": []},
        "callgraph.json": {**header, "edges": []},
        "cfg/index.json": {**header, "functions": []},
        "decompiled/index.json": {**header, "functions": []},
        "disassembly/index.json": {**header, "functions": []},
        "pcode/index.json": {**header, "functions": []},
    }
    records: list[dict[str, object]] = []
    for relative, document in sorted(documents.items()):
        rendered = ghidra_v1._canonical_document_bytes(document)
        records.append(
            {
                "path": relative,
                "size": len(rendered),
                "sha256": hashlib.sha256(rendered).hexdigest(),
                "document": document,
            }
        )
    limits = {
        name: request[name]
        for name in (
            "max_artifacts",
            "max_document_bytes",
            "max_total_bytes",
            "max_program_bytes",
            "max_path_bytes",
        )
    }
    return {
        "schema_version": ghidra_v1.RESULT_SCHEMA,
        "adapter_name": ghidra_v1.ADAPTER_NAME,
        "adapter_version": ghidra_v1.ADAPTER_VERSION,
        "status": "complete",
        "artifact": {
            "source_reference": request["source_reference"],
            "sha256": artifact_sha256,
            "format": request["artifact_format"],
            "size": artifact.stat().st_size,
        },
        "exporter_sha256": request["exporter_sha256"],
        "ghidra_version": request["ghidra_version"],
        "limits": limits,
        "documents": records,
        "program_archive": {
            "format": ghidra_v1.PROGRAM_ARCHIVE_FORMAT,
            "path": ghidra_v1.PROGRAM_ARCHIVE_NAME,
            "size": len(_PROGRAM_ARCHIVE),
            "sha256": hashlib.sha256(_PROGRAM_ARCHIVE).hexdigest(),
        },
        "warnings": [],
    }


class _FakeDocker:
    def __init__(self, *, mode: str = "complete") -> None:
        self.mode = mode
        self.commands: list[list[str]] = []
        self.timeouts: list[float] = []
        self.active_run_id: str | None = None
        self.requests: list[dict[str, object]] = []
        self.mount_modes: list[dict[str, int]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> BoundedProcessResult:
        command = list(argv)
        self.commands.append(command)
        self.timeouts.append(float(kwargs["timeout"]))
        if command[1] == "version":
            return _process(command, stdout=b"linux\n")
        if command[1:3] == ["image", "inspect"]:
            return _process(command, stdout=f"{_IMAGE_ID}|linux|amd64\n".encode())
        if command[1] == "run":
            run_label = next(
                value for value in command if value.startswith("org.resurgam.tool.run=")
            )
            run_id = run_label.partition("=")[2]
            mounts = _mount_sources(command)
            self.mount_modes.append(
                {
                    destination: source.stat().st_mode & 0o777
                    for destination, source in mounts.items()
                }
            )
            request = json.loads(
                mounts["/opt/resurgam/request.json"].read_text(encoding="utf-8")
            )
            self.requests.append(request)
            is_ghidra = "/opt/resurgam/ExportProgram.java" in mounts
            if is_ghidra:
                self.active_run_id = run_id
                result = _ghidra_result(mounts["/opt/resurgam/input"], request)
                if self.mode == "mutated-ghidra-limits":
                    result["limits"]["max_total_bytes"] += 1
            else:
                result = analyse_path(mounts["/opt/resurgam/input"], request)
            rendered = (canonical_json(result) + "\n").encode()
            if self.mode == "timeout":
                self.active_run_id = run_id
                return _process(
                    command,
                    returncode=137,
                    timed_out=True,
                )
            if self.mode == "cleanup-mismatch":
                self.active_run_id = "f" * 32
            if self.mode == "invalid-json":
                return _process(command, stdout=b'{"not":"complete"}\n')
            if self.mode == "deep-json":
                return _process(command, stdout=b"[" * 2000 + b"0" + b"]" * 2000)
            if self.mode == "truncated":
                return _process(command, stdout=rendered, stdout_limit=16)
            if self.mode == "docker-start-failed":
                return _process(
                    command,
                    stderr=b"docker: failed to create task\n",
                    returncode=125,
                )
            if self.mode == "ghidra-adapter-failed":
                return _process(
                    command,
                    stderr=(
                        b"Ghidra adapter failed: FileNotFoundError: first line\r\n"
                        b"::error:: forged action command\x00detail\n"
                    ),
                    returncode=2,
                )
            return _process(command, stdout=rendered)
        if command[1:3] == ["container", "inspect"]:
            if self.active_run_id is None:
                return _process(command, stderr=_MISSING, returncode=1)
            if ".Id}}|" in command[-2]:
                return _process(
                    command,
                    stdout=f"{_CONTAINER_ID}|{self.active_run_id}\n".encode(),
                )
            return _process(command, stdout=(self.active_run_id + "\n").encode())
        if command[1] == "cp":
            payload = (
                b"mismatched archive"
                if self.mode == "ghidra-archive-mismatch"
                else _PROGRAM_ARCHIVE
            )
            Path(command[-1]).write_bytes(payload)
            return _process(command)
        if command[1:3] == ["rm", "--force"]:
            self.active_run_id = None
            return _process(command, stdout=b"removed\n")
        raise AssertionError(f"unexpected fake Docker command: {command!r}")


class ToolExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact = self.root / "owned-artifact"
        self.artifact.write_bytes(
            b"\x7fELF"
            + bytes((2, 1, 1, 0))
            + bytes(8)
            + b"\x02\x00\x3e\x00"
            + bytes(44)
            + b"owned-tool-string\x00"
        )
        self.digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.provenance = {
            "analysis_request_sha256": "a" * 64,
            "analysis_plan_sha256": "b" * 64,
            "analyzer_metadata_sha256": "c" * 64,
        }

    def _run(
        self,
        fake: _FakeDocker,
        *,
        executor: ToolExecutor | None = None,
    ):
        selected = executor or ToolExecutor()
        with (
            mock.patch(
                "resurgam.tooling.executor.shutil.which",
                return_value="/usr/bin/docker",
            ),
            mock.patch(
                "resurgam.tooling.executor.run_bounded_process",
                side_effect=fake,
            ),
        ):
            return selected.run_native_inventory(
                self.artifact,
                expected_sha256=self.digest,
                artifact_format="elf",
                source_reference=f"sha256:{self.digest}",
                **self.provenance,
            )

    def _run_ghidra(
        self,
        fake: _FakeDocker,
        *,
        executor: ToolExecutor | None = None,
    ):
        exporter = Path("ghidra_scripts/ExportProgram.java")
        configuration = GhidraConfiguration(
            exporter_sha256=hashlib.sha256(exporter.read_bytes()).hexdigest(),
            analysis_timeout_seconds=7,
            max_artifacts=100,
            max_document_bytes=1024 * 1024,
            max_total_bytes=4 * 1024 * 1024,
            max_path_bytes=256,
            max_diagnostic_bytes=4096,
        )
        selected = executor or ToolExecutor(image="resurgam-ghidra:12.1.2")
        with (
            mock.patch(
                "resurgam.tooling.executor.shutil.which",
                return_value="/usr/bin/docker",
            ),
            mock.patch(
                "resurgam.tooling.executor.run_bounded_process",
                side_effect=fake,
            ),
        ):
            program_archive = self.root / f"program-{id(fake)}.gzf"
            return selected.run_ghidra(
                self.artifact,
                program_archive=program_archive,
                expected_sha256=self.digest,
                artifact_format="elf",
                source_reference=f"sha256:{self.digest}",
                configuration=configuration,
                **self.provenance,
            )

    def test_complete_run_uses_fixed_isolation_and_round_trips_receipt(self) -> None:
        fake = _FakeDocker()
        result = self._run(fake)

        self.assertTrue(result.complete)
        self.assertEqual(result.result["inventory"]["sha256"], self.digest)
        receipt = result.receipt
        self.assertEqual(receipt.analysis_request_sha256, "a" * 64)
        self.assertEqual(receipt.analysis_plan_sha256, "b" * 64)
        self.assertEqual(receipt.analyzer_metadata_sha256, "c" * 64)
        self.assertEqual(ToolRunReceipt.from_dict(receipt.to_dict()), receipt)
        self.assertEqual(receipt.isolation.image_id, _IMAGE_ID)
        self.assertEqual(
            receipt.isolation.filesystem_scope, ("adapter", "input", "request")
        )

        run_command = next(command for command in fake.commands if command[1] == "run")
        adjacent = set(zip(run_command, run_command[1:]))
        self.assertLessEqual(
            {
                ("--platform", "linux/amd64"),
                ("--network", "none"),
                ("--ipc", "none"),
                ("--cap-drop", "ALL"),
                ("--security-opt", "no-new-privileges:true"),
                ("--pull", "never"),
                ("--entrypoint", "/usr/local/bin/python3"),
            },
            adjacent,
        )
        self.assertIn("--read-only", run_command)
        mounts = [
            run_command[index + 1]
            for index, value in enumerate(run_command)
            if value == "--mount"
        ]
        self.assertEqual(len(mounts), 3)
        self.assertTrue(all(value.endswith(",readonly") for value in mounts))
        self.assertEqual(
            {value.split("dst=", 1)[1].split(",", 1)[0] for value in mounts},
            {
                "/opt/resurgam/adapter.py",
                "/opt/resurgam/input",
                "/opt/resurgam/request.json",
            },
        )
        self.assertNotIn(str(self.artifact), run_command)
        self.assertNotIn(str(self.root), " ".join(run_command))
        self.assertEqual(
            run_command[-3:],
            [_IMAGE_ID, "-I", "/opt/resurgam/adapter.py"],
        )
        self.assertEqual(
            set(fake.mount_modes[0].values()),
            {0o444},
        )

    def test_receipt_is_stable_across_random_container_names_and_temp_paths(
        self,
    ) -> None:
        fake = _FakeDocker()
        executor = ToolExecutor()
        first = self._run(fake, executor=executor)
        second = self._run(fake, executor=executor)

        names = [
            command[command.index("--name") + 1]
            for command in fake.commands
            if command[1] == "run"
        ]
        self.assertNotEqual(names[0], names[1])
        self.assertEqual(first.receipt.digest, second.receipt.digest)
        self.assertNotIn(str(self.root), canonical_json(first.receipt.to_dict()))

    def test_timeout_gets_failed_receipt_and_forced_verified_cleanup(self) -> None:
        fake = _FakeDocker(mode="timeout")
        result = self._run(fake)

        self.assertFalse(result.complete)
        self.assertTrue(result.receipt.timed_out)
        self.assertEqual(result.receipt.reason, "adapter execution timed out")
        self.assertTrue(
            any(command[1:3] == ["rm", "--force"] for command in fake.commands)
        )
        inspections = [
            command
            for command in fake.commands
            if command[1:3] == ["container", "inspect"]
        ]
        self.assertEqual(len(inspections), 2)

    def test_docker_reserved_launch_status_is_not_an_adapter_receipt(self) -> None:
        with self.assertRaisesRegex(ToolUnavailableError, "could not create"):
            self._run(_FakeDocker(mode="docker-start-failed"))

    def test_root_driver_uses_unprivileged_container_user_with_readable_mounts(
        self,
    ) -> None:
        fake = _FakeDocker()
        with (
            mock.patch("resurgam.tooling.executor.os.getuid", return_value=0),
            mock.patch("resurgam.tooling.executor.os.getgid", return_value=0),
        ):
            result = self._run(fake)

        self.assertTrue(result.complete)
        run_command = next(command for command in fake.commands if command[1] == "run")
        self.assertEqual(
            run_command[run_command.index("--user") + 1],
            "65532:65532",
        )
        self.assertEqual(set(fake.mount_modes[0].values()), {0o444})

    def test_truncated_or_invalid_stdout_cannot_be_complete(self) -> None:
        truncated = self._run(_FakeDocker(mode="truncated"))
        self.assertFalse(truncated.complete)
        self.assertTrue(truncated.receipt.stdout.truncated)
        self.assertIn("stdout exceeded", truncated.receipt.reason)

        invalid = self._run(_FakeDocker(mode="invalid-json"))
        self.assertFalse(invalid.complete)
        self.assertEqual(
            invalid.receipt.reason,
            "adapter returned an invalid result document",
        )

        deeply_nested = self._run(_FakeDocker(mode="deep-json"))
        self.assertFalse(deeply_nested.complete)
        self.assertEqual(
            deeply_nested.receipt.reason,
            "adapter returned an invalid result document",
        )

    def test_cleanup_refuses_a_container_with_the_wrong_run_label(self) -> None:
        with self.assertRaisesRegex(ToolCleanupError, "expected run label"):
            self._run(_FakeDocker(mode="cleanup-mismatch"))

    def test_missing_docker_fails_closed_before_adapter_execution(self) -> None:
        with (
            mock.patch(
                "resurgam.tooling.executor.shutil.which",
                return_value=None,
            ),
            mock.patch("resurgam.tooling.executor.run_bounded_process") as process,
            self.assertRaisesRegex(ToolUnavailableError, "Docker is required"),
        ):
            ToolExecutor().run_native_inventory(
                self.artifact,
                expected_sha256=self.digest,
                artifact_format="elf",
                source_reference=f"sha256:{self.digest}",
                **self.provenance,
            )
        process.assert_not_called()

    def test_input_digest_and_symlink_are_rejected(self) -> None:
        fake = _FakeDocker()
        with self.assertRaisesRegex(ValueError, "does not match"):
            with (
                mock.patch(
                    "resurgam.tooling.executor.shutil.which",
                    return_value="/usr/bin/docker",
                ),
                mock.patch(
                    "resurgam.tooling.executor.run_bounded_process",
                    side_effect=fake,
                ),
            ):
                ToolExecutor().run_native_inventory(
                    self.artifact,
                    expected_sha256="0" * 64,
                    artifact_format="elf",
                    source_reference="sha256:" + "0" * 64,
                    **self.provenance,
                )

        link = self.root / "artifact-link"
        try:
            link.symlink_to(self.artifact)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable")
        with self.assertRaisesRegex(ValueError, "non-symlink"):
            with (
                mock.patch(
                    "resurgam.tooling.executor.shutil.which",
                    return_value="/usr/bin/docker",
                ),
                mock.patch(
                    "resurgam.tooling.executor.run_bounded_process",
                    side_effect=_FakeDocker(),
                ),
            ):
                ToolExecutor().run_native_inventory(
                    link,
                    expected_sha256=self.digest,
                    artifact_format="elf",
                    source_reference=f"sha256:{self.digest}",
                    **self.provenance,
                )

    def test_limits_are_encoded_in_command_and_receipt(self) -> None:
        limits = ToolExecutionLimits(
            timeout_seconds=7,
            cpu_seconds=5,
            memory_bytes=64 * 1024 * 1024,
            pids=9,
            open_files=32,
            cpus=0.5,
            max_capture_bytes=2 * 1024 * 1024,
            tmpfs_bytes=3 * 1024 * 1024,
        )
        fake = _FakeDocker()
        result = self._run(fake, executor=ToolExecutor(limits=limits))
        run_command = next(command for command in fake.commands if command[1] == "run")
        adjacent = set(zip(run_command, run_command[1:]))
        self.assertIn(("--memory", str(64 * 1024 * 1024)), adjacent)
        self.assertIn(("--pids-limit", "9"), adjacent)
        self.assertIn(("--cpus", "0.5"), adjacent)
        self.assertFalse(any(value.startswith("nproc=") for value in run_command))
        self.assertIn("size=3145728", " ".join(run_command))
        self.assertEqual(result.receipt.limits_sha256, limits.digest)

    def test_ghidra_run_uses_exact_isolated_profile_and_bound_result(self) -> None:
        fake = _FakeDocker()
        result = self._run_ghidra(fake)

        self.assertTrue(result.complete)
        self.assertEqual(result.result["artifact"]["sha256"], self.digest)
        self.assertEqual(result.receipt.adapter_name, "ghidra.headless")
        self.assertEqual(result.receipt.isolation.profile, "ghidra-export-v2")
        self.assertEqual(
            (self.root / f"program-{id(fake)}.gzf").read_bytes(),
            _PROGRAM_ARCHIVE,
        )
        self.assertEqual(
            result.receipt.isolation.filesystem_scope,
            ("adapter", "exporter", "input", "output", "request"),
        )
        self.assertEqual(
            ToolRunReceipt.from_dict(result.receipt.to_dict()), result.receipt
        )

        run_command = next(command for command in fake.commands if command[1] == "run")
        self.assertNotIn("--rm", run_command)
        mounts = _mount_sources(run_command)
        self.assertEqual(
            set(mounts),
            {
                "/opt/resurgam/adapter.py",
                "/opt/resurgam/ExportProgram.java",
                "/opt/resurgam/input",
                "/opt/resurgam/request.json",
            },
        )
        self.assertEqual(set(fake.mount_modes[0].values()), {0o444})
        self.assertIn(
            "type=volume,dst=/opt/resurgam-output",
            run_command,
        )
        self.assertIn("HOME=/tmp", run_command)
        adjacent = set(zip(run_command, run_command[1:]))
        self.assertIn(("--hostname", "resurgam-tool"), adjacent)
        self.assertIn(("--add-host", "resurgam-tool:127.0.0.1"), adjacent)
        self.assertLess(run_command.index("--add-host"), run_command.index(_IMAGE_ID))
        self.assertNotIn(str(self.artifact), run_command)
        self.assertEqual(
            run_command[-3:],
            [_IMAGE_ID, "-I", "/opt/resurgam/adapter.py"],
        )
        cleanup = next(
            command for command in fake.commands if command[1:3] == ["rm", "--force"]
        )
        self.assertIn("--volumes", cleanup)
        cleanup_index = fake.commands.index(cleanup)
        self.assertEqual(fake.timeouts[cleanup_index], 60.0)
        request = fake.requests[0]
        self.assertEqual(request["artifact_sha256"], self.digest)
        self.assertEqual(request["artifact_size"], self.artifact.stat().st_size)
        self.assertEqual(request["ghidra_version"], "12.1.2")

    def test_ghidra_result_cannot_relax_requested_output_limits(self) -> None:
        result = self._run_ghidra(_FakeDocker(mode="mutated-ghidra-limits"))

        self.assertFalse(result.complete)
        self.assertEqual(
            result.receipt.reason,
            "Ghidra adapter returned an invalid result document",
        )

        deeply_nested = self._run_ghidra(_FakeDocker(mode="deep-json"))
        self.assertFalse(deeply_nested.complete)
        self.assertEqual(
            deeply_nested.receipt.reason,
            "Ghidra adapter returned an invalid result document",
        )

    def test_ghidra_archive_must_match_the_adapter_record(self) -> None:
        fake = _FakeDocker(mode="ghidra-archive-mismatch")
        with self.assertRaisesRegex(
            ToolExecutorError,
            "does not match its adapter record",
        ):
            self._run_ghidra(fake)
        self.assertIsNone(fake.active_run_id)
        self.assertFalse((self.root / f"program-{id(fake)}.gzf").exists())

    def test_ghidra_configuration_requires_space_for_its_contract(self) -> None:
        exporter_sha256 = hashlib.sha256(
            Path("ghidra_scripts/ExportProgram.java").read_bytes()
        ).hexdigest()
        with self.assertRaisesRegex(ValueError, "nine required"):
            GhidraConfiguration(
                exporter_sha256=exporter_sha256,
                max_artifacts=8,
            )
        with self.assertRaisesRegex(ValueError, "required documents"):
            GhidraConfiguration(
                exporter_sha256=exporter_sha256,
                max_path_bytes=20,
            )

    def test_ghidra_timeout_and_truncation_get_typed_failed_receipts(self) -> None:
        timed_out = self._run_ghidra(_FakeDocker(mode="timeout"))
        self.assertFalse(timed_out.complete)
        self.assertTrue(timed_out.receipt.timed_out)
        self.assertEqual(
            timed_out.receipt.reason,
            "Ghidra adapter execution timed out",
        )

        truncated = self._run_ghidra(_FakeDocker(mode="truncated"))
        self.assertFalse(truncated.complete)
        self.assertTrue(truncated.receipt.stdout.truncated)
        self.assertIn("stdout exceeded", truncated.receipt.reason)

    def test_ghidra_failure_preserves_a_bounded_single_line_diagnostic(self) -> None:
        failed = self._run_ghidra(_FakeDocker(mode="ghidra-adapter-failed"))

        self.assertFalse(failed.complete)
        self.assertEqual(
            failed.receipt.reason,
            "Ghidra adapter exited with status 2: "
            "Ghidra adapter failed: FileNotFoundError: first line "
            "::error:: forged action command detail",
        )
        self.assertNotIn("\n", failed.receipt.reason)
        self.assertNotIn("\r", failed.receipt.reason)
        self.assertNotIn("\x00", failed.receipt.reason)
        self.assertLessEqual(
            len(failed.receipt.reason.encode("utf-8")),
            len("Ghidra adapter exited with status 2: ".encode("utf-8")) + 4096,
        )
        self.assertEqual(
            ToolRunReceipt.from_dict(failed.receipt.to_dict()),
            failed.receipt,
        )


if __name__ == "__main__":
    unittest.main()
