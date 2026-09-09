"""Docker-only execution for reviewed, typed analyser adapters.

The executor deliberately exposes one capability method rather than a generic
``argv`` interface.  Caller data is written to a schema-validated request file;
it can never select a host executable, container command, mount, or environment
variable.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam._subprocess import (
    BoundedProcessResult,
    CapturedStream,
    ProcessCaptureError,
    run_bounded_process,
)
from resurgam.sandbox.config import DEFAULT_SANDBOX_IMAGE, SANDBOX_PLATFORM
from resurgam.tooling.contracts import (
    GhidraConfiguration,
    NativeInventoryConfiguration,
    ToolExecutionLimits,
    ToolIsolationReceipt,
    ToolRunReceipt,
    ToolStreamReceipt,
)
from resurgam.tooling.ghidra_v1 import (
    PROGRAM_ARCHIVE_PATH,
    PROGRAM_ARCHIVE_VOLUME_ROOT,
    validate_result_document as validate_ghidra_result,
)
from resurgam.tooling.native_inventory_v1 import validate_result_document


_NATIVE_ADAPTER_NAME = "resurgam.native-inventory"
_NATIVE_ADAPTER_VERSION = "1"
_NATIVE_ADAPTER_SOURCE = Path(__file__).with_name("native_inventory_v1.py")
_NATIVE_PROFILE = "native-inventory-v1"
_GHIDRA_ADAPTER_NAME = "ghidra.headless"
_GHIDRA_ADAPTER_VERSION = "1"
_GHIDRA_ADAPTER_SOURCE = Path(__file__).with_name("ghidra_v1.py")
_GHIDRA_EXPORTER_SOURCE = (
    Path(__file__).resolve().parents[2] / "ghidra_scripts" / "ExportProgram.java"
)
_GHIDRA_PROFILE = "ghidra-export-v2"
_CONTAINER_ADAPTER = "/opt/resurgam/adapter.py"
_CONTAINER_EXPORTER = "/opt/resurgam/ExportProgram.java"
_CONTAINER_INPUT = "/opt/resurgam/input"
_CONTAINER_REQUEST = "/opt/resurgam/request.json"
_CONTAINER_GHIDRA_OUTPUT = str(PROGRAM_ARCHIVE_VOLUME_ROOT)
_CONTAINER_GHIDRA_ARCHIVE = str(PROGRAM_ARCHIVE_PATH)
_CONTAINER_COMMAND = (
    "/usr/local/bin/python3",
    "-I",
    _CONTAINER_ADAPTER,
)
_CONTAINER_HOSTNAME = "resurgam-tool"
_CONTAINER_HOST_ADDRESS = "127.0.0.1"
_DOCKER_USER = 65_532
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}\Z")
_CONTROL_CAPTURE_BYTES = 64 * 1024
_COPY_BYTES = 1024 * 1024
_FAILURE_DIAGNOSTIC_BYTES = 4096
_MINIMUM_DOCKER_CONTROL_TIMEOUT_SECONDS = 30.0
_MAXIMUM_DOCKER_CONTROL_TIMEOUT_SECONDS = 300.0


class ToolExecutorError(RuntimeError):
    """Base error for failures outside a receipt-bearing adapter run."""


class ToolUnavailableError(ToolExecutorError):
    """The required Docker isolation boundary is unavailable or incompatible."""


class ToolCleanupError(ToolExecutorError):
    """An isolated analyser container could not be proven absent."""


@dataclass(frozen=True, slots=True)
class NativeInventoryToolRun:
    """Validated output and immutable receipt from one native inventory run."""

    result: dict[str, Any] | None
    receipt: ToolRunReceipt

    def __post_init__(self) -> None:
        if not isinstance(self.receipt, ToolRunReceipt):
            raise TypeError("receipt must be a ToolRunReceipt")
        if self.receipt.status == "complete":
            if self.result is None:
                raise ValueError("a complete native inventory run requires a result")
            if stable_digest(self.result) != self.receipt.output_sha256:
                raise ValueError("native inventory result does not match its receipt")
        elif self.result is not None:
            raise ValueError("a failed native inventory run cannot expose a result")

    @property
    def complete(self) -> bool:
        return self.receipt.status == "complete"


@dataclass(frozen=True, slots=True)
class GhidraToolRun:
    """Validated output and immutable receipt from one isolated Ghidra run."""

    result: dict[str, Any] | None
    receipt: ToolRunReceipt

    def __post_init__(self) -> None:
        if not isinstance(self.receipt, ToolRunReceipt):
            raise TypeError("receipt must be a ToolRunReceipt")
        if self.receipt.status == "complete":
            if self.result is None:
                raise ValueError("a complete Ghidra run requires a result")
            if stable_digest(self.result) != self.receipt.output_sha256:
                raise ValueError("Ghidra result does not match its receipt")
        elif self.result is not None:
            raise ValueError("a failed Ghidra run cannot expose a result")

    @property
    def complete(self) -> bool:
        return self.receipt.status == "complete"


class ToolExecutor:
    """Run only reviewed, fixed analyser adapters in fail-closed containers."""

    def __init__(
        self,
        *,
        image: str = DEFAULT_SANDBOX_IMAGE,
        limits: ToolExecutionLimits | None = None,
    ) -> None:
        if not isinstance(image, str) or not _IMAGE.fullmatch(image):
            raise ValueError("image must be a safe Docker image reference")
        if limits is not None and not isinstance(limits, ToolExecutionLimits):
            raise TypeError("limits must be ToolExecutionLimits or None")
        self.image = image
        self.limits = limits or ToolExecutionLimits()
        self._image_lock = threading.Lock()
        self._resolved_image_id: str | None = None

    def run_native_inventory(
        self,
        artifact: Path,
        *,
        expected_sha256: str,
        artifact_format: str,
        source_reference: str,
        analysis_request_sha256: str,
        analysis_plan_sha256: str,
        analyzer_metadata_sha256: str,
        configuration: NativeInventoryConfiguration | None = None,
    ) -> NativeInventoryToolRun:
        """Run the reviewed v1 adapter with no caller-controlled command data."""

        for name, value in (
            ("expected_sha256", expected_sha256),
            ("analysis_request_sha256", analysis_request_sha256),
            ("analysis_plan_sha256", analysis_plan_sha256),
            ("analyzer_metadata_sha256", analyzer_metadata_sha256),
        ):
            _validate_digest(value, name)
        if not isinstance(artifact_format, str) or not _TOKEN.fullmatch(
            artifact_format
        ):
            raise ValueError("artifact_format must be a stable identifier")
        if artifact_format != "elf":
            raise ValueError("the isolated native-inventory adapter accepts only elf")
        selected_configuration = configuration or NativeInventoryConfiguration()
        if not isinstance(selected_configuration, NativeInventoryConfiguration):
            raise TypeError("configuration must be NativeInventoryConfiguration")
        request = selected_configuration.request(source_reference=source_reference)

        docker = self._docker_executable()
        self._preflight_docker(docker)
        image_id = self._resolve_image(docker)
        isolation = ToolIsolationReceipt(
            image=self.image,
            image_id=image_id,
            profile=_NATIVE_PROFILE,
            platform=SANDBOX_PLATFORM,
            command=_CONTAINER_COMMAND,
        )

        with tempfile.TemporaryDirectory(prefix="resurgam-tool-") as directory:
            root = Path(directory)
            staged_input = root / "input"
            artifact_sha256, artifact_size = _copy_regular_file(
                Path(artifact), staged_input
            )
            if artifact_sha256 != expected_sha256:
                raise ValueError("artifact digest does not match expected_sha256")
            staged_adapter = root / "adapter.py"
            adapter_sha256, _ = _copy_regular_file(
                _NATIVE_ADAPTER_SOURCE, staged_adapter
            )
            request_file = root / "request.json"
            _write_private_request(request_file, request)

            run_id = uuid.uuid4().hex
            container_name = f"resurgam-tool-{run_id}"
            command = self._build_docker_argv(
                docker=docker,
                image_id=image_id,
                staged_input=staged_input,
                staged_adapter=staged_adapter,
                request_file=request_file,
                staged_exporter=None,
                profile=_NATIVE_PROFILE,
                container_name=container_name,
                run_id=run_id,
            )
            try:
                try:
                    process = run_bounded_process(
                        command,
                        timeout=self.limits.timeout_seconds,
                        max_capture_bytes=self.limits.max_capture_bytes,
                    )
                except (OSError, ProcessCaptureError) as error:
                    raise ToolExecutorError(
                        "could not execute the isolated analyser"
                    ) from error
            finally:
                self._ensure_container_removed(
                    docker,
                    container_name=container_name,
                    run_id=run_id,
                )

        return self._native_inventory_outcome(
            process,
            isolation=isolation,
            adapter_sha256=adapter_sha256,
            artifact_sha256=artifact_sha256,
            artifact_format=artifact_format,
            artifact_size=artifact_size,
            source_reference=source_reference,
            request=request,
            configuration=selected_configuration,
            analysis_request_sha256=analysis_request_sha256,
            analysis_plan_sha256=analysis_plan_sha256,
            analyzer_metadata_sha256=analyzer_metadata_sha256,
        )

    def run_ghidra(
        self,
        artifact: Path,
        *,
        program_archive: Path,
        expected_sha256: str,
        artifact_format: str,
        source_reference: str,
        analysis_request_sha256: str,
        analysis_plan_sha256: str,
        analyzer_metadata_sha256: str,
        configuration: GhidraConfiguration,
    ) -> GhidraToolRun:
        """Run the reviewed Ghidra exporter without caller-controlled argv."""

        for name, value in (
            ("expected_sha256", expected_sha256),
            ("analysis_request_sha256", analysis_request_sha256),
            ("analysis_plan_sha256", analysis_plan_sha256),
            ("analyzer_metadata_sha256", analyzer_metadata_sha256),
        ):
            _validate_digest(value, name)
        if not isinstance(artifact_format, str) or not _TOKEN.fullmatch(
            artifact_format
        ):
            raise ValueError("artifact_format must be a stable identifier")
        if artifact_format not in {"elf", "macho", "macho_universal", "pe"}:
            raise ValueError("the isolated Ghidra adapter accepts only native formats")
        if not isinstance(configuration, GhidraConfiguration):
            raise TypeError("configuration must be GhidraConfiguration")
        archive_destination = _validate_new_output_path(
            Path(program_archive),
            "Ghidra program archive",
        )

        docker = self._docker_executable()
        self._preflight_docker(docker)
        image_id = self._resolve_image(docker)
        isolation = ToolIsolationReceipt(
            image=self.image,
            image_id=image_id,
            profile=_GHIDRA_PROFILE,
            platform=SANDBOX_PLATFORM,
            command=_CONTAINER_COMMAND,
            filesystem_scope=("adapter", "exporter", "input", "output", "request"),
        )

        with tempfile.TemporaryDirectory(prefix="resurgam-tool-") as directory:
            root = Path(directory)
            staged_input = root / "input"
            artifact_sha256, artifact_size = _copy_regular_file(
                Path(artifact), staged_input
            )
            if artifact_sha256 != expected_sha256:
                raise ValueError("artifact digest does not match expected_sha256")
            staged_adapter = root / "adapter.py"
            adapter_sha256, _ = _copy_regular_file(
                _GHIDRA_ADAPTER_SOURCE, staged_adapter
            )
            staged_exporter = root / "ExportProgram.java"
            exporter_sha256, _ = _copy_regular_file(
                _GHIDRA_EXPORTER_SOURCE, staged_exporter
            )
            if exporter_sha256 != configuration.exporter_sha256:
                raise ValueError("Ghidra exporter digest changed before execution")
            request = configuration.request(
                source_reference=source_reference,
                artifact_sha256=artifact_sha256,
                artifact_format=artifact_format,
                artifact_size=artifact_size,
            )
            request_file = root / "request.json"
            _write_private_request(request_file, request)

            run_id = uuid.uuid4().hex
            container_name = f"resurgam-tool-{run_id}"
            command = self._build_docker_argv(
                docker=docker,
                image_id=image_id,
                staged_input=staged_input,
                staged_adapter=staged_adapter,
                staged_exporter=staged_exporter,
                request_file=request_file,
                profile=_GHIDRA_PROFILE,
                container_name=container_name,
                run_id=run_id,
            )
            try:
                try:
                    process = run_bounded_process(
                        command,
                        timeout=self.limits.timeout_seconds,
                        max_capture_bytes=self.limits.max_capture_bytes,
                    )
                except (OSError, ProcessCaptureError) as error:
                    raise ToolExecutorError(
                        "could not execute the isolated Ghidra analyser"
                    ) from error
                outcome = self._ghidra_outcome(
                    process,
                    isolation=isolation,
                    adapter_sha256=adapter_sha256,
                    exporter_sha256=exporter_sha256,
                    artifact_sha256=artifact_sha256,
                    artifact_format=artifact_format,
                    artifact_size=artifact_size,
                    source_reference=source_reference,
                    request=request,
                    configuration=configuration,
                    analysis_request_sha256=analysis_request_sha256,
                    analysis_plan_sha256=analysis_plan_sha256,
                    analyzer_metadata_sha256=analyzer_metadata_sha256,
                )
                if outcome.complete:
                    assert outcome.result is not None
                    self._retrieve_ghidra_archive(
                        docker,
                        container_name=container_name,
                        run_id=run_id,
                        staged_archive=root / "program.gzf",
                        destination=archive_destination,
                        record=outcome.result["program_archive"],
                        maximum_bytes=configuration.max_program_bytes,
                    )
            finally:
                self._ensure_container_removed(
                    docker,
                    container_name=container_name,
                    run_id=run_id,
                )

        return outcome

    def _native_inventory_outcome(
        self,
        process: BoundedProcessResult,
        *,
        isolation: ToolIsolationReceipt,
        adapter_sha256: str,
        artifact_sha256: str,
        artifact_format: str,
        artifact_size: int,
        source_reference: str,
        request: dict[str, Any],
        configuration: NativeInventoryConfiguration,
        analysis_request_sha256: str,
        analysis_plan_sha256: str,
        analyzer_metadata_sha256: str,
    ) -> NativeInventoryToolRun:
        stdout = _stream_receipt(process.stdout)
        stderr = _stream_receipt(process.stderr)
        common: dict[str, Any] = {
            "adapter_name": _NATIVE_ADAPTER_NAME,
            "adapter_version": _NATIVE_ADAPTER_VERSION,
            "adapter_sha256": adapter_sha256,
            "artifact_sha256": artifact_sha256,
            "artifact_format": artifact_format,
            "artifact_size": artifact_size,
            "analysis_request_sha256": analysis_request_sha256,
            "analysis_plan_sha256": analysis_plan_sha256,
            "analyzer_metadata_sha256": analyzer_metadata_sha256,
            "request_sha256": stable_digest(request),
            "configuration_sha256": configuration.digest,
            "limits_sha256": self.limits.digest,
            "returncode": process.returncode,
            "timed_out": process.timed_out,
            "stdout": stdout,
            "stderr": stderr,
            "isolation": isolation,
        }
        diagnostic_warnings = (
            ("adapter stderr exceeded the retained diagnostic byte bound",)
            if stderr.truncated
            else ()
        )
        if process.timed_out:
            return NativeInventoryToolRun(
                result=None,
                receipt=_failed_receipt(
                    common, "adapter execution timed out", diagnostic_warnings
                ),
            )
        # These statuses are reserved by `docker run` for Docker/OCI launch
        # failures.  The reviewed adapter itself returns only 0 or 2, so a
        # 125/126/127 result is not evidence that the isolated tool ran.
        if process.returncode == 125:
            raise ToolUnavailableError(
                "Docker could not create the isolated analyser container"
            )
        if process.returncode in {126, 127}:
            raise ToolExecutorError(
                "the isolated analyser image could not start the reviewed adapter"
            )
        if stdout.truncated:
            return NativeInventoryToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    "adapter stdout exceeded the retained result byte bound",
                    diagnostic_warnings,
                ),
            )
        if process.returncode != 0:
            return NativeInventoryToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    f"adapter exited with status {process.returncode}",
                    diagnostic_warnings,
                ),
            )
        try:
            parsed = strict_json_loads(process.stdout.prefix)
            result = validate_result_document(
                parsed,
                expected_sha256=artifact_sha256,
                expected_size=artifact_size,
                expected_source_reference=source_reference,
            )
            if result["inventory"]["format"] != "ELF":
                raise ValueError("adapter result format does not match the route")
        except (RecursionError, TypeError, ValueError) as error:
            _ = error
            return NativeInventoryToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    "adapter returned an invalid result document",
                    diagnostic_warnings,
                ),
            )
        warnings = tuple(result["warnings"]) + diagnostic_warnings
        receipt = ToolRunReceipt(
            **common,
            status="complete",
            output_sha256=stable_digest(result),
            warnings=warnings,
        )
        return NativeInventoryToolRun(result=result, receipt=receipt)

    def _ghidra_outcome(
        self,
        process: BoundedProcessResult,
        *,
        isolation: ToolIsolationReceipt,
        adapter_sha256: str,
        exporter_sha256: str,
        artifact_sha256: str,
        artifact_format: str,
        artifact_size: int,
        source_reference: str,
        request: dict[str, Any],
        configuration: GhidraConfiguration,
        analysis_request_sha256: str,
        analysis_plan_sha256: str,
        analyzer_metadata_sha256: str,
    ) -> GhidraToolRun:
        stdout = _stream_receipt(process.stdout)
        stderr = _stream_receipt(process.stderr)
        common: dict[str, Any] = {
            "adapter_name": _GHIDRA_ADAPTER_NAME,
            "adapter_version": _GHIDRA_ADAPTER_VERSION,
            "adapter_sha256": adapter_sha256,
            "artifact_sha256": artifact_sha256,
            "artifact_format": artifact_format,
            "artifact_size": artifact_size,
            "analysis_request_sha256": analysis_request_sha256,
            "analysis_plan_sha256": analysis_plan_sha256,
            "analyzer_metadata_sha256": analyzer_metadata_sha256,
            "request_sha256": stable_digest(request),
            "configuration_sha256": configuration.digest,
            "limits_sha256": self.limits.digest,
            "returncode": process.returncode,
            "timed_out": process.timed_out,
            "stdout": stdout,
            "stderr": stderr,
            "isolation": isolation,
        }
        diagnostic_warnings = (
            ("adapter stderr exceeded the retained diagnostic byte bound",)
            if stderr.truncated
            else ()
        )
        if process.timed_out:
            return GhidraToolRun(
                result=None,
                receipt=_failed_receipt(
                    common, "Ghidra adapter execution timed out", diagnostic_warnings
                ),
            )
        if process.returncode == 125:
            raise ToolUnavailableError(
                "Docker could not create the isolated Ghidra container"
            )
        if process.returncode in {126, 127}:
            raise ToolExecutorError(
                "the isolated Ghidra image could not start the reviewed adapter"
            )
        if stdout.truncated:
            return GhidraToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    "Ghidra adapter stdout exceeded the result byte bound",
                    diagnostic_warnings,
                ),
            )
        if process.returncode != 0:
            reason = _adapter_failure_reason(
                f"Ghidra adapter exited with status {process.returncode}",
                process.stderr,
            )
            return GhidraToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    reason,
                    diagnostic_warnings,
                ),
            )
        try:
            parsed = strict_json_loads(process.stdout.prefix)
            result = validate_ghidra_result(
                parsed,
                expected_sha256=artifact_sha256,
                expected_size=artifact_size,
                expected_source_reference=source_reference,
                expected_format=artifact_format,
                expected_exporter_sha256=exporter_sha256,
                expected_ghidra_version=configuration.ghidra_version,
                expected_limits={
                    "max_artifacts": configuration.max_artifacts,
                    "max_document_bytes": configuration.max_document_bytes,
                    "max_total_bytes": configuration.max_total_bytes,
                    "max_program_bytes": configuration.max_program_bytes,
                    "max_path_bytes": configuration.max_path_bytes,
                },
            )
        except (RecursionError, TypeError, ValueError):
            return GhidraToolRun(
                result=None,
                receipt=_failed_receipt(
                    common,
                    "Ghidra adapter returned an invalid result document",
                    diagnostic_warnings,
                ),
            )
        warnings = tuple(result["warnings"]) + diagnostic_warnings
        receipt = ToolRunReceipt(
            **common,
            status="complete",
            output_sha256=stable_digest(result),
            warnings=warnings,
        )
        return GhidraToolRun(result=result, receipt=receipt)

    def _docker_executable(self) -> str:
        docker = shutil.which("docker")
        if docker is None:
            raise ToolUnavailableError(
                "Docker is required for isolated analyser execution"
            )
        return docker

    def _preflight_docker(self, docker: str) -> None:
        try:
            result = self._run_control(
                [docker, "version", "--format", "{{.Server.Os}}"],
                timeout=min(5.0, max(1.0, self.limits.timeout_seconds)),
            )
        except ToolExecutorError as error:
            raise ToolUnavailableError(
                "the Docker daemon preflight could not run"
            ) from error
        if result.timed_out:
            raise ToolUnavailableError("the Docker daemon preflight timed out")
        if result.returncode != 0 or result.stdout.truncated:
            raise ToolUnavailableError("the Docker daemon is unavailable")
        try:
            server_os = result.stdout.prefix.decode("utf-8").strip()
        except UnicodeDecodeError as error:
            raise ToolUnavailableError(
                "the Docker daemon returned invalid platform metadata"
            ) from error
        if server_os != "linux":
            raise ToolUnavailableError(
                "the Docker daemon must provide Linux containers"
            )

    def _resolve_image(self, docker: str) -> str:
        with self._image_lock:
            if self._resolved_image_id is not None:
                return self._resolved_image_id
            try:
                result = self._run_control(
                    [
                        docker,
                        "image",
                        "inspect",
                        "--format",
                        "{{.Id}}|{{.Os}}|{{.Architecture}}",
                        self.image,
                    ],
                    timeout=min(10.0, max(2.0, self.limits.timeout_seconds)),
                )
            except ToolExecutorError as error:
                raise ToolUnavailableError(
                    "the isolated analyser image could not be inspected"
                ) from error
            if result.timed_out:
                raise ToolUnavailableError("Docker image inspection timed out")
            if result.returncode != 0 or result.stdout.truncated:
                raise ToolUnavailableError(
                    f"isolated analyser image {self.image!r} is unavailable"
                )
            try:
                rendered = result.stdout.prefix.decode("utf-8").strip()
            except UnicodeDecodeError as error:
                raise ToolUnavailableError(
                    "Docker returned invalid analyser image metadata"
                ) from error
            fields = rendered.split("|")
            if (
                len(fields) != 3
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", fields[0])
                or fields[1:] != ["linux", "amd64"]
            ):
                raise ToolUnavailableError(
                    "isolated analyser image must be a linux/amd64 image with an ID"
                )
            self._resolved_image_id = fields[0]
            return fields[0]

    def _build_docker_argv(
        self,
        *,
        docker: str,
        image_id: str,
        staged_input: Path,
        staged_adapter: Path,
        staged_exporter: Path | None,
        request_file: Path,
        profile: str,
        container_name: str,
        run_id: str,
    ) -> list[str]:
        _validate_image_id(image_id)
        if not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise ValueError("run_id must be a UUID hex value")
        if container_name != f"resurgam-tool-{run_id}":
            raise ValueError("container_name must be derived from run_id")
        if profile == _NATIVE_PROFILE:
            if staged_exporter is not None:
                raise ValueError("native inventory cannot mount a Ghidra exporter")
        elif profile == _GHIDRA_PROFILE:
            if staged_exporter is None:
                raise ValueError("Ghidra requires the reviewed exporter mount")
        else:
            raise ValueError("tool profile is not reviewed")
        paths = (
            staged_input,
            staged_adapter,
            request_file,
            *((staged_exporter,) if staged_exporter is not None else ()),
        )
        for path in paths:
            assert path is not None
            status = path.lstat()
            if not stat.S_ISREG(status.st_mode) or stat.S_ISLNK(status.st_mode):
                raise ValueError("tool mounts must be regular non-symlink files")
        input_path = str(staged_input.resolve(strict=True))
        adapter_path = str(staged_adapter.resolve(strict=True))
        request_path = str(request_file.resolve(strict=True))
        exporter_mount = (
            [
                "--mount",
                (
                    "type=bind,"
                    f"src={staged_exporter.resolve(strict=True)},"
                    f"dst={_CONTAINER_EXPORTER},readonly"
                ),
            ]
            if staged_exporter is not None
            else []
        )
        environment = (
            ["--env", "HOME=/tmp"]
            if profile == _GHIDRA_PROFILE
            else ["--env", "HOME=/nonexistent"]
        )
        # RLIMIT_NPROC is host-UID-wide rather than container-wide. Keep the
        # process boundary on Docker's cgroup-scoped --pids-limit instead.
        automatic_removal = ["--rm"] if profile == _NATIVE_PROFILE else []
        output_volume = (
            [
                "--mount",
                f"type=volume,dst={_CONTAINER_GHIDRA_OUTPUT}",
            ]
            if profile == _GHIDRA_PROFILE
            else []
        )
        command = [
            docker,
            "run",
            *automatic_removal,
            "--name",
            container_name,
            "--label",
            "org.resurgam.tool=true",
            "--label",
            f"org.resurgam.tool.run={run_id}",
            "--pull",
            "never",
            "--platform",
            SANDBOX_PLATFORM,
            "--network",
            "none",
            "--ipc",
            "none",
            "--read-only",
            "--tmpfs",
            (f"/tmp:rw,noexec,nosuid,nodev,size={self.limits.tmpfs_bytes},mode=1777"),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.limits.pids),
            "--memory",
            str(self.limits.memory_bytes),
            "--memory-swap",
            str(self.limits.memory_bytes),
            "--cpus",
            str(float(self.limits.cpus)),
            "--ulimit",
            "core=0:0",
            "--ulimit",
            f"cpu={self.limits.cpu_seconds}:{self.limits.cpu_seconds}",
            "--ulimit",
            f"nofile={self.limits.open_files}:{self.limits.open_files}",
            "--ulimit",
            f"fsize={self.limits.tmpfs_bytes}:{self.limits.tmpfs_bytes}",
            "--user",
            f"{_DOCKER_USER}:{_DOCKER_USER}",
            "--hostname",
            _CONTAINER_HOSTNAME,
            # Docker's `none` network does not guarantee that a custom
            # hostname is resolvable.  Ghidra's Log4j initialization calls
            # InetAddress.getLocalHost(), so bind the fixed hostname to
            # loopback without granting any network access.
            "--add-host",
            f"{_CONTAINER_HOSTNAME}:{_CONTAINER_HOST_ADDRESS}",
            "--workdir",
            "/tmp",
            *environment,
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONHASHSEED=0",
            "--mount",
            f"type=bind,src={input_path},dst={_CONTAINER_INPUT},readonly",
            "--mount",
            f"type=bind,src={adapter_path},dst={_CONTAINER_ADAPTER},readonly",
            *exporter_mount,
            "--mount",
            f"type=bind,src={request_path},dst={_CONTAINER_REQUEST},readonly",
            *output_volume,
            "--entrypoint",
            _CONTAINER_COMMAND[0],
            image_id,
            *_CONTAINER_COMMAND[1:],
        ]
        return command

    def _retrieve_ghidra_archive(
        self,
        docker: str,
        *,
        container_name: str,
        run_id: str,
        staged_archive: Path,
        destination: Path,
        record: dict[str, Any],
        maximum_bytes: int,
    ) -> None:
        timeout = max(30.0, min(self.limits.timeout_seconds, 300.0))
        container_id = self._verified_container_id(
            docker,
            container_name=container_name,
            run_id=run_id,
            timeout=timeout,
        )
        try:
            copied = self._run_control(
                [
                    docker,
                    "cp",
                    f"{container_id}:{_CONTAINER_GHIDRA_ARCHIVE}",
                    str(staged_archive),
                ],
                timeout=timeout,
            )
        except ToolExecutorError as error:
            raise ToolExecutorError(
                "could not retrieve the native Ghidra program archive"
            ) from error
        if copied.timed_out:
            raise ToolExecutorError("Ghidra program archive retrieval timed out")
        if copied.returncode != 0 or copied.stdout.truncated or copied.stderr.truncated:
            raise ToolExecutorError(
                "Docker could not copy the native Ghidra program archive"
            )
        size, sha256 = _hash_regular_file(
            staged_archive,
            description="retrieved Ghidra program archive",
            maximum_bytes=maximum_bytes,
        )
        if size != record.get("size") or sha256 != record.get("sha256"):
            raise ToolExecutorError(
                "retrieved Ghidra program archive does not match its adapter record"
            )
        published_sha256, published_size = _copy_regular_file(
            staged_archive,
            destination,
        )
        if published_size != size or published_sha256 != sha256:
            raise ToolExecutorError(
                "published Ghidra program archive changed during transfer"
            )

    def _verified_container_id(
        self,
        docker: str,
        *,
        container_name: str,
        run_id: str,
        timeout: float,
    ) -> str:
        try:
            inspection = self._run_control(
                [
                    docker,
                    "container",
                    "inspect",
                    "--format",
                    '{{.Id}}|{{index .Config.Labels "org.resurgam.tool.run"}}',
                    container_name,
                ],
                timeout=timeout,
            )
        except ToolExecutorError as error:
            raise ToolExecutorError(
                "cannot inspect the stopped Ghidra container"
            ) from error
        if inspection.timed_out:
            raise ToolExecutorError("Ghidra container inspection timed out")
        if inspection.returncode != 0 or inspection.stdout.truncated:
            raise ToolExecutorError("cannot identify the stopped Ghidra container")
        try:
            rendered = inspection.stdout.prefix.decode("utf-8").strip()
        except UnicodeDecodeError as error:
            raise ToolExecutorError("Ghidra container identity was invalid") from error
        fields = rendered.split("|")
        if (
            len(fields) != 2
            or not re.fullmatch(r"[0-9a-f]{64}", fields[0])
            or fields[1] != run_id
        ):
            raise ToolExecutorError(
                "Ghidra container identity did not match the isolated run"
            )
        return fields[0]

    def _ensure_container_removed(
        self,
        docker: str,
        *,
        container_name: str,
        run_id: str,
    ) -> None:
        # Removing an anonymous volume is a Docker-daemon operation, not a
        # process termination grace period. Docker Desktop and remote daemons
        # can legitimately spend several seconds committing that cleanup even
        # after the container has exited, so retain a separate bounded control
        # budget instead of treating a slow successful removal as a leak.
        timeout = max(
            _MINIMUM_DOCKER_CONTROL_TIMEOUT_SECONDS,
            min(
                float(self.limits.timeout_seconds),
                _MAXIMUM_DOCKER_CONTROL_TIMEOUT_SECONDS,
            ),
        )
        inspect_command = [
            docker,
            "container",
            "inspect",
            "--format",
            '{{index .Config.Labels "org.resurgam.tool.run"}}',
            container_name,
        ]
        try:
            inspection = self._run_control(inspect_command, timeout=timeout)
        except ToolExecutorError as error:
            raise ToolCleanupError(
                "cannot run the container cleanup inspection"
            ) from error
        if inspection.timed_out:
            raise ToolCleanupError("container cleanup inspection timed out")
        if inspection.returncode != 0:
            if _container_missing(inspection.stderr):
                return
            raise ToolCleanupError("cannot verify isolated analyser cleanup")
        if inspection.stdout.truncated:
            raise ToolCleanupError("container cleanup metadata exceeded its bound")
        try:
            observed_run_id = inspection.stdout.prefix.decode("utf-8").strip()
        except UnicodeDecodeError as error:
            raise ToolCleanupError("container cleanup metadata was invalid") from error
        if observed_run_id != run_id:
            raise ToolCleanupError(
                "refusing to remove a container without the expected run label"
            )
        try:
            removal = self._run_control(
                [docker, "rm", "--force", "--volumes", container_name],
                timeout=timeout,
            )
        except ToolExecutorError as error:
            raise ToolCleanupError("cannot run forced container cleanup") from error
        if removal.timed_out:
            raise ToolCleanupError("forced container cleanup timed out")
        if (
            removal.returncode != 0
            or removal.stdout.truncated
            or removal.stderr.truncated
        ):
            raise ToolCleanupError("forced container and volume cleanup failed")
        try:
            verification = self._run_control(inspect_command, timeout=timeout)
        except ToolExecutorError as error:
            raise ToolCleanupError(
                "cannot run the final container cleanup inspection"
            ) from error
        if verification.timed_out or verification.returncode == 0:
            raise ToolCleanupError("isolated analyser container survived cleanup")
        if not _container_missing(verification.stderr):
            raise ToolCleanupError("cannot verify forced analyser cleanup")

    @staticmethod
    def _run_control(
        command: list[str],
        *,
        timeout: float,
    ) -> BoundedProcessResult:
        try:
            return run_bounded_process(
                command,
                timeout=timeout,
                max_capture_bytes=_CONTROL_CAPTURE_BYTES,
            )
        except (OSError, ProcessCaptureError) as error:
            raise ToolExecutorError("could not run a Docker control command") from error


def _failed_receipt(
    common: dict[str, Any],
    reason: str,
    warnings: tuple[str, ...],
) -> ToolRunReceipt:
    return ToolRunReceipt(
        **common,
        status="failed",
        reason=reason,
        warnings=warnings,
    )


def _stream_receipt(stream: CapturedStream) -> ToolStreamReceipt:
    return ToolStreamReceipt(
        retained_bytes=len(stream.prefix),
        total_bytes=stream.total_bytes,
        sha256=stream.sha256,
        truncated=stream.truncated,
    )


def _adapter_failure_reason(label: str, stream: CapturedStream) -> str:
    retained = stream.prefix[:_FAILURE_DIAGNOSTIC_BYTES]
    if not retained:
        return label
    decoded = retained.decode("utf-8", errors="replace")
    printable = "".join(
        character if character.isprintable() else " " for character in decoded
    )
    diagnostic = " ".join(printable.split())
    diagnostic = diagnostic.encode("utf-8")[:_FAILURE_DIAGNOSTIC_BYTES].decode(
        "utf-8", errors="ignore"
    )
    return f"{label}: {diagnostic}" if diagnostic else label


def _copy_regular_file(source: Path, destination: Path) -> tuple[str, int]:
    selected = Path(source).expanduser()
    try:
        original = selected.lstat()
    except OSError as error:
        raise ValueError("tool input does not exist or cannot be inspected") from error
    if stat.S_ISLNK(original.st_mode) or not stat.S_ISREG(original.st_mode):
        raise ValueError("tool input must be a regular non-symlink file")
    try:
        resolved = selected.resolve(strict=True)
    except OSError as error:
        raise ValueError("tool input cannot be resolved") from error
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(resolved, flags)
    except OSError as error:
        raise ValueError("tool input cannot be opened safely") from error
    digest = hashlib.sha256()
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("tool input must remain a regular file")
        if _file_identity(original) != _file_identity(before):
            raise ValueError("tool input changed before it was opened")
        with destination.open("xb") as output:
            while True:
                chunk = os.read(descriptor, _COPY_BYTES)
                if not chunk:
                    break
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError("tool input changed while it was staged")
    finally:
        os.close(descriptor)
    # The production CI may drive Docker as root while the container always
    # runs as the unprivileged numeric user.  The private 0700 staging parent
    # protects these files on the host; 0444 makes the individual bind mount
    # readable inside either root- or user-driven Docker.
    destination.chmod(0o444)
    return digest.hexdigest(), before.st_size


def _write_private_request(path: Path, value: dict[str, Any]) -> None:
    rendered = (canonical_json(value) + "\n").encode("utf-8")
    with path.open("xb") as output:
        output.write(rendered)
        output.flush()
        os.fsync(output.fileno())
    path.chmod(0o444)


def _validate_new_output_path(path: Path, description: str) -> Path:
    selected = Path(path).expanduser()
    if selected.name in {"", ".", ".."}:
        raise ValueError(f"{description} destination must name a file")
    try:
        selected.lstat()
    except FileNotFoundError:
        pass
    except OSError as error:
        raise ValueError(f"cannot inspect {description} destination") from error
    else:
        raise ValueError(f"{description} destination must not already exist")
    try:
        parent = selected.parent.resolve(strict=True)
        parent_status = parent.lstat()
    except OSError as error:
        raise ValueError(f"{description} destination parent is unavailable") from error
    if not stat.S_ISDIR(parent_status.st_mode) or stat.S_ISLNK(parent_status.st_mode):
        raise ValueError(f"{description} destination parent must be a directory")
    return parent / selected.name


def _hash_regular_file(
    path: Path,
    *,
    description: str,
    maximum_bytes: int,
) -> tuple[int, str]:
    selected = Path(path)
    try:
        original = selected.lstat()
    except OSError as error:
        raise ToolExecutorError(f"cannot inspect {description}") from error
    if stat.S_ISLNK(original.st_mode) or not stat.S_ISREG(original.st_mode):
        raise ToolExecutorError(f"{description} must be a regular non-symlink file")
    if original.st_size < 1 or original.st_size > maximum_bytes:
        raise ToolExecutorError(f"{description} violates its byte bound")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(selected, flags)
    except OSError as error:
        raise ToolExecutorError(f"cannot open {description}") from error
    digest = hashlib.sha256()
    try:
        before = os.fstat(descriptor)
        if _file_identity(original) != _file_identity(before):
            raise ToolExecutorError(f"{description} changed before hashing")
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(_COPY_BYTES, remaining))
            if not chunk:
                raise ToolExecutorError(f"{description} was truncated while hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ToolExecutorError(f"{description} changed while hashing")
    finally:
        os.close(descriptor)
    return before.st_size, digest.hexdigest()


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _container_missing(stream: CapturedStream) -> bool:
    lowered = stream.prefix.lower()
    return b"no such container" in lowered or b"no such object" in lowered


def _validate_digest(value: Any, name: str) -> None:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")


def _validate_image_id(value: str) -> None:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("image_id must be an immutable Docker image ID")


__all__ = [
    "GhidraToolRun",
    "NativeInventoryToolRun",
    "ToolCleanupError",
    "ToolExecutor",
    "ToolExecutorError",
    "ToolUnavailableError",
]
