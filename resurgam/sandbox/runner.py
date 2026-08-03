"""Fail-closed Docker execution and an explicit, unsafe local test backend."""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, BinaryIO, Callable, Mapping

from resurgam.sandbox.filesystem import (
    FilesystemObservationError,
    diff_snapshots,
    input_file_manifest,
    materialize_files,
    snapshot_tree,
)
from resurgam.sandbox.config import DEFAULT_SANDBOX_IMAGE, SANDBOX_PLATFORM
from resurgam.sandbox.limits import ExecutionLimits
from resurgam.sandbox.observations import (
    CapturedStream,
    IsolationRecord,
    Observation,
)

if TYPE_CHECKING:
    from resurgam.targets.base import TargetSpec


_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOCKER_TARGET = "/opt/resurgam/target"
_DOCKER_LAUNCHER = "/opt/resurgam/launcher.py"
_DOCKER_REQUEST = "/opt/resurgam/request.json"
_DOCKER_WORK = "/work"
_DOCKER_USER = 65532
_LAUNCHER_SOURCE = b"""\
import json
import os

with open("/opt/resurgam/request.json", encoding="utf-8") as handle:
    request = json.load(handle)

target = "/opt/resurgam/target"
arguments = request["arguments"]
environment = request["environment"]
if request["python_script"]:
    executable = "/usr/local/bin/python3"
    argv = [executable, "-B", target, *arguments]
else:
    executable = target
    argv = [target, *arguments]
os.execve(executable, argv, environment)
"""


class SandboxError(RuntimeError):
    """The requested execution could not produce a trustworthy observation."""


class SandboxUnavailableError(SandboxError):
    """The configured isolation backend is unavailable."""


@dataclass(frozen=True)
class ExecutionRequest:
    target: Path
    expected_sha256: str | None = None
    arguments: tuple[str, ...] = ()
    stdin: bytes = b""
    files: Mapping[str, bytes] = field(default_factory=dict)
    environment: Mapping[str, str] = field(default_factory=dict)
    python_script: bool | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", Path(self.target))
        object.__setattr__(self, "arguments", tuple(self.arguments))
        object.__setattr__(self, "files", MappingProxyType(dict(self.files)))
        object.__setattr__(
            self,
            "environment",
            MappingProxyType(dict(self.environment)),
        )


@dataclass(frozen=True)
class _ProcessResult:
    returncode: int
    timed_out: bool
    stdout: CapturedStream
    stderr: CapturedStream
    duration_seconds: float
    warnings: tuple[str, ...] = ()


class _BoundedCollector:
    def __init__(self, maximum: int) -> None:
        self._maximum = maximum
        self._captured = bytearray()
        self._total = 0
        self._digest = hashlib.sha256()

    def consume(self, stream: BinaryIO) -> None:
        for chunk in iter(lambda: stream.read(64 * 1024), b""):
            self._digest.update(chunk)
            self._total += len(chunk)
            remaining = self._maximum - len(self._captured)
            if remaining > 0:
                self._captured.extend(chunk[:remaining])

    def finish(self) -> CapturedStream:
        return CapturedStream(
            data=bytes(self._captured),
            total_bytes=self._total,
            sha256=self._digest.hexdigest(),
            truncated=self._total > len(self._captured),
        )


class SandboxRunner:
    """Execute targets while recording their observable behavior.

    Docker is the only default backend and fails closed when unavailable.
    ``backend="local"`` additionally requires ``allow_local=True`` because
    POSIX resource limits do not isolate an untrusted process from the host.
    """

    def __init__(
        self,
        backend: str = "docker",
        image: str = DEFAULT_SANDBOX_IMAGE,
        allow_local: bool = False,
        *,
        limits: ExecutionLimits | None = None,
    ) -> None:
        if backend not in {"docker", "local"}:
            raise ValueError("backend must be 'docker' or 'local'")
        if backend == "local" and not allow_local:
            raise ValueError(
                "the local backend is unsafe and requires allow_local=True"
            )
        if not image or "\x00" in image:
            raise ValueError("image must be a non-empty Docker image reference")
        self.backend = backend
        self.image = image
        self.allow_local = allow_local
        self.limits = limits or ExecutionLimits()
        self._resolved_image_id: str | None = None
        self._image_lock = threading.Lock()

    def run(self, request: ExecutionRequest) -> Observation:
        self._validate_request(request)
        python_script = (
            request.target.suffix.lower() == ".py"
            if request.python_script is None
            else request.python_script
        )

        temporary_root = Path(tempfile.mkdtemp(prefix="resurgam-run-"))
        staged_target = temporary_root / "target"
        work_directory = temporary_root / "work"
        warnings: list[str] = []
        try:
            target_sha256 = self._copy_target(
                request.target,
                staged_target,
                expected_sha256=request.expected_sha256,
            )
            materialize_files(
                work_directory,
                request.files,
                max_files=self.limits.max_files,
                max_file_bytes=self.limits.max_file_bytes,
                max_total_file_bytes=self.limits.max_total_file_bytes,
            )
            try:
                before = snapshot_tree(
                    work_directory,
                    max_files=self.limits.max_files,
                    max_file_bytes=self.limits.max_file_bytes,
                    max_total_file_bytes=self.limits.max_total_file_bytes,
                )
            except FilesystemObservationError as error:
                raise SandboxError(
                    f"cannot snapshot input filesystem: {error}"
                ) from error

            if self.backend == "docker":
                process_result, isolation = self._run_docker(
                    request,
                    staged_target=staged_target,
                    work_directory=work_directory,
                    python_script=python_script,
                )
            else:
                process_result, isolation = self._run_local(
                    request,
                    staged_target=staged_target,
                    work_directory=work_directory,
                    python_script=python_script,
                )

            try:
                after = snapshot_tree(
                    work_directory,
                    max_files=self.limits.max_files,
                    max_file_bytes=self.limits.max_file_bytes,
                    max_total_file_bytes=self.limits.max_total_file_bytes,
                )
                file_effects = diff_snapshots(before, after)
            except FilesystemObservationError as error:
                raise SandboxError(
                    f"cannot produce a complete filesystem observation: {error}"
                ) from error

            exit_code, signal_number, signal_source = self._termination(
                process_result.returncode,
                timed_out=process_result.timed_out,
                backend=self.backend,
            )
            if (
                self.backend == "docker"
                and not process_result.timed_out
                and process_result.returncode in {125, 126, 127}
                and self._looks_like_docker_error(process_result.stderr.data)
            ):
                message = process_result.stderr.text.strip()
                raise SandboxUnavailableError(
                    message or "Docker could not start the sandbox"
                )

            warnings.extend(process_result.warnings)
            warnings.extend(isolation.warnings)
            if process_result.stdout.truncated:
                warnings.append(
                    "standard output exceeded the capture limit; only its "
                    "prefix and full digest were retained"
                )
            if process_result.stderr.truncated:
                warnings.append(
                    "standard error exceeded the capture limit; only its "
                    "prefix and full digest were retained"
                )

            return Observation(
                target_sha256=target_sha256,
                arguments=request.arguments,
                stdin_sha256=hashlib.sha256(request.stdin).hexdigest(),
                input_files=input_file_manifest(request.files),
                environment=dict(request.environment),
                python_script=python_script,
                exit_code=exit_code,
                signal=signal_number,
                signal_source=signal_source,
                termination_ambiguous=(
                    self.backend == "docker"
                    and not process_result.timed_out
                    and 129 <= process_result.returncode <= 192
                ),
                timed_out=process_result.timed_out,
                stdout=process_result.stdout,
                stderr=process_result.stderr,
                files=file_effects,
                isolation=isolation,
                duration_seconds=process_result.duration_seconds,
                warnings=tuple(dict.fromkeys(warnings)),
            )
        finally:
            self._remove_temporary_tree(temporary_root)

    def run_target(self, target: "TargetSpec", value: object) -> Observation:
        payload = target.interface.encode(value)
        return self.run(
            ExecutionRequest(
                target=target.path,
                expected_sha256=target.expected_sha256,
                arguments=target.arguments + payload.arguments,
                stdin=payload.stdin,
                files=payload.files,
                environment=target.environment,
            )
        )

    def _validate_request(self, request: ExecutionRequest) -> None:
        if not isinstance(request.stdin, bytes):
            raise TypeError("stdin must be bytes")
        if len(request.stdin) > self.limits.max_stdin_bytes:
            raise ValueError(
                f"stdin exceeds the {self.limits.max_stdin_bytes}-byte limit"
            )
        if request.python_script is not None and not isinstance(
            request.python_script, bool
        ):
            raise TypeError("python_script must be true, false, or None")
        if request.expected_sha256 is not None and not re.fullmatch(
            r"[0-9a-f]{64}",
            request.expected_sha256,
        ):
            raise ValueError(
                "expected_sha256 must be a lowercase SHA-256 digest"
            )
        for argument in request.arguments:
            if not isinstance(argument, str):
                raise TypeError("arguments must contain strings")
            if "\x00" in argument:
                raise ValueError("arguments cannot contain NUL bytes")
        for name, value in request.environment.items():
            if not isinstance(name, str) or not _ENVIRONMENT_NAME.fullmatch(name):
                raise ValueError(f"invalid environment variable name: {name!r}")
            if not isinstance(value, str):
                raise TypeError(f"environment value for {name!r} must be a string")
            if "\x00" in value:
                raise ValueError(
                    f"environment value for {name!r} cannot contain NUL bytes"
                )

    def _copy_target(
        self,
        source: Path,
        destination: Path,
        *,
        expected_sha256: str | None = None,
    ) -> str:
        try:
            resolved = source.expanduser().resolve(strict=True)
        except OSError as error:
            raise ValueError(f"target does not exist: {source}") from error

        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(resolved, flags)
        except OSError as error:
            raise ValueError(f"cannot open target {source}: {error}") from error

        digest = hashlib.sha256()
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError(f"target is not a regular file: {source}")
            if before.st_size > self.limits.max_file_bytes:
                raise ValueError(
                    f"target exceeds the {self.limits.max_file_bytes}-byte limit"
                )
            with os.fdopen(descriptor, "rb", closefd=False) as input_handle:
                with destination.open("wb") as output_handle:
                    for chunk in iter(
                        lambda: input_handle.read(1024 * 1024),
                        b"",
                    ):
                        digest.update(chunk)
                        output_handle.write(chunk)
            after = os.fstat(descriptor)
            identity_before = (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            identity_after = (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            if identity_before != identity_after:
                raise ValueError(
                    f"target changed while it was being staged: {source}"
                )
        finally:
            os.close(descriptor)

        observed_sha256 = digest.hexdigest()
        if (
            expected_sha256 is not None
            and observed_sha256 != expected_sha256
        ):
            raise ValueError(
                "target changed after it was pinned: "
                f"expected {expected_sha256}, observed {observed_sha256}"
            )
        destination.chmod(0o555)
        return observed_sha256

    def _run_local(
        self,
        request: ExecutionRequest,
        *,
        staged_target: Path,
        work_directory: Path,
        python_script: bool,
    ) -> tuple[_ProcessResult, IsolationRecord]:
        command = (
            [sys.executable, "-B", str(staged_target), *request.arguments]
            if python_script
            else [str(staged_target), *request.arguments]
        )
        local_warnings = [
            "UNSAFE local backend: the target is not isolated from the host",
            "network access and the host root filesystem are not restricted",
            (
                "environment access and syscall summaries are unavailable "
                "without invasive platform-specific instrumentation"
            ),
        ]
        if sys.platform == "darwin":
            local_warnings.append(
                "address-space and process-count rlimits are not applied on "
                "macOS because they are unreliable for this launcher"
            )
        result = self._execute_process(
            command,
            stdin=request.stdin,
            cwd=work_directory,
            environment=dict(request.environment),
            preexec_fn=self._local_preexec,
        )
        return result, IsolationRecord(
            backend="local",
            isolated=False,
            network_disabled=False,
            read_only_root=False,
            credentials_scrubbed=True,
            filesystem_scope=("work",),
            warnings=tuple(local_warnings),
        )

    def _run_docker(
        self,
        request: ExecutionRequest,
        *,
        staged_target: Path,
        work_directory: Path,
        python_script: bool,
    ) -> tuple[_ProcessResult, IsolationRecord]:
        docker = shutil.which("docker")
        if docker is None:
            raise SandboxUnavailableError(
                "Docker is required for isolated execution; install/start "
                "Docker or explicitly opt into backend='local', allow_local=True"
            )
        self._require_docker_daemon(docker)
        image_id = self._resolve_docker_image(docker)
        launcher, request_file = self._materialize_docker_request(
            request,
            staged_target.parent,
            python_script=python_script,
        )

        container_name = f"resurgam-{uuid.uuid4().hex}"
        command = self._build_docker_argv(
            docker=docker,
            staged_target=staged_target,
            work_directory=work_directory,
            container_name=container_name,
            runtime_image=image_id,
            launcher=launcher,
            request_file=request_file,
        )
        cleanup_warnings: list[str] = []

        def signal_container(selected_signal: int) -> None:
            try:
                result = subprocess.run(
                    [
                        docker,
                        "kill",
                        "--signal",
                        signal.Signals(selected_signal).name,
                        container_name,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=max(1.0, self.limits.termination_grace_seconds + 0.5),
                    check=False,
                )
                if result.returncode != 0 and not self._container_missing(
                    result.stderr
                ):
                    cleanup_warnings.append(
                        "docker kill returned a non-zero status; forced "
                        "container cleanup was attempted"
                    )
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_warnings.append(
                    f"docker kill failed ({error}); forced container cleanup "
                    "was attempted"
                )

        try:
            result = self._execute_process(
                command,
                stdin=request.stdin,
                cwd=None,
                environment=os.environ.copy(),
                timeout_callback=signal_container,
            )
        except BaseException as execution_error:
            try:
                self._ensure_container_removed(docker, container_name)
            except SandboxError as cleanup_error:
                raise cleanup_error from execution_error
            raise
        else:
            self._ensure_container_removed(docker, container_name)
        docker_warnings = (
            "Docker containers share the host kernel on Linux and are not a VM",
            "network=none still permits communication over container loopback",
            (
                "environment-variable access is unavailable: getenv reads do "
                "not produce syscalls"
            ),
            "syscall summaries are unavailable in the minimal sandbox image",
            (
                "Docker's aggregate exit status cannot distinguish an explicit "
                "exit 128+N from signal N; non-timeout statuses are retained "
                "as exit codes"
            ),
            "OOM status is unavailable when using an automatically removed container",
        )
        if cleanup_warnings:
            result = _ProcessResult(
                returncode=result.returncode,
                timed_out=result.timed_out,
                stdout=result.stdout,
                stderr=result.stderr,
                duration_seconds=result.duration_seconds,
                warnings=result.warnings + tuple(cleanup_warnings),
            )
        return result, IsolationRecord(
            backend="docker",
            isolated=True,
            image=self.image,
            image_id=image_id,
            network_disabled=True,
            read_only_root=True,
            credentials_scrubbed=True,
            filesystem_scope=("work",),
            warnings=docker_warnings,
        )

    def _require_docker_daemon(self, docker: str) -> None:
        try:
            result = subprocess.run(
                [
                    docker,
                    "version",
                    "--format",
                    "{{.Server.Os}}/{{.Server.Arch}}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=min(5.0, max(1.0, self.limits.timeout_seconds)),
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise SandboxUnavailableError(
                "the Docker daemon did not respond before the preflight timeout"
            ) from error
        except OSError as error:
            raise SandboxUnavailableError(
                f"cannot query the Docker daemon: {error}"
            ) from error
        if result.returncode != 0:
            detail = result.stderr[:4096].decode("utf-8", errors="replace").strip()
            raise SandboxUnavailableError(detail or "the Docker daemon is unavailable")

    def _resolve_docker_image(self, docker: str) -> str:
        with self._image_lock:
            if self._resolved_image_id is not None:
                return self._resolved_image_id
            result = self._run_docker_control(
                [
                    docker,
                    "image",
                    "inspect",
                    "--format",
                    "{{json .}}",
                    self.image,
                ],
                timeout=min(10.0, max(2.0, self.limits.timeout_seconds)),
            )
            if result.returncode != 0:
                detail = result.stderr[:4096].decode(
                    "utf-8",
                    errors="replace",
                ).strip()
                raise SandboxUnavailableError(
                    detail
                    or (
                        f"Docker sandbox image {self.image!r} is unavailable; "
                        "build it with `resurgam sandbox build`"
                    )
                )
            try:
                metadata = json.loads(result.stdout)
                image_id = metadata["Id"]
                image_os = metadata["Os"]
                image_architecture = metadata["Architecture"]
            except (KeyError, TypeError, json.JSONDecodeError) as error:
                raise SandboxUnavailableError(
                    "Docker returned invalid sandbox image metadata"
                ) from error
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                raise SandboxUnavailableError(
                    "Docker returned an invalid sandbox image ID"
                )
            if (image_os, image_architecture) != ("linux", "amd64"):
                raise SandboxUnavailableError(
                    "Docker sandbox image must be linux/amd64, observed "
                    f"{image_os}/{image_architecture}"
                )
            self._resolved_image_id = image_id
            return image_id

    def _ensure_container_removed(self, docker: str, name: str) -> None:
        inspect_command = [
            docker,
            "container",
            "inspect",
            "--format",
            "{{.Id}}",
            name,
        ]
        timeout = max(2.0, self.limits.termination_grace_seconds + 1.0)
        inspection = self._run_docker_control(inspect_command, timeout=timeout)
        if inspection.returncode != 0:
            if self._container_missing(inspection.stderr):
                return
            detail = inspection.stderr[:4096].decode(
                "utf-8",
                errors="replace",
            ).strip()
            raise SandboxError(
                "cannot verify sandbox container cleanup"
                + (f": {detail}" if detail else "")
            )

        removal = self._run_docker_control(
            [docker, "rm", "--force", name],
            timeout=timeout,
        )
        if removal.returncode != 0 and not self._container_missing(removal.stderr):
            detail = removal.stderr[:4096].decode(
                "utf-8",
                errors="replace",
            ).strip()
            raise SandboxError(
                "cannot remove sandbox container"
                + (f": {detail}" if detail else "")
            )

        verification = self._run_docker_control(inspect_command, timeout=timeout)
        if verification.returncode == 0:
            raise SandboxError(
                f"sandbox container {name!r} survived forced cleanup"
            )
        if not self._container_missing(verification.stderr):
            detail = verification.stderr[:4096].decode(
                "utf-8",
                errors="replace",
            ).strip()
            raise SandboxError(
                "cannot verify forced sandbox cleanup"
                + (f": {detail}" if detail else "")
            )

    @staticmethod
    def _run_docker_control(
        command: list[str],
        *,
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise SandboxError(
                f"Docker control command timed out: {command[1]}"
            ) from error
        except OSError as error:
            raise SandboxError(
                f"cannot run Docker control command {command[1]!r}: {error}"
            ) from error

    @staticmethod
    def _container_missing(stderr: bytes | None) -> bool:
        if not stderr:
            return False
        lowered = stderr.lower()
        return b"no such container" in lowered or b"no such object" in lowered

    def _build_docker_argv(
        self,
        *,
        docker: str,
        staged_target: Path,
        work_directory: Path,
        container_name: str,
        runtime_image: str | None = None,
        launcher: Path,
        request_file: Path,
    ) -> list[str]:
        # Docker Desktop shares canonical /private paths on macOS; resolving
        # /var and /tmp aliases also avoids bind-source ambiguity on Linux.
        staged_target = staged_target.resolve()
        work_directory = work_directory.resolve()
        launcher = launcher.resolve()
        request_file = request_file.resolve()
        host_uid = os.getuid()
        host_gid = os.getgid()
        user = (
            f"{_DOCKER_USER}:{_DOCKER_USER}"
            if host_uid == 0
            else f"{host_uid}:{host_gid}"
        )
        # RLIMIT_NPROC is counted per host UID, so Docker's nproc ulimit can
        # prevent the entrypoint from starting on a busy shared-runner UID.
        # The cgroup-scoped --pids-limit below is the container process cap.
        return [
            docker,
            "run",
            "--rm",
            "--interactive",
            "--name",
            container_name,
            "--label",
            "org.resurgam.sandbox=true",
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
            (
                "/tmp:rw,noexec,nosuid,nodev,"
                f"size={self.limits.max_total_file_bytes},mode=1777"
            ),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.limits.pids),
            "--memory",
            self.limits.docker_memory,
            "--memory-swap",
            self.limits.docker_memory,
            "--cpus",
            self.limits.docker_cpus,
            "--ulimit",
            "core=0:0",
            "--ulimit",
            f"cpu={self.limits.cpu_seconds}:{self.limits.cpu_seconds}",
            "--ulimit",
            f"nofile={self.limits.open_files}:{self.limits.open_files}",
            "--ulimit",
            f"fsize={self.limits.max_file_bytes}:{self.limits.max_file_bytes}",
            "--user",
            user,
            "--hostname",
            "resurgam",
            "--workdir",
            _DOCKER_WORK,
            "--mount",
            (f"type=bind,src={staged_target},dst={_DOCKER_TARGET},readonly"),
            "--mount",
            f"type=bind,src={launcher},dst={_DOCKER_LAUNCHER},readonly",
            "--mount",
            f"type=bind,src={request_file},dst={_DOCKER_REQUEST},readonly",
            "--mount",
            f"type=bind,src={work_directory},dst={_DOCKER_WORK}",
            "--entrypoint",
            "/usr/local/bin/python3",
            runtime_image or self.image,
            "-I",
            _DOCKER_LAUNCHER,
        ]

    @staticmethod
    def _materialize_docker_request(
        request: ExecutionRequest,
        root: Path,
        *,
        python_script: bool,
    ) -> tuple[Path, Path]:
        launcher = root / "launcher.py"
        request_file = root / "request.json"
        launcher.write_bytes(_LAUNCHER_SOURCE)
        launcher.chmod(0o555)
        rendered = json.dumps(
            {
                "arguments": list(request.arguments),
                "environment": {
                    name: request.environment[name]
                    for name in sorted(request.environment)
                },
                "python_script": python_script,
            },
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        request_file.write_bytes(rendered)
        request_file.chmod(0o444)
        return launcher, request_file

    def _execute_process(
        self,
        command: list[str],
        *,
        stdin: bytes,
        cwd: Path | None,
        environment: Mapping[str, str],
        preexec_fn: Callable[[], None] | None = None,
        timeout_callback: Callable[[int], None] | None = None,
    ) -> _ProcessResult:
        stdout_collector = _BoundedCollector(self.limits.max_output_bytes)
        stderr_collector = _BoundedCollector(self.limits.max_output_bytes)
        warnings: list[str] = []

        with tempfile.TemporaryFile() as input_handle:
            input_handle.write(stdin)
            input_handle.seek(0)
            start = time.monotonic()
            try:
                process = subprocess.Popen(
                    command,
                    stdin=input_handle,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=dict(environment),
                    start_new_session=True,
                    preexec_fn=preexec_fn,
                )
            except (OSError, subprocess.SubprocessError) as error:
                raise SandboxError(f"cannot start target: {error}") from error

            assert process.stdout is not None
            assert process.stderr is not None
            readers = [
                threading.Thread(
                    target=stdout_collector.consume,
                    args=(process.stdout,),
                    daemon=True,
                    name="resurgam-stdout",
                ),
                threading.Thread(
                    target=stderr_collector.consume,
                    args=(process.stderr,),
                    daemon=True,
                    name="resurgam-stderr",
                ),
            ]
            for reader in readers:
                reader.start()

            timed_out = False
            try:
                try:
                    process.wait(timeout=self.limits.timeout_seconds)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    if timeout_callback is not None:
                        timeout_callback(signal.SIGTERM)
                    else:
                        self._signal_process_group(process.pid, signal.SIGTERM)
                    try:
                        process.wait(
                            timeout=self.limits.termination_grace_seconds
                        )
                    except subprocess.TimeoutExpired:
                        if timeout_callback is not None:
                            timeout_callback(signal.SIGKILL)
                        else:
                            self._signal_process_group(
                                process.pid,
                                signal.SIGKILL,
                            )
                        try:
                            process.wait(timeout=1.0)
                        except subprocess.TimeoutExpired:
                            # The isolated workload has already been killed;
                            # terminate a wedged launcher process group.
                            self._signal_process_group(
                                process.pid,
                                signal.SIGKILL,
                            )
                            process.kill()
                            process.wait()
            except BaseException:
                if timeout_callback is not None:
                    timeout_callback(signal.SIGKILL)
                else:
                    self._signal_process_group(process.pid, signal.SIGKILL)
                try:
                    process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    self._signal_process_group(process.pid, signal.SIGKILL)
                    process.kill()
                    process.wait()
                raise
            finally:
                for reader in readers:
                    reader.join(timeout=1.0)
                for stream in (process.stdout, process.stderr):
                    if not stream.closed:
                        stream.close()
            if any(reader.is_alive() for reader in readers):
                warnings.append(
                    "a descendant retained an output descriptor; stream "
                    "capture may be incomplete"
                )

            duration = time.monotonic() - start
            return _ProcessResult(
                returncode=process.returncode,
                timed_out=timed_out,
                stdout=stdout_collector.finish(),
                stderr=stderr_collector.finish(),
                duration_seconds=duration,
                warnings=tuple(warnings),
            )

    def _local_preexec(self) -> None:
        os.umask(0o022)
        self._set_rlimit(resource.RLIMIT_CORE, 0)
        self._set_rlimit(resource.RLIMIT_CPU, self.limits.cpu_seconds)
        self._set_rlimit(resource.RLIMIT_FSIZE, self.limits.max_file_bytes)
        self._set_rlimit(resource.RLIMIT_NOFILE, self.limits.open_files)
        if sys.platform.startswith("linux"):
            if hasattr(resource, "RLIMIT_AS"):
                self._set_rlimit(resource.RLIMIT_AS, self.limits.memory_bytes)
            if hasattr(resource, "RLIMIT_NPROC"):
                self._set_rlimit(resource.RLIMIT_NPROC, self.limits.pids)

    @staticmethod
    def _set_rlimit(kind: int, requested: int) -> None:
        _, hard = resource.getrlimit(kind)
        value = requested if hard == resource.RLIM_INFINITY else min(requested, hard)
        resource.setrlimit(kind, (value, value))

    @staticmethod
    def _signal_process_group(pid: int, selected_signal: int) -> None:
        try:
            os.killpg(pid, selected_signal)
        except ProcessLookupError:
            pass

    @staticmethod
    def _termination(
        returncode: int,
        *,
        timed_out: bool,
        backend: str,
    ) -> tuple[int | None, int | None, str | None]:
        if timed_out:
            return None, None, "runner_timeout"
        if returncode < 0:
            return None, -returncode, "waitpid"
        # Docker exposes only an aggregate numeric status. It cannot reliably
        # distinguish a target that explicitly exited 137 from one killed by
        # SIGKILL, so preserve the status rather than inventing a signal.
        _ = backend
        return returncode, None, None

    @staticmethod
    def _looks_like_docker_error(stderr: bytes) -> bool:
        lowered = stderr.lower()
        return any(
            marker in lowered
            for marker in (
                b"docker:",
                b"error response from daemon",
                b"unable to find image",
                b"cannot connect to the docker daemon",
            )
        )

    @staticmethod
    def _remove_temporary_tree(root: Path) -> None:
        pending = [root]
        while pending:
            directory = pending.pop()
            try:
                status = os.lstat(directory)
                if not stat.S_ISDIR(status.st_mode):
                    continue
                os.chmod(directory, 0o700, follow_symlinks=False)
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                try:
                    status = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(status.st_mode):
                        pending.append(Path(entry.path))
                    elif not stat.S_ISLNK(status.st_mode):
                        os.chmod(
                            entry.path,
                            0o600,
                            follow_symlinks=False,
                        )
                except OSError:
                    continue

        shutil.rmtree(root)


__all__ = [
    "ExecutionLimits",
    "ExecutionRequest",
    "Observation",
    "SandboxError",
    "SandboxRunner",
    "SandboxUnavailableError",
]
