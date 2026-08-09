from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from resurgam.sandbox import (
    ExecutionLimits,
    ExecutionRequest,
    SandboxRunner,
    SandboxError,
    SandboxUnavailableError,
)
from resurgam.sandbox.observations import (
    CapturedStream,
    FileEffect,
    FileMetadata,
    IsolationRecord,
    Observation,
)
from resurgam.sandbox.config import DEFAULT_SANDBOX_IMAGE
from resurgam.targets import TargetSpec


def _script(directory: Path, source: str) -> Path:
    target = directory / "target.py"
    target.write_text(textwrap.dedent(source), encoding="utf-8")
    return target


def _local_runner(**overrides: object) -> SandboxRunner:
    defaults: dict[str, object] = {
        "timeout_seconds": 2.0,
        "termination_grace_seconds": 0.1,
        "cpu_seconds": 2,
        "memory_bytes": 256 * 1024 * 1024,
        "max_output_bytes": 1024,
    }
    defaults.update(overrides)
    return SandboxRunner(
        backend="local",
        allow_local=True,
        limits=ExecutionLimits(**defaults),  # type: ignore[arg-type]
    )


class SandboxRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_local_backend_requires_explicit_unsafe_opt_in(self) -> None:
        with self.assertRaisesRegex(ValueError, "allow_local=True"):
            SandboxRunner(backend="local")

    def test_default_docker_fails_closed_when_docker_is_missing(self) -> None:
        target = _script(self.directory, "print('must not execute')")
        with (
            mock.patch(
                "resurgam.sandbox.runner.shutil.which",
                return_value=None,
            ),
            self.assertRaisesRegex(SandboxUnavailableError, "Docker is required"),
        ):
            SandboxRunner().run(ExecutionRequest(target=target))

    def test_docker_daemon_preflight_timeout_fails_closed(self) -> None:
        target = _script(self.directory, "print('must not execute')")
        with (
            mock.patch(
                "resurgam.sandbox.runner.shutil.which",
                return_value="/usr/bin/docker",
            ),
            mock.patch(
                "resurgam.sandbox.runner.subprocess.run",
                side_effect=subprocess.TimeoutExpired("docker version", 1),
            ),
            self.assertRaisesRegex(
                SandboxUnavailableError,
                "daemon did not respond",
            ),
        ):
            SandboxRunner().run(ExecutionRequest(target=target))

    def test_docker_argv_contains_strict_security_controls(self) -> None:
        target = _script(self.directory, "print('ok')")
        work = self.directory / "work"
        work.mkdir()
        launcher = self.directory / "launcher.py"
        launcher.write_text("pass\n", encoding="utf-8")
        request_file = self.directory / "request.json"
        request_file.write_text("{}\n", encoding="utf-8")
        runner = SandboxRunner(
            limits=ExecutionLimits(
                timeout_seconds=3,
                memory_bytes=64 * 1024 * 1024,
                pids=17,
                cpus=0.5,
            )
        )
        argv = runner._build_docker_argv(
            docker="/usr/bin/docker",
            staged_target=target,
            work_directory=work,
            container_name="resurgam-test",
            launcher=launcher,
            request_file=request_file,
        )

        required_pairs = {
            ("--platform", "linux/amd64"),
            ("--network", "none"),
            ("--ipc", "none"),
            ("--cap-drop", "ALL"),
            ("--security-opt", "no-new-privileges:true"),
            ("--label", "org.resurgam.sandbox=true"),
            ("--pids-limit", "17"),
            ("--memory", str(64 * 1024 * 1024)),
            ("--memory-swap", str(64 * 1024 * 1024)),
            ("--cpus", "0.5"),
            ("--entrypoint", "/usr/local/bin/python3"),
        }
        adjacent = set(zip(argv, argv[1:]))
        self.assertLessEqual(required_pairs, adjacent)
        self.assertIn("--read-only", argv)
        self.assertIn("--tmpfs", argv)
        self.assertIn(
            "/tmp:rw,noexec,nosuid,nodev,size=134217728,mode=1777",
            argv,
        )
        self.assertIn("--rm", argv)
        self.assertEqual(argv.count("--interactive"), 1)
        self.assertNotIn("--tty", argv)
        self.assertNotIn("-t", argv)
        self.assertFalse(any(value.startswith("nproc=") for value in argv))
        self.assertEqual(
            argv[argv.index(DEFAULT_SANDBOX_IMAGE) + 1],
            "-I",
        )
        self.assertNotIn("SAFE_VALUE=present", argv)
        self.assertNotIn("--value", argv)
        self.assertNotIn("a value", argv)
        self.assertNotIn(os.environ.get("HOME", ""), argv)

        target_mount = next(
            value for value in argv if "dst=/opt/resurgam/target" in value
        )
        self.assertTrue(target_mount.endswith(",readonly"))
        self.assertIn(f"src={target.resolve()},", target_mount)
        self.assertNotIn(f"src={target.parent.resolve()},dst=", target_mount)
        launcher_mount = next(
            value for value in argv if "dst=/opt/resurgam/launcher.py" in value
        )
        request_mount = next(
            value for value in argv if "dst=/opt/resurgam/request.json" in value
        )
        self.assertTrue(launcher_mount.endswith(",readonly"))
        self.assertTrue(request_mount.endswith(",readonly"))
        self.assertEqual(argv[-2:], ["-I", "/opt/resurgam/launcher.py"])

    def test_docker_request_file_keeps_values_out_of_process_arguments(
        self,
    ) -> None:
        request = ExecutionRequest(
            target=self.directory / "target",
            arguments=("--token", "argument-secret"),
            environment={"API_TOKEN": "environment-secret"},
        )
        launcher, request_file = SandboxRunner._materialize_docker_request(
            request,
            self.directory,
            python_script=False,
        )
        rendered = request_file.read_text(encoding="utf-8")
        self.assertIn("argument-secret", rendered)
        self.assertIn("environment-secret", rendered)
        self.assertEqual(request_file.stat().st_mode & 0o777, 0o444)
        self.assertEqual(launcher.stat().st_mode & 0o777, 0o555)

    def test_stable_digest_excludes_telemetry_paths_and_warnings(self) -> None:
        base = dict(
            target_sha256="a" * 64,
            stdout=CapturedStream.complete(b"same\n"),
            files=(
                FileEffect(
                    path="result.txt",
                    effect="created",
                    after=FileMetadata(
                        kind="file",
                        mode=0o644,
                        size=4,
                        sha256=hashlib.sha256(b"data").hexdigest(),
                    ),
                ),
            ),
        )
        first = Observation(
            **base,
            duration_seconds=0.01,
            warnings=("host path /tmp/one",),
            isolation=IsolationRecord(
                backend="docker",
                isolated=True,
                image="mutable:first",
                warnings=("container one",),
            ),
        )
        second = Observation(
            **base,
            duration_seconds=99.0,
            warnings=("host path /tmp/two",),
            isolation=IsolationRecord(
                backend="docker",
                isolated=True,
                image="mutable:second",
                warnings=("container two",),
            ),
        )

        self.assertEqual(first.stable_digest, second.stable_digest)
        changed = Observation(
            **{**base, "stdout": CapturedStream.complete(b"different\n")}
        )
        self.assertNotEqual(changed.stable_digest, first.stable_digest)
        self.assertNotIn("/tmp/one", str(first.behavior_projection))

        secret = Observation(
            target_sha256="b" * 64,
            arguments=("--token", "argument-secret"),
            environment={"API_TOKEN": "environment-secret"},
        )
        rendered = str(secret.to_dict())
        self.assertNotIn("argument-secret", rendered)
        self.assertNotIn("environment-secret", rendered)
        request = secret.behavior_projection["request"]
        self.assertEqual(request["environment"][0]["name"], "API_TOKEN")
        self.assertEqual(len(request["environment"][0]["sha256"]), 64)

    def test_local_captures_output_exit_and_scrubs_environment(self) -> None:
        target = _script(
            self.directory,
            """
            import os
            import sys

            data = sys.stdin.buffer.read()
            sys.stdout.buffer.write(data.upper())
            sys.stderr.write(os.environ.get("VISIBLE", "missing"))
            assert "RESURGAM_HOST_SECRET" not in os.environ
            raise SystemExit(7)
            """,
        )

        with mock.patch.dict(
            os.environ,
            {"RESURGAM_HOST_SECRET": "do-not-leak"},
        ):
            observation = _local_runner().run(
                ExecutionRequest(
                    target=target,
                    stdin=b"hello\n",
                    environment={"VISIBLE": "yes"},
                )
            )

        self.assertEqual(observation.exit_code, 7)
        self.assertIsNone(observation.signal)
        self.assertEqual(observation.stdout.data, b"HELLO\n")
        self.assertEqual(observation.stderr.data, b"yes")
        self.assertFalse(observation.isolation.isolated)
        self.assertFalse(observation.environment_access.available)
        self.assertFalse(observation.syscalls.available)
        self.assertIn(
            "UNSAFE local backend",
            " ".join(observation.warnings),
        )

    def test_run_target_encodes_the_declared_interface(self) -> None:
        target = _script(
            self.directory,
            """
            import sys
            sys.stdout.buffer.write(sys.stdin.buffer.read())
            """,
        )

        observation = _local_runner().run_target(
            TargetSpec(path=target),
            {"z": 1, "a": True},
        )

        self.assertEqual(observation.stdout.data, b'{"a":true,"z":1}\n')

    def test_local_records_create_modify_and_delete(self) -> None:
        target = _script(
            self.directory,
            """
            from pathlib import Path

            Path("kept.txt").write_bytes(b"after")
            Path("gone.txt").unlink()
            Path("nested").mkdir()
            Path("nested/new.bin").write_bytes(b"new")
            Path("sealed").mkdir()
            Path("sealed/private.bin").write_bytes(b"private")
            Path("sealed/private.bin").chmod(0)
            Path("sealed").chmod(0)
            """,
        )

        observation = _local_runner().run(
            ExecutionRequest(
                target=target,
                files={"kept.txt": b"before", "gone.txt": b"gone"},
            )
        )
        effects = {effect.path: effect for effect in observation.files}

        self.assertEqual(effects["kept.txt"].effect, "modified")
        self.assertEqual(
            effects["kept.txt"].before.sha256,
            hashlib.sha256(b"before").hexdigest(),
        )
        self.assertEqual(
            effects["kept.txt"].after.sha256,
            hashlib.sha256(b"after").hexdigest(),
        )
        self.assertEqual(effects["gone.txt"].effect, "deleted")
        self.assertEqual(effects["nested"].effect, "created")
        self.assertEqual(effects["nested/new.bin"].effect, "created")
        self.assertEqual(effects["sealed"].after.mode, 0)
        self.assertEqual(effects["sealed/private.bin"].after.mode, 0)
        self.assertEqual(
            observation.to_dict()["files_written"],
            [
                "kept.txt",
                "nested",
                "nested/new.bin",
                "sealed",
                "sealed/private.bin",
            ],
        )
        rendered = observation.to_dict()
        self.assertEqual(rendered["behavior"], rendered["behavior_projection"])
        canonical_effects = {
            item["path"]: item for item in rendered["behavior"]["filesystem"]
        }
        self.assertEqual(canonical_effects["kept.txt"]["kind"], "modified")
        self.assertEqual(
            canonical_effects["kept.txt"]["after_sha256"],
            hashlib.sha256(b"after").hexdigest(),
        )

    def test_local_timeout_terminates_process_group(self) -> None:
        marker = self.directory / "must-not-appear"
        target = _script(
            self.directory,
            f"""
            import subprocess
            import sys
            import time

            subprocess.Popen([
                sys.executable,
                "-c",
                "import pathlib,time; time.sleep(1); "
                "pathlib.Path({str(marker)!r}).write_text('leaked')",
            ])
            time.sleep(60)
            """,
        )
        runner = _local_runner(
            timeout_seconds=0.2,
            termination_grace_seconds=0.05,
        )

        started = time.monotonic()
        observation = runner.run(ExecutionRequest(target=target))
        elapsed = time.monotonic() - started

        self.assertTrue(observation.timed_out)
        self.assertEqual(observation.termination_kind, "timeout")
        self.assertLess(elapsed, 2)
        time.sleep(1.1)
        self.assertFalse(marker.exists())

    def test_local_signal_is_reported_from_wait_status(self) -> None:
        target = _script(
            self.directory,
            """
            import os
            import signal

            os.kill(os.getpid(), signal.SIGTERM)
            """,
        )

        observation = _local_runner(timeout_seconds=10.0).run(
            ExecutionRequest(target=target)
        )

        self.assertFalse(observation.timed_out)
        self.assertIsNone(observation.exit_code)
        self.assertEqual(observation.signal, signal.SIGTERM)
        self.assertEqual(observation.signal_source, "waitpid")
        self.assertEqual(observation.termination_kind, "signal")

    def test_docker_exit_status_is_not_invented_as_a_signal(self) -> None:
        self.assertEqual(
            SandboxRunner._termination(
                137,
                timed_out=False,
                backend="docker",
            ),
            (137, None, None),
        )
        self.assertEqual(
            SandboxRunner._termination(
                143,
                timed_out=True,
                backend="docker",
            ),
            (None, None, "runner_timeout"),
        )

    def test_docker_image_is_resolved_once_to_an_immutable_id(self) -> None:
        runner = SandboxRunner()
        image_id = "sha256:" + ("a" * 64)
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                {
                    "Id": image_id,
                    "Os": "linux",
                    "Architecture": "amd64",
                }
            ).encode(),
            stderr=b"",
        )
        with mock.patch.object(
            runner,
            "_run_docker_control",
            return_value=completed,
        ) as control:
            self.assertEqual(runner._resolve_docker_image("docker"), image_id)
            self.assertEqual(runner._resolve_docker_image("docker"), image_id)
        control.assert_called_once()

    def test_docker_cleanup_is_verified_after_forced_removal(self) -> None:
        runner = SandboxRunner()
        exists = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"container-id\n",
            stderr=b"",
        )
        removed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"container-id\n",
            stderr=b"",
        )
        missing = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout=b"",
            stderr=b"Error: No such container: resurgam-test",
        )
        with mock.patch.object(
            runner,
            "_run_docker_control",
            side_effect=(exists, removed, missing),
        ) as control:
            runner._ensure_container_removed("docker", "resurgam-test")
        self.assertEqual(control.call_count, 3)

        with (
            mock.patch.object(
                runner,
                "_run_docker_control",
                return_value=exists,
            ),
            self.assertRaisesRegex(SandboxError, "survived"),
        ):
            runner._ensure_container_removed("docker", "resurgam-test")

    def test_output_capture_is_bounded_and_hashes_full_stream(self) -> None:
        target = _script(
            self.directory,
            """
            import os

            os.write(1, b"x" * 10000)
            os.write(2, b"y" * 5000)
            """,
        )

        observation = _local_runner(max_output_bytes=128).run(
            ExecutionRequest(target=target)
        )

        self.assertEqual(observation.stdout.data, b"x" * 128)
        self.assertEqual(observation.stdout.total_bytes, 10000)
        self.assertEqual(
            observation.stdout.sha256,
            hashlib.sha256(b"x" * 10000).hexdigest(),
        )
        self.assertTrue(observation.stdout.truncated)
        self.assertEqual(observation.stderr.data, b"y" * 128)
        self.assertEqual(observation.stderr.total_bytes, 5000)
        self.assertEqual(
            observation.stderr.sha256,
            hashlib.sha256(b"y" * 5000).hexdigest(),
        )
        self.assertTrue(observation.stderr.truncated)

    def test_request_rejects_unsafe_inputs_before_execution(self) -> None:
        target = _script(self.directory, "print('not reached')")
        runner = _local_runner(max_stdin_bytes=4)

        with self.assertRaisesRegex(ValueError, "stdin exceeds"):
            runner.run(ExecutionRequest(target=target, stdin=b"12345"))
        with self.assertRaisesRegex(ValueError, "invalid environment"):
            runner.run(
                ExecutionRequest(
                    target=target,
                    environment={"BAD=NAME": "x"},
                )
            )
        with self.assertRaisesRegex(ValueError, "unsafe fixture"):
            runner.run(
                ExecutionRequest(
                    target=target,
                    files={"../escape": b"x"},
                )
            )

    def test_execution_limits_validate_types_and_ranges(self) -> None:
        with self.assertRaisesRegex(ValueError, "timeout_seconds"):
            ExecutionLimits(timeout_seconds=0)
        with self.assertRaisesRegex(TypeError, "pids"):
            ExecutionLimits(pids=2.5)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "at least 16 MiB"):
            ExecutionLimits(memory_bytes=1024)


if __name__ == "__main__":
    unittest.main()
