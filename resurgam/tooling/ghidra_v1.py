"""Standalone, bounded Ghidra headless adapter.

This file intentionally imports only the Python standard library.  The exact
source can therefore be mounted into the reviewed Ghidra image and executed
with ``python -I``.  Caller data selects limits and artifact identity only; it
cannot select an executable, script, project, output directory, or arbitrary
command-line argument.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import signal
import stat
import subprocess
import sys
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any


REQUEST_SCHEMA = "resurgam.ghidra-request.v1"
RESULT_SCHEMA = "resurgam.ghidra-result.v1"
ADAPTER_NAME = "ghidra.headless"
ADAPTER_VERSION = "1"
GHIDRA_GENERATOR = "resurgam.ghidra"
SUPPORTED_GHIDRA_VERSION = "12.1.2"

CONTAINER_INPUT = Path("/opt/resurgam/input")
CONTAINER_REQUEST = Path("/opt/resurgam/request.json")
CONTAINER_EXPORTER = Path("/opt/resurgam/ExportProgram.java")
ANALYZE_HEADLESS = Path("/opt/ghidra/support/analyzeHeadless")
GHIDRA_VERSION_FILE = Path("/opt/ghidra/Ghidra/application.properties")
PROJECT_ROOT = Path("/tmp/resurgam-ghidra-project")
OUTPUT_ROOT = Path("/tmp/resurgam-ghidra-output")

_PROJECT_NAME = "resurgam"
_EXPORTER_NAME = "ExportProgram.java"
PROGRAM_ARCHIVE_NAME = "program.gzf"
PROGRAM_ARCHIVE_FORMAT = "ghidra-program-gzf"
PROGRAM_ARCHIVE_VOLUME_ROOT = Path("/opt/resurgam-output")
PROGRAM_ARCHIVE_PATH = PROGRAM_ARCHIVE_VOLUME_ROOT / "archive" / PROGRAM_ARCHIVE_NAME
_REQUEST_FIELDS = {
    "schema_version",
    "source_reference",
    "artifact_sha256",
    "artifact_format",
    "artifact_size",
    "exporter_sha256",
    "ghidra_version",
    "analysis_timeout_seconds",
    "max_artifacts",
    "max_document_bytes",
    "max_total_bytes",
    "max_program_bytes",
    "max_path_bytes",
    "max_diagnostic_bytes",
}
_RESULT_FIELDS = {
    "schema_version",
    "adapter_name",
    "adapter_version",
    "status",
    "artifact",
    "exporter_sha256",
    "ghidra_version",
    "limits",
    "documents",
    "program_archive",
    "warnings",
}
_RESULT_LIMIT_FIELDS = {
    "max_artifacts",
    "max_document_bytes",
    "max_total_bytes",
    "max_program_bytes",
    "max_path_bytes",
}
_ARTIFACT_FIELDS = {"source_reference", "sha256", "format", "size"}
_DOCUMENT_RECORD_FIELDS = {"path", "size", "sha256", "document"}
_PROGRAM_ARCHIVE_FIELDS = {"format", "path", "size", "sha256"}

_SUPPORTED_FORMATS = frozenset({"elf", "macho", "macho_universal", "pe"})
_REQUIRED_DOCUMENTS: tuple[tuple[str, str | None], ...] = (
    ("binary.json", None),
    ("functions.json", "functions"),
    ("imports.json", "imports"),
    ("strings.json", "strings"),
    ("callgraph.json", "edges"),
    ("cfg/index.json", "functions"),
    ("decompiled/index.json", "functions"),
    ("disassembly/index.json", "functions"),
    ("pcode/index.json", "functions"),
)
_INDEX_DIRECTORIES = ("cfg", "decompiled", "disassembly", "pcode")
_ALLOWED_DECOMPILE_STATUSES = frozenset(
    {"complete", "failed", "timed_out", "cancelled"}
)
_DIAGNOSTIC_WARNINGS = frozenset(
    {
        "Ghidra stdout exceeded the configured diagnostic byte bound",
        "Ghidra stderr exceeded the configured diagnostic byte bound",
    }
)

_MAX_REQUEST_BYTES = 64 * 1024
_MAX_SOURCE_REFERENCE_BYTES = 16 * 1024
_MAX_VERSION_FILE_BYTES = 128 * 1024
_HARD_MAX_ARTIFACTS = 10_000
_HARD_MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
_HARD_MAX_TOTAL_BYTES = 32 * 1024 * 1024
_HARD_MAX_PROGRAM_BYTES = 512 * 1024 * 1024
_HARD_MAX_PATH_BYTES = 4096
_HARD_MAX_DIAGNOSTIC_BYTES = 1024 * 1024
_HARD_MAX_JSON_ENTRIES = 2_000_000
_HARD_MAX_JSON_DEPTH = 128
_MAX_WARNINGS = 64
_MAX_WARNING_BYTES = 4096
_READ_BYTES = 64 * 1024
_PROCESS_EXIT_GRACE_SECONDS = 2.0
_PROCESS_STARTUP_GRACE_SECONDS = 60.0
_FAILURE_DIAGNOSTIC_BYTES = 4096
_OUTPUT_FAILURE_STREAM_BYTES = 1800


@dataclass(frozen=True, slots=True)
class _CapturedDiagnostic:
    prefix: bytes
    total_bytes: int
    sha256: str

    @property
    def truncated(self) -> bool:
        return len(self.prefix) < self.total_bytes


@dataclass(frozen=True, slots=True)
class _ProcessOutcome:
    returncode: int
    timed_out: bool
    stdout: _CapturedDiagnostic
    stderr: _CapturedDiagnostic


class _DiagnosticCollector:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.prefix = bytearray()
        self.total_bytes = 0
        self.digest = hashlib.sha256()
        self.error: Exception | None = None

    def drain(self, stream: Any) -> None:
        try:
            while True:
                chunk = stream.read(_READ_BYTES)
                if not chunk:
                    break
                self.total_bytes += len(chunk)
                self.digest.update(chunk)
                remaining = self.limit - len(self.prefix)
                if remaining > 0:
                    self.prefix.extend(chunk[:remaining])
        except (OSError, ValueError) as error:
            self.error = error
        finally:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def receipt(self) -> _CapturedDiagnostic:
        return _CapturedDiagnostic(
            prefix=bytes(self.prefix),
            total_bytes=self.total_bytes,
            sha256=self.digest.hexdigest(),
        )


def build_request(
    *,
    source_reference: str,
    artifact_sha256: str,
    artifact_format: str,
    artifact_size: int,
    exporter_sha256: str,
    ghidra_version: str = SUPPORTED_GHIDRA_VERSION,
    analysis_timeout_seconds: int = 600,
    max_artifacts: int = 10_000,
    max_document_bytes: int = 4 * 1024 * 1024,
    max_total_bytes: int = 24 * 1024 * 1024,
    max_program_bytes: int = 128 * 1024 * 1024,
    max_path_bytes: int = 4096,
    max_diagnostic_bytes: int = 1024 * 1024,
) -> dict[str, Any]:
    """Build and validate the complete v1 request document."""

    return _validate_request(
        {
            "schema_version": REQUEST_SCHEMA,
            "source_reference": source_reference,
            "artifact_sha256": artifact_sha256,
            "artifact_format": artifact_format,
            "artifact_size": artifact_size,
            "exporter_sha256": exporter_sha256,
            "ghidra_version": ghidra_version,
            "analysis_timeout_seconds": analysis_timeout_seconds,
            "max_artifacts": max_artifacts,
            "max_document_bytes": max_document_bytes,
            "max_total_bytes": max_total_bytes,
            "max_program_bytes": max_program_bytes,
            "max_path_bytes": max_path_bytes,
            "max_diagnostic_bytes": max_diagnostic_bytes,
        }
    )


def validate_request_document(value: Any) -> dict[str, Any]:
    """Validate untrusted caller input against the exact v1 request schema."""

    return _validate_request(value)


def build_command(request_mapping: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the only Ghidra argv this adapter is permitted to execute."""

    request = _validate_request(request_mapping)
    return (
        str(ANALYZE_HEADLESS),
        str(PROJECT_ROOT),
        _PROJECT_NAME,
        "-import",
        str(CONTAINER_INPUT),
        "-overwrite",
        "-analysisTimeoutPerFile",
        str(request["analysis_timeout_seconds"]),
        "-scriptPath",
        str(CONTAINER_EXPORTER.parent),
        "-postScript",
        _EXPORTER_NAME,
        str(OUTPUT_ROOT),
        str(PROGRAM_ARCHIVE_PATH),
        str(request["max_program_bytes"]),
        "-deleteProject",
    )


def run_adapter(request_mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Execute one fixed-path Ghidra analysis and return a semantic bundle."""

    request = _validate_request(request_mapping)
    input_descriptor = _open_regular_file(CONTAINER_INPUT, "artifact")
    exporter_descriptor = _open_regular_file(CONTAINER_EXPORTER, "exporter")
    try:
        input_before = os.fstat(input_descriptor)
        exporter_before = os.fstat(exporter_descriptor)
        if input_before.st_size != request["artifact_size"]:
            raise ValueError("artifact size does not match the Ghidra request")
        artifact_sha256 = _sha256_descriptor(
            input_descriptor, input_before.st_size, "artifact"
        )
        if artifact_sha256 != request["artifact_sha256"]:
            raise ValueError("artifact digest does not match the Ghidra request")
        detected_format = _detect_format(input_descriptor, input_before.st_size)
        if detected_format != request["artifact_format"]:
            raise ValueError("artifact format does not match the Ghidra request")
        exporter_sha256 = _sha256_descriptor(
            exporter_descriptor, exporter_before.st_size, "exporter"
        )
        if exporter_sha256 != request["exporter_sha256"]:
            raise ValueError("exporter digest does not match the Ghidra request")

        _validate_ghidra_installation(request["ghidra_version"])
        _prepare_private_directory(PROJECT_ROOT, "Ghidra project")
        _prepare_private_directory(OUTPUT_ROOT, "Ghidra output")
        outcome = _run_headless(request)

        if outcome.timed_out:
            raise RuntimeError("Ghidra headless execution timed out")
        if outcome.returncode != 0:
            diagnostic = _failure_diagnostic(outcome.stderr)
            if not diagnostic:
                diagnostic = _failure_diagnostic(outcome.stdout)
            if not diagnostic:
                diagnostic = "no retained diagnostic output"
            raise RuntimeError(
                f"Ghidra headless exited with status {outcome.returncode}: {diagnostic}"
            )

        input_after = os.fstat(input_descriptor)
        exporter_after = os.fstat(exporter_descriptor)
        if _file_identity(input_before) != _file_identity(input_after):
            raise ValueError("artifact changed while Ghidra was running")
        if _file_identity(exporter_before) != _file_identity(exporter_after):
            raise ValueError("exporter changed while Ghidra was running")
        if (
            _sha256_descriptor(input_descriptor, input_after.st_size, "artifact")
            != artifact_sha256
        ):
            raise ValueError("artifact content changed while Ghidra was running")
        if (
            _sha256_descriptor(exporter_descriptor, exporter_after.st_size, "exporter")
            != exporter_sha256
        ):
            raise ValueError("exporter content changed while Ghidra was running")

        try:
            documents, semantic_warnings, program_archive = _collect_output_documents(
                OUTPUT_ROOT,
                request,
                artifact_sha256=artifact_sha256,
                program_archive_path=PROGRAM_ARCHIVE_PATH,
            )
        except ValueError as error:
            diagnostic = _output_failure_diagnostic(outcome)
            if diagnostic:
                raise ValueError(f"{error}; {diagnostic}") from error
            raise
        warnings = list(semantic_warnings)
        if outcome.stdout.truncated:
            warnings.append(
                "Ghidra stdout exceeded the configured diagnostic byte bound"
            )
        if outcome.stderr.truncated:
            warnings.append(
                "Ghidra stderr exceeded the configured diagnostic byte bound"
            )
        result = {
            "schema_version": RESULT_SCHEMA,
            "adapter_name": ADAPTER_NAME,
            "adapter_version": ADAPTER_VERSION,
            "status": "complete",
            "artifact": {
                "source_reference": request["source_reference"],
                "sha256": artifact_sha256,
                "format": detected_format,
                "size": input_before.st_size,
            },
            "exporter_sha256": exporter_sha256,
            "ghidra_version": request["ghidra_version"],
            "limits": _result_limits(request),
            "documents": documents,
            "program_archive": program_archive,
            "warnings": sorted(set(warnings)),
        }
        return validate_result_document(
            result,
            expected_sha256=artifact_sha256,
            expected_size=input_before.st_size,
            expected_source_reference=request["source_reference"],
            expected_format=detected_format,
            expected_exporter_sha256=exporter_sha256,
            expected_ghidra_version=request["ghidra_version"],
            expected_limits=_result_limits(request),
        )
    finally:
        os.close(input_descriptor)
        os.close(exporter_descriptor)


def validate_result_document(
    value: Any,
    *,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
    expected_source_reference: str | None = None,
    expected_format: str | None = None,
    expected_exporter_sha256: str | None = None,
    expected_ghidra_version: str | None = None,
    expected_limits: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an untrusted adapter result before host-side publication."""

    if not isinstance(value, Mapping):
        raise ValueError("Ghidra result must be an object")
    result = dict(value)
    if set(result) != _RESULT_FIELDS:
        raise ValueError("Ghidra result has invalid fields")
    if result["schema_version"] != RESULT_SCHEMA:
        raise ValueError("Ghidra result has an unsupported schema")
    if (
        result["adapter_name"] != ADAPTER_NAME
        or result["adapter_version"] != ADAPTER_VERSION
        or result["status"] != "complete"
    ):
        raise ValueError("Ghidra result has invalid adapter provenance or status")

    artifact = result["artifact"]
    if not isinstance(artifact, Mapping) or set(artifact) != _ARTIFACT_FIELDS:
        raise ValueError("Ghidra result has an invalid artifact identity")
    artifact = dict(artifact)
    _validate_safe_text(
        artifact["source_reference"],
        "artifact source_reference",
        maximum_bytes=_MAX_SOURCE_REFERENCE_BYTES,
    )
    _validate_sha256(artifact["sha256"], "artifact sha256")
    _validate_format(artifact["format"])
    _validate_non_negative_integer(artifact["size"], "artifact size")
    if expected_sha256 is not None and artifact["sha256"] != expected_sha256:
        raise ValueError("Ghidra result does not match the input digest")
    if expected_size is not None and artifact["size"] != expected_size:
        raise ValueError("Ghidra result does not match the input size")
    if (
        expected_source_reference is not None
        and artifact["source_reference"] != expected_source_reference
    ):
        raise ValueError("Ghidra result changed the source reference")
    if expected_format is not None and artifact["format"] != expected_format:
        raise ValueError("Ghidra result changed the artifact format")

    _validate_sha256(result["exporter_sha256"], "exporter sha256")
    if (
        expected_exporter_sha256 is not None
        and result["exporter_sha256"] != expected_exporter_sha256
    ):
        raise ValueError("Ghidra result does not match the exporter digest")
    if result["ghidra_version"] != SUPPORTED_GHIDRA_VERSION:
        raise ValueError("Ghidra result has an unsupported Ghidra version")
    if (
        expected_ghidra_version is not None
        and result["ghidra_version"] != expected_ghidra_version
    ):
        raise ValueError("Ghidra result changed the Ghidra version")

    limits = _validate_result_limits(result["limits"])
    if expected_limits is not None:
        selected_expected_limits = _validate_result_limits(expected_limits)
        if limits != selected_expected_limits:
            raise ValueError("Ghidra result changed the configured output limits")

    documents = result["documents"]
    if not isinstance(documents, list):
        raise ValueError("Ghidra result documents must be a list")
    if not len(_REQUIRED_DOCUMENTS) <= len(documents) <= limits["max_artifacts"]:
        raise ValueError("Ghidra result violates the artifact count bound")
    validated_records: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    total_bytes = 0
    total_entries = 0
    for record_value in documents:
        if (
            not isinstance(record_value, Mapping)
            or set(record_value) != _DOCUMENT_RECORD_FIELDS
        ):
            raise ValueError("Ghidra result has an invalid document record")
        record = dict(record_value)
        path = _validate_relative_document_path(
            record["path"], max_path_bytes=limits["max_path_bytes"]
        )
        if path in seen_paths:
            raise ValueError(f"Ghidra result contains duplicate document path {path!r}")
        seen_paths.add(path)
        document = record["document"]
        if not isinstance(document, Mapping):
            raise ValueError(f"Ghidra document {path} must be an object")
        total_entries += _validate_json_tree(document)
        if total_entries > _HARD_MAX_JSON_ENTRIES:
            raise ValueError("Ghidra documents exceed the aggregate entry bound")
        rendered = _canonical_document_bytes(document)
        if len(rendered) > limits["max_document_bytes"]:
            raise ValueError(f"Ghidra document {path} exceeds its byte bound")
        _validate_non_negative_integer(record["size"], "document size")
        if record["size"] != len(rendered):
            raise ValueError(f"Ghidra document {path} has an invalid size")
        _validate_sha256(record["sha256"], "document sha256")
        if record["sha256"] != hashlib.sha256(rendered).hexdigest():
            raise ValueError(f"Ghidra document {path} has an invalid digest")
        total_bytes += len(rendered)
        if total_bytes > limits["max_total_bytes"]:
            raise ValueError("Ghidra documents exceed the aggregate byte bound")
        validated_records.append(record)
    paths = [record["path"] for record in validated_records]
    if paths != sorted(paths):
        raise ValueError("Ghidra result document records must be canonically sorted")

    documents_by_path = {
        record["path"]: record["document"] for record in validated_records
    }
    semantic_warnings = _validate_document_contract(
        documents_by_path,
        artifact_sha256=artifact["sha256"],
    )
    warnings = _validate_warnings(result["warnings"])

    _validate_program_archive(
        result["program_archive"],
        maximum_bytes=limits["max_program_bytes"],
    )
    unexpected = set(warnings) - set(semantic_warnings) - _DIAGNOSTIC_WARNINGS
    if unexpected:
        raise ValueError("Ghidra result contains an unknown warning")
    if not set(semantic_warnings).issubset(warnings):
        raise ValueError("Ghidra result omits a required decompilation warning")

    # Round-trip to detach caller-owned mappings and reject values which the
    # canonical JSON encoder cannot faithfully represent.
    return _strict_json_loads(_canonical_json_bytes(result))


def materialise_result(
    value: Any,
    output: Path,
    *,
    program_archive: Path,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
    expected_source_reference: str | None = None,
    expected_format: str | None = None,
    expected_exporter_sha256: str | None = None,
    expected_ghidra_version: str | None = None,
    expected_limits: Mapping[str, Any] | None = None,
) -> dict[str, Path]:
    """Materialise only a validated canonical document bundle into a new root."""

    result = validate_result_document(
        value,
        expected_sha256=expected_sha256,
        expected_size=expected_size,
        expected_source_reference=expected_source_reference,
        expected_format=expected_format,
        expected_exporter_sha256=expected_exporter_sha256,
        expected_ghidra_version=expected_ghidra_version,
        expected_limits=expected_limits,
    )
    root = Path(output)
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
    except FileExistsError:
        status = root.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise ValueError("Ghidra materialisation root must be a directory")
        if any(root.iterdir()):
            raise ValueError("Ghidra materialisation root must be empty")

    paths: dict[str, Path] = {}
    for record in result["documents"]:
        relative = PurePosixPath(record["path"])
        parent = root.joinpath(*relative.parts[:-1])
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        destination = root.joinpath(*relative.parts)
        rendered = _canonical_document_bytes(record["document"])
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(destination, flags, 0o600)
        except OSError as error:
            raise ValueError(
                f"cannot create Ghidra document {record['path']}: {error}"
            ) from error
        try:
            _write_all(descriptor, rendered)
        finally:
            os.close(descriptor)
        paths[record["path"]] = destination
    record = result["program_archive"]
    destination = root / PROGRAM_ARCHIVE_NAME
    _copy_program_archive(
        Path(program_archive),
        destination,
        expected_size=record["size"],
        expected_sha256=record["sha256"],
        maximum_bytes=result["limits"]["max_program_bytes"],
    )
    paths[PROGRAM_ARCHIVE_NAME] = destination
    return paths


def _validate_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError("Ghidra request must be an object")
    request = dict(value)
    if set(request) != _REQUEST_FIELDS:
        raise ValueError("Ghidra request has invalid fields")
    if request["schema_version"] != REQUEST_SCHEMA:
        raise ValueError("Ghidra request has an unsupported schema")
    _validate_safe_text(
        request["source_reference"],
        "source_reference",
        maximum_bytes=_MAX_SOURCE_REFERENCE_BYTES,
    )
    _validate_sha256(request["artifact_sha256"], "artifact_sha256")
    _validate_format(request["artifact_format"])
    _validate_non_negative_integer(request["artifact_size"], "artifact_size")
    _validate_sha256(request["exporter_sha256"], "exporter_sha256")
    if request["ghidra_version"] != SUPPORTED_GHIDRA_VERSION:
        raise ValueError(
            f"ghidra_version must be the reviewed version {SUPPORTED_GHIDRA_VERSION}"
        )
    _validate_bounded_integer(
        request["analysis_timeout_seconds"],
        "analysis_timeout_seconds",
        minimum=1,
        maximum=86_400,
    )
    for name, maximum in (
        ("max_artifacts", _HARD_MAX_ARTIFACTS),
        ("max_document_bytes", _HARD_MAX_DOCUMENT_BYTES),
        ("max_total_bytes", _HARD_MAX_TOTAL_BYTES),
        ("max_program_bytes", _HARD_MAX_PROGRAM_BYTES),
        ("max_path_bytes", _HARD_MAX_PATH_BYTES),
        ("max_diagnostic_bytes", _HARD_MAX_DIAGNOSTIC_BYTES),
    ):
        _validate_bounded_integer(request[name], name, minimum=1, maximum=maximum)
    if request["max_artifacts"] < len(_REQUIRED_DOCUMENTS):
        raise ValueError(
            f"max_artifacts must allow the {len(_REQUIRED_DOCUMENTS)} required files"
        )
    if request["max_document_bytes"] > request["max_total_bytes"]:
        raise ValueError("max_document_bytes cannot exceed max_total_bytes")
    minimum_path = max(len(name.encode("utf-8")) for name, _ in _REQUIRED_DOCUMENTS)
    if request["max_path_bytes"] < minimum_path:
        raise ValueError("max_path_bytes cannot represent the required output paths")
    return request


def _result_limits(request: Mapping[str, Any]) -> dict[str, int]:
    return {name: int(request[name]) for name in sorted(_RESULT_LIMIT_FIELDS)}


def _validate_result_limits(value: Any) -> dict[str, int]:
    if not isinstance(value, Mapping) or set(value) != _RESULT_LIMIT_FIELDS:
        raise ValueError("Ghidra result has invalid limits")
    limits = dict(value)
    for name, maximum in (
        ("max_artifacts", _HARD_MAX_ARTIFACTS),
        ("max_document_bytes", _HARD_MAX_DOCUMENT_BYTES),
        ("max_total_bytes", _HARD_MAX_TOTAL_BYTES),
        ("max_program_bytes", _HARD_MAX_PROGRAM_BYTES),
        ("max_path_bytes", _HARD_MAX_PATH_BYTES),
    ):
        _validate_bounded_integer(limits[name], name, minimum=1, maximum=maximum)
    if limits["max_artifacts"] < len(_REQUIRED_DOCUMENTS):
        raise ValueError("Ghidra result artifact limit is too small")
    if limits["max_document_bytes"] > limits["max_total_bytes"]:
        raise ValueError("Ghidra result document limit exceeds its total limit")
    return limits


def _validate_ghidra_installation(expected_version: str) -> None:
    executable = _open_regular_file(ANALYZE_HEADLESS, "analyzeHeadless")
    try:
        status = os.fstat(executable)
        if not status.st_mode & 0o111:
            raise ValueError("fixed analyzeHeadless is not executable")
    finally:
        os.close(executable)
    payload = _read_regular_file(
        GHIDRA_VERSION_FILE,
        description="Ghidra version file",
        maximum_bytes=_MAX_VERSION_FILE_BYTES,
    )
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Ghidra version file is not UTF-8") from error
    versions: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        name, selected = line.split("=", 1)
        if name.strip() == "application.version":
            versions.append(selected.strip())
    if versions != [expected_version] or expected_version != SUPPORTED_GHIDRA_VERSION:
        raise ValueError("installed Ghidra version does not match the reviewed version")


def _run_headless(request: Mapping[str, Any]) -> _ProcessOutcome:
    command = build_command(request)
    environment = {
        "HOME": "/tmp",
        "JAVA_HOME": "/opt/java/openjdk",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": (
            "/opt/java/openjdk/bin:/usr/local/sbin:/usr/local/bin:"
            "/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        "TMPDIR": "/tmp",
    }
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/tmp",
            env=environment,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as error:
        raise RuntimeError(
            "could not execute fixed Ghidra headless launcher"
        ) from error
    if process.stdout is None or process.stderr is None:
        _terminate_process_group(process)
        raise RuntimeError("could not capture Ghidra diagnostics")

    stdout = _DiagnosticCollector(request["max_diagnostic_bytes"])
    stderr = _DiagnosticCollector(request["max_diagnostic_bytes"])
    threads = (
        threading.Thread(target=stdout.drain, args=(process.stdout,), daemon=True),
        threading.Thread(target=stderr.drain, args=(process.stderr,), daemon=True),
    )
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        try:
            returncode = process.wait(
                timeout=float(request["analysis_timeout_seconds"])
                + _PROCESS_STARTUP_GRACE_SECONDS
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_process_group(process)
            returncode = process.wait(timeout=_PROCESS_EXIT_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        _kill_process_group(process)
        returncode = process.wait()
    finally:
        for thread in threads:
            thread.join(timeout=_PROCESS_EXIT_GRACE_SECONDS)
        if any(thread.is_alive() for thread in threads):
            _kill_process_group(process)
            try:
                process.stdout.close()
                process.stderr.close()
            except (OSError, ValueError):
                pass
            for thread in threads:
                thread.join(timeout=_PROCESS_EXIT_GRACE_SECONDS)
    if any(thread.is_alive() for thread in threads):
        raise RuntimeError("Ghidra diagnostic streams could not be drained")
    if stdout.error is not None or stderr.error is not None:
        raise RuntimeError("Ghidra diagnostic streams could not be read")
    return _ProcessOutcome(
        returncode=int(returncode),
        timed_out=timed_out,
        stdout=stdout.receipt(),
        stderr=stderr.receipt(),
    )


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            process.terminate()
        except (OSError, ProcessLookupError):
            pass


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except (OSError, ProcessLookupError):
            pass


def _collect_output_documents(
    root: Path,
    request: Mapping[str, Any],
    *,
    artifact_sha256: str,
    program_archive_path: Path | None = None,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    files = _scan_output_tree(root, request)
    archive_path = (
        PROGRAM_ARCHIVE_PATH
        if program_archive_path is None
        else Path(program_archive_path)
    )
    if not archive_path.exists():
        raise ValueError("Ghidra output is missing the native program archive")
    program_archive = _program_archive_record(
        archive_path,
        maximum_bytes=request["max_program_bytes"],
    )
    parsed: dict[str, Mapping[str, Any]] = {}
    raw_total = 0
    total_entries = 0
    for relative in sorted(files):
        payload = _read_regular_file(
            files[relative],
            description=f"Ghidra output {relative}",
            maximum_bytes=request["max_document_bytes"],
        )
        raw_total += len(payload)
        if raw_total > request["max_total_bytes"]:
            raise ValueError("Ghidra output exceeds the aggregate byte bound")
        try:
            document = _strict_json_loads(payload)
        except (UnicodeError, json.JSONDecodeError, ValueError) as error:
            raise ValueError(f"Ghidra output {relative} is invalid JSON") from error
        if not isinstance(document, Mapping):
            raise ValueError(f"Ghidra output {relative} must be an object")
        total_entries += _validate_json_tree(document)
        if total_entries > _HARD_MAX_JSON_ENTRIES:
            raise ValueError("Ghidra output exceeds the aggregate entry bound")
        parsed[relative] = document

    semantic_warnings = _validate_document_contract(
        parsed,
        artifact_sha256=artifact_sha256,
    )
    records: list[dict[str, Any]] = []
    canonical_total = 0
    for relative in sorted(parsed):
        rendered = _canonical_document_bytes(parsed[relative])
        if len(rendered) > request["max_document_bytes"]:
            raise ValueError(f"Ghidra output {relative} exceeds its byte bound")
        canonical_total += len(rendered)
        if canonical_total > request["max_total_bytes"]:
            raise ValueError("canonical Ghidra output exceeds the aggregate byte bound")
        records.append(
            {
                "path": relative,
                "size": len(rendered),
                "sha256": hashlib.sha256(rendered).hexdigest(),
                "document": parsed[relative],
            }
        )
    return records, semantic_warnings, program_archive


def _scan_output_tree(
    root: Path,
    request: Mapping[str, Any],
) -> dict[str, Path]:
    try:
        root_status = root.lstat()
    except OSError as error:
        raise ValueError("Ghidra output root is unavailable") from error
    if stat.S_ISLNK(root_status.st_mode) or not stat.S_ISDIR(root_status.st_mode):
        raise ValueError("Ghidra output root must be a non-symlink directory")

    files: dict[str, Path] = {}
    pending: list[tuple[Path, tuple[str, ...]]] = [(root, ())]
    scanned_entries = 0
    maximum_entries = request["max_artifacts"] + len(_INDEX_DIRECTORIES)
    while pending:
        directory, parts = pending.pop()
        try:
            entries = []
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    scanned_entries += 1
                    if scanned_entries > maximum_entries:
                        raise ValueError(
                            "Ghidra output exceeds the artifact count bound"
                        )
                    entries.append(entry)
        except OSError as error:
            raise ValueError("cannot enumerate Ghidra output") from error
        entries.sort(key=lambda item: item.name)
        for entry in entries:
            if not entry.name or entry.name in {".", ".."}:
                raise ValueError("Ghidra output contains an unsafe path")
            relative_parts = (*parts, entry.name)
            relative = "/".join(relative_parts)
            _validate_relative_document_path(
                relative, max_path_bytes=request["max_path_bytes"], suffix=False
            )
            try:
                status = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise ValueError(f"cannot inspect Ghidra output {relative}") from error
            if stat.S_ISLNK(status.st_mode):
                raise ValueError(f"Ghidra output {relative} must not be a symlink")
            if stat.S_ISDIR(status.st_mode):
                if not (len(relative_parts) == 1 and entry.name in _INDEX_DIRECTORIES):
                    raise ValueError(
                        f"Ghidra output contains unknown directory {relative!r}"
                    )
                pending.append((Path(entry.path), relative_parts))
                continue
            if not stat.S_ISREG(status.st_mode):
                raise ValueError(f"Ghidra output {relative} must be a regular file")
            _validate_relative_document_path(
                relative, max_path_bytes=request["max_path_bytes"]
            )
            if relative in files:
                raise ValueError(f"Ghidra output contains duplicate path {relative!r}")
            files[relative] = Path(entry.path)
            if len(files) > request["max_artifacts"]:
                raise ValueError("Ghidra output exceeds the artifact count bound")
    return files


def _program_archive_record(path: Path, *, maximum_bytes: int) -> dict[str, Any]:
    size, sha256 = _hash_regular_file(
        path,
        description="Ghidra native program archive",
        maximum_bytes=maximum_bytes,
    )
    return {
        "format": PROGRAM_ARCHIVE_FORMAT,
        "path": PROGRAM_ARCHIVE_NAME,
        "size": size,
        "sha256": sha256,
    }


def _validate_program_archive(value: Any, *, maximum_bytes: int) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _PROGRAM_ARCHIVE_FIELDS:
        raise ValueError("Ghidra result has an invalid program archive record")
    record = dict(value)
    if (
        record["format"] != PROGRAM_ARCHIVE_FORMAT
        or record["path"] != PROGRAM_ARCHIVE_NAME
    ):
        raise ValueError("Ghidra result has an unsupported program archive")
    _validate_bounded_integer(
        record["size"],
        "program archive size",
        minimum=1,
        maximum=maximum_bytes,
    )
    _validate_sha256(record["sha256"], "program archive sha256")
    return record


def _validate_document_contract(
    documents: Mapping[str, Mapping[str, Any]],
    *,
    artifact_sha256: str,
) -> list[str]:
    required_names = {name for name, _ in _REQUIRED_DOCUMENTS}
    missing = sorted(required_names - set(documents))
    if missing:
        raise ValueError(f"Ghidra output is missing required document {missing[0]}")
    for relative, list_key in _REQUIRED_DOCUMENTS:
        document = documents[relative]
        _validate_document_header(document, relative)
        if list_key is not None and not isinstance(document.get(list_key), list):
            raise ValueError(f"Ghidra output {relative} must contain {list_key!r} list")

    binary = documents["binary.json"]
    for name in ("format", "language_id", "processor"):
        _validate_safe_text(
            binary.get(name), f"binary.json {name}", maximum_bytes=16 * 1024
        )
    binary_sha256 = binary.get("sha256")
    _validate_sha256(binary_sha256, "binary.json sha256")
    if str(binary_sha256).lower() != artifact_sha256:
        raise ValueError("binary.json does not identify the analysed artifact")

    function_ids = _identity_ids(
        documents["functions.json"]["functions"], "functions.json"
    )
    expected_paths = set(required_names)
    decompile_counts: dict[str, int] = {}
    for directory in _INDEX_DIRECTORIES:
        index_path = f"{directory}/index.json"
        index_entries = documents[index_path]["functions"]
        index_ids: set[str] = set()
        index_files: set[str] = set()
        for position, entry in enumerate(index_entries):
            if not isinstance(entry, Mapping):
                raise ValueError(
                    f"{index_path} functions[{position}] must be an object"
                )
            identity = _function_identity(entry, f"{index_path} functions[{position}]")
            if identity in index_ids:
                raise ValueError(f"{index_path} contains duplicate function id")
            index_ids.add(identity)
            file_name = _validate_index_file(entry.get("file"), index_path)
            if file_name in index_files:
                raise ValueError(f"{index_path} contains duplicate file reference")
            index_files.add(file_name)
            referenced = f"{directory}/{file_name}"
            expected_paths.add(referenced)
            referenced_document = documents.get(referenced)
            if referenced_document is None:
                raise ValueError(
                    f"{index_path} references missing document {referenced}"
                )
            _validate_document_header(referenced_document, referenced)
            if referenced_document.get("id") != identity:
                raise ValueError(f"{referenced} does not match its index identity")
            if directory == "decompiled":
                status = entry.get("decompile_status")
                if (
                    not isinstance(status, str)
                    or status not in _ALLOWED_DECOMPILE_STATUSES
                ):
                    raise ValueError(f"{index_path} contains invalid decompile_status")
                if referenced_document.get("decompile_status") != status:
                    raise ValueError(
                        f"{referenced} does not match its index decompile_status"
                    )
                if status != "complete":
                    decompile_counts[status] = decompile_counts.get(status, 0) + 1
        if index_ids != function_ids:
            raise ValueError(f"{index_path} does not index every exported function")

    unknown = sorted(set(documents) - expected_paths)
    if unknown:
        raise ValueError(f"Ghidra output contains unindexed document {unknown[0]!r}")
    missing_referenced = sorted(expected_paths - set(documents))
    if missing_referenced:
        raise ValueError(
            f"Ghidra output is missing indexed document {missing_referenced[0]!r}"
        )
    return [
        f"Ghidra decompilation status {status}: {count} function(s)"
        for status, count in sorted(decompile_counts.items())
    ]


def _identity_ids(entries: list[Any], description: str) -> set[str]:
    identities: set[str] = set()
    for position, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise ValueError(f"{description} functions[{position}] must be an object")
        identity = _function_identity(entry, f"{description} functions[{position}]")
        if identity in identities:
            raise ValueError(f"{description} contains duplicate function id")
        identities.add(identity)
    return identities


def _function_identity(value: Mapping[str, Any], description: str) -> str:
    identity = value.get("id")
    _validate_safe_text(identity, f"{description} id", maximum_bytes=4096)
    _validate_safe_text(value.get("name"), f"{description} name", maximum_bytes=4096)
    _validate_safe_text(value.get("entry"), f"{description} entry", maximum_bytes=4096)
    return str(identity)


def _validate_index_file(value: Any, description: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{description} contains an invalid file reference")
    if "\\" in value:
        raise ValueError(f"{description} contains an unsafe file reference")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or len(candidate.parts) != 1
        or candidate.name in {".", "..", "index.json"}
        or candidate.suffix != ".json"
    ):
        raise ValueError(f"{description} contains an unsafe file reference")
    _validate_safe_text(
        value, f"{description} file", maximum_bytes=_HARD_MAX_PATH_BYTES
    )
    return value


def _validate_document_header(document: Mapping[str, Any], relative: str) -> None:
    if (
        document.get("schema_version") != 1
        or document.get("generator") != GHIDRA_GENERATOR
        or document.get("status") != "complete"
    ):
        raise ValueError(f"Ghidra output {relative} has invalid provenance or status")


def _validate_warnings(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > _MAX_WARNINGS:
        raise ValueError("Ghidra result warnings must be a bounded list")
    warnings: list[str] = []
    for warning in value:
        _validate_safe_text(warning, "Ghidra warning", maximum_bytes=_MAX_WARNING_BYTES)
        warnings.append(warning)
    if warnings != sorted(set(warnings)):
        raise ValueError("Ghidra result warnings must be unique and sorted")
    return warnings


def _detect_format(descriptor: int, size: int) -> str:
    header = os.pread(descriptor, min(size, 4096), 0)
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"MZ") and len(header) >= 64:
        pe_offset = int.from_bytes(header[60:64], "little")
        signature = os.pread(descriptor, 4, pe_offset)
        if pe_offset <= size - 4 and signature == b"PE\x00\x00":
            return "pe"
    if header[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    }:
        return "macho"
    if header[:4] in {
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }:
        return "macho_universal"
    raise ValueError("artifact bytes are not a supported Ghidra input format")


def _prepare_private_directory(path: Path, description: str) -> None:
    try:
        path.mkdir(mode=0o700, parents=False, exist_ok=False)
    except FileExistsError as error:
        raise ValueError(f"fixed {description} directory already exists") from error
    except OSError as error:
        raise ValueError(f"cannot create fixed {description} directory") from error


def _open_regular_file(path: Path, description: str) -> int:
    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect {description}") from error
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ValueError(f"{description} must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"cannot open {description}") from error
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(
        before
    ):
        os.close(descriptor)
        raise ValueError(f"{description} changed before it was opened")
    return descriptor


def _read_regular_file(
    path: Path,
    *,
    description: str,
    maximum_bytes: int,
) -> bytes:
    descriptor = _open_regular_file(path, description)
    try:
        before = os.fstat(descriptor)
        if before.st_size > maximum_bytes:
            raise ValueError(f"{description} exceeds its byte bound")
        chunks: list[bytes] = []
        offset = 0
        while offset < before.st_size:
            chunk = os.pread(
                descriptor, min(_READ_BYTES, before.st_size - offset), offset
            )
            if not chunk:
                raise ValueError(f"{description} was truncated while reading")
            chunks.append(chunk)
            offset += len(chunk)
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError(f"{description} changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _hash_regular_file(
    path: Path,
    *,
    description: str,
    maximum_bytes: int,
) -> tuple[int, str]:
    descriptor = _open_regular_file(path, description)
    try:
        before = os.fstat(descriptor)
        if before.st_size < 1:
            raise ValueError(f"{description} must not be empty")
        if before.st_size > maximum_bytes:
            raise ValueError(f"{description} exceeds its byte bound")
        digest = _sha256_descriptor(descriptor, before.st_size, description)
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError(f"{description} changed while hashing")
        return before.st_size, digest
    finally:
        os.close(descriptor)


def _copy_program_archive(
    source: Path,
    destination: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    maximum_bytes: int,
) -> None:
    size, sha256 = _hash_regular_file(
        source,
        description="Ghidra native program archive",
        maximum_bytes=maximum_bytes,
    )
    if size != expected_size or sha256 != expected_sha256:
        raise ValueError(
            "Ghidra native program archive does not match its result record"
        )
    descriptor = _open_regular_file(source, "Ghidra native program archive")
    created = False
    try:
        before = os.fstat(descriptor)
        digest = hashlib.sha256()
        offset = 0
        with destination.open("xb") as output:
            created = True
            while offset < before.st_size:
                chunk = os.pread(
                    descriptor,
                    min(_READ_BYTES, before.st_size - offset),
                    offset,
                )
                if not chunk:
                    raise ValueError(
                        "Ghidra native program archive was truncated while copying"
                    )
                output.write(chunk)
                digest.update(chunk)
                offset += len(chunk)
            output.flush()
            os.fsync(output.fileno())
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError("Ghidra native program archive changed while copying")
        if offset != expected_size or digest.hexdigest() != expected_sha256:
            raise ValueError("Ghidra native program archive changed while copying")
        destination.chmod(0o444)
    except BaseException:
        if created:
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
        raise
    finally:
        os.close(descriptor)


def _sha256_descriptor(descriptor: int, size: int, description: str) -> str:
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        chunk = os.pread(descriptor, min(1024 * 1024, size - offset), offset)
        if not chunk:
            raise ValueError(f"{description} was truncated while hashing")
        digest.update(chunk)
        offset += len(chunk)
    return digest.hexdigest()


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _validate_relative_document_path(
    value: Any,
    *,
    max_path_bytes: int,
    suffix: bool = True,
) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("Ghidra output contains an unsafe path")
    _validate_safe_text(value, "Ghidra output path", maximum_bytes=max_path_bytes)
    selected = PurePosixPath(value)
    if (
        selected.is_absolute()
        or any(part in {"", ".", ".."} for part in selected.parts)
        or len(selected.parts) > 2
    ):
        raise ValueError(f"Ghidra output contains unsafe path {value!r}")
    if suffix and selected.suffix != ".json":
        raise ValueError(f"Ghidra output contains non-JSON file {value!r}")
    return selected.as_posix()


def _validate_json_tree(value: Any) -> int:
    entries = 0
    pending: list[tuple[Any, int]] = [(value, 0)]
    while pending:
        selected, depth = pending.pop()
        if depth > _HARD_MAX_JSON_DEPTH:
            raise ValueError("Ghidra JSON exceeds the nesting depth bound")
        if selected is None or type(selected) in {bool, int}:
            continue
        if isinstance(selected, float):
            if not math.isfinite(selected):
                raise ValueError("Ghidra JSON contains a non-finite number")
            continue
        if isinstance(selected, str):
            try:
                selected.encode("utf-8")
            except UnicodeEncodeError as error:
                raise ValueError("Ghidra JSON contains invalid Unicode") from error
            continue
        if isinstance(selected, Mapping):
            entries += len(selected)
            if entries > _HARD_MAX_JSON_ENTRIES:
                raise ValueError("Ghidra JSON exceeds the entry bound")
            for key, item in selected.items():
                if not isinstance(key, str):
                    raise ValueError("Ghidra JSON object keys must be text")
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError as error:
                    raise ValueError(
                        "Ghidra JSON contains invalid object key"
                    ) from error
                pending.append((item, depth + 1))
            continue
        if isinstance(selected, list):
            entries += len(selected)
            if entries > _HARD_MAX_JSON_ENTRIES:
                raise ValueError("Ghidra JSON exceeds the entry bound")
            pending.extend((item, depth + 1) for item in selected)
            continue
        raise ValueError("Ghidra JSON contains an unsupported value")
    return entries


def _validate_format(value: Any) -> None:
    if not isinstance(value, str) or value not in _SUPPORTED_FORMATS:
        raise ValueError("artifact_format is not supported by the Ghidra adapter")


def _validate_sha256(value: Any, name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")


def _validate_safe_text(value: Any, name: str, *, maximum_bytes: int) -> None:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{name} must be non-empty safe text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"{name} must be valid UTF-8 text") from error
    if len(encoded) > maximum_bytes:
        raise ValueError(f"{name} exceeds its byte bound")


def _validate_non_negative_integer(value: Any, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def _validate_bounded_integer(
    value: Any,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not minimum <= value <= maximum
    ):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")


def _canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ValueError("value cannot be represented as canonical JSON") from error


def _canonical_document_bytes(value: Any) -> bytes:
    return _canonical_json_bytes(value) + b"\n"


def _strict_json_loads(value: bytes) -> Any:
    def reject_constant(constant: str) -> Any:
        raise ValueError(f"non-finite JSON number: {constant}")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = item
        return result

    return json.loads(
        value,
        parse_constant=reject_constant,
        object_pairs_hook=reject_duplicates,
    )


def _failure_diagnostic(value: _CapturedDiagnostic) -> str:
    retained = value.prefix[:_FAILURE_DIAGNOSTIC_BYTES]
    return retained.decode("utf-8", errors="replace").strip()


def _output_failure_diagnostic(outcome: _ProcessOutcome) -> str:
    details: list[str] = []
    for label, captured in (
        ("Ghidra stderr tail", outcome.stderr),
        ("Ghidra stdout tail", outcome.stdout),
    ):
        rendered = _sanitised_diagnostic_tail(
            captured,
            maximum_bytes=_OUTPUT_FAILURE_STREAM_BYTES,
        )
        if rendered:
            details.append(f"{label}: {rendered}")
    return "; ".join(details)


def _sanitised_diagnostic_tail(
    value: _CapturedDiagnostic,
    *,
    maximum_bytes: int,
) -> str:
    retained = value.prefix[-maximum_bytes:]
    decoded = retained.decode("utf-8", errors="replace")
    printable = "".join(
        character if character.isprintable() else " " for character in decoded
    )
    rendered = " ".join(printable.split())
    return rendered.encode("utf-8")[:maximum_bytes].decode("utf-8", errors="ignore")


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written < 1:
            raise ValueError("could not materialise complete Ghidra document")
        offset += written


def _main() -> int:
    try:
        request_bytes = _read_regular_file(
            CONTAINER_REQUEST,
            description="Ghidra request",
            maximum_bytes=_MAX_REQUEST_BYTES,
        )
        request = _strict_json_loads(request_bytes)
        result = run_adapter(request)
        rendered = _canonical_json_bytes(result)
        # Bound the semantic envelope as well as the exporter files it embeds.
        request_limit = request["max_total_bytes"] + (
            request["max_artifacts"] * (request["max_path_bytes"] + 256)
        )
        if len(rendered) > min(
            _HARD_MAX_TOTAL_BYTES + 16 * 1024 * 1024,
            request_limit + 1024 * 1024,
        ):
            raise ValueError("Ghidra semantic result exceeds its envelope bound")
        sys.stdout.buffer.write(rendered + b"\n")
        return 0
    except Exception as error:
        message = f"Ghidra adapter failed: {type(error).__name__}: {error}"
        encoded = message.encode("utf-8", errors="replace")[:_FAILURE_DIAGNOSTIC_BYTES]
        sys.stderr.buffer.write(encoded + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = [
    "ADAPTER_NAME",
    "ADAPTER_VERSION",
    "ANALYZE_HEADLESS",
    "CONTAINER_EXPORTER",
    "CONTAINER_INPUT",
    "CONTAINER_REQUEST",
    "GHIDRA_VERSION_FILE",
    "OUTPUT_ROOT",
    "PROGRAM_ARCHIVE_FORMAT",
    "PROGRAM_ARCHIVE_NAME",
    "PROGRAM_ARCHIVE_PATH",
    "PROGRAM_ARCHIVE_VOLUME_ROOT",
    "PROJECT_ROOT",
    "REQUEST_SCHEMA",
    "RESULT_SCHEMA",
    "SUPPORTED_GHIDRA_VERSION",
    "build_command",
    "build_request",
    "materialise_result",
    "run_adapter",
    "validate_request_document",
    "validate_result_document",
]
