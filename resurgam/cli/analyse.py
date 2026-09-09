from __future__ import annotations

import argparse
import errno
import hashlib
import math
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from resurgam._json import read_json, stable_digest, write_json
from resurgam.cli.common import print_json, target_from_args
from resurgam.intelligence.analyzers import (
    NATIVE_CALL_GRAPH,
    NATIVE_CONTROL_FLOW,
    NATIVE_DECOMPILE,
    NATIVE_GHIDRA_FORMATS,
    NATIVE_PCODE,
    AnalysisLimits,
    AnalysisRequest,
    build_builtin_registry,
)
from resurgam.intelligence.artifacts import inspect_artifact
from resurgam.project import Project
from resurgam.sandbox.config import GHIDRA_OPEN_FILE_LIMIT
from resurgam.static import StaticAnalyzer
from resurgam.tooling import (
    GhidraConfiguration,
    GhidraToolRun,
    ToolExecutionLimits,
    ToolExecutor,
)
from resurgam.tooling import ghidra_v1


_GHIDRA_EXPORTER_SOURCE = (
    Path(__file__).resolve().parents[2] / "ghidra_scripts" / "ExportProgram.java"
)
_GHIDRA_DECOMPILATION_WARNING = "Ghidra decompilation status "


def run(args: argparse.Namespace) -> int:
    target = target_from_args(args)
    project = Project.for_target(args.workspace, target)
    with project.lock():
        project.initialise(target)
        output = Path(args.output or project.analysis)
        target_path = target.validated_path()
        target_sha256 = target.sha256()
        report = StaticAnalyzer().analyse(target_path, output)
        ghidra_result = (
            _analyse_with_isolated_ghidra(
                target_path,
                output,
                expected_sha256=target_sha256,
                timeout=args.ghidra_timeout,
                image=args.ghidra_image,
            )
            if args.ghidra
            else None
        )
        target.sha256()
        if args.json:
            print_json(
                {
                    "inventory": report,
                    "ghidra": (
                        ghidra_result
                        if ghidra_result is not None
                        else {"available": False, "selected": False}
                    ),
                }
            )
        else:
            print(f"Binary:       {report.format} {report.architecture}")
            print(f"Size:         {report.size} bytes")
            print(f"SHA-256:      {report.sha256}")
            print(
                "Initial scope: "
                + ("supported" if report.initial_scope_supported else "unsupported")
            )
            print(f"Artifacts:    {output}")
            if ghidra_result is None:
                print("Ghidra:       not selected")
            else:
                print(
                    f"Ghidra:       {ghidra_result['status']} via isolated "
                    f"image {ghidra_result['image_id']}"
                )
    return 0


def _analyse_with_isolated_ghidra(
    target: Path,
    output: Path,
    *,
    expected_sha256: str,
    timeout: float,
    image: str,
) -> dict[str, Any]:
    artifact_size = target.stat().st_size
    artifact = inspect_artifact(
        target,
        sha256=expected_sha256,
        size=artifact_size,
        structural=False,
    )
    artifact_format = artifact.format
    if artifact_format not in NATIVE_GHIDRA_FORMATS:
        raise ValueError(
            "Ghidra analysis supports only ELF, PE, and Mach-O artifacts; "
            f"detected {artifact_format!r}"
        )

    analysis_limits = AnalysisLimits(
        timeout_seconds=timeout,
        # Includes the worker's at-most-48 MiB semantic envelope and newline.
        max_output_bytes=50 * 1024 * 1024,
        memory_bytes=4 * 1024 * 1024 * 1024,
        max_processes=128,
    )
    exporter_sha256 = _sha256_file(_GHIDRA_EXPORTER_SOURCE)
    configuration = GhidraConfiguration(
        exporter_sha256=exporter_sha256,
        # Reserve part of the outer deadline for JVM startup and bounded
        # semantic-result collection after Ghidra's per-file analysis.
        analysis_timeout_seconds=max(1, math.floor(float(timeout) * 0.8)),
    )
    tool_limits = ToolExecutionLimits(
        timeout_seconds=timeout,
        cpu_seconds=max(1, math.ceil(float(timeout))),
        # Docker charges the private tmpfs pages to this memory limit.
        memory_bytes=analysis_limits.memory_bytes,
        pids=analysis_limits.max_processes,
        # Ghidra's OSGi Java compiler exceeds 256 descriptors while loading
        # the reviewed exporter on a clean 12.1.2 runtime.
        open_files=GHIDRA_OPEN_FILE_LIMIT,
        cpus=2.0,
        max_capture_bytes=analysis_limits.max_output_bytes,
        tmpfs_bytes=2 * 1024 * 1024 * 1024,
    )
    request = AnalysisRequest(
        artifact_sha256=expected_sha256,
        artifact_format=artifact_format,
        requested_capabilities=(
            NATIVE_CALL_GRAPH,
            NATIVE_CONTROL_FLOW,
            NATIVE_DECOMPILE,
            NATIVE_PCODE,
        ),
        explicit_analyzer="ghidra.headless",
        limits=analysis_limits,
    )
    registry = build_builtin_registry(ghidra_available=True)
    plan = registry.plan(request)
    if plan.status != "ready" or plan.selected_analyzer != "ghidra.headless":
        raise ValueError(f"Ghidra analysis route is unavailable: {plan.reason}")
    candidate = next(item for item in plan.candidates if item.name == "ghidra.headless")
    metadata = next(
        registration.metadata
        for registration in registry.analyzers
        if registration.metadata.name == "ghidra.headless"
    )
    source_reference = f"sha256:{expected_sha256}"
    with tempfile.TemporaryDirectory(prefix="resurgam-ghidra-transfer-") as directory:
        program_archive = Path(directory) / ghidra_v1.PROGRAM_ARCHIVE_NAME
        tool_run = ToolExecutor(image=image, limits=tool_limits).run_ghidra(
            target,
            program_archive=program_archive,
            expected_sha256=expected_sha256,
            artifact_format=artifact_format,
            source_reference=source_reference,
            analysis_request_sha256=request.digest,
            analysis_plan_sha256=plan.digest,
            analyzer_metadata_sha256=candidate.metadata_sha256,
            configuration=configuration,
        )
        _validate_ghidra_tool_binding(
            tool_run,
            artifact_sha256=expected_sha256,
            artifact_size=artifact_size,
            source_reference=source_reference,
            request=request,
            plan_sha256=plan.digest,
            analyzer_name=candidate.name,
            analyzer_version=candidate.version,
            analyzer_metadata_sha256=candidate.metadata_sha256,
            configuration=configuration,
            limits=tool_limits,
            image=image,
        )
        receipt_path = _publish_digest_document(
            output / "receipts",
            tool_run.receipt.to_dict(),
            expected_sha256=tool_run.receipt.digest,
        )
        if not tool_run.complete or tool_run.result is None:
            raise ValueError(
                "isolated Ghidra analysis failed: "
                f"{tool_run.receipt.reason or 'unknown failure'} "
                f"(receipt sha256:{tool_run.receipt.digest} at {receipt_path})"
            )

        materialised = _materialise_content_addressed_result(
            tool_run.result,
            output / "ghidra" / "sha256",
            program_archive=program_archive,
            result_sha256=tool_run.receipt.output_sha256,
            expected_sha256=expected_sha256,
            expected_size=artifact_size,
            expected_source_reference=source_reference,
            artifact_format=artifact_format,
            configuration=configuration,
        )
        partial = any(
            warning.startswith(_GHIDRA_DECOMPILATION_WARNING)
            for warning in tool_run.result["warnings"]
        )
        archive_record = {
            **tool_run.result["program_archive"],
            "path": materialised[ghidra_v1.PROGRAM_ARCHIVE_NAME]
            .relative_to(output)
            .as_posix(),
        }
        return {
            "selected": True,
            "available": True,
            "status": "partial" if partial else "complete",
            "analyzer": metadata.to_dict(),
            "configuration": configuration.to_dict(),
            "request": request.to_dict(),
            "plan": plan.to_dict(),
            "image": tool_run.receipt.isolation.image,
            "image_id": tool_run.receipt.isolation.image_id,
            "isolated": True,
            "receipt_sha256": tool_run.receipt.digest,
            "receipt_path": receipt_path.relative_to(output).as_posix(),
            "output_sha256": tool_run.receipt.output_sha256,
            "program_archive": archive_record,
            "artifacts": [
                path.relative_to(output).as_posix()
                for path in sorted(materialised.values())
            ],
            "warnings": list(tool_run.receipt.warnings),
        }


def _validate_ghidra_tool_binding(
    run: GhidraToolRun,
    *,
    artifact_sha256: str,
    artifact_size: int,
    source_reference: str,
    request: AnalysisRequest,
    plan_sha256: str,
    analyzer_name: str,
    analyzer_version: str,
    analyzer_metadata_sha256: str,
    configuration: GhidraConfiguration,
    limits: ToolExecutionLimits,
    image: str,
) -> None:
    if not isinstance(run, GhidraToolRun):
        raise TypeError("tool executor returned an unknown Ghidra run type")
    receipt = run.receipt
    expected = {
        "adapter_name": analyzer_name,
        "adapter_version": analyzer_version,
        "adapter_sha256": _sha256_file(Path(ghidra_v1.__file__).resolve()),
        "artifact_sha256": artifact_sha256,
        "artifact_format": request.artifact_format,
        "artifact_size": artifact_size,
        "analysis_request_sha256": request.digest,
        "analysis_plan_sha256": plan_sha256,
        "analyzer_metadata_sha256": analyzer_metadata_sha256,
        "request_sha256": stable_digest(
            configuration.request(
                source_reference=source_reference,
                artifact_sha256=artifact_sha256,
                artifact_format=request.artifact_format,
                artifact_size=artifact_size,
            )
        ),
        "configuration_sha256": configuration.digest,
        "limits_sha256": limits.digest,
    }
    mismatches = [
        name for name, value in expected.items() if getattr(receipt, name) != value
    ]
    if receipt.isolation.image != image:
        mismatches.append("isolation.image")
    if receipt.isolation.profile != "ghidra-export-v2":
        mismatches.append("isolation.profile")
    if receipt.isolation.filesystem_scope != (
        "adapter",
        "exporter",
        "input",
        "output",
        "request",
    ):
        mismatches.append("isolation.filesystem_scope")
    if mismatches:
        raise ValueError(
            "isolated Ghidra receipt is not bound to the routed call: "
            + ", ".join(sorted(mismatches))
        )
    if run.result is not None:
        validated = ghidra_v1.validate_result_document(
            run.result,
            expected_sha256=artifact_sha256,
            expected_size=artifact_size,
            expected_source_reference=source_reference,
            expected_format=request.artifact_format,
            expected_exporter_sha256=configuration.exporter_sha256,
            expected_ghidra_version=configuration.ghidra_version,
            expected_limits={
                "max_artifacts": configuration.max_artifacts,
                "max_document_bytes": configuration.max_document_bytes,
                "max_total_bytes": configuration.max_total_bytes,
                "max_program_bytes": configuration.max_program_bytes,
                "max_path_bytes": configuration.max_path_bytes,
            },
        )
        if validated != run.result:
            raise ValueError("isolated Ghidra result changed during validation")
        if receipt.output_sha256 != stable_digest(validated):
            raise ValueError("isolated Ghidra result no longer matches its receipt")


def _materialise_content_addressed_result(
    result: dict[str, Any],
    root: Path,
    *,
    program_archive: Path,
    result_sha256: str | None,
    expected_sha256: str,
    expected_size: int,
    expected_source_reference: str,
    artifact_format: str,
    configuration: GhidraConfiguration,
) -> dict[str, Path]:
    if result_sha256 is None or stable_digest(result) != result_sha256:
        raise ValueError("Ghidra result does not match its tool receipt")
    destination = root / result_sha256[:2] / result_sha256
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".resurgam-ghidra-",
        dir=destination.parent,
    ) as directory:
        staged = Path(directory) / "result"
        staged_paths = ghidra_v1.materialise_result(
            result,
            staged,
            program_archive=program_archive,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            expected_source_reference=expected_source_reference,
            expected_format=artifact_format,
            expected_exporter_sha256=configuration.exporter_sha256,
            expected_ghidra_version=configuration.ghidra_version,
            expected_limits={
                "max_artifacts": configuration.max_artifacts,
                "max_document_bytes": configuration.max_document_bytes,
                "max_total_bytes": configuration.max_total_bytes,
                "max_program_bytes": configuration.max_program_bytes,
                "max_path_bytes": configuration.max_path_bytes,
            },
        )
        if destination.exists():
            _require_matching_directories(
                staged,
                destination,
                max_entries=configuration.max_artifacts * 2 + 16,
                max_bytes=(
                    configuration.max_total_bytes + configuration.max_program_bytes
                ),
            )
        else:
            try:
                staged.rename(destination)
            except OSError as error:
                if error.errno not in {errno.EEXIST, errno.ENOTEMPTY}:
                    raise
                _require_matching_directories(
                    staged,
                    destination,
                    max_entries=configuration.max_artifacts * 2 + 16,
                    max_bytes=(
                        configuration.max_total_bytes + configuration.max_program_bytes
                    ),
                )
    return {
        relative: destination.joinpath(*Path(relative).parts)
        for relative in staged_paths
    }


def _require_matching_directories(
    expected: Path,
    observed: Path,
    *,
    max_entries: int,
    max_bytes: int,
) -> None:
    if _directory_manifest(
        expected,
        max_entries=max_entries,
        max_bytes=max_bytes,
    ) != _directory_manifest(
        observed,
        max_entries=max_entries,
        max_bytes=max_bytes,
    ):
        raise ValueError("published Ghidra result does not match the tool output")


def _directory_manifest(
    root: Path,
    *,
    max_entries: int,
    max_bytes: int,
) -> dict[str, tuple[str, int, str | None]]:
    root_status = root.lstat()
    if stat.S_ISLNK(root_status.st_mode) or not stat.S_ISDIR(root_status.st_mode):
        raise ValueError("Ghidra result root must be a real directory")
    manifest: dict[str, tuple[str, int, str | None]] = {}
    stack = [root]
    total_bytes = 0
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(manifest) >= max_entries:
                    raise ValueError("Ghidra result tree exceeds its entry bound")
                path = Path(entry.path)
                relative = path.relative_to(root).as_posix()
                status = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(status.st_mode):
                    raise ValueError("Ghidra result tree cannot contain symlinks")
                if stat.S_ISDIR(status.st_mode):
                    manifest[relative] = ("directory", 0, None)
                    stack.append(path)
                elif stat.S_ISREG(status.st_mode):
                    if status.st_nlink != 1:
                        raise ValueError(
                            "Ghidra result tree cannot contain hard-linked files"
                        )
                    total_bytes += status.st_size
                    if total_bytes > max_bytes:
                        raise ValueError("Ghidra result tree exceeds its byte bound")
                    manifest[relative] = (
                        "file",
                        status.st_size,
                        _sha256_file(
                            path,
                            max_bytes=status.st_size,
                            expected_size=status.st_size,
                        ),
                    )
                else:
                    raise ValueError(
                        "Ghidra result tree contains a special filesystem entry"
                    )
    return manifest


def _publish_digest_document(
    root: Path,
    value: dict[str, Any],
    *,
    expected_sha256: str,
) -> Path:
    if stable_digest(value) != expected_sha256:
        raise ValueError("document does not match its expected digest")
    destination = root / "sha256" / expected_sha256[:2] / f"{expected_sha256}.json"
    if destination.exists():
        status = destination.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise ValueError("published digest document must be a regular file")
        existing = read_json(destination)
        if stable_digest(existing) != expected_sha256:
            raise ValueError("published digest document failed integrity validation")
        return destination
    write_json(destination, value)
    return destination


def _sha256_file(
    path: Path,
    *,
    max_bytes: int | None = None,
    expected_size: int | None = None,
) -> str:
    before_path = path.lstat()
    if stat.S_ISLNK(before_path.st_mode) or not stat.S_ISREG(before_path.st_mode):
        raise ValueError(f"digest source must be a regular non-symlink file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    digest = hashlib.sha256()
    total_bytes = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or _file_identity(before) != _file_identity(
            before_path
        ):
            raise ValueError(f"digest source changed before it was opened: {path}")
        if expected_size is not None and before.st_size != expected_size:
            raise ValueError(f"digest source has an unexpected size: {path}")
        if max_bytes is not None and before.st_size > max_bytes:
            raise ValueError(f"digest source exceeds its byte bound: {path}")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total_bytes += len(chunk)
            if max_bytes is not None and total_bytes > max_bytes:
                raise ValueError(f"digest source exceeds its byte bound: {path}")
            digest.update(chunk)
        after = os.fstat(descriptor)
        if _file_identity(after) != _file_identity(before):
            raise ValueError(f"digest source changed while it was read: {path}")
        if expected_size is not None and total_bytes != expected_size:
            raise ValueError(f"digest source has an unexpected size: {path}")
    finally:
        os.close(descriptor)
    return digest.hexdigest()


def _file_identity(status: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )
