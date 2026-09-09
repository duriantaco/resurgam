"""Verified handoff from immutable case evidence to Ghidra's native desktop UI."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from resurgam._json import (
    atomic_write_text,
    canonical_json,
    stable_digest,
    strict_json_loads,
)
from resurgam._subprocess import ProcessCaptureError, run_bounded_process
from resurgam.intelligence.analysis_store import AnalysisStore
from resurgam.intelligence.case import CaseStore
from resurgam.tooling.ghidra_v1 import (
    PROGRAM_ARCHIVE_FORMAT,
    PROGRAM_ARCHIVE_NAME,
    SUPPORTED_GHIDRA_VERSION,
)


HANDOFF_SCHEMA = "resurgam.ghidra-desktop-handoff.v1"
RESULTS_SCHEMA = "resurgam.ghidra-results.v2"
_PROJECT_NAME = "resurgam"
_HANDOFF_NAME = ".resurgam-ghidra-handoff.json"
_RESULTS_NAME = ".resurgam-results.json"
_RESULTS_DIGEST_NAME = ".resurgam-results.sha256"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_READ_BYTES = 1024 * 1024
_MAX_PROPERTIES_BYTES = 128 * 1024
_MAX_HANDOFF_BYTES = 64 * 1024
_MAX_RESULTS_BYTES = 64 * 1024 * 1024
_MAX_RESULTS_RECORDS = 100_000
_MAX_DIAGNOSTIC_BYTES = 1024 * 1024
_RESULT_COUNT_NAMES = frozenset(
    {
        "entities",
        "relationships",
        "observations",
        "findings",
        "finding_entity_links",
        "finding_evidence_links",
        "entity_evidence_links",
        "relationship_evidence_links",
        "subjects",
        "claims",
        "coverage",
        "subject_entity_links",
        "claim_evidence_links",
        "coverage_evidence_links",
    }
)


def open_case_ghidra(
    case: CaseStore,
    *,
    analysis_reference: str | None = None,
    ghidra_home: Path | None = None,
    project_directory: Path | None = None,
    prepare_only: bool = False,
) -> dict[str, Any]:
    """Verify one Ghidra publication, import its GZF, and launch Ghidra."""

    if not isinstance(case, CaseStore):
        raise TypeError("case must be an open CaseStore")
    if analysis_reference is not None and (
        not isinstance(analysis_reference, str) or not analysis_reference.strip()
    ):
        raise ValueError("analysis reference must be non-empty text")
    if type(prepare_only) is not bool:
        raise TypeError("prepare_only must be a boolean")

    with case.transaction():
        graph = case.export_graph()
        knowledge = case.export_intelligence()
        summary = case.summary()
    selected = _select_analysis(graph, analysis_reference)
    properties = _mapping(selected["properties"], "analysis properties")
    artifact_sha256 = _digest(
        properties.get("artifact_sha256"),
        "analysis artifact",
    )
    result_sha256 = _digest(properties.get("result_sha256"), "analysis result")
    archive, expected_ghidra_version = _verify_program_archive(
        case,
        properties=properties,
        result_sha256=result_sha256,
    )
    installation = _resolve_ghidra_installation(
        ghidra_home,
        expected_version=expected_ghidra_version,
    )

    destination = _project_destination(
        case,
        result_sha256=result_sha256,
        requested=project_directory,
    )
    project_file = destination / f"{_PROJECT_NAME}.gpr"
    results_payload, results_record = _build_results_snapshot(
        case_slug=case.slug,
        selected_analysis_id=str(selected["id"]),
        artifact_sha256=artifact_sha256,
        result_sha256=result_sha256,
        summary=summary,
        graph=graph,
        knowledge=knowledge,
    )
    handoff = {
        "schema_version": HANDOFF_SCHEMA,
        "case_slug": case.slug,
        "analysis_id": selected["id"],
        "artifact_sha256": artifact_sha256,
        "result_sha256": result_sha256,
        "program_archive": {
            "format": PROGRAM_ARCHIVE_FORMAT,
            "path": str(archive["path"]),
            "size": archive["size"],
            "sha256": archive["sha256"],
        },
        "ghidra": {
            "home": str(installation["home"]),
            "version": installation["version"],
        },
        "project": {
            "directory": str(destination),
            "name": _PROJECT_NAME,
            "path": str(project_file),
        },
        "results": results_record,
    }
    created = _prepare_project(
        destination,
        archive=Path(archive["path"]),
        analyze_headless=Path(installation["analyze_headless"]),
        expected_handoff=handoff,
        results_payload=results_payload,
    )

    launched = False
    pid: int | None = None
    if not prepare_only:
        environment = os.environ.copy()
        environment["RESURGAM_GHIDRA_RESULTS"] = str(destination / _RESULTS_NAME)
        environment["RESURGAM_GHIDRA_RESULTS_SHA256"] = str(
            results_record["sha256"]
        )
        environment["RESURGAM_ASSISTANT_PYTHON"] = sys.executable
        environment["RESURGAM_ASSISTANT_PACKAGE_ROOT"] = str(
            Path(__file__).resolve().parent.parent
        )
        environment["RESURGAM_ASSISTANT_WORKSPACE"] = str(case.root.parent.parent)
        environment["RESURGAM_ASSISTANT_CASE"] = case.slug
        environment["RESURGAM_ASSISTANT_ANALYSIS"] = str(selected["id"])
        environment["RESURGAM_ASSISTANT_ARTIFACT_SHA256"] = artifact_sha256
        process = subprocess.Popen(
            [str(installation["ghidra_run"]), str(project_file)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
            env=environment,
        )
        pid = process.pid
        launched = True

    return {
        "schema_version": HANDOFF_SCHEMA,
        "status": "launched" if launched else "prepared",
        "created": created,
        "launched": launched,
        "pid": pid,
        "case_slug": case.slug,
        "analysis_id": selected["id"],
        "artifact_sha256": artifact_sha256,
        "result_sha256": result_sha256,
        "ghidra_version": installation["version"],
        "program_archive": str(archive["path"]),
        "project_directory": str(destination),
        "project_file": str(project_file),
        "results_file": str(destination / _RESULTS_NAME),
        "results_sha256": results_record["sha256"],
        "results_counts": results_record["counts"],
    }


def _build_results_snapshot(
    *,
    case_slug: str,
    selected_analysis_id: str,
    artifact_sha256: str,
    result_sha256: str,
    summary: Mapping[str, Any],
    graph: Mapping[str, Any],
    knowledge: Mapping[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    """Create the complete, bounded case snapshot consumed by the Ghidra plugin."""

    graph_record = dict(graph)
    knowledge_record = dict(knowledge)
    summary_record = dict(summary)
    counts = _results_counts(graph_record, knowledge_record)
    if sum(counts.values()) > _MAX_RESULTS_RECORDS:
        raise ValueError(
            "case exceeds the native Ghidra results record bound "
            f"({_MAX_RESULTS_RECORDS})"
        )
    payload = {
        "schema_version": RESULTS_SCHEMA,
        "case_slug": case_slug,
        "selected_analysis_id": selected_analysis_id,
        "artifact_sha256": artifact_sha256,
        "analysis_result_sha256": result_sha256,
        "summary": summary_record,
        "graph_sha256": stable_digest(graph_record),
        "knowledge_sha256": stable_digest(knowledge_record),
        "graph": graph_record,
        "knowledge": knowledge_record,
    }
    rendered = (canonical_json(payload) + "\n").encode("utf-8")
    if len(rendered) > _MAX_RESULTS_BYTES:
        raise ValueError(
            "case exceeds the native Ghidra results byte bound "
            f"({_MAX_RESULTS_BYTES})"
        )
    sha256 = hashlib.sha256(rendered).hexdigest()
    return rendered, {
        "schema_version": RESULTS_SCHEMA,
        "path": _RESULTS_NAME,
        "size": len(rendered),
        "sha256": sha256,
        "graph_sha256": payload["graph_sha256"],
        "knowledge_sha256": payload["knowledge_sha256"],
        "counts": counts,
    }


def _results_counts(
    graph: Mapping[str, Any],
    knowledge: Mapping[str, Any],
) -> dict[str, int]:
    graph_links = _mapping(graph.get("evidence_links"), "graph evidence links")
    knowledge_links = _mapping(knowledge.get("links"), "knowledge links")
    findings = graph.get("findings")
    if not isinstance(findings, list):
        raise ValueError("case snapshot findings must be an array")
    finding_entity_links = 0
    finding_evidence_links = 0
    for value in findings:
        finding = _mapping(value, "case snapshot finding")
        entity_ids = finding.get("entity_ids")
        evidence_ids = finding.get("evidence_ids")
        if not isinstance(entity_ids, list) or not isinstance(evidence_ids, list):
            raise ValueError("case snapshot finding links must be arrays")
        finding_entity_links += len(entity_ids)
        finding_evidence_links += len(evidence_ids)
    collections = {
        "entities": graph.get("entities"),
        "relationships": graph.get("relationships"),
        "observations": graph.get("observations"),
        "findings": findings,
        "entity_evidence_links": graph_links.get("entities"),
        "relationship_evidence_links": graph_links.get("relationships"),
        "subjects": knowledge.get("subjects"),
        "claims": knowledge.get("claims"),
        "coverage": knowledge.get("coverage"),
        "subject_entity_links": knowledge_links.get("subject_entities"),
        "claim_evidence_links": knowledge_links.get("claim_evidence"),
        "coverage_evidence_links": knowledge_links.get("coverage_evidence"),
    }
    counts: dict[str, int] = {}
    for name, value in collections.items():
        if not isinstance(value, list):
            raise ValueError(f"case snapshot {name} must be an array")
        counts[name] = len(value)
    counts["finding_entity_links"] = finding_entity_links
    counts["finding_evidence_links"] = finding_evidence_links
    counts = {name: counts[name] for name in sorted(counts)}
    if set(counts) != _RESULT_COUNT_NAMES:
        raise ValueError("case snapshot result count fields are incomplete")
    return counts


def _select_analysis(
    graph: Mapping[str, Any],
    reference: str | None,
) -> dict[str, Any]:
    candidates: list[dict[str, Any]] = []
    for value in graph.get("entities", []):
        if not isinstance(value, Mapping) or value.get("kind") != "analysis":
            continue
        properties = value.get("properties")
        if not isinstance(properties, Mapping):
            continue
        ghidra = properties.get("ghidra")
        if (
            isinstance(ghidra, Mapping)
            and ghidra.get("selected") is True
            and ghidra.get("available") is True
            and isinstance(ghidra.get("program_archive"), Mapping)
        ):
            candidates.append(dict(value))
    candidates.sort(key=lambda item: str(item.get("id", "")))
    if reference is not None:
        matches = [
            item
            for item in candidates
            if reference
            in (
                item.get("id"),
                item.get("key"),
                _mapping(item.get("properties"), "analysis properties").get(
                    "result_sha256"
                ),
            )
        ]
        if len(matches) != 1:
            raise ValueError(
                "analysis reference does not select exactly one native Ghidra result"
            )
        return matches[0]
    if not candidates:
        raise ValueError("case has no analysis containing a native Ghidra archive")
    if len(candidates) != 1:
        raise ValueError(
            "case has multiple native Ghidra analyses; select one with --analysis"
        )
    return candidates[0]


def _verify_program_archive(
    case: CaseStore,
    *,
    properties: Mapping[str, Any],
    result_sha256: str,
) -> tuple[dict[str, Any], str]:
    output_relative = _safe_relative_path(properties.get("output_path"), "output path")
    expected_output = PurePosixPath(
        "analysis", "sha256", result_sha256[:2], result_sha256
    )
    if output_relative != expected_output:
        raise ValueError("analysis output path does not match its result digest")
    publication = case.root.joinpath(*output_relative.parts)
    publication_status = publication.lstat()
    if (
        stat.S_ISLNK(publication_status.st_mode)
        or not stat.S_ISDIR(publication_status.st_mode)
        or publication_status.st_mode & 0o222
    ):
        raise ValueError("analysis publication is not an immutable directory")

    expected_manifest_sha256 = _digest(
        properties.get("output_sha256"),
        "analysis output manifest",
    )
    manifest = AnalysisStore(case.root / "analysis").manifest(publication)
    if manifest.digest != expected_manifest_sha256:
        raise ValueError("analysis publication no longer matches its manifest")

    ghidra = _mapping(properties.get("ghidra"), "Ghidra analysis record")
    archive_record = _mapping(
        ghidra.get("program_archive"),
        "Ghidra program archive record",
    )
    if set(archive_record) != {"format", "path", "size", "sha256"}:
        raise ValueError("Ghidra program archive record has invalid fields")
    if archive_record.get("format") != PROGRAM_ARCHIVE_FORMAT:
        raise ValueError("Ghidra program archive has an unsupported format")
    if archive_record.get("path") != f"ghidra/{PROGRAM_ARCHIVE_NAME}":
        raise ValueError("Ghidra program archive has an unexpected path")
    size = archive_record.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise ValueError("Ghidra program archive has an invalid size")
    sha256 = _digest(archive_record.get("sha256"), "Ghidra program archive")
    archive_path = publication / "ghidra" / PROGRAM_ARCHIVE_NAME
    archive_size, archive_sha256 = _hash_regular_file(archive_path)
    if archive_size != size or archive_sha256 != sha256:
        raise ValueError("Ghidra program archive no longer matches its record")
    archive_status = archive_path.lstat()
    if archive_status.st_mode & 0o222:
        raise ValueError("Ghidra program archive is not immutable")

    analyzer = _mapping(ghidra.get("analyzer"), "Ghidra analyzer record")
    version = analyzer.get("ghidra_version")
    if version != SUPPORTED_GHIDRA_VERSION:
        raise ValueError("analysis requires an unsupported Ghidra version")
    return {
        "path": archive_path,
        "size": archive_size,
        "sha256": archive_sha256,
    }, version


def _resolve_ghidra_installation(
    requested: Path | None,
    *,
    expected_version: str,
) -> dict[str, Path | str]:
    selected: Path | None = None
    if requested is not None:
        selected = Path(requested).expanduser()
    else:
        environment_home = os.environ.get("GHIDRA_HOME") or os.environ.get(
            "GHIDRA_INSTALL_DIR"
        )
        if environment_home:
            selected = Path(environment_home).expanduser()
        else:
            executable = shutil.which("ghidraRun")
            if executable:
                selected = Path(executable).resolve(strict=True).parent
    if selected is None:
        raise ValueError(
            "Ghidra was not found; install Ghidra 12.1.2 or pass --ghidra-home"
        )
    try:
        home = selected.resolve(strict=True)
    except OSError as error:
        raise ValueError("Ghidra home does not exist") from error
    if not home.is_dir():
        raise ValueError("Ghidra home must be a directory")
    analyze_headless = home / "support" / "analyzeHeadless"
    ghidra_run = home / "ghidraRun"
    properties = home / "Ghidra" / "application.properties"
    for path, description in (
        (analyze_headless, "analyzeHeadless"),
        (ghidra_run, "ghidraRun"),
    ):
        status = path.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise ValueError(f"Ghidra {description} must be a regular file")
        if not os.access(path, os.X_OK):
            raise ValueError(f"Ghidra {description} is not executable")
    version = _application_version(properties)
    if version != expected_version:
        raise ValueError(
            f"analysis requires Ghidra {expected_version}, but {version} was found"
        )
    return {
        "home": home,
        "version": version,
        "analyze_headless": analyze_headless,
        "ghidra_run": ghidra_run,
    }


def _application_version(path: Path) -> str:
    payload = _read_regular_file(path, maximum_bytes=_MAX_PROPERTIES_BYTES)
    try:
        rendered = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Ghidra application properties are not UTF-8") from error
    values: list[str] = []
    for line in rendered.splitlines():
        selected = line.strip()
        if not selected or selected.startswith("#") or "=" not in selected:
            continue
        key, value = selected.split("=", 1)
        if key.strip() == "application.version":
            values.append(value.strip())
    if len(values) != 1 or not values[0]:
        raise ValueError("Ghidra application version is unavailable")
    return values[0]


def _project_destination(
    case: CaseStore,
    *,
    result_sha256: str,
    requested: Path | None,
) -> Path:
    selected = (
        Path(requested).expanduser()
        if requested is not None
        else case.root / "workspaces" / "ghidra" / result_sha256
    )
    if not selected.is_absolute():
        selected = Path.cwd() / selected
    selected = Path(os.path.abspath(selected))
    if not selected.name:
        raise ValueError("Ghidra project destination must name a directory")
    roots: list[Path] = []
    for name in ("analysis", "artifacts", "raw"):
        lexical = Path(os.path.abspath(case.root / name))
        roots.append(lexical)
        try:
            resolved = lexical.resolve(strict=True)
        except OSError:
            continue
        if resolved != lexical:
            roots.append(resolved)
    protected_roots = tuple(roots)
    if _inside_protected_root(selected, protected_roots):
        raise ValueError("mutable Ghidra projects cannot live inside case evidence")
    resolved_parent = _prepare_project_parent(
        selected.parent,
        protected_roots=protected_roots,
    )
    destination = resolved_parent / selected.name
    if _inside_protected_root(destination, protected_roots):
        raise ValueError("mutable Ghidra projects cannot live inside case evidence")
    return destination


def _prepare_project_parent(
    parent: Path,
    *,
    protected_roots: tuple[Path, ...],
) -> Path:
    missing: list[str] = []
    cursor = parent
    while True:
        try:
            status = cursor.lstat()
        except FileNotFoundError:
            if not cursor.name:
                raise ValueError("Ghidra project destination parent is unavailable")
            missing.append(cursor.name)
            cursor = cursor.parent
            continue
        except OSError as error:
            raise ValueError(
                "Ghidra project destination parent cannot be inspected"
            ) from error
        if stat.S_ISLNK(status.st_mode):
            try:
                cursor = cursor.resolve(strict=True)
                status = cursor.lstat()
            except OSError as error:
                raise ValueError(
                    "Ghidra project destination parent symlink is unavailable"
                ) from error
        if not stat.S_ISDIR(status.st_mode):
            raise ValueError("Ghidra project destination parent must be a directory")
        break

    resolved = cursor.resolve(strict=True)
    if _inside_protected_root(resolved, protected_roots):
        raise ValueError("mutable Ghidra projects cannot live inside case evidence")
    for name in reversed(missing):
        candidate = resolved / name
        try:
            candidate.mkdir(mode=0o700)
        except FileExistsError:
            status = candidate.lstat()
            if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
                raise ValueError(
                    "Ghidra project destination parent changed while it was prepared"
                )
        except OSError as error:
            raise ValueError(
                "Ghidra project destination parent could not be created"
            ) from error
        resolved = candidate.resolve(strict=True)
        if _inside_protected_root(resolved, protected_roots):
            raise ValueError("mutable Ghidra projects cannot live inside case evidence")
    return resolved


def _inside_protected_root(path: Path, roots: tuple[Path, ...]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _prepare_project(
    destination: Path,
    *,
    archive: Path,
    analyze_headless: Path,
    expected_handoff: Mapping[str, Any],
    results_payload: bytes,
) -> bool:
    handoff_path = destination / _HANDOFF_NAME
    project_file = destination / f"{_PROJECT_NAME}.gpr"
    if destination.exists() or destination.is_symlink():
        status = destination.lstat()
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise ValueError("Ghidra project destination must be a real directory")
        observed = _read_handoff(handoff_path)
        if _handoff_binding(observed) != _handoff_binding(expected_handoff):
            raise ValueError(
                "existing Ghidra project is not bound to this analysis publication"
            )
        _verify_project_files(project_file)
        _refresh_results_snapshot(
            destination,
            observed_handoff=observed,
            expected_handoff=expected_handoff,
            results_payload=results_payload,
        )
        return False

    with tempfile.TemporaryDirectory(
        prefix=f".{destination.name}-",
        dir=destination.parent,
    ) as directory:
        staging = Path(directory)
        try:
            process = run_bounded_process(
                [
                    str(analyze_headless),
                    str(staging),
                    _PROJECT_NAME,
                    "-import",
                    str(archive),
                    "-noanalysis",
                ],
                timeout=600,
                max_capture_bytes=_MAX_DIAGNOSTIC_BYTES,
            )
        except (OSError, ProcessCaptureError) as error:
            raise ValueError("Ghidra project import could not be started") from error
        if process.timed_out:
            raise ValueError("Ghidra project import timed out")
        if process.returncode != 0:
            diagnostic = _diagnostic(process.stderr.prefix or process.stdout.prefix)
            suffix = f": {diagnostic}" if diagnostic else ""
            raise ValueError(
                f"Ghidra could not import the native program archive{suffix}"
            )
        _verify_project_files(staging / f"{_PROJECT_NAME}.gpr")
        _write_results_snapshot(
            staging,
            results_payload=results_payload,
            results_record=_mapping(
                expected_handoff.get("results"),
                "Ghidra results record",
            ),
            replace=False,
        )
        _write_handoff(staging / _HANDOFF_NAME, expected_handoff)
        try:
            staging.rename(destination)
        except FileExistsError as error:
            raise ValueError(
                "Ghidra project destination was created concurrently"
            ) from error
    _verify_project_files(project_file)
    return True


def _handoff_binding(value: Mapping[str, Any]) -> dict[str, Any]:
    binding = dict(value)
    binding.pop("results", None)
    return binding


def _refresh_results_snapshot(
    destination: Path,
    *,
    observed_handoff: Mapping[str, Any],
    expected_handoff: Mapping[str, Any],
    results_payload: bytes,
) -> None:
    observed_record = observed_handoff.get("results")
    if observed_record is not None:
        _verify_results_snapshot(
            destination,
            _mapping(observed_record, "existing Ghidra results record"),
        )
    expected_record = _mapping(
        expected_handoff.get("results"),
        "Ghidra results record",
    )
    if observed_record == expected_record:
        return
    _write_results_snapshot(
        destination,
        results_payload=results_payload,
        results_record=expected_record,
        replace=True,
    )
    atomic_write_text(
        destination / _HANDOFF_NAME,
        canonical_json(expected_handoff) + "\n",
        mode=0o600,
    )


def _write_results_snapshot(
    destination: Path,
    *,
    results_payload: bytes,
    results_record: Mapping[str, Any],
    replace: bool,
) -> None:
    _validate_results_record(results_record)
    if (
        len(results_payload) != results_record["size"]
        or hashlib.sha256(results_payload).hexdigest() != results_record["sha256"]
    ):
        raise ValueError("Ghidra results payload does not match its record")
    results_path = destination / _RESULTS_NAME
    digest_path = destination / _RESULTS_DIGEST_NAME
    for path in (results_path, digest_path):
        try:
            status = path.lstat()
        except FileNotFoundError:
            continue
        if not replace:
            raise ValueError("Ghidra results snapshot already exists")
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise ValueError("Ghidra results snapshot path must be a regular file")
    rendered = results_payload.decode("utf-8")
    atomic_write_text(results_path, rendered, mode=0o600)
    atomic_write_text(
        digest_path,
        f"{results_record['sha256']}\n",
        mode=0o600,
    )


def _verify_results_snapshot(
    destination: Path,
    record: Mapping[str, Any],
) -> None:
    _validate_results_record(record)
    payload = _read_regular_file(
        destination / _RESULTS_NAME,
        maximum_bytes=_MAX_RESULTS_BYTES,
    )
    if len(payload) != record["size"]:
        raise ValueError("existing Ghidra results snapshot size changed")
    if hashlib.sha256(payload).hexdigest() != record["sha256"]:
        raise ValueError("existing Ghidra results snapshot digest changed")
    digest = _read_regular_file(
        destination / _RESULTS_DIGEST_NAME,
        maximum_bytes=128,
    )
    try:
        rendered_digest = digest.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise ValueError("existing Ghidra results digest is invalid") from error
    if rendered_digest != record["sha256"]:
        raise ValueError("existing Ghidra results digest does not match its record")


def _validate_results_record(value: Mapping[str, Any]) -> None:
    expected_fields = {
        "schema_version",
        "path",
        "size",
        "sha256",
        "graph_sha256",
        "knowledge_sha256",
        "counts",
    }
    if set(value) != expected_fields:
        raise ValueError("Ghidra results record has invalid fields")
    if value.get("schema_version") != RESULTS_SCHEMA:
        raise ValueError("Ghidra results record has an unsupported schema")
    if value.get("path") != _RESULTS_NAME:
        raise ValueError("Ghidra results record has an unexpected path")
    size = value.get("size")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 1 <= size <= _MAX_RESULTS_BYTES
    ):
        raise ValueError("Ghidra results record has an invalid size")
    _digest(value.get("sha256"), "Ghidra results snapshot")
    _digest(value.get("graph_sha256"), "Ghidra results graph")
    _digest(value.get("knowledge_sha256"), "Ghidra results knowledge")
    counts = _mapping(value.get("counts"), "Ghidra results counts")
    if set(counts) != _RESULT_COUNT_NAMES or any(
        not isinstance(count, int) or isinstance(count, bool) or count < 0
        for count in counts.values()
    ):
        raise ValueError("Ghidra results record has invalid counts")
    if sum(counts.values()) > _MAX_RESULTS_RECORDS:
        raise ValueError("Ghidra results record exceeds its record bound")


def _verify_project_files(project_file: Path) -> None:
    status = project_file.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError("Ghidra project file is unavailable")
    repository = project_file.with_suffix(".rep")
    repository_status = repository.lstat()
    if stat.S_ISLNK(repository_status.st_mode) or not stat.S_ISDIR(
        repository_status.st_mode
    ):
        raise ValueError("Ghidra project repository is unavailable")


def _write_handoff(path: Path, value: Mapping[str, Any]) -> None:
    rendered = (canonical_json(value) + "\n").encode("utf-8")
    if len(rendered) > _MAX_HANDOFF_BYTES:
        raise ValueError("Ghidra handoff record exceeds its byte bound")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        offset = 0
        while offset < len(rendered):
            written = os.write(descriptor, rendered[offset:])
            if written < 1:
                raise OSError("short write while creating Ghidra handoff")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_handoff(path: Path) -> dict[str, Any]:
    payload = _read_regular_file(path, maximum_bytes=_MAX_HANDOFF_BYTES)
    try:
        value = strict_json_loads(payload)
    except (UnicodeError, ValueError) as error:
        raise ValueError("existing Ghidra handoff record is invalid") from error
    if not isinstance(value, Mapping):
        raise ValueError("existing Ghidra handoff record must be an object")
    return dict(value)


def _hash_regular_file(path: Path) -> tuple[int, str]:
    descriptor, before = _open_regular_file(path)
    digest = hashlib.sha256()
    try:
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(_READ_BYTES, remaining))
            if not chunk:
                raise ValueError("Ghidra program archive was truncated while hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if _identity(before) != _identity(after):
            raise ValueError("Ghidra program archive changed while hashing")
    finally:
        os.close(descriptor)
    return before.st_size, digest.hexdigest()


def _read_regular_file(path: Path, *, maximum_bytes: int) -> bytes:
    descriptor, before = _open_regular_file(path)
    try:
        if before.st_size > maximum_bytes:
            raise ValueError("file exceeds its byte bound")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(_READ_BYTES, remaining))
            if not chunk:
                raise ValueError("file was truncated while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if _identity(before) != _identity(after):
            raise ValueError("file changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _open_regular_file(path: Path) -> tuple[int, os.stat_result]:
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ValueError("file must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    opened = os.fstat(descriptor)
    if _identity(before) != _identity(opened):
        os.close(descriptor)
        raise ValueError("file changed before it was opened")
    return descriptor, opened


def _identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _safe_relative_path(value: Any, description: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"{description} is unsafe")
    selected = PurePosixPath(value)
    if selected.is_absolute() or any(
        part in {"", ".", ".."} for part in selected.parts
    ):
        raise ValueError(f"{description} is unsafe")
    return selected


def _mapping(value: Any, description: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{description} must be an object")
    return dict(value)


def _digest(value: Any, description: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValueError(f"{description} must carry a SHA-256 digest")
    return value


def _diagnostic(value: bytes) -> str:
    rendered = value[:4096].decode("utf-8", errors="replace")
    return " ".join(rendered.split())


__all__ = ["HANDOFF_SCHEMA", "RESULTS_SCHEMA", "open_case_ghidra"]
