"""High-level, provenance-preserving operations on intelligence cases."""

from __future__ import annotations

import dataclasses
import hashlib
import math
import os
import platform
import re
import stat
import sys
import tempfile
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from resurgam._json import (
    canonical_json,
    stable_digest,
    strict_json_loads,
    to_jsonable,
    write_json,
)
from resurgam.intelligence.analysis_store import (
    AnalysisOutputLimits,
    AnalysisStore,
)
from resurgam.intelligence.analyzers import (
    ARTIFACT_CONTAINER_INVENTORY,
    ARTIFACT_DEPENDENCY_INVENTORY,
    ARTIFACT_MANIFEST_INVENTORY,
    ARTIFACT_MOBILE_METADATA,
    ARTIFACT_STATIC_INVENTORY,
    ARTIFACT_STRINGS,
    CONTAINER_INVENTORY_FORMATS,
    ECOSYSTEM_MANIFEST_FORMATS,
    MOBILE_METADATA_FORMATS,
    NATIVE_CALL_GRAPH,
    NATIVE_CONTROL_FLOW,
    NATIVE_DECOMPILE,
    NATIVE_GHIDRA_FORMATS,
    NATIVE_PCODE,
    AnalysisLimits,
    AnalysisRequest,
    AnalysisResult,
    build_builtin_registry,
)
from resurgam.intelligence.artifacts import (
    Artifact,
    ArtifactStore,
    inspect_artifact,
    inspect_artifact_header,
)
from resurgam.intelligence.capabilities import coverage_snapshot_sha256
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import CollectionBatch
from resurgam.intelligence.comparison import build_artifact_comparison
from resurgam.intelligence.container_images import (
    CONTAINER_ANALYZER_NAME,
    ContainerInventoryLimits,
    ContainerInventoryResult,
    analyse_container_archive,
)
from resurgam.intelligence.decomposition import (
    DecompositionLimits,
    decompose_artifact,
)
from resurgam.intelligence.ecosystem_graph import (
    EcosystemGraphResult,
    normalise_ecosystem_graph,
)
from resurgam.intelligence.ecosystem_manifests import (
    ECOSYSTEM_ANALYZER_NAME,
    EcosystemInventoryLimits,
    EcosystemInventoryResult,
    analyse_ecosystem_artifact,
    classify_direct_source_name,
)
from resurgam.intelligence.identifiers import normalize_identifier
from resurgam.intelligence.mobile_metadata import (
    MOBILE_METADATA_ANALYZER_NAME,
    MobileMetadataLimits,
    MobileMetadataResult,
    analyse_mobile_artifact,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.native_graph import (
    NATIVE_GRAPH_SCHEMA,
    NativeGraphLimits,
    NativeGraphProvenance,
    NativeGraphResult,
    normalise_native_graph,
)
from resurgam.intelligence.package_identity import canonical_package_name
from resurgam.intelligence.reconstruction import (
    CaseReconstructionPlan,
    ReconstructionBudgets,
    ReconstructionInterface,
    ReconstructionRunnerPolicy,
    ReconstructionSchemaInput,
)
from resurgam.intelligence.reconstruction import (
    plan_case_reconstruction as _plan_case_reconstruction,
)
from resurgam.intelligence.recursive_decomposition import (
    RecursiveDecompositionResult,
)
from resurgam.intelligence.recursive_decomposition import (
    decompose_artifact_tree as decompose_artifact_tree_bytes,
)
from resurgam.intelligence.specialized_graph import (
    SpecializedGraphResult,
    normalise_container_graph,
    normalise_mobile_graph,
)
from resurgam.sandbox.config import (
    DEFAULT_GHIDRA_IMAGE,
    DEFAULT_SANDBOX_IMAGE,
    GHIDRA_OPEN_FILE_LIMIT,
)
from resurgam.static import (
    StaticAnalyzer,
    materialise_inventory_result,
)
from resurgam.tooling import (
    NativeInventoryConfiguration,
    NativeInventoryToolRun,
    ToolExecutionLimits,
    ToolExecutor,
    ToolRunReceipt,
    ghidra_v1,
    native_inventory_v1,
)
from resurgam.tooling.contracts import GhidraConfiguration
from resurgam.tooling.executor import GhidraToolRun

_RAW_COMPONENT = re.compile(r"[^A-Za-z0-9._-]+")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_WINDOWS_ARCHIVE_MEMBER = re.compile(r"^[A-Za-z]:")
_DECOMPOSITION_SCHEMA = "resurgam.decomposition.v1"
_DECOMPOSITION_COLLECTOR = "analysis.archive-decomposition"
_DECOMPOSITION_STATUSES = frozenset({"complete", "partial", "unavailable", "failed"})
_GHIDRA_EXPORTER_SOURCE = (
    Path(__file__).resolve().parents[2] / "ghidra_scripts" / "ExportProgram.java"
)
_GHIDRA_DECOMPILATION_WARNING = "Ghidra decompilation status "


def list_cases(workspace: Path | str) -> tuple[dict[str, Any], ...]:
    """Return validated case summaries in stable slug order."""

    root = _workspace_path(workspace) / "cases"
    try:
        root_status = root.lstat()
    except FileNotFoundError:
        return ()
    if stat.S_ISLNK(root_status.st_mode) or not stat.S_ISDIR(root_status.st_mode):
        raise ValueError(f"cases path must be a real directory: {root}")

    summaries: list[dict[str, Any]] = []
    for candidate in sorted(root.iterdir(), key=lambda path: path.name):
        status = candidate.lstat()
        if stat.S_ISLNK(status.st_mode):
            raise ValueError(f"case entry cannot be a symlink: {candidate}")
        if not stat.S_ISDIR(status.st_mode):
            continue
        database = candidate / "case.sqlite3"
        if not database.exists():
            continue
        with CaseStore.open(workspace, candidate.name) as case:
            summaries.append(case.summary())
    return tuple(summaries)


def commit_collection_batch(
    case: CaseStore,
    batch: CollectionBatch,
    *,
    before_commit: Callable[[CaseStore], None] | None = None,
) -> dict[str, Any]:
    """Validate and atomically add one collector batch to a case."""

    return commit_collection_batches(case, (batch,), before_commit=before_commit)[0]


def commit_collection_batches(
    case: CaseStore,
    batches: Iterable[CollectionBatch],
    *,
    expected_graph_sha256: str | None = None,
    expected_coverage_sha256: str | None = None,
    before_commit: Callable[[CaseStore], None] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Validate all batches before committing their graphs in one transaction.

    The optional graph and coverage digests are optimistic concurrency
    boundaries for approved orchestration.  When supplied, both are checked
    while the case's ``BEGIN IMMEDIATE`` writer transaction is held, leaving
    no concurrent-write gap between snapshot validation and mutation.
    """

    materialized = tuple(batches)
    if not materialized:
        raise ValueError("at least one collection batch is required")
    if expected_graph_sha256 is not None and (
        not isinstance(expected_graph_sha256, str)
        or not _SHA256.fullmatch(expected_graph_sha256)
    ):
        raise ValueError("expected graph digest must be lowercase SHA-256")
    if expected_coverage_sha256 is not None and (
        not isinstance(expected_coverage_sha256, str)
        or not _SHA256.fullmatch(expected_coverage_sha256)
    ):
        raise ValueError("expected coverage digest must be lowercase SHA-256")

    existing = case.export_graph()
    entity_ids = frozenset(str(record["id"]) for record in existing["entities"])
    observation_ids = frozenset(
        str(record["id"]) for record in existing["observations"]
    )
    prospective_entities = entity_ids | frozenset(
        entity.id for batch in materialized for entity in (batch.seed, *batch.entities)
    )
    prospective_observations = observation_ids | frozenset(
        batch.observation.id for batch in materialized
    )
    for batch in materialized:
        batch.validate(
            existing_entity_ids=prospective_entities,
            existing_observation_ids=prospective_observations,
        )

    raw_results: list[tuple[Path, bool]] = []
    try:
        with case.transaction():
            if (
                expected_graph_sha256 is not None
                and stable_digest(case.export_graph()) != expected_graph_sha256
            ):
                raise ValueError(
                    "case graph changed before the approved collection commit"
                )
            if (
                expected_coverage_sha256 is not None
                and coverage_snapshot_sha256(case.list_coverage())
                != expected_coverage_sha256
            ):
                raise ValueError(
                    "case coverage changed before the approved collection commit"
                )
            for batch in materialized:
                raw_results.append(
                    _store_raw_payload(
                        case,
                        collector=batch.collector.name,
                        digest=batch.observation.raw_sha256,
                        payload=batch.raw_payload,
                    )
                )
                case.add_observation(batch.observation)
                entities = _unique_entities((batch.seed, *batch.entities))
                for entity in entities:
                    case.add_entity(entity)
                for relationship in batch.relationships:
                    case.add_relationship(relationship)
                for entity in entities:
                    case.link_entity_evidence(
                        entity.id,
                        batch.observation.id,
                    )
                for relationship in batch.relationships:
                    case.link_relationship_evidence(
                        relationship.id,
                        batch.observation.id,
                    )
                for coverage in batch.coverage:
                    case.add_coverage(coverage)
                for finding in batch.findings:
                    case.add_finding(finding)
            # Case-bound attachments and admission checks share both the
            # transaction and cleanup of newly created immutable payloads.
            if before_commit is not None:
                before_commit(case)
    except BaseException:
        for raw_path, created in reversed(raw_results):
            if created:
                try:
                    raw_path.unlink()
                except FileNotFoundError:
                    pass
        raise
    raw_paths = tuple(path for path, _created in raw_results)

    return tuple(
        {
            "collector": batch.collector.name,
            "mode": batch.collector.mode,
            "seed": batch.seed.to_dict(),
            "observation_id": batch.observation.id,
            "raw_sha256": batch.observation.raw_sha256,
            "raw_path": str(raw_path.relative_to(case.root)),
            "counts": {
                "entities": len(_unique_entities((batch.seed, *batch.entities))),
                "relationships": len(batch.relationships),
                "findings": len(batch.findings),
                "coverage": len(batch.coverage),
            },
            "coverage_records": [coverage.to_dict() for coverage in batch.coverage],
            "warnings": list(batch.warnings),
            "continuation": batch.continuation,
        }
        for batch, raw_path in zip(materialized, raw_paths, strict=True)
    )


def ingest_case_artifact(
    case: CaseStore,
    source: Path,
    *,
    source_uri: str | None = None,
    max_artifact_bytes: int = 2 * 1024 * 1024 * 1024,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Snapshot a supplied artifact and attach it to the case graph."""

    supplied_artifact = ArtifactStore(
        case.root / "artifacts",
        max_artifact_bytes=max_artifact_bytes,
    ).ingest(source, structural_identification=True)
    artifact = _canonical_artifact(supplied_artifact)
    entity = artifact_entity(artifact, case_root=case.root)
    timestamp = _render_timestamp((clock or _utc_now)())
    observation = Observation(
        collector="artifact.supplied",
        version="1",
        mode="supplied",
        source_uri=source_uri or f"urn:resurgam:artifact:{artifact.sha256}",
        retrieved_at=timestamp,
        raw_sha256=artifact.sha256,
        properties={
            "source_name": supplied_artifact.source_name,
            "size": artifact.size,
            "identification": {
                "format": supplied_artifact.format,
                "media_type": supplied_artifact.media_type,
                "architecture": supplied_artifact.architecture,
                "properties": to_jsonable(dict(supplied_artifact.properties)),
            },
        },
    )
    with case.transaction():
        case.add_entity(entity)
        case.add_observation(observation)
        case.link_entity_evidence(entity.id, observation.id)
    return {
        "artifact": _artifact_record(artifact, case_root=case.root),
        "entity": entity.to_dict(),
        "observation_id": observation.id,
        "source_identification": {
            "source_name": supplied_artifact.source_name,
            "format": supplied_artifact.format,
            "media_type": supplied_artifact.media_type,
            "architecture": supplied_artifact.architecture,
            "properties": to_jsonable(dict(supplied_artifact.properties)),
        },
    }


def artifact_entity(artifact: Artifact, *, case_root: Path) -> Entity:
    """Create a portable graph entity from an immutable artifact descriptor."""

    artifact = _canonical_artifact(artifact)
    try:
        stored_path = artifact.stored_path.relative_to(case_root)
    except ValueError as error:
        raise ValueError("artifact is not stored inside the case") from error
    return Entity(
        kind="artifact",
        key=artifact.uri,
        label=f"artifact {artifact.sha256[:12]}",
        properties={
            "sha256": artifact.sha256,
            "size": artifact.size,
            "format": artifact.format,
            "media_type": artifact.media_type,
            "architecture": artifact.architecture,
            "stored_path": str(stored_path),
            "identification": to_jsonable(dict(artifact.properties)),
        },
    )


def _canonical_artifact(artifact: Artifact) -> Artifact:
    """Identify stored bytes without allowing a supplied name to change identity.

    Filenames are evidence, not byte identity.  Extension-only hints remain on
    the supplied observation while the first-class artifact node is derived
    solely from its immutable object bytes and digest.
    """

    return inspect_artifact(
        artifact.stored_path,
        sha256=artifact.sha256,
        size=artifact.size,
        source_name=artifact.sha256,
        structural=False,
    )


def list_case_artifacts(case: CaseStore) -> tuple[dict[str, Any], ...]:
    """Return artifact entities in deterministic identifier order."""

    return tuple(
        record
        for record in case.export_graph()["entities"]
        if record["kind"] == "artifact"
    )


def get_case_artifact(
    case: CaseStore,
    reference: str,
) -> dict[str, Any]:
    """Resolve an artifact digest, URI, or entity identifier."""

    artifacts = list_case_artifacts(case)
    if reference.startswith("entity_"):
        matches = [record for record in artifacts if record["id"] == reference]
    else:
        normalized = normalize_identifier("artifact", reference)
        matches = [record for record in artifacts if record["key"] == normalized]
    if not matches:
        raise ValueError(f"artifact is not attached to case {case.slug}: {reference}")
    if len(matches) != 1:
        raise ValueError(f"artifact reference is ambiguous: {reference}")
    return matches[0]


def compare_case_artifacts(
    case: CaseStore,
    baseline_reference: str,
    candidate_reference: str,
    *,
    question: str = "What changed between the supplied artifacts?",
    baseline_analysis: str | None = None,
    candidate_analysis: str | None = None,
    baseline_decomposition: str | None = None,
    candidate_decomposition: str | None = None,
    max_changes: int = 2_000,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Create an evidence-bound, conservative comparison of two analyses.

    The comparison records observed differences and declared coverage.  It does
    not convert static similarity into a safety, vulnerability, or behavioural
    equivalence claim.
    """

    if not isinstance(question, str) or not question.strip():
        raise ValueError("comparison question must be non-empty text")
    if len(question.encode("utf-8")) > 2_048:
        raise ValueError("comparison question exceeds 2048 UTF-8 bytes")
    if isinstance(max_changes, bool) or not 1 <= max_changes <= 10_000:
        raise ValueError("max_changes must be between 1 and 10000")

    baseline_artifact = _verified_case_artifact(
        case,
        get_case_artifact(case, baseline_reference),
        role="baseline",
    )
    candidate_artifact = _verified_case_artifact(
        case,
        get_case_artifact(case, candidate_reference),
        role="candidate",
    )
    baseline_digest = str(baseline_artifact["properties"]["sha256"])
    candidate_digest = str(candidate_artifact["properties"]["sha256"])
    if baseline_digest == candidate_digest:
        raise ValueError("comparison requires two distinct artifact digests")

    graph = case.export_graph()
    baseline_record, baseline_evidence, _baseline_observed_at = (
        _resolve_artifact_analysis(
            graph,
            artifact_id=str(baseline_artifact["id"]),
            requested=baseline_analysis,
            role="baseline",
        )
    )
    candidate_record, candidate_evidence, _candidate_observed_at = (
        _resolve_artifact_analysis(
            graph,
            artifact_id=str(candidate_artifact["id"]),
            requested=candidate_analysis,
            role="candidate",
        )
    )
    baseline_record, baseline_evidence, baseline_observed_at = (
        _verified_artifact_analysis(
            case,
            graph,
            baseline_record,
            baseline_evidence,
            artifact_sha256=baseline_digest,
            role="baseline",
        )
    )
    candidate_record, candidate_evidence, candidate_observed_at = (
        _verified_artifact_analysis(
            case,
            graph,
            candidate_record,
            candidate_evidence,
            artifact_sha256=candidate_digest,
            role="candidate",
        )
    )
    baseline_documents = _verified_static_comparison_documents(
        case,
        baseline_record,
    )
    candidate_documents = _verified_static_comparison_documents(
        case,
        candidate_record,
    )
    baseline_decomposition_record = _resolve_artifact_decomposition(
        graph,
        artifact_id=str(baseline_artifact["id"]),
        requested=baseline_decomposition,
        role="baseline",
    )
    candidate_decomposition_record = _resolve_artifact_decomposition(
        graph,
        artifact_id=str(candidate_artifact["id"]),
        requested=candidate_decomposition,
        role="candidate",
    )
    verified_baseline_decomposition = None
    if baseline_decomposition_record is not None:
        verified_baseline_decomposition = _verified_artifact_decomposition(
            case,
            graph,
            baseline_decomposition_record[0],
            baseline_decomposition_record[1],
            artifact=baseline_artifact,
            analysis=baseline_record,
            analysis_evidence_ids=baseline_evidence,
            role="baseline",
        )
    verified_candidate_decomposition = None
    if candidate_decomposition_record is not None:
        verified_candidate_decomposition = _verified_artifact_decomposition(
            case,
            graph,
            candidate_decomposition_record[0],
            candidate_decomposition_record[1],
            artifact=candidate_artifact,
            analysis=candidate_record,
            analysis_evidence_ids=candidate_evidence,
            role="candidate",
        )

    created_at = _render_timestamp((clock or _utc_now)())
    report = build_artifact_comparison(
        baseline_artifact=baseline_artifact,
        candidate_artifact=candidate_artifact,
        baseline_analysis=baseline_record,
        candidate_analysis=candidate_record,
        baseline_evidence_ids=baseline_evidence,
        candidate_evidence_ids=candidate_evidence,
        baseline_observed_at=baseline_observed_at,
        candidate_observed_at=candidate_observed_at,
        baseline_static_documents=baseline_documents,
        candidate_static_documents=candidate_documents,
        baseline_decomposition=verified_baseline_decomposition,
        candidate_decomposition=verified_candidate_decomposition,
        question=question.strip(),
        created_at=created_at,
        max_changes=max_changes,
    )
    report_digest = stable_digest(report)
    comparison_entity = Entity(
        kind="artifact-comparison",
        key=f"urn:resurgam:artifact-comparison:{report_digest}",
        label=f"release comparison {baseline_digest[:12]} to {candidate_digest[:12]}",
        properties={
            **report,
            "report_sha256": report_digest,
        },
    )
    payload = (
        canonical_json(
            {
                "schema_version": "resurgam.artifact-comparison-run.v2",
                "report_sha256": report_digest,
                "report": report,
            }
        )
        + "\n"
    ).encode("utf-8")
    payload_digest = hashlib.sha256(payload).hexdigest()
    baseline_decomposition_id = None
    if verified_baseline_decomposition is not None:
        baseline_decomposition_id = verified_baseline_decomposition["decomposition_id"]
    candidate_decomposition_id = None
    if verified_candidate_decomposition is not None:
        candidate_decomposition_id = verified_candidate_decomposition[
            "decomposition_id"
        ]
    observation = Observation(
        collector="comparison.artifact",
        version="2",
        mode="derived",
        source_uri=f"urn:resurgam:artifact-comparison:{report_digest}",
        retrieved_at=created_at,
        raw_sha256=payload_digest,
        properties={
            "report_sha256": report_digest,
            "baseline_artifact_sha256": baseline_digest,
            "candidate_artifact_sha256": candidate_digest,
            "baseline_analysis_id": str(baseline_record["id"]),
            "candidate_analysis_id": str(candidate_record["id"]),
            "baseline_decomposition_id": baseline_decomposition_id,
            "candidate_decomposition_id": candidate_decomposition_id,
            "status": report["status"],
            "disposition": report["disposition"]["status"],
        },
    )
    relationships = [
        Relationship(
            comparison_entity.id,
            "compares-baseline",
            str(baseline_artifact["id"]),
            {"artifact_sha256": baseline_digest},
        ),
        Relationship(
            comparison_entity.id,
            "compares-candidate",
            str(candidate_artifact["id"]),
            {"artifact_sha256": candidate_digest},
        ),
        Relationship(
            comparison_entity.id,
            "derived-from-analysis",
            str(baseline_record["id"]),
            {"role": "baseline"},
        ),
        Relationship(
            comparison_entity.id,
            "derived-from-analysis",
            str(candidate_record["id"]),
            {"role": "candidate"},
        ),
    ]
    for role, decomposition in (
        ("baseline", verified_baseline_decomposition),
        ("candidate", verified_candidate_decomposition),
    ):
        if decomposition is None:
            continue
        relationships.append(
            Relationship(
                comparison_entity.id,
                "derived-from-decomposition",
                str(decomposition["decomposition_id"]),
                {
                    "role": role,
                    "receipt_sha256": str(decomposition["receipt_sha256"]),
                },
            )
        )
    comparison_subject = Subject(
        comparison_entity.kind,
        comparison_entity.key,
    )
    coverage_records = tuple(
        Coverage(
            subject_id=comparison_subject.id,
            capability=f"comparison.{dimension['id']}",
            status=str(dimension["coverage_status"]),  # type: ignore[arg-type]
            started_at=created_at,
            finished_at=created_at,
            evidence_ids=(observation.id,),
            scope={
                "baseline_artifact_sha256": baseline_digest,
                "candidate_artifact_sha256": candidate_digest,
                "dimension": str(dimension["id"]),
            },
            gaps=tuple(str(item) for item in dimension["gaps"]),
            details=_comparison_coverage_details(dimension),
        )
        for dimension in report["dimensions"]
    )

    raw_result: tuple[Path, bool] | None = None
    try:
        with case.transaction():
            raw_result = _store_raw_payload(
                case,
                collector="comparison.artifact",
                digest=payload_digest,
                payload=payload,
            )
            case.add_entity(comparison_entity)
            case.add_observation(observation)
            case.link_entity_evidence(comparison_entity.id, observation.id)
            for relationship in relationships:
                case.add_relationship(relationship)
                case.link_relationship_evidence(relationship.id, observation.id)
            for coverage in coverage_records:
                case.add_coverage(coverage)
    except BaseException:
        if raw_result is not None and raw_result[1]:
            try:
                raw_result[0].unlink()
            except FileNotFoundError:
                pass
        raise

    assert raw_result is not None
    return {
        "comparison": comparison_entity.to_dict(),
        "observation_id": observation.id,
        "raw_path": str(raw_result[0].relative_to(case.root)),
        "report_sha256": report_digest,
        "coverage": [record.to_dict() for record in coverage_records],
    }


def _comparison_coverage_details(dimension: dict[str, Any]) -> str:
    label = str(dimension["label"])
    status = str(dimension["coverage_status"])
    if status == "complete":
        lead = f"Compared the complete declared {label} scope."
    elif status == "partial":
        lead = f"Compared only the available part of the declared {label} scope."
    elif status == "not-applicable":
        lead = f"The {label} comparison was not applicable to these artifacts."
    elif status == "failed":
        lead = f"The {label} comparison attempt failed."
    else:
        lead = f"No {label} comparison was available."
    return f"{lead} This coverage does not imply safety or behavioural equivalence."


def plan_case_artifact_analysis(
    case: CaseStore,
    reference: str,
    *,
    capabilities: Iterable[str],
    explicit_analyzer: str | None = None,
    ghidra_available: bool = False,
) -> dict[str, Any]:
    """Return a deterministic, side-effect-free typed analyser plan."""

    artifact_record = get_case_artifact(case, reference)
    properties = artifact_record["properties"]
    requested_capabilities = tuple(capabilities)
    artifact_format = str(properties["format"])
    if {
        ARTIFACT_CONTAINER_INVENTORY,
        ARTIFACT_MOBILE_METADATA,
    }.intersection(requested_capabilities):
        source_format_hint = _specialized_source_format_hint(
            case,
            artifact_entity_id=str(artifact_record["id"]),
        )
        if source_format_hint is not None:
            artifact_format = str(source_format_hint["format"])
    request = AnalysisRequest(
        artifact_sha256=str(properties["sha256"]),
        artifact_format=artifact_format,
        requested_capabilities=requested_capabilities,
        explicit_analyzer=explicit_analyzer,
    )
    plan = build_builtin_registry(
        ghidra_available=ghidra_available,
    ).plan(request)
    return {
        "artifact": artifact_record,
        "plan": plan.to_dict(),
        "plan_sha256": plan.digest,
    }


def plan_case_reconstruction(
    case: CaseStore,
    reference: str,
    *,
    input_schema: ReconstructionSchemaInput,
    interface: ReconstructionInterface | None = None,
    budgets: ReconstructionBudgets | None = None,
    runner_policy: ReconstructionRunnerPolicy | None = None,
) -> CaseReconstructionPlan:
    """Plan, but never execute, one exact case-attached reconstruction."""

    return _plan_case_reconstruction(
        case,
        reference,
        input_schema=input_schema,
        interface=interface,
        budgets=budgets,
        runner_policy=runner_policy,
    )


def _ecosystem_implementation_receipt() -> dict[str, Any]:
    intelligence_root = Path(__file__).resolve().parent
    components = {
        "ecosystem_graph.py": _sha256_file(intelligence_root / "ecosystem_graph.py"),
        "ecosystem_manifests.py": _sha256_file(
            intelligence_root / "ecosystem_manifests.py"
        ),
        "package_identity.py": _sha256_file(intelligence_root / "package_identity.py"),
        "technology_identity.py": _sha256_file(
            intelligence_root / "technology_identity.py"
        ),
        "model.py": _sha256_file(intelligence_root / "model.py"),
        "strict_json.py": _sha256_file(intelligence_root.parent / "_json.py"),
    }
    runtime = {
        "implementation": sys.implementation.name,
        "python_version": platform.python_version(),
        "cache_tag": sys.implementation.cache_tag,
    }
    return {
        "schema_version": "resurgam.analyzer-implementation-bundle.v2",
        "sha256": stable_digest({"components": components, "runtime": runtime}),
        "components": components,
        "runtime": runtime,
    }


def _profile_implementation_receipt(component_name: str) -> dict[str, Any]:
    intelligence_root = Path(__file__).resolve().parent
    components = {
        component_name: _sha256_file(intelligence_root / component_name),
        "strict_json.py": _sha256_file(intelligence_root.parent / "_json.py"),
    }
    if component_name in {"container_images.py", "mobile_metadata.py"}:
        components.update(
            {
                "specialized_graph.py": _sha256_file(
                    intelligence_root / "specialized_graph.py"
                ),
                "model.py": _sha256_file(intelligence_root / "model.py"),
            }
        )
    runtime = {
        "implementation": sys.implementation.name,
        "python_version": platform.python_version(),
        "cache_tag": sys.implementation.cache_tag,
    }
    return {
        "schema_version": "resurgam.analyzer-implementation-bundle.v2",
        "sha256": stable_digest({"components": components, "runtime": runtime}),
        "components": components,
        "runtime": runtime,
    }


def _prepare_inprocess_profile(
    *,
    artifact_sha256: str,
    artifact_format: str,
    capability: str,
    analyzer_name: str,
    configuration_schema: str,
    component_name: str,
    limits: Any,
    max_output_bytes: int,
    source_format_hint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    implementation = _profile_implementation_receipt(component_name)
    request = AnalysisRequest(
        artifact_sha256=artifact_sha256,
        artifact_format=artifact_format,
        requested_capabilities=(capability,),
        explicit_analyzer=analyzer_name,
        limits=AnalysisLimits(
            timeout_seconds=float(limits.timeout_seconds),
            max_output_bytes=min(max_output_bytes, 64 * 1024 * 1024),
            memory_bytes=512 * 1024 * 1024,
            max_processes=1,
        ),
    )
    registry = build_builtin_registry()
    plan = registry.plan(request)
    if plan.status != "ready" or plan.selected_analyzer != analyzer_name:
        raise ValueError(
            f"{analyzer_name} analysis route is unavailable: {plan.reason}"
        )
    candidate = next(item for item in plan.candidates if item.name == analyzer_name)
    metadata = next(
        registration.metadata
        for registration in registry.analyzers
        if registration.metadata.name == analyzer_name
    )
    configuration = {
        "schema_version": configuration_schema,
        "analyzer": analyzer_name,
        "execution_kind": candidate.execution_kind,
        "limits": limits.to_dict(),
        "source_reference": "sha256",
        "plan_sha256": plan.digest,
        "analyzer_metadata_sha256": candidate.metadata_sha256,
        "implementation": implementation,
        "source_format_hint": source_format_hint,
    }
    return {
        "request": request,
        "plan": plan,
        "candidate": candidate,
        "metadata": metadata,
        "configuration": configuration,
        "configuration_sha256": stable_digest(configuration),
        "implementation": implementation,
    }


def _inprocess_profile_receipt(
    *,
    analyzer_name: str,
    analyzer_version: str,
    analyzer_metadata_sha256: str,
    implementation: dict[str, Any],
    artifact_sha256: str,
    artifact_format: str,
    artifact_size: int,
    request: AnalysisRequest,
    plan_sha256: str,
    configuration_sha256: str,
    semantic_limits_sha256: str,
    status: str,
    result_sha256: str,
    output_manifest_sha256: str,
    warnings: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "schema_version": "resurgam.in-process-analysis-run.v1",
        "analyzer": {
            "name": analyzer_name,
            "version": analyzer_version,
            "sha256": implementation["sha256"],
            "components": implementation["components"],
            "implementation_schema_version": implementation["schema_version"],
            "runtime": implementation["runtime"],
            "metadata_sha256": analyzer_metadata_sha256,
        },
        "artifact": {
            "sha256": artifact_sha256,
            "format": artifact_format,
            "size": artifact_size,
        },
        "analysis_request_sha256": request.digest,
        "analysis_plan_sha256": plan_sha256,
        "configuration_sha256": configuration_sha256,
        "limits_sha256": request.limits.digest,
        "semantic_limits_sha256": semantic_limits_sha256,
        "status": status,
        "applicable": True,
        "result_sha256": result_sha256,
        "output_manifest_sha256": output_manifest_sha256,
        "isolation": {
            "backend": "in-process",
            "isolated": False,
            "network_disabled": False,
            "read_only_input": True,
            "target_code_executed": False,
            "network_access_performed": False,
        },
        "warnings": list(warnings),
    }


def _container_summary(
    result: ContainerInventoryResult,
    *,
    image_limit: int = 16,
    layer_limit: int = 32,
) -> dict[str, Any]:
    images: list[dict[str, Any]] = []
    layers_truncated = False
    for image in result.images[:image_limit]:
        record = image.to_dict()
        layers = list(record["layers"])
        layers_truncated = layers_truncated or len(layers) > layer_limit
        record["layers"] = layers[:layer_limit]
        record["references"] = list(record["references"][:32])
        runtime = dict(record["runtime"])
        for key in ("entrypoint", "cmd", "env_keys", "ports", "volumes"):
            runtime[key] = list(runtime[key][:64])
        record["runtime"] = runtime
        images.append(record)
    return {
        "schema_version": "resurgam.container-summary.v1",
        "status": result.status,
        "applicable": result.applicable,
        "counts": result.counts,
        "layout_version": result.layout_version,
        "images": images,
        "gaps": list(result.to_dict()["gaps"]),
        "diagnostics": [item.to_dict() for item in result.diagnostics[:32]],
        "limits_hit": list(result.limits_hit),
        "warnings": [],
        "stop_reason": result.stop_reason,
        "truncated": {
            "images": len(result.images) > image_limit,
            "layers": layers_truncated,
        },
    }


def _mobile_summary(
    result: MobileMetadataResult,
    *,
    item_limit: int = 32,
) -> dict[str, Any]:
    document = result.to_dict()
    collections = {
        key: list(document[key])
        for key in (
            "metadata_documents",
            "extensions",
            "frameworks",
            "native_libraries",
            "dex_files",
            "android_modules",
            "skipped",
        )
    }
    return {
        "schema_version": "resurgam.mobile-summary.v1",
        "status": result.status,
        "applicable": result.applicable,
        "platform": result.platform,
        "packaging": result.packaging,
        "counts": result.counts,
        "application": document["application"],
        **{key: value[:item_limit] for key, value in collections.items()},
        "security": document["security"],
        "gaps": list(result.gaps[:64]),
        "warnings": list(result.warnings[:32]),
        "limits_hit": list(result.limits_hit),
        "skipped_records_omitted": result.skipped_records_omitted,
        "stop_reason": result.stop_reason,
        "truncated": {
            key: len(value) > item_limit for key, value in collections.items()
        },
    }


def _specialized_normalization_record(
    graph: SpecializedGraphResult | None,
    *,
    configuration_sha256: str | None,
    unavailable_reason: str,
) -> dict[str, Any]:
    if graph is None:
        return {"selected": False, "reason": unavailable_reason}
    if configuration_sha256 is None:
        raise ValueError("specialized graph requires a configuration digest")
    return {
        "selected": True,
        "schema_version": graph.schema_version,
        "profile": graph.profile,
        "configuration_sha256": configuration_sha256,
        "graph_sha256": graph.digest,
        "counts": {
            "entities": len(graph.entities),
            "relationships": len(graph.relationships),
        },
        "entity_ids": [item.id for item in graph.entities],
        "relationship_ids": [item.id for item in graph.relationships],
        "warnings": list(graph.warnings),
    }


def _ecosystem_direct_manifest_hint(
    case: CaseStore,
    *,
    artifact_entity_id: str,
    artifact_format: str,
) -> dict[str, Any] | None:
    if artifact_format not in {"json", "text"}:
        return None
    graph = case.export_graph()
    linked_evidence = {
        str(item["evidence_id"])
        for item in graph["evidence_links"]["entities"]
        if item["entity_id"] == artifact_entity_id
    }
    candidates: list[dict[str, str]] = []
    for observation in graph["observations"]:
        if (
            observation["id"] not in linked_evidence
            or observation["collector"] != "artifact.supplied"
        ):
            continue
        source_name = observation["properties"].get("source_name")
        if not isinstance(source_name, str):
            continue
        kind = classify_direct_source_name(source_name)
        if kind is None:
            continue
        candidates.append(
            {
                "kind": kind,
                "source_name": source_name,
                "evidence_id": str(observation["id"]),
            }
        )
    candidates.sort(
        key=lambda item: (item["kind"], item["source_name"], item["evidence_id"])
    )
    kinds = sorted({item["kind"] for item in candidates})
    selected_kind = None
    if len(kinds) == 1:
        selected_kind = kinds[0]
    hint_status = "unavailable"
    if kinds:
        hint_status = "ambiguous"
    if selected_kind is not None:
        hint_status = "selected"
    return {
        "schema_version": "resurgam.direct-manifest-hint.v1",
        "status": hint_status,
        "kind": selected_kind,
        "candidate_kinds": kinds,
        "sources": candidates[:32],
        "truncated": len(candidates) > 32,
    }


def _specialized_source_format_hint(
    case: CaseStore,
    *,
    artifact_entity_id: str,
) -> dict[str, Any] | None:
    supported = frozenset({*CONTAINER_INVENTORY_FORMATS, *MOBILE_METADATA_FORMATS})
    graph = case.export_graph()
    linked_evidence = {
        str(item["evidence_id"])
        for item in graph["evidence_links"]["entities"]
        if item["entity_id"] == artifact_entity_id
    }
    candidates: list[dict[str, str]] = []
    for observation in graph["observations"]:
        if (
            observation["id"] not in linked_evidence
            or observation["collector"] != "artifact.supplied"
        ):
            continue
        properties = observation.get("properties")
        if not isinstance(properties, dict):
            continue
        identification = properties.get("identification")
        if not isinstance(identification, dict):
            continue
        detected = identification.get("format")
        if detected not in supported:
            continue
        candidates.append(
            {
                "format": str(detected),
                "evidence_id": str(observation["id"]),
            }
        )
    formats = sorted({item["format"] for item in candidates})
    if len(formats) > 1:
        raise ValueError(
            "supplied artifact evidence has conflicting specialized formats: "
            + ", ".join(formats)
        )
    if not formats:
        return None
    return {
        "schema_version": "resurgam.specialized-format-hint.v1",
        "status": "selected",
        "format": formats[0],
        "sources": sorted(
            candidates,
            key=lambda item: (item["format"], item["evidence_id"]),
        )[:32],
        "truncated": len(candidates) > 32,
    }


def _analysis_coverage_records(
    *,
    subject: Subject,
    analyzer_results: Iterable[dict[str, Any]],
    observation: Observation,
    started_at: str,
    finished_at: str,
) -> tuple[Coverage, ...]:
    """Translate typed analyser receipts into explicit, bounded coverage."""

    records: list[Coverage] = []
    for result in analyzer_results:
        analyzer_name = str(result["analyzer_name"])
        requested = tuple(str(item) for item in result["requested_capabilities"])
        completed = tuple(str(item) for item in result["completed_capabilities"])
        raw_status = str(result["status"])
        status = "failed"
        if raw_status in {"complete", "partial", "failed", "unavailable"}:
            status = raw_status
        gaps = {
            f"Capability {capability} did not complete."
            for capability in requested
            if capability not in completed
        }
        reason = result.get("reason")
        if isinstance(reason, str) and reason:
            gaps.add(reason)
        warnings = result.get("warnings")
        if isinstance(warnings, list):
            gaps.update(
                warning for warning in warnings if isinstance(warning, str) and warning
            )
        if status in {"partial", "failed", "unavailable"} and not gaps:
            gaps.add("The analyser did not complete its declared capability scope.")
        records.append(
            Coverage(
                subject_id=subject.id,
                capability=f"analysis.{analyzer_name}",
                status=status,  # type: ignore[arg-type]
                started_at=started_at,
                finished_at=finished_at,
                evidence_ids=(observation.id,),
                scope={
                    "artifact_sha256": result["artifact_sha256"],
                    "artifact_format": result["artifact_format"],
                    "analyzer_version": result["analyzer_version"],
                    "requested_capabilities": requested,
                    "completed_capabilities": completed,
                    "configuration_sha256": result["configuration_sha256"],
                    "limits_sha256": result["limits_sha256"],
                },
                gaps=tuple(gaps),
                details=(
                    f"{analyzer_name} reported {status} for its declared "
                    "artifact-analysis scope."
                ),
            )
        )
    return tuple(sorted(records, key=lambda item: item.id))


def analyse_case_artifact(
    case: CaseStore,
    reference: str,
    *,
    ghidra: bool = False,
    ghidra_timeout: float = 900,
    tool_image: str = DEFAULT_SANDBOX_IMAGE,
    ghidra_image: str = DEFAULT_GHIDRA_IMAGE,
    output_limits: AnalysisOutputLimits | None = None,
    native_graph_limits: NativeGraphLimits | None = None,
    ecosystem_limits: EcosystemInventoryLimits | None = None,
    container_limits: ContainerInventoryLimits | None = None,
    mobile_limits: MobileMetadataLimits | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Run typed analysis and publish receipt-bound output and graph facts."""

    selected_clock = clock or _utc_now
    analysis_started_at = _render_timestamp(selected_clock())
    artifact_record = get_case_artifact(case, reference)
    digest = str(artifact_record["properties"]["sha256"])
    if not _SHA256.fullmatch(digest):
        raise ValueError("case artifact has an invalid stored digest")
    stored = ArtifactStore(case.root / "artifacts").resolve(digest)
    artifact_format = str(artifact_record["properties"]["format"])
    ecosystem_direct_hint = _ecosystem_direct_manifest_hint(
        case,
        artifact_entity_id=str(artifact_record["id"]),
        artifact_format=artifact_format,
    )
    direct_manifest_kind = None
    if ecosystem_direct_hint is not None and isinstance(
        ecosystem_direct_hint.get("kind"), str
    ):
        direct_manifest_kind = str(ecosystem_direct_hint["kind"])
    specialized_format_hint = _specialized_source_format_hint(
        case,
        artifact_entity_id=str(artifact_record["id"]),
    )
    specialized_format = artifact_format
    if specialized_format_hint is not None:
        specialized_format = str(specialized_format_hint["format"])
    selected_ghidra = bool(ghidra)
    store = AnalysisStore(case.root / "analysis", limits=output_limits)
    graph_limits = native_graph_limits or NativeGraphLimits()
    if not isinstance(graph_limits, NativeGraphLimits):
        raise TypeError("native_graph_limits must be NativeGraphLimits")

    static_analyzer = StaticAnalyzer()
    inventory_configuration = NativeInventoryConfiguration(
        max_strings=static_analyzer.max_strings,
        min_string_length=static_analyzer.min_string_length,
    )
    static_limits = AnalysisLimits(
        timeout_seconds=60.0,
        max_output_bytes=min(store.limits.max_total_bytes, 64 * 1024 * 1024),
        memory_bytes=512 * 1024 * 1024,
        max_processes=32,
    )
    static_request = AnalysisRequest(
        artifact_sha256=digest,
        artifact_format=artifact_format,
        requested_capabilities=(
            ARTIFACT_STATIC_INVENTORY,
            ARTIFACT_STRINGS,
        ),
        limits=static_limits,
    )
    static_registry = build_builtin_registry()
    static_plan = static_registry.plan(static_request)
    if static_plan.status != "ready" or static_plan.selected_analyzer not in {
        "resurgam.static",
        "resurgam.native-inventory",
    }:
        raise ValueError(f"static analysis route is unavailable: {static_plan.reason}")
    static_candidate = next(
        candidate
        for candidate in static_plan.candidates
        if candidate.name == static_plan.selected_analyzer
    )
    static_metadata = next(
        registration.metadata
        for registration in static_registry.analyzers
        if registration.metadata.name == static_plan.selected_analyzer
    )
    isolated_static = static_plan.selected_analyzer == "resurgam.native-inventory"
    effective_tool_limits = None
    if isolated_static:
        effective_tool_limits = ToolExecutionLimits(
            timeout_seconds=static_limits.timeout_seconds,
            cpu_seconds=max(1, math.ceil(static_limits.timeout_seconds)),
            memory_bytes=static_limits.memory_bytes,
            pids=static_limits.max_processes,
            max_capture_bytes=static_limits.max_output_bytes,
        )
    static_tool_image = None
    if isolated_static:
        static_tool_image = tool_image
    effective_tool_limits_record = None
    if effective_tool_limits is not None:
        effective_tool_limits_record = effective_tool_limits.to_dict()
    static_configuration = {
        "schema_version": "resurgam.static-configuration.v2",
        "analyzer": static_plan.selected_analyzer,
        "execution_kind": static_candidate.execution_kind,
        "max_strings": inventory_configuration.max_strings,
        "min_string_length": inventory_configuration.min_string_length,
        "source_reference": "sha256",
        "plan_sha256": static_plan.digest,
        "analyzer_metadata_sha256": static_candidate.metadata_sha256,
        "tool_image": static_tool_image,
        "effective_tool_limits": effective_tool_limits_record,
    }
    static_configuration_sha256 = stable_digest(static_configuration)
    graph_enabled = artifact_format in NATIVE_GHIDRA_FORMATS
    graph_configuration = {
        "schema_version": NATIVE_GRAPH_SCHEMA,
        "selected": graph_enabled,
        "limits": graph_limits.to_dict(),
    }
    selected_ecosystem_limits = ecosystem_limits or EcosystemInventoryLimits()
    if not isinstance(selected_ecosystem_limits, EcosystemInventoryLimits):
        raise TypeError("ecosystem_limits must be EcosystemInventoryLimits")
    ecosystem_enabled = artifact_format in ECOSYSTEM_MANIFEST_FORMATS
    ecosystem_request: AnalysisRequest | None = None
    ecosystem_plan = None
    ecosystem_candidate = None
    ecosystem_metadata = None
    ecosystem_configuration: dict[str, Any] | None = None
    ecosystem_configuration_sha256: str | None = None
    ecosystem_implementation: dict[str, Any] | None = None
    if ecosystem_enabled:
        ecosystem_implementation = _ecosystem_implementation_receipt()
        ecosystem_analysis_limits = AnalysisLimits(
            timeout_seconds=selected_ecosystem_limits.timeout_seconds,
            max_output_bytes=min(store.limits.max_total_bytes, 64 * 1024 * 1024),
            memory_bytes=512 * 1024 * 1024,
            max_processes=1,
        )
        ecosystem_request = AnalysisRequest(
            artifact_sha256=digest,
            artifact_format=artifact_format,
            requested_capabilities=(
                ARTIFACT_MANIFEST_INVENTORY,
                ARTIFACT_DEPENDENCY_INVENTORY,
            ),
            explicit_analyzer=ECOSYSTEM_ANALYZER_NAME,
            limits=ecosystem_analysis_limits,
        )
        ecosystem_registry = build_builtin_registry()
        ecosystem_plan = ecosystem_registry.plan(ecosystem_request)
        if (
            ecosystem_plan.status != "ready"
            or ecosystem_plan.selected_analyzer != ECOSYSTEM_ANALYZER_NAME
        ):
            raise ValueError(
                "ecosystem manifest analysis route is unavailable: "
                f"{ecosystem_plan.reason}"
            )
        ecosystem_candidate = next(
            candidate
            for candidate in ecosystem_plan.candidates
            if candidate.name == ECOSYSTEM_ANALYZER_NAME
        )
        ecosystem_metadata = next(
            registration.metadata
            for registration in ecosystem_registry.analyzers
            if registration.metadata.name == ECOSYSTEM_ANALYZER_NAME
        )
        ecosystem_configuration = {
            "schema_version": "resurgam.ecosystem-configuration.v1",
            "analyzer": ECOSYSTEM_ANALYZER_NAME,
            "execution_kind": ecosystem_candidate.execution_kind,
            "limits": selected_ecosystem_limits.to_dict(),
            "source_reference": "sha256",
            "plan_sha256": ecosystem_plan.digest,
            "analyzer_metadata_sha256": ecosystem_candidate.metadata_sha256,
            "direct_manifest_hint": ecosystem_direct_hint,
            "implementation": ecosystem_implementation,
        }
        ecosystem_configuration_sha256 = stable_digest(ecosystem_configuration)

    selected_container_limits = container_limits or ContainerInventoryLimits()
    if not isinstance(selected_container_limits, ContainerInventoryLimits):
        raise TypeError("container_limits must be ContainerInventoryLimits")
    container_enabled = specialized_format in CONTAINER_INVENTORY_FORMATS
    container_profile = None
    if container_enabled:
        container_profile = _prepare_inprocess_profile(
            artifact_sha256=digest,
            artifact_format=specialized_format,
            capability=ARTIFACT_CONTAINER_INVENTORY,
            analyzer_name=CONTAINER_ANALYZER_NAME,
            configuration_schema="resurgam.container-configuration.v1",
            component_name="container_images.py",
            limits=selected_container_limits,
            max_output_bytes=store.limits.max_total_bytes,
            source_format_hint=specialized_format_hint,
        )
    selected_mobile_limits = mobile_limits or MobileMetadataLimits()
    if not isinstance(selected_mobile_limits, MobileMetadataLimits):
        raise TypeError("mobile_limits must be MobileMetadataLimits")
    mobile_enabled = specialized_format in MOBILE_METADATA_FORMATS
    mobile_profile = None
    if mobile_enabled:
        mobile_profile = _prepare_inprocess_profile(
            artifact_sha256=digest,
            artifact_format=specialized_format,
            capability=ARTIFACT_MOBILE_METADATA,
            analyzer_name=MOBILE_METADATA_ANALYZER_NAME,
            configuration_schema="resurgam.mobile-configuration.v1",
            component_name="mobile_metadata.py",
            limits=selected_mobile_limits,
            max_output_bytes=store.limits.max_total_bytes,
            source_format_hint=specialized_format_hint,
        )

    with store.stage() as stage:
        static_root = stage / "static"
        ecosystem_root = stage / "ecosystem"
        container_root = stage / "container"
        mobile_root = stage / "mobile"
        ghidra_root = stage / "ghidra"
        receipts_root = stage / "receipts"
        receipts_root.mkdir()
        tool_runs: list[dict[str, Any]] = []
        static_warnings: tuple[str, ...] = ()

        if isolated_static:
            assert effective_tool_limits is not None
            native_run = ToolExecutor(
                image=tool_image,
                limits=effective_tool_limits,
            ).run_native_inventory(
                stored,
                expected_sha256=digest,
                artifact_format=artifact_format,
                source_reference=f"sha256:{digest}",
                analysis_request_sha256=static_request.digest,
                analysis_plan_sha256=static_plan.digest,
                analyzer_metadata_sha256=static_candidate.metadata_sha256,
                configuration=inventory_configuration,
            )
            _validate_native_tool_binding(
                native_run,
                artifact_sha256=digest,
                artifact_size=stored.stat().st_size,
                source_reference=f"sha256:{digest}",
                request=static_request,
                plan_sha256=static_plan.digest,
                analyzer_name=static_candidate.name,
                analyzer_version=static_candidate.version,
                analyzer_metadata_sha256=static_candidate.metadata_sha256,
                configuration=inventory_configuration,
                limits=effective_tool_limits,
                image=tool_image,
            )
            if not native_run.complete or native_run.result is None:
                failed_run = _commit_failed_tool_run(
                    case,
                    artifact_entity_id=str(artifact_record["id"]),
                    artifact_sha256=digest,
                    receipt=native_run.receipt,
                    clock=clock,
                )
                raise ValueError(
                    "isolated native inventory failed: "
                    f"{native_run.receipt.reason or 'unknown failure'} "
                    f"(receipt sha256:{native_run.receipt.digest}; "
                    f"evidence {failed_run['observation_id']})"
                )
            report = materialise_inventory_result(
                native_run.result,
                static_root,
                source_reference=f"sha256:{digest}",
                executable=False,
            )
            write_json(static_root / "result.json", native_run.result)
            static_tool_sha256 = native_run.receipt.adapter_sha256
            static_receipt = native_run.receipt.to_dict()
            static_receipt_sha256 = native_run.receipt.digest
            static_graph_configuration_sha256 = native_run.receipt.configuration_sha256
            static_warnings = native_run.receipt.warnings
        else:
            report = static_analyzer.analyse(
                stored,
                static_root,
                source_reference=f"sha256:{digest}",
            )
            static_tool_sha256 = _sha256_file(
                Path(native_inventory_v1.__file__).resolve()
            )
            static_receipt = {}
            static_receipt_sha256 = ""
            static_graph_configuration_sha256 = static_configuration_sha256

        report_record = dataclasses.asdict(report)
        static_manifest = store.manifest(static_root)
        if not isolated_static:
            static_receipt = {
                "schema_version": "resurgam.in-process-analysis-run.v1",
                "analyzer": {
                    "name": str(static_plan.selected_analyzer),
                    "version": static_candidate.version,
                    "sha256": static_tool_sha256,
                    "metadata_sha256": static_candidate.metadata_sha256,
                },
                "artifact": {
                    "sha256": digest,
                    "format": artifact_format,
                    "size": stored.stat().st_size,
                },
                "analysis_request_sha256": static_request.digest,
                "analysis_plan_sha256": static_plan.digest,
                "configuration_sha256": static_configuration_sha256,
                "limits_sha256": static_limits.digest,
                "status": "complete",
                "output_manifest_sha256": static_manifest.digest,
                "isolation": {
                    "backend": "in-process",
                    "isolated": False,
                    "network_disabled": False,
                    "read_only_input": True,
                },
            }
            static_receipt_sha256 = stable_digest(static_receipt)

        static_receipt_relative = Path("receipts") / "static.json"
        write_json(stage / static_receipt_relative, static_receipt)
        tool_runs.append(
            {
                "analyzer": str(static_plan.selected_analyzer),
                "execution_kind": static_candidate.execution_kind,
                "receipt_sha256": static_receipt_sha256,
                "receipt_path": static_receipt_relative.as_posix(),
                "output_root": "static",
                "output_manifest_sha256": static_manifest.digest,
                "request": static_request.to_dict(),
                "plan": static_plan.to_dict(),
                "analyzer_metadata": static_metadata.to_dict(),
                "receipt": static_receipt,
            }
        )
        static_result = AnalysisResult(
            request_digest=static_request.digest,
            artifact_sha256=digest,
            artifact_format=artifact_format,
            analyzer_name=str(static_plan.selected_analyzer),
            analyzer_version=static_candidate.version,
            requested_capabilities=static_request.requested_capabilities,
            completed_capabilities=static_request.requested_capabilities,
            status="complete",
            configuration_sha256=static_configuration_sha256,
            limits_sha256=static_limits.digest,
            output_sha256=static_manifest.digest,
            tool_sha256=static_tool_sha256,
            warnings=static_warnings,
        )

        ecosystem_inventory: EcosystemInventoryResult | None = None
        ecosystem_analysis_result: AnalysisResult | None = None
        ecosystem_manifest = None
        ecosystem_record: dict[str, Any] = {
            "selected": False,
            "reason": "artifact format is outside the ecosystem manifest route",
        }
        if ecosystem_enabled:
            assert ecosystem_request is not None
            assert ecosystem_plan is not None
            assert ecosystem_candidate is not None
            assert ecosystem_metadata is not None
            assert ecosystem_configuration is not None
            assert ecosystem_configuration_sha256 is not None
            assert ecosystem_implementation is not None
            ecosystem_inventory = analyse_ecosystem_artifact(
                stored,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                direct_manifest_kind=direct_manifest_kind,
                limits=selected_ecosystem_limits,
            )
            ecosystem_root.mkdir()
            write_json(
                ecosystem_root / "manifest-inventory.json",
                ecosystem_inventory.to_dict(),
            )
            ecosystem_manifest = store.manifest(ecosystem_root)
            ecosystem_tool_sha256 = str(ecosystem_implementation["sha256"])
            ecosystem_stop_warnings: tuple[str, ...] = ()
            if ecosystem_inventory.stop_reason is not None:
                ecosystem_stop_warnings = (ecosystem_inventory.stop_reason,)
            ecosystem_warnings = tuple(
                dict.fromkeys(
                    (
                        *ecosystem_inventory.warnings,
                        *ecosystem_stop_warnings,
                    )
                )
            )
            ecosystem_receipt = {
                "schema_version": "resurgam.in-process-analysis-run.v1",
                "analyzer": {
                    "name": ECOSYSTEM_ANALYZER_NAME,
                    "version": ecosystem_candidate.version,
                    "sha256": ecosystem_tool_sha256,
                    "components": ecosystem_implementation["components"],
                    "implementation_schema_version": ecosystem_implementation[
                        "schema_version"
                    ],
                    "runtime": ecosystem_implementation["runtime"],
                    "metadata_sha256": ecosystem_candidate.metadata_sha256,
                },
                "artifact": {
                    "sha256": digest,
                    "format": artifact_format,
                    "size": stored.stat().st_size,
                },
                "analysis_request_sha256": ecosystem_request.digest,
                "analysis_plan_sha256": ecosystem_plan.digest,
                "configuration_sha256": ecosystem_configuration_sha256,
                "limits_sha256": ecosystem_request.limits.digest,
                "status": ecosystem_inventory.status,
                "applicable": ecosystem_inventory.applicable,
                "result_sha256": ecosystem_inventory.digest,
                "output_manifest_sha256": ecosystem_manifest.digest,
                "isolation": {
                    "backend": "in-process",
                    "isolated": False,
                    "network_disabled": False,
                    "read_only_input": True,
                    "package_code_executed": False,
                },
                "warnings": list(ecosystem_warnings),
            }
            ecosystem_receipt_sha256 = stable_digest(ecosystem_receipt)
            ecosystem_receipt_relative = Path("receipts") / "ecosystem.json"
            write_json(stage / ecosystem_receipt_relative, ecosystem_receipt)
            tool_runs.append(
                {
                    "analyzer": ECOSYSTEM_ANALYZER_NAME,
                    "execution_kind": ecosystem_candidate.execution_kind,
                    "receipt_sha256": ecosystem_receipt_sha256,
                    "receipt_path": ecosystem_receipt_relative.as_posix(),
                    "output_root": "ecosystem",
                    "output_manifest_sha256": ecosystem_manifest.digest,
                    "request": ecosystem_request.to_dict(),
                    "plan": ecosystem_plan.to_dict(),
                    "analyzer_metadata": ecosystem_metadata.to_dict(),
                    "receipt": ecosystem_receipt,
                }
            )
            completed_ecosystem_capabilities: tuple[str, ...]
            if ecosystem_inventory.status == "complete":
                completed_ecosystem_capabilities = (
                    ARTIFACT_MANIFEST_INVENTORY,
                    ARTIFACT_DEPENDENCY_INVENTORY,
                )
            elif any(
                manifest["status"] == "valid"
                for manifest in ecosystem_inventory.manifests
            ):
                completed_ecosystem_capabilities = (ARTIFACT_MANIFEST_INVENTORY,)
            else:
                completed_ecosystem_capabilities = ()
            ecosystem_output_sha256 = None
            if ecosystem_inventory.status != "failed":
                ecosystem_output_sha256 = ecosystem_manifest.digest
            ecosystem_reason = (
                ecosystem_inventory.stop_reason
                or "one or more manifests were not fully parsed"
            )
            if ecosystem_inventory.status == "complete":
                ecosystem_reason = None
            ecosystem_analysis_result = AnalysisResult(
                request_digest=ecosystem_request.digest,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                analyzer_name=ECOSYSTEM_ANALYZER_NAME,
                analyzer_version=ecosystem_candidate.version,
                requested_capabilities=ecosystem_request.requested_capabilities,
                completed_capabilities=completed_ecosystem_capabilities,
                status=ecosystem_inventory.status,
                configuration_sha256=ecosystem_configuration_sha256,
                limits_sha256=ecosystem_request.limits.digest,
                output_sha256=ecosystem_output_sha256,
                tool_sha256=ecosystem_tool_sha256,
                reason=ecosystem_reason,
                warnings=ecosystem_warnings,
            )
            ecosystem_record = {
                "selected": True,
                "analyzer": {
                    "name": ECOSYSTEM_ANALYZER_NAME,
                    "version": ecosystem_candidate.version,
                },
                "receipt_sha256": ecosystem_receipt_sha256,
                "output_root": "ecosystem",
                **ecosystem_inventory.summary(),
            }

        container_inventory: ContainerInventoryResult | None = None
        container_analysis_result: AnalysisResult | None = None
        container_record: dict[str, Any] = {
            "selected": False,
            "reason": "artifact format is outside the container metadata route",
        }
        if container_profile is not None:
            container_inventory = analyse_container_archive(
                stored,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                limits=selected_container_limits,
            )
            container_root.mkdir()
            write_json(container_root / "inventory.json", container_inventory.to_dict())
            container_manifest = store.manifest(container_root)
            container_request = container_profile["request"]
            container_plan = container_profile["plan"]
            container_candidate = container_profile["candidate"]
            container_metadata = container_profile["metadata"]
            container_implementation = container_profile["implementation"]
            container_stop_warnings: tuple[str, ...] = ()
            if container_inventory.stop_reason is not None:
                container_stop_warnings = (container_inventory.stop_reason,)
            container_warnings = tuple(
                dict.fromkeys(
                    (
                        *(
                            f"{item.code}: {item.message}"
                            for item in container_inventory.diagnostics[:32]
                        ),
                        *container_stop_warnings,
                    )
                )
            )
            container_receipt = _inprocess_profile_receipt(
                analyzer_name=CONTAINER_ANALYZER_NAME,
                analyzer_version=container_candidate.version,
                analyzer_metadata_sha256=container_candidate.metadata_sha256,
                implementation=container_implementation,
                artifact_sha256=digest,
                artifact_format=artifact_format,
                artifact_size=stored.stat().st_size,
                request=container_request,
                plan_sha256=container_plan.digest,
                configuration_sha256=container_profile["configuration_sha256"],
                semantic_limits_sha256=selected_container_limits.digest,
                status=container_inventory.status,
                result_sha256=container_inventory.digest,
                output_manifest_sha256=container_manifest.digest,
                warnings=container_warnings,
            )
            container_receipt_sha256 = stable_digest(container_receipt)
            container_receipt_relative = Path("receipts") / "container.json"
            write_json(stage / container_receipt_relative, container_receipt)
            tool_runs.append(
                {
                    "analyzer": CONTAINER_ANALYZER_NAME,
                    "execution_kind": container_candidate.execution_kind,
                    "receipt_sha256": container_receipt_sha256,
                    "receipt_path": container_receipt_relative.as_posix(),
                    "output_root": "container",
                    "output_manifest_sha256": container_manifest.digest,
                    "request": container_request.to_dict(),
                    "plan": container_plan.to_dict(),
                    "analyzer_metadata": container_metadata.to_dict(),
                    "receipt": container_receipt,
                }
            )
            completed_container_capabilities: tuple[str, ...] = ()
            if container_inventory.status != "failed":
                completed_container_capabilities = (ARTIFACT_CONTAINER_INVENTORY,)
            container_output_sha256 = None
            if container_inventory.status != "failed":
                container_output_sha256 = container_manifest.digest
            container_reason = (
                container_inventory.stop_reason or "container metadata was incomplete"
            )
            if container_inventory.status == "complete":
                container_reason = None
            container_analysis_result = AnalysisResult(
                request_digest=container_request.digest,
                artifact_sha256=digest,
                artifact_format=artifact_format,
                analyzer_name=CONTAINER_ANALYZER_NAME,
                analyzer_version=container_candidate.version,
                requested_capabilities=container_request.requested_capabilities,
                completed_capabilities=completed_container_capabilities,
                status=container_inventory.status,
                configuration_sha256=container_profile["configuration_sha256"],
                limits_sha256=container_request.limits.digest,
                output_sha256=container_output_sha256,
                tool_sha256=container_implementation["sha256"],
                reason=container_reason,
                warnings=container_warnings,
            )
            container_record = {
                "selected": True,
                "analyzer": {
                    "name": CONTAINER_ANALYZER_NAME,
                    "version": container_candidate.version,
                },
                "receipt_sha256": container_receipt_sha256,
                "output_root": "container",
                **_container_summary(container_inventory),
            }

        mobile_inventory: MobileMetadataResult | None = None
        mobile_analysis_result: AnalysisResult | None = None
        mobile_record: dict[str, Any] = {
            "selected": False,
            "reason": "artifact format is outside the mobile metadata route",
        }
        if mobile_profile is not None:
            mobile_inventory = analyse_mobile_artifact(
                stored,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                limits=selected_mobile_limits,
            )
            mobile_root.mkdir()
            write_json(mobile_root / "metadata.json", mobile_inventory.to_dict())
            mobile_manifest = store.manifest(mobile_root)
            mobile_request = mobile_profile["request"]
            mobile_plan = mobile_profile["plan"]
            mobile_candidate = mobile_profile["candidate"]
            mobile_metadata = mobile_profile["metadata"]
            mobile_implementation = mobile_profile["implementation"]
            mobile_stop_warnings: tuple[str, ...] = ()
            if mobile_inventory.stop_reason is not None:
                mobile_stop_warnings = (mobile_inventory.stop_reason,)
            mobile_warnings = tuple(
                dict.fromkeys(
                    (
                        *mobile_inventory.warnings,
                        *mobile_stop_warnings,
                    )
                )
            )
            mobile_receipt = _inprocess_profile_receipt(
                analyzer_name=MOBILE_METADATA_ANALYZER_NAME,
                analyzer_version=mobile_candidate.version,
                analyzer_metadata_sha256=mobile_candidate.metadata_sha256,
                implementation=mobile_implementation,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                artifact_size=stored.stat().st_size,
                request=mobile_request,
                plan_sha256=mobile_plan.digest,
                configuration_sha256=mobile_profile["configuration_sha256"],
                semantic_limits_sha256=selected_mobile_limits.digest,
                status=mobile_inventory.status,
                result_sha256=mobile_inventory.digest,
                output_manifest_sha256=mobile_manifest.digest,
                warnings=mobile_warnings,
            )
            mobile_receipt_sha256 = stable_digest(mobile_receipt)
            mobile_receipt_relative = Path("receipts") / "mobile.json"
            write_json(stage / mobile_receipt_relative, mobile_receipt)
            tool_runs.append(
                {
                    "analyzer": MOBILE_METADATA_ANALYZER_NAME,
                    "execution_kind": mobile_candidate.execution_kind,
                    "receipt_sha256": mobile_receipt_sha256,
                    "receipt_path": mobile_receipt_relative.as_posix(),
                    "output_root": "mobile",
                    "output_manifest_sha256": mobile_manifest.digest,
                    "request": mobile_request.to_dict(),
                    "plan": mobile_plan.to_dict(),
                    "analyzer_metadata": mobile_metadata.to_dict(),
                    "receipt": mobile_receipt,
                }
            )
            completed_mobile_capabilities: tuple[str, ...] = ()
            if mobile_inventory.status != "failed":
                completed_mobile_capabilities = (ARTIFACT_MOBILE_METADATA,)
            mobile_output_sha256 = None
            if mobile_inventory.status != "failed":
                mobile_output_sha256 = mobile_manifest.digest
            mobile_reason = (
                mobile_inventory.stop_reason or "mobile metadata was incomplete"
            )
            if mobile_inventory.status == "complete":
                mobile_reason = None
            mobile_analysis_result = AnalysisResult(
                request_digest=mobile_request.digest,
                artifact_sha256=digest,
                artifact_format=specialized_format,
                analyzer_name=MOBILE_METADATA_ANALYZER_NAME,
                analyzer_version=mobile_candidate.version,
                requested_capabilities=mobile_request.requested_capabilities,
                completed_capabilities=completed_mobile_capabilities,
                status=mobile_inventory.status,
                configuration_sha256=mobile_profile["configuration_sha256"],
                limits_sha256=mobile_request.limits.digest,
                output_sha256=mobile_output_sha256,
                tool_sha256=mobile_implementation["sha256"],
                reason=mobile_reason,
                warnings=mobile_warnings,
            )
            mobile_record = {
                "selected": True,
                "analyzer": {
                    "name": MOBILE_METADATA_ANALYZER_NAME,
                    "version": mobile_candidate.version,
                },
                "receipt_sha256": mobile_receipt_sha256,
                "output_root": "mobile",
                **_mobile_summary(mobile_inventory),
            }

        ghidra_record: dict[str, Any] = {
            "selected": False,
            "available": False,
        }
        ghidra_analysis_result: AnalysisResult | None = None
        ghidra_diagnostics: dict[str, Any] | None = None
        ghidra_configuration: dict[str, Any] | None = None
        ghidra_manifest = None
        ghidra_tool_sha256: str | None = None
        ghidra_receipt_sha256: str | None = None
        if selected_ghidra:
            if (
                not isinstance(ghidra_timeout, (int, float))
                or isinstance(ghidra_timeout, bool)
                or not math.isfinite(float(ghidra_timeout))
                or ghidra_timeout <= 0
            ):
                raise ValueError("ghidra_timeout must be finite and positive")
            exporter_digest = _sha256_file(_GHIDRA_EXPORTER_SOURCE)
            ghidra_max_total_bytes = min(
                24 * 1024 * 1024,
                store.limits.max_total_bytes,
            )
            ghidra_adapter_configuration = GhidraConfiguration(
                exporter_sha256=exporter_digest,
                # The CLI timeout is the outer hard deadline. Leave bounded
                # time for JVM startup and semantic result collection instead
                # of giving Ghidra's per-file analysis the entire deadline.
                analysis_timeout_seconds=max(
                    1,
                    math.floor(float(ghidra_timeout) * 0.8),
                ),
                max_artifacts=min(10_000, store.limits.max_entries),
                max_document_bytes=min(
                    4 * 1024 * 1024,
                    store.limits.max_file_bytes,
                    ghidra_max_total_bytes,
                ),
                max_total_bytes=ghidra_max_total_bytes,
                max_program_bytes=min(
                    128 * 1024 * 1024,
                    store.limits.max_file_bytes,
                ),
                max_path_bytes=min(4_096, store.limits.max_path_bytes),
                max_diagnostic_bytes=1024 * 1024,
            )
            ghidra_tool_limits = ToolExecutionLimits(
                timeout_seconds=ghidra_timeout,
                cpu_seconds=max(1, math.ceil(ghidra_timeout)),
                # Docker charges tmpfs pages to the container memory limit.
                # Four GiB covers both the JVM and its private project/output.
                memory_bytes=4 * 1024 * 1024 * 1024,
                pids=128,
                # Ghidra's OSGi Java compiler exceeds 256 descriptors while
                # loading the reviewed exporter on a clean 12.1.2 runtime.
                open_files=GHIDRA_OPEN_FILE_LIMIT,
                cpus=2.0,
                # The semantic bundle embeds canonical documents plus their
                # bounded path/digest metadata. Keep this above the worker's
                # 48 MiB hard envelope while remaining a modest host bound.
                max_capture_bytes=50 * 1024 * 1024,
                tmpfs_bytes=2 * 1024 * 1024 * 1024,
            )
            ghidra_limits = AnalysisLimits(
                timeout_seconds=ghidra_timeout,
                max_output_bytes=ghidra_tool_limits.max_capture_bytes,
                memory_bytes=ghidra_tool_limits.memory_bytes,
                max_processes=ghidra_tool_limits.pids,
            )
            ghidra_request = AnalysisRequest(
                artifact_sha256=digest,
                artifact_format=artifact_format,
                requested_capabilities=(
                    NATIVE_CALL_GRAPH,
                    NATIVE_CONTROL_FLOW,
                    NATIVE_DECOMPILE,
                    NATIVE_PCODE,
                ),
                explicit_analyzer="ghidra.headless",
                limits=ghidra_limits,
            )
            ghidra_registry = build_builtin_registry(ghidra_available=True)
            ghidra_plan = ghidra_registry.plan(ghidra_request)
            if (
                ghidra_plan.status != "ready"
                or ghidra_plan.selected_analyzer != "ghidra.headless"
            ):
                raise ValueError(
                    f"Ghidra analysis route is unavailable: {ghidra_plan.reason}"
                )
            ghidra_metadata = next(
                registration.metadata
                for registration in ghidra_registry.analyzers
                if registration.metadata.name == "ghidra.headless"
            )
            ghidra_candidate = next(
                candidate
                for candidate in ghidra_plan.candidates
                if candidate.name == "ghidra.headless"
            )
            ghidra_configuration = {
                "schema_version": "resurgam.case-ghidra-configuration.v1",
                "adapter": ghidra_adapter_configuration.to_dict(),
                "plan_sha256": ghidra_plan.digest,
                "analyzer_metadata_sha256": ghidra_candidate.metadata_sha256,
                "execution_kind": "external-isolated",
                "tool_image": ghidra_image,
                "effective_tool_limits": ghidra_tool_limits.to_dict(),
            }
            ghidra_transfer_root = Path(
                tempfile.mkdtemp(prefix=".ghidra-transfer-", dir=stage)
            )
            ghidra_archive = ghidra_transfer_root / ghidra_v1.PROGRAM_ARCHIVE_NAME
            ghidra_run = ToolExecutor(
                image=ghidra_image,
                limits=ghidra_tool_limits,
            ).run_ghidra(
                stored,
                program_archive=ghidra_archive,
                expected_sha256=digest,
                artifact_format=artifact_format,
                source_reference=f"sha256:{digest}",
                analysis_request_sha256=ghidra_request.digest,
                analysis_plan_sha256=ghidra_plan.digest,
                analyzer_metadata_sha256=ghidra_candidate.metadata_sha256,
                configuration=ghidra_adapter_configuration,
            )
            _validate_ghidra_tool_binding(
                ghidra_run,
                artifact_sha256=digest,
                artifact_size=stored.stat().st_size,
                source_reference=f"sha256:{digest}",
                request=ghidra_request,
                plan_sha256=ghidra_plan.digest,
                analyzer_name=ghidra_candidate.name,
                analyzer_version=ghidra_candidate.version,
                analyzer_metadata_sha256=ghidra_candidate.metadata_sha256,
                configuration=ghidra_adapter_configuration,
                limits=ghidra_tool_limits,
                image=ghidra_image,
            )
            if not ghidra_run.complete or ghidra_run.result is None:
                failed_run = _commit_failed_tool_run(
                    case,
                    artifact_entity_id=str(artifact_record["id"]),
                    artifact_sha256=digest,
                    receipt=ghidra_run.receipt,
                    clock=clock,
                )
                raise ValueError(
                    "isolated Ghidra analysis failed: "
                    f"{ghidra_run.receipt.reason or 'unknown failure'} "
                    f"(receipt sha256:{ghidra_run.receipt.digest}; "
                    f"evidence {failed_run['observation_id']})"
                )
            materialised = ghidra_v1.materialise_result(
                ghidra_run.result,
                ghidra_root,
                program_archive=ghidra_archive,
                expected_sha256=digest,
                expected_size=stored.stat().st_size,
                expected_source_reference=f"sha256:{digest}",
                expected_format=artifact_format,
                expected_exporter_sha256=exporter_digest,
                expected_ghidra_version=ghidra_adapter_configuration.ghidra_version,
                expected_limits=_ghidra_result_limits(ghidra_adapter_configuration),
            )
            ghidra_archive.unlink()
            ghidra_transfer_root.rmdir()
            ghidra_warnings = ghidra_run.receipt.warnings
            incomplete_decompilation = any(
                warning.startswith(_GHIDRA_DECOMPILATION_WARNING)
                for warning in ghidra_run.result["warnings"]
            )
            ghidra_status = "complete"
            if incomplete_decompilation:
                ghidra_status = "partial"
            ghidra_completed_capabilities = tuple(
                capability
                for capability in ghidra_request.requested_capabilities
                if not (incomplete_decompilation and capability == NATIVE_DECOMPILE)
            )
            ghidra_manifest = store.manifest(ghidra_root)
            ghidra_receipt = ghidra_run.receipt.to_dict()
            ghidra_receipt_sha256 = ghidra_run.receipt.digest
            ghidra_tool_sha256 = ghidra_run.receipt.isolation.image_id.removeprefix(
                "sha256:"
            )
            ghidra_receipt_relative = Path("receipts") / "ghidra.json"
            write_json(stage / ghidra_receipt_relative, ghidra_receipt)
            tool_runs.append(
                {
                    "analyzer": "ghidra.headless",
                    "execution_kind": ghidra_candidate.execution_kind,
                    "receipt_sha256": ghidra_receipt_sha256,
                    "receipt_path": ghidra_receipt_relative.as_posix(),
                    "output_root": "ghidra",
                    "output_manifest_sha256": ghidra_manifest.digest,
                    "request": ghidra_request.to_dict(),
                    "plan": ghidra_plan.to_dict(),
                    "analyzer_metadata": ghidra_metadata.to_dict(),
                    "receipt": ghidra_receipt,
                }
            )
            ghidra_record = {
                "selected": True,
                "available": True,
                "status": ghidra_status,
                "analyzer": {
                    "name": "ghidra.headless",
                    "version": ghidra_candidate.version,
                    "ghidra_version": ghidra_adapter_configuration.ghidra_version,
                },
                "adapter_sha256": ghidra_run.receipt.adapter_sha256,
                "exporter_sha256": exporter_digest,
                "image": ghidra_run.receipt.isolation.image,
                "image_id": ghidra_run.receipt.isolation.image_id,
                "receipt_sha256": ghidra_receipt_sha256,
                "isolated": True,
                "output_root": "ghidra",
                "artifacts": [
                    f"ghidra/{relative}" for relative in sorted(materialised)
                ],
                "program_archive": {
                    **ghidra_run.result["program_archive"],
                    "path": (f"ghidra/{ghidra_run.result['program_archive']['path']}"),
                },
                "warnings": list(ghidra_warnings),
            }
            ghidra_reason = None
            if incomplete_decompilation:
                ghidra_reason = "one or more Ghidra decompilations were incomplete"
            ghidra_analysis_result = AnalysisResult(
                request_digest=ghidra_request.digest,
                artifact_sha256=digest,
                artifact_format=artifact_format,
                analyzer_name="ghidra.headless",
                analyzer_version=ghidra_candidate.version,
                requested_capabilities=ghidra_request.requested_capabilities,
                completed_capabilities=ghidra_completed_capabilities,
                status=ghidra_status,
                configuration_sha256=stable_digest(ghidra_configuration),
                limits_sha256=ghidra_limits.digest,
                output_sha256=ghidra_manifest.digest,
                tool_sha256=ghidra_tool_sha256,
                reason=ghidra_reason,
                warnings=ghidra_warnings,
            )
            ghidra_diagnostics = {
                "returncode": ghidra_run.receipt.returncode,
                "stdout": ghidra_run.receipt.stdout.to_dict(),
                "stderr": ghidra_run.receipt.stderr.to_dict(),
            }

        manifest = store.manifest(stage)
        analyzer_results = [static_result.to_dict()]
        if ecosystem_analysis_result is not None:
            analyzer_results.append(ecosystem_analysis_result.to_dict())
        if container_analysis_result is not None:
            analyzer_results.append(container_analysis_result.to_dict())
        if mobile_analysis_result is not None:
            analyzer_results.append(mobile_analysis_result.to_dict())
        if ghidra_analysis_result is not None:
            analyzer_results.append(ghidra_analysis_result.to_dict())
        container_configuration = None
        if container_profile is not None:
            container_configuration = container_profile["configuration"]
        mobile_configuration = None
        if mobile_profile is not None:
            mobile_configuration = mobile_profile["configuration"]
        combined_configuration = {
            "schema_version": "resurgam.artifact-analysis-configuration.v4",
            "static": static_configuration,
            "ecosystem": ecosystem_configuration,
            "container": container_configuration,
            "mobile": mobile_configuration,
            "ghidra": ghidra_configuration,
            "native_graph": graph_configuration,
            "output_limits": store.limits.to_dict(),
        }
        stable_result = {
            "schema_version": "resurgam.artifact-analysis.v5",
            "artifact": {
                "sha256": digest,
                "detected_format": artifact_format,
            },
            "configuration_sha256": stable_digest(combined_configuration),
            "configuration": combined_configuration,
            "inventory": report_record,
            "ecosystem": ecosystem_record,
            "container": container_record,
            "mobile": mobile_record,
            "ghidra": ghidra_record,
            "analyzer_results": analyzer_results,
            "tool_runs": tool_runs,
            "output": {
                "sha256": manifest.digest,
                "manifest": manifest.to_dict(),
            },
        }
        result_digest = stable_digest(stable_result)

        output_relative = (
            Path("analysis") / "sha256" / result_digest[:2] / result_digest
        )
        analysis_entity = Entity(
            kind="analysis",
            key=f"urn:resurgam:analysis:{result_digest}",
            label=f"artifact analysis {digest[:12]}",
            properties={
                "artifact_sha256": digest,
                "result_sha256": result_digest,
                "configuration_sha256": stable_result["configuration_sha256"],
                "output_sha256": manifest.digest,
                "inventory": report_record,
                "ecosystem": ecosystem_record,
                "container": container_record,
                "mobile": mobile_record,
                "ghidra": ghidra_record,
                "analyzer_results": analyzer_results,
                "tool_runs": tool_runs,
                "native_graph_configuration_sha256": stable_digest(graph_configuration),
                "output_path": str(output_relative),
            },
        )
        relationship = Relationship(
            source_id=str(artifact_record["id"]),
            predicate="analysed-by",
            target_id=analysis_entity.id,
            properties={
                "engine": "resurgam.artifact-analysis",
                "result_sha256": result_digest,
            },
        )

        ecosystem_graph: EcosystemGraphResult | None = None
        if ecosystem_inventory is not None:
            ecosystem_graph = normalise_ecosystem_graph(
                ecosystem_inventory,
                artifact_entity_id=str(artifact_record["id"]),
            )

        container_graph: SpecializedGraphResult | None = None
        if container_inventory is not None:
            container_graph = normalise_container_graph(
                container_inventory,
                artifact_entity_id=str(artifact_record["id"]),
            )
        mobile_graph: SpecializedGraphResult | None = None
        if mobile_inventory is not None:
            mobile_graph = normalise_mobile_graph(
                mobile_inventory,
                artifact_entity_id=str(artifact_record["id"]),
            )
        specialized_graphs = tuple(
            item for item in (container_graph, mobile_graph) if item is not None
        )
        specialized_entities = tuple(
            {
                entity.id: entity
                for profile_graph in specialized_graphs
                for entity in profile_graph.entities
            }.values()
        )
        specialized_relationships = tuple(
            {
                item.id: item
                for profile_graph in specialized_graphs
                for item in profile_graph.relationships
            }.values()
        )

        native_graph: NativeGraphResult | None = None
        if graph_enabled:
            static_provenance = NativeGraphProvenance(
                artifact_sha256=digest,
                tool_name=str(static_plan.selected_analyzer),
                tool_version=static_candidate.version,
                tool_sha256=static_tool_sha256,
                configuration_sha256=static_graph_configuration_sha256,
                run_receipt_sha256=static_receipt_sha256,
                output_manifest_sha256=static_manifest.digest,
                analysis_result_sha256=result_digest,
            )
            ghidra_arguments: dict[str, Any] = {}
            if selected_ghidra:
                assert ghidra_manifest is not None
                assert ghidra_configuration is not None
                assert ghidra_tool_sha256 is not None
                assert ghidra_receipt_sha256 is not None
                ghidra_arguments = {
                    "ghidra_root": ghidra_root,
                    "ghidra_manifest": ghidra_manifest,
                    "ghidra_provenance": NativeGraphProvenance(
                        artifact_sha256=digest,
                        tool_name="ghidra.headless",
                        tool_version=str(
                            ghidra_configuration["adapter"]["ghidra_version"]
                        ),
                        tool_sha256=ghidra_tool_sha256,
                        configuration_sha256=stable_digest(
                            ghidra_configuration["adapter"]
                        ),
                        run_receipt_sha256=ghidra_receipt_sha256,
                        output_manifest_sha256=ghidra_manifest.digest,
                        analysis_result_sha256=result_digest,
                    ),
                }
            native_graph = normalise_native_graph(
                static_root=static_root,
                static_manifest=static_manifest,
                static_provenance=static_provenance,
                artifact_entity_id=str(artifact_record["id"]),
                analysis_entity_id=analysis_entity.id,
                limits=graph_limits,
                **ghidra_arguments,
            )

        normalization = {
            "selected": False,
            "reason": "artifact format is outside the native graph route",
        }
        if native_graph is not None:
            normalization = {
                "selected": True,
                "schema_version": native_graph.schema_version,
                "configuration_sha256": stable_digest(graph_configuration),
                "graph_sha256": native_graph.digest,
                "counts": {
                    "entities": len(native_graph.entities),
                    "relationships": len(native_graph.relationships),
                    "source_files": len(native_graph.source_files),
                },
                "entity_ids": [entity.id for entity in native_graph.entities],
                "relationship_ids": [item.id for item in native_graph.relationships],
                "source_files": [
                    source.to_dict() for source in native_graph.source_files
                ],
                "warnings": list(native_graph.warnings),
            }
        ecosystem_normalization = {
            "selected": False,
            "reason": "artifact format is outside the ecosystem graph route",
        }
        if ecosystem_graph is not None:
            ecosystem_normalization = {
                "selected": True,
                "schema_version": "resurgam.ecosystem-graph.v1",
                "configuration_sha256": ecosystem_configuration_sha256,
                "graph_sha256": ecosystem_graph.digest,
                "counts": {
                    "entities": len(ecosystem_graph.entities),
                    "relationships": len(ecosystem_graph.relationships),
                },
                "entity_ids": [entity.id for entity in ecosystem_graph.entities],
                "relationship_ids": [item.id for item in ecosystem_graph.relationships],
                "warnings": list(ecosystem_graph.warnings),
            }
        container_configuration_sha256 = None
        if container_profile is not None:
            container_configuration_sha256 = container_profile["configuration_sha256"]
        container_normalization = _specialized_normalization_record(
            container_graph,
            configuration_sha256=container_configuration_sha256,
            unavailable_reason="artifact format is outside the container graph route",
        )
        mobile_configuration_sha256 = None
        if mobile_profile is not None:
            mobile_configuration_sha256 = mobile_profile["configuration_sha256"]
        mobile_normalization = _specialized_normalization_record(
            mobile_graph,
            configuration_sha256=mobile_configuration_sha256,
            unavailable_reason="artifact format is outside the mobile graph route",
        )
        run_receipt = {
            "schema_version": "resurgam.artifact-analysis-run.v4",
            "result_sha256": result_digest,
            "result": stable_result,
            "normalization": normalization,
            "ecosystem_normalization": ecosystem_normalization,
            "container_normalization": container_normalization,
            "mobile_normalization": mobile_normalization,
            "diagnostics": {"ghidra": ghidra_diagnostics},
        }
        analysis_payload = (canonical_json(run_receipt) + "\n").encode("utf-8")
        payload_digest = hashlib.sha256(analysis_payload).hexdigest()
        analysis_finished_at = _render_timestamp(selected_clock())
        observation = Observation(
            collector="analysis.artifact",
            version="5",
            mode="derived",
            source_uri=f"sha256:{digest}",
            retrieved_at=analysis_finished_at,
            raw_sha256=payload_digest,
            properties={
                "artifact_sha256": digest,
                "result_sha256": result_digest,
                "output_sha256": manifest.digest,
                "ghidra_selected": selected_ghidra,
                "native_graph_selected": native_graph is not None,
                "ecosystem_selected": ecosystem_inventory is not None,
                "ecosystem_graph_selected": ecosystem_graph is not None,
                "container_selected": container_inventory is not None,
                "mobile_selected": mobile_inventory is not None,
                "container_graph_selected": container_graph is not None,
                "mobile_graph_selected": mobile_graph is not None,
                "tool_run_receipts": [item["receipt_sha256"] for item in tool_runs],
            },
        )
        coverage_records = _analysis_coverage_records(
            subject=Subject(
                str(artifact_record["kind"]),
                str(artifact_record["key"]),
            ),
            analyzer_results=analyzer_results,
            observation=observation,
            started_at=analysis_started_at,
            finished_at=analysis_finished_at,
        )

        raw_result: tuple[Path, bool] | None = None
        publication = None
        ecosystem_entities: tuple[Entity, ...] = ()
        ecosystem_relationships: tuple[Relationship, ...] = ()
        if ecosystem_graph is not None:
            ecosystem_entities = ecosystem_graph.entities
            ecosystem_relationships = ecosystem_graph.relationships
        native_entities: tuple[Entity, ...] = ()
        native_relationships: tuple[Relationship, ...] = ()
        if native_graph is not None:
            native_entities = native_graph.entities
            native_relationships = native_graph.relationships
        with store.publication_lock():
            try:
                publication = store.publish(
                    stage,
                    result_digest,
                    expected_manifest=manifest,
                )
                with case.transaction():
                    raw_result = _store_raw_payload(
                        case,
                        collector="analysis.artifact",
                        digest=payload_digest,
                        payload=analysis_payload,
                    )
                    case.add_entity(analysis_entity)
                    for entity in ecosystem_entities:
                        case.add_entity(entity)
                    for entity in native_entities:
                        case.add_entity(entity)
                    for entity in specialized_entities:
                        case.add_entity(entity)
                    case.add_observation(observation)
                    case.add_relationship(relationship)
                    for ecosystem_relationship in ecosystem_relationships:
                        case.add_relationship(ecosystem_relationship)
                    for native_relationship in native_relationships:
                        case.add_relationship(native_relationship)
                    for specialized_relationship in specialized_relationships:
                        case.add_relationship(specialized_relationship)
                    case.link_entity_evidence(analysis_entity.id, observation.id)
                    for entity in ecosystem_entities:
                        case.link_entity_evidence(entity.id, observation.id)
                    for entity in native_entities:
                        case.link_entity_evidence(entity.id, observation.id)
                    for entity in specialized_entities:
                        case.link_entity_evidence(entity.id, observation.id)
                    case.link_relationship_evidence(
                        relationship.id,
                        observation.id,
                    )
                    for ecosystem_relationship in ecosystem_relationships:
                        case.link_relationship_evidence(
                            ecosystem_relationship.id,
                            observation.id,
                        )
                    for native_relationship in native_relationships:
                        case.link_relationship_evidence(
                            native_relationship.id,
                            observation.id,
                        )
                    for specialized_relationship in specialized_relationships:
                        case.link_relationship_evidence(
                            specialized_relationship.id,
                            observation.id,
                        )
                    for coverage in coverage_records:
                        case.add_coverage(coverage)
            except BaseException:
                if raw_result is not None and raw_result[1]:
                    try:
                        raw_result[0].unlink()
                    except FileNotFoundError:
                        pass
                if publication is not None:
                    store.cleanup(publication)
                raise

        assert raw_result is not None
        assert publication is not None
        if publication.path.relative_to(case.root) != output_relative:
            raise RuntimeError("analysis publication path violated its digest layout")
        return {
            "artifact": artifact_record,
            "analysis": analysis_entity.to_dict(),
            "observation_id": observation.id,
            "raw_path": str(raw_result[0].relative_to(case.root)),
            "result_sha256": result_digest,
            "output_sha256": manifest.digest,
            "ghidra": ghidra_record,
            "ecosystem": ecosystem_record,
            "container": container_record,
            "mobile": mobile_record,
            "tool_runs": tool_runs,
            "coverage": [record.to_dict() for record in coverage_records],
            "normalization": normalization,
            "ecosystem_normalization": ecosystem_normalization,
            "container_normalization": container_normalization,
            "mobile_normalization": mobile_normalization,
        }


def decompose_case_artifact(
    case: CaseStore,
    reference: str,
    *,
    limits: DecompositionLimits | None = None,
    clock: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Safely decompose an artifact, preserving the depth-one response contract."""

    selected_limits = limits or DecompositionLimits()
    if selected_limits.max_depth > 1:
        return decompose_case_artifact_tree(
            case,
            reference,
            limits=selected_limits,
            clock=clock,
            monotonic=monotonic,
        )

    artifact_record = get_case_artifact(case, reference)
    digest = str(artifact_record["properties"]["sha256"])
    if not _SHA256.fullmatch(digest):
        raise ValueError("case artifact has an invalid stored digest")
    store = ArtifactStore(case.root / "artifacts")
    stored = store.resolve(digest)
    root_artifact = inspect_artifact(
        stored,
        sha256=digest,
        size=stored.stat().st_size,
        source_name=digest,
        structural=False,
    )
    result = decompose_artifact(
        root_artifact,
        store,
        limits=selected_limits,
        monotonic=monotonic,
    )
    receipt = result.to_dict()
    payload = (canonical_json(receipt) + "\n").encode("utf-8")
    payload_digest = hashlib.sha256(payload).hexdigest()
    decomposition_entity = Entity(
        kind="decomposition",
        key=f"urn:resurgam:decomposition:{payload_digest}",
        label=f"archive decomposition {digest[:12]}",
        properties={
            "artifact_sha256": digest,
            "status": result.status,
            "archive_kind": result.archive_kind,
            "limits": receipt["limits"],
            "counts": receipt["counts"],
            "stop_reason": result.stop_reason,
            "receipt_sha256": payload_digest,
        },
    )
    analysis_relationship = Relationship(
        source_id=str(artifact_record["id"]),
        predicate="analysed-by",
        target_id=decomposition_entity.id,
        properties={"capability": "archive.decompose", "depth": 1},
    )
    child_records: list[tuple[Entity, Relationship]] = []
    for child in result.children:
        entity = artifact_entity(child.artifact, case_root=case.root)
        relationship = Relationship(
            source_id=str(artifact_record["id"]),
            predicate="contains",
            target_id=entity.id,
            properties={
                "member_path": child.member_path,
                "ordinal": child.ordinal,
                "depth": child.depth,
                "declared_size": child.declared_size,
                "compressed_size": child.compressed_size,
                "parent_sha256": digest,
            },
        )
        child_records.append((entity, relationship))
    observation = Observation(
        collector="analysis.archive-decomposition",
        version="1",
        mode="derived",
        source_uri=f"sha256:{digest}",
        retrieved_at=_render_timestamp((clock or _utc_now)()),
        raw_sha256=payload_digest,
        properties={
            "artifact_sha256": digest,
            "status": result.status,
            "children_emitted": len(result.children),
            "members_skipped": len(result.skipped),
            "stop_reason": result.stop_reason,
        },
    )
    raw_result: tuple[Path, bool] | None = None
    try:
        with case.transaction():
            raw_result = _store_raw_payload(
                case,
                collector="analysis.archive-decomposition",
                digest=payload_digest,
                payload=payload,
            )
            case.add_entity(decomposition_entity)
            case.add_observation(observation)
            case.add_relationship(analysis_relationship)
            case.link_entity_evidence(decomposition_entity.id, observation.id)
            case.link_relationship_evidence(
                analysis_relationship.id,
                observation.id,
            )
            for entity, relationship in child_records:
                case.add_entity(entity)
                case.add_relationship(relationship)
                case.link_entity_evidence(entity.id, observation.id)
                case.link_relationship_evidence(relationship.id, observation.id)
    except BaseException:
        if raw_result is not None and raw_result[1]:
            try:
                raw_result[0].unlink()
            except FileNotFoundError:
                pass
        # CAS objects are deliberately retained as harmless unreferenced
        # content. Removing a newly linked digest here could race another
        # case writer that has already reused the same immutable bytes.
        raise
    assert raw_result is not None
    return {
        "artifact": artifact_record,
        "decomposition": decomposition_entity.to_dict(),
        "observation_id": observation.id,
        "raw_path": str(raw_result[0].relative_to(case.root)),
        "receipt": receipt,
        "children": [
            {
                "entity": entity.to_dict(),
                "relationship": relationship.to_dict(),
            }
            for entity, relationship in child_records
        ],
    }


def decompose_case_artifact_tree(
    case: CaseStore,
    reference: str,
    *,
    limits: DecompositionLimits,
    clock: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Recursively decompose a case artifact and atomically commit all lineage."""

    if not isinstance(limits, DecompositionLimits):
        raise TypeError("limits must be DecompositionLimits")
    artifact_record = get_case_artifact(case, reference)
    digest = str(artifact_record["properties"]["sha256"])
    if not _SHA256.fullmatch(digest):
        raise ValueError("case artifact has an invalid stored digest")
    store = ArtifactStore(case.root / "artifacts")
    stored = store.resolve(digest)
    root_artifact = inspect_artifact(
        stored,
        sha256=digest,
        size=stored.stat().st_size,
        source_name=digest,
        structural=False,
    )
    result = decompose_artifact_tree_bytes(
        root_artifact,
        store,
        limits=limits,
        monotonic=monotonic,
    )
    receipt = result.to_dict()
    payload = (canonical_json(receipt) + "\n").encode("utf-8")
    payload_digest = hashlib.sha256(payload).hexdigest()
    decomposition_entity = _recursive_decomposition_entity(
        result,
        payload_digest=payload_digest,
    )

    entities_by_sequence = {
        node.sequence: artifact_entity(node.artifact, case_root=case.root)
        for node in result.nodes
    }
    if entities_by_sequence[0].id != str(artifact_record["id"]):
        raise RuntimeError("recursive root identity differs from the case artifact")

    child_records: list[tuple[Entity, Relationship]] = []
    for occurrence in result.occurrences:
        parent_entity = entities_by_sequence[occurrence.parent_sequence]
        child_entity = entities_by_sequence[occurrence.child_sequence]
        relationship = Relationship(
            source_id=parent_entity.id,
            predicate="contains",
            target_id=child_entity.id,
            properties={
                "member_path": occurrence.member_path,
                "ordinal": occurrence.ordinal,
                # Containment is intrinsic to one archive layer.  Absolute
                # traversal depth remains in the recursive run receipt.
                "depth": 1,
                "declared_size": occurrence.declared_size,
                "compressed_size": occurrence.compressed_size,
                "parent_sha256": occurrence.parent_sha256,
            },
        )
        child_records.append((child_entity, relationship))

    analysis_relationships: list[Relationship] = []
    for node in result.nodes:
        if node.layer is None and node.sequence != 0:
            continue
        layer_record = None
        if node.layer is not None:
            layer_record = node.layer.to_dict()
        plan_sha256 = None
        if node.plan is not None:
            plan_sha256 = node.plan.digest
        layer_receipt_sha256 = None
        if layer_record is not None:
            layer_receipt_sha256 = stable_digest(layer_record)
        analysis_relationships.append(
            Relationship(
                source_id=entities_by_sequence[node.sequence].id,
                predicate="analysed-by",
                target_id=decomposition_entity.id,
                properties={
                    "capability": "artifact.decompose",
                    "node_sequence": node.sequence,
                    "run_depth": node.depth,
                    "plan_sha256": plan_sha256,
                    "layer_receipt_sha256": layer_receipt_sha256,
                    "disposition": node.disposition,
                },
            )
        )

    observation = Observation(
        collector="analysis.archive-decomposition",
        version="2",
        mode="derived",
        source_uri=f"sha256:{digest}",
        retrieved_at=_render_timestamp((clock or _utc_now)()),
        raw_sha256=payload_digest,
        properties={
            "artifact_sha256": digest,
            "status": result.status,
            "children_emitted": len(result.occurrences),
            "nodes_discovered": len(result.nodes),
            "layers_executed": receipt["counts"]["layers_executed"],
            "stop_reason": result.stop_reason,
        },
    )
    raw_result: tuple[Path, bool] | None = None
    try:
        with case.transaction():
            raw_result = _store_raw_payload(
                case,
                collector="analysis.archive-decomposition",
                digest=payload_digest,
                payload=payload,
            )
            case.add_entity(decomposition_entity)
            case.add_observation(observation)
            for entity in _unique_entities(entities_by_sequence.values()):
                case.add_entity(entity)
                case.link_entity_evidence(entity.id, observation.id)
            for relationship in (
                *analysis_relationships,
                *(item[1] for item in child_records),
            ):
                case.add_relationship(relationship)
                case.link_relationship_evidence(relationship.id, observation.id)
            case.link_entity_evidence(decomposition_entity.id, observation.id)
    except BaseException:
        if raw_result is not None and raw_result[1]:
            try:
                raw_result[0].unlink()
            except FileNotFoundError:
                pass
        # Derived CAS objects remain immutable and harmless if graph commit
        # fails; deleting one here could race another writer that reused it.
        raise
    assert raw_result is not None
    return {
        "artifact": artifact_record,
        "decomposition": decomposition_entity.to_dict(),
        "observation_id": observation.id,
        "raw_path": str(raw_result[0].relative_to(case.root)),
        "receipt": receipt,
        "children": [
            {
                "entity": entity.to_dict(),
                "relationship": relationship.to_dict(),
            }
            for entity, relationship in child_records
        ],
    }


def _recursive_decomposition_entity(
    result: RecursiveDecompositionResult,
    *,
    payload_digest: str,
) -> Entity:
    receipt = result.to_dict()
    return Entity(
        kind="decomposition",
        key=f"urn:resurgam:recursive-decomposition:{payload_digest}",
        label=f"recursive decomposition {result.root_sha256[:12]}",
        properties={
            "schema_version": result.schema_version,
            "artifact_sha256": result.root_sha256,
            "status": result.status,
            "limits": receipt["limits"],
            "budget": receipt["budget"],
            "counts": receipt["counts"],
            "stop_reason": result.stop_reason,
            "stop_reasons": list(result.stop_reasons),
            "receipt_sha256": payload_digest,
        },
    )


def _unique_entities(entities: Iterable[Entity]) -> tuple[Entity, ...]:
    by_id = {entity.id: entity for entity in entities}
    return tuple(by_id[identifier] for identifier in sorted(by_id))


def _artifact_record(artifact: Artifact, *, case_root: Path) -> dict[str, Any]:
    artifact = _canonical_artifact(artifact)
    record = artifact.to_dict()
    record["stored_path"] = str(artifact.stored_path.relative_to(case_root))
    return record


def _validate_native_tool_binding(
    run: NativeInventoryToolRun,
    *,
    artifact_sha256: str,
    artifact_size: int,
    source_reference: str,
    request: AnalysisRequest,
    plan_sha256: str,
    analyzer_name: str,
    analyzer_version: str,
    analyzer_metadata_sha256: str,
    configuration: NativeInventoryConfiguration,
    limits: ToolExecutionLimits,
    image: str,
) -> None:
    """Fail closed unless an executor result matches the exact routed call."""

    if not isinstance(run, NativeInventoryToolRun):
        raise TypeError("tool executor returned an unknown native run type")
    receipt = run.receipt
    expected = {
        "adapter_name": analyzer_name,
        "adapter_version": analyzer_version,
        "adapter_sha256": _sha256_file(Path(native_inventory_v1.__file__).resolve()),
        "artifact_sha256": artifact_sha256,
        "artifact_format": request.artifact_format,
        "artifact_size": artifact_size,
        "analysis_request_sha256": request.digest,
        "analysis_plan_sha256": plan_sha256,
        "analyzer_metadata_sha256": analyzer_metadata_sha256,
        "request_sha256": stable_digest(
            configuration.request(source_reference=source_reference)
        ),
        "configuration_sha256": configuration.digest,
        "limits_sha256": limits.digest,
    }
    mismatches = [
        name for name, value in expected.items() if getattr(receipt, name) != value
    ]
    if receipt.isolation.image != image:
        mismatches.append("isolation.image")
    if mismatches:
        raise ValueError(
            "isolated native inventory receipt is not bound to the routed call: "
            + ", ".join(sorted(mismatches))
        )
    if run.result is not None:
        validated = native_inventory_v1.validate_result_document(
            run.result,
            expected_sha256=artifact_sha256,
            expected_size=artifact_size,
            expected_source_reference=source_reference,
        )
        if canonical_json(validated) != canonical_json(run.result):
            raise ValueError(
                "isolated native inventory result changed during validation"
            )


def _ghidra_result_limits(configuration: GhidraConfiguration) -> dict[str, int]:
    return {
        "max_artifacts": configuration.max_artifacts,
        "max_document_bytes": configuration.max_document_bytes,
        "max_total_bytes": configuration.max_total_bytes,
        "max_program_bytes": configuration.max_program_bytes,
        "max_path_bytes": configuration.max_path_bytes,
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
    """Fail closed unless a Ghidra run matches the exact isolated route."""

    if not isinstance(run, GhidraToolRun):
        raise TypeError("tool executor returned an unknown Ghidra run type")
    receipt = run.receipt
    adapter_source = Path(ghidra_v1.__file__).resolve()
    expected = {
        "adapter_name": analyzer_name,
        "adapter_version": analyzer_version,
        "adapter_sha256": _sha256_file(adapter_source),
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
            expected_limits=_ghidra_result_limits(configuration),
        )
        if canonical_json(validated) != canonical_json(run.result):
            raise ValueError("isolated Ghidra result changed during validation")
        if receipt.output_sha256 != stable_digest(validated):
            raise ValueError("isolated Ghidra result no longer matches its receipt")


def _commit_failed_tool_run(
    case: CaseStore,
    *,
    artifact_entity_id: str,
    artifact_sha256: str,
    receipt: ToolRunReceipt,
    clock: Callable[[], datetime] | None,
) -> dict[str, str]:
    """Persist one receipt-bearing failed invocation as case evidence."""

    if not isinstance(receipt, ToolRunReceipt):
        raise TypeError("failed tool run receipt must be ToolRunReceipt")
    if receipt.status != "failed":
        raise ValueError("failed tool run evidence requires a failed receipt")
    if receipt.artifact_sha256 != artifact_sha256:
        raise ValueError("failed tool run receipt identifies another artifact")
    payload = canonical_json(receipt.to_dict()).encode("utf-8")
    payload_digest = hashlib.sha256(payload).hexdigest()
    if payload_digest != receipt.digest:
        raise ValueError("failed tool run receipt digest is inconsistent")
    observation = Observation(
        collector="analysis.tool-run",
        version="1",
        mode="derived",
        source_uri=f"sha256:{artifact_sha256}",
        retrieved_at=_render_timestamp((clock or _utc_now)()),
        raw_sha256=payload_digest,
        properties={
            "analyzer": receipt.adapter_name,
            "analyzer_version": receipt.adapter_version,
            "status": receipt.status,
            "reason": receipt.reason,
            "timed_out": receipt.timed_out,
            "receipt_sha256": receipt.digest,
        },
    )
    raw_result: tuple[Path, bool] | None = None
    try:
        with case.transaction():
            raw_result = _store_raw_payload(
                case,
                collector="analysis.tool-run",
                digest=payload_digest,
                payload=payload,
            )
            case.add_observation(observation)
            case.link_entity_evidence(artifact_entity_id, observation.id)
    except BaseException:
        if raw_result is not None and raw_result[1]:
            try:
                raw_result[0].unlink()
            except FileNotFoundError:
                pass
        raise
    assert raw_result is not None
    return {
        "observation_id": observation.id,
        "raw_path": str(raw_result[0].relative_to(case.root)),
        "receipt_sha256": receipt.digest,
    }


def _verified_case_artifact(
    case: CaseStore,
    record: dict[str, Any],
    *,
    role: str,
) -> dict[str, Any]:
    """Re-open one case artifact from CAS and rebuild its graph projection."""

    properties = record.get("properties")
    if not isinstance(properties, dict):
        raise ValueError(f"{role} artifact record lacks properties")
    digest = properties.get("sha256")
    size = properties.get("size")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ValueError(f"{role} artifact record lacks a valid digest")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError(f"{role} artifact record lacks a valid size")

    stored = ArtifactStore.open_existing(case.root / "artifacts").resolve(
        digest,
        expected_size=size,
    )
    verified = artifact_entity(
        inspect_artifact(
            stored,
            sha256=digest,
            size=size,
            source_name=digest,
            structural=False,
        ),
        case_root=case.root,
    ).to_dict()
    if verified != record:
        raise ValueError(
            f"{role} artifact graph record does not match its verified CAS object"
        )
    return verified


def _resolve_artifact_analysis(
    graph: dict[str, Any],
    *,
    artifact_id: str,
    requested: str | None,
    role: str,
) -> tuple[dict[str, Any], tuple[str, ...], str | None]:
    entities = {
        str(record["id"]): record
        for record in graph["entities"]
        if record["kind"] == "analysis"
    }
    related_ids = {
        str(record["target_id"])
        for record in graph["relationships"]
        if record["predicate"] == "analysed-by" and record["source_id"] == artifact_id
    }
    candidates = [
        entities[identifier] for identifier in sorted(related_ids & entities.keys())
    ]
    if requested is not None:
        candidates = [
            record
            for record in candidates
            if requested
            in {
                str(record["id"]),
                str(record["key"]),
                str(record["properties"].get("result_sha256", "")),
            }
        ]
        if not candidates:
            raise ValueError(
                f"{role} analysis is not attached to the selected artifact: {requested}"
            )
    if not candidates:
        raise ValueError(
            f"{role} artifact has no completed analysis; run artifact analyse first"
        )
    if len(candidates) != 1:
        raise ValueError(
            f"{role} artifact has multiple analyses; select one with --{role}-analysis"
        )
    selected = candidates[0]
    evidence_ids = tuple(
        sorted(
            str(link["evidence_id"])
            for link in graph["evidence_links"]["entities"]
            if link["entity_id"] == selected["id"]
        )
    )
    observation_by_id = {str(record["id"]): record for record in graph["observations"]}
    observed_at_values = sorted(
        str(observation_by_id[identifier]["retrieved_at"])
        for identifier in evidence_ids
        if identifier in observation_by_id
    )
    observed_at = None
    if observed_at_values:
        observed_at = observed_at_values[-1]
    return (
        selected,
        evidence_ids,
        observed_at,
    )


def _resolve_artifact_decomposition(
    graph: dict[str, Any],
    *,
    artifact_id: str,
    requested: str | None,
    role: str,
) -> tuple[dict[str, Any], tuple[str, ...]] | None:
    """Select one explicitly published depth-one decomposition, if available."""

    if requested is not None and (
        not isinstance(requested, str) or not requested.strip()
    ):
        raise ValueError(f"{role} decomposition selector must be non-empty text")
    entities = {
        str(record["id"]): record
        for record in graph["entities"]
        if record["kind"] == "decomposition"
    }
    related_ids: set[str] = set()
    for relationship in graph["relationships"]:
        properties = relationship.get("properties")
        if (
            relationship.get("predicate") != "analysed-by"
            or relationship.get("source_id") != artifact_id
            or not isinstance(properties, dict)
            or properties.get("capability") != "archive.decompose"
            or properties.get("depth") != 1
        ):
            continue
        related_ids.add(str(relationship["target_id"]))
    candidates = [
        entities[identifier] for identifier in sorted(related_ids & entities.keys())
    ]
    if requested is not None:
        candidates = [
            record
            for record in candidates
            if requested
            in {
                str(record["id"]),
                str(record["key"]),
                str(record.get("properties", {}).get("receipt_sha256", "")),
            }
        ]
        if not candidates:
            raise ValueError(
                f"{role} depth-one decomposition is not attached to the selected "
                f"artifact: {requested}"
            )
    if not candidates:
        return None
    if len(candidates) != 1:
        raise ValueError(
            f"{role} artifact has multiple depth-one decompositions; select one "
            f"with --{role}-decomposition"
        )
    selected = candidates[0]
    evidence_ids = tuple(
        sorted(
            str(link["evidence_id"])
            for link in graph["evidence_links"]["entities"]
            if link["entity_id"] == selected["id"]
        )
    )
    return selected, evidence_ids


def _verified_artifact_decomposition(
    case: CaseStore,
    graph: dict[str, Any],
    decomposition: dict[str, Any],
    evidence_ids: tuple[str, ...],
    *,
    artifact: dict[str, Any],
    analysis: dict[str, Any],
    analysis_evidence_ids: tuple[str, ...],
    role: str,
) -> dict[str, Any]:
    """Verify one v1 receipt, its CAS children, and its complete graph projection."""

    artifact_properties = artifact.get("properties")
    if not isinstance(artifact_properties, dict):
        raise ValueError(f"{role} artifact record lacks properties")
    artifact_sha256 = artifact_properties.get("sha256")
    if not isinstance(artifact_sha256, str) or not _SHA256.fullmatch(artifact_sha256):
        raise ValueError(f"{role} artifact record lacks a valid digest")

    properties = decomposition.get("properties")
    if not isinstance(properties, dict):
        raise ValueError(f"{role} decomposition record lacks properties")
    receipt_sha256 = properties.get("receipt_sha256")
    if not isinstance(receipt_sha256, str) or not _SHA256.fullmatch(receipt_sha256):
        raise ValueError(f"{role} decomposition record lacks a valid receipt digest")
    if decomposition.get("key") != f"urn:resurgam:decomposition:{receipt_sha256}":
        raise ValueError(f"{role} decomposition key does not match its receipt")

    observation_by_id = {str(record["id"]): record for record in graph["observations"]}
    observations = [
        observation_by_id[identifier]
        for identifier in evidence_ids
        if identifier in observation_by_id
        and observation_by_id[identifier].get("collector") == _DECOMPOSITION_COLLECTOR
    ]
    if not observations:
        raise ValueError(
            f"{role} decomposition has no linked {_DECOMPOSITION_COLLECTOR} receipt"
        )
    if len(observations) > 32:
        raise ValueError(f"{role} decomposition exceeds 32 linked receipts")

    stable_receipt: dict[str, Any] | None = None
    verified_evidence_ids: list[str] = []
    for observation in observations:
        receipt = _verified_decomposition_observation(
            case,
            observation,
            artifact_sha256=artifact_sha256,
            receipt_sha256=receipt_sha256,
            role=role,
        )
        if stable_receipt is None:
            stable_receipt = receipt
        elif receipt != stable_receipt:
            raise ValueError(f"{role} decomposition receipts disagree")
        verified_evidence_ids.append(str(observation["id"]))
    assert stable_receipt is not None

    receipt = _validated_decomposition_receipt(
        stable_receipt,
        artifact_sha256=artifact_sha256,
        role=role,
    )
    expected_decomposition = Entity(
        kind="decomposition",
        key=f"urn:resurgam:decomposition:{receipt_sha256}",
        label=f"archive decomposition {artifact_sha256[:12]}",
        properties={
            "artifact_sha256": artifact_sha256,
            "status": receipt["status"],
            "archive_kind": receipt["archive_kind"],
            "limits": receipt["limits"],
            "counts": receipt["counts"],
            "stop_reason": receipt["stop_reason"],
            "receipt_sha256": receipt_sha256,
        },
    )
    if expected_decomposition.to_dict() != decomposition:
        raise ValueError(
            f"{role} decomposition graph record does not match its verified receipt"
        )

    entity_by_id = {str(record["id"]): record for record in graph["entities"]}
    relationship_by_id = {
        str(record["id"]): record for record in graph["relationships"]
    }
    entity_evidence = {
        (str(link["entity_id"]), str(link["evidence_id"]))
        for link in graph["evidence_links"]["entities"]
    }
    relationship_evidence = {
        (str(link["relationship_id"]), str(link["evidence_id"]))
        for link in graph["evidence_links"]["relationships"]
    }
    root_relationship = Relationship(
        source_id=str(artifact["id"]),
        predicate="analysed-by",
        target_id=expected_decomposition.id,
        properties={"capability": "archive.decompose", "depth": 1},
    )
    _require_verified_graph_record(
        relationship_by_id,
        root_relationship.to_dict(),
        description=f"{role} decomposition root relationship",
    )

    store = ArtifactStore.open_existing(case.root / "artifacts")
    child_records: list[tuple[Entity, Relationship]] = []
    for index, child in enumerate(receipt["children"]):
        child_artifact = child["artifact"]
        child_digest = str(child_artifact["sha256"])
        child_size = int(child_artifact["size"])
        stored = store.resolve(child_digest, expected_size=child_size)
        header = _read_verified_immutable_file(
            stored,
            expected_sha256=child_digest,
            expected_size=child_size,
            max_bytes=child_size,
            description=f"{role} decomposition child {index} CAS object",
            retained_prefix_bytes=1024 * 1024,
        )
        inspected = inspect_artifact_header(
            stored,
            header,
            sha256=child_digest,
            size=child_size,
            source_name=child_digest,
            structural=False,
        )
        expected_child_projection = {
            "sha256": inspected.sha256,
            "size": inspected.size,
            "format": inspected.format,
            "media_type": inspected.media_type,
            "architecture": inspected.architecture,
            "identification": to_jsonable(dict(inspected.properties)),
        }
        if expected_child_projection != child_artifact:
            raise ValueError(
                f"{role} decomposition child {index} does not match its CAS object"
            )
        child_entity = artifact_entity(inspected, case_root=case.root)
        _require_verified_graph_record(
            entity_by_id,
            child_entity.to_dict(),
            description=f"{role} decomposition child {index} entity",
        )
        contains = Relationship(
            source_id=str(artifact["id"]),
            predicate="contains",
            target_id=child_entity.id,
            properties={
                "member_path": child["member_path"],
                "ordinal": child["ordinal"],
                "depth": child["depth"],
                "declared_size": child["declared_size"],
                "compressed_size": child["compressed_size"],
                "parent_sha256": artifact_sha256,
            },
        )
        _require_verified_graph_record(
            relationship_by_id,
            contains.to_dict(),
            description=f"{role} decomposition child {index} relationship",
        )
        child_records.append((child_entity, contains))

    for evidence_id in verified_evidence_ids:
        required_entity_ids = {
            expected_decomposition.id,
            *(entity.id for entity, _relationship in child_records),
        }
        for entity_id in required_entity_ids:
            if (entity_id, evidence_id) not in entity_evidence:
                raise ValueError(
                    f"{role} decomposition graph entity lacks receipt evidence"
                )
        required_relationship_ids = {
            root_relationship.id,
            *(relationship.id for _entity, relationship in child_records),
        }
        for relationship_id in required_relationship_ids:
            if (relationship_id, evidence_id) not in relationship_evidence:
                raise ValueError(
                    f"{role} decomposition graph relationship lacks receipt evidence"
                )

    path_normalization = _verified_wheel_path_normalization(
        analysis,
        receipt,
        role=role,
    )
    bound_evidence = set(verified_evidence_ids)
    if path_normalization["kind"] == "python-wheel":
        bound_evidence.update(analysis_evidence_ids)
    if len(bound_evidence) > 32:
        raise ValueError(f"{role} decomposition evidence binding exceeds 32 records")
    limits_sha256 = stable_digest(receipt["limits"])
    method = {
        "schema_version": "resurgam.decomposition-comparison-methodology.v1",
        "receipt_schema_version": receipt["schema_version"],
        "dimension": "shipped-files",
        "analyzer": receipt["analyzer"],
        "archive_kind": receipt["archive_kind"],
        "limits": receipt["limits"],
    }
    return {
        "decomposition_id": expected_decomposition.id,
        "receipt_sha256": receipt_sha256,
        "receipt": receipt,
        "path_normalization": path_normalization,
        "evidence_ids": sorted(bound_evidence),
        "methodology": {
            "sha256": stable_digest(method),
            "analyzers": [
                {
                    "name": receipt["analyzer"]["name"],
                    "version": receipt["analyzer"]["version"],
                    # The v1 receipt did not bind an implementation digest. A
                    # hash of today's source would not prove what produced it.
                    "tool_sha256": None,
                    "limits_sha256": limits_sha256,
                }
            ],
        },
    }


def _verified_decomposition_observation(
    case: CaseStore,
    observation: dict[str, Any],
    *,
    artifact_sha256: str,
    receipt_sha256: str,
    role: str,
) -> dict[str, Any]:
    raw_sha256 = observation.get("raw_sha256")
    if raw_sha256 != receipt_sha256:
        raise ValueError(f"{role} decomposition observation receipt digest differs")
    raw = _read_verified_raw_payload(
        case,
        collector=_DECOMPOSITION_COLLECTOR,
        digest=receipt_sha256,
    )
    receipt = strict_json_loads(raw)
    if not isinstance(receipt, dict):
        raise ValueError(f"{role} decomposition receipt must contain an object")
    canonical = (canonical_json(receipt) + "\n").encode("utf-8")
    if raw != canonical:
        raise ValueError(f"{role} decomposition receipt is not canonical JSON")
    receipt = _validated_decomposition_receipt(
        receipt,
        artifact_sha256=artifact_sha256,
        role=role,
    )
    expected = Observation(
        collector=_DECOMPOSITION_COLLECTOR,
        version="1",
        mode="derived",
        source_uri=f"sha256:{artifact_sha256}",
        retrieved_at=str(observation.get("retrieved_at", "")),
        raw_sha256=receipt_sha256,
        properties={
            "artifact_sha256": artifact_sha256,
            "status": receipt["status"],
            "children_emitted": len(receipt["children"]),
            "members_skipped": len(receipt["skipped"]),
            "stop_reason": receipt["stop_reason"],
        },
    ).to_dict()
    if expected != observation:
        raise ValueError(
            f"{role} decomposition observation does not match its verified receipt"
        )
    return receipt


def _validated_decomposition_receipt(
    value: dict[str, Any],
    *,
    artifact_sha256: str,
    role: str,
) -> dict[str, Any]:
    _require_exact_mapping_keys(
        value,
        {
            "schema_version",
            "root_sha256",
            "analyzer",
            "archive_kind",
            "status",
            "limits",
            "counts",
            "children",
            "skipped",
            "warnings",
            "stop_reason",
        },
        f"{role} decomposition receipt",
    )
    if value["schema_version"] != _DECOMPOSITION_SCHEMA:
        raise ValueError(f"{role} decomposition receipt has an unsupported schema")
    if value["root_sha256"] != artifact_sha256:
        raise ValueError(f"{role} decomposition receipt is bound to another artifact")
    analyzer = value["analyzer"]
    if not isinstance(analyzer, dict):
        raise TypeError(f"{role} decomposition analyzer must be an object")
    _require_exact_mapping_keys(
        analyzer,
        {"name", "version"},
        f"{role} decomposition analyzer",
    )
    if analyzer != {"name": "archive.structure", "version": "1"}:
        raise ValueError(f"{role} decomposition analyzer is unsupported")

    status = value["status"]
    if status not in _DECOMPOSITION_STATUSES:
        raise ValueError(f"{role} decomposition status is invalid")
    archive_kind = value["archive_kind"]
    if archive_kind not in {"zip", "tar", None}:
        raise ValueError(f"{role} decomposition archive kind is invalid")

    limits = value["limits"]
    if not isinstance(limits, dict):
        raise TypeError(f"{role} decomposition limits must be an object")
    _require_exact_mapping_keys(
        limits,
        {
            "max_depth",
            "max_entries",
            "max_member_bytes",
            "max_total_bytes",
            "max_path_bytes",
            "max_expansion_ratio",
            "timeout_seconds",
        },
        f"{role} decomposition limits",
    )
    try:
        validated_limits = DecompositionLimits(
            max_depth=limits["max_depth"],
            max_entries=limits["max_entries"],
            max_member_bytes=limits["max_member_bytes"],
            max_total_bytes=limits["max_total_bytes"],
            max_path_bytes=limits["max_path_bytes"],
            max_expansion_ratio=limits["max_expansion_ratio"],
            timeout_seconds=limits["timeout_seconds"],
        )
    except (TypeError, ValueError) as error:
        raise ValueError(f"{role} decomposition limits are invalid") from error
    if validated_limits.max_depth != 1 or validated_limits.to_dict() != limits:
        raise ValueError(f"{role} decomposition receipt must be exactly depth one")

    counts = value["counts"]
    if not isinstance(counts, dict):
        raise TypeError(f"{role} decomposition counts must be an object")
    _require_exact_mapping_keys(
        counts,
        {
            "entries_seen",
            "regular_entries_seen",
            "children_emitted",
            "members_skipped",
            "total_emitted_bytes",
        },
        f"{role} decomposition counts",
    )
    for name, count in counts.items():
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError(f"{role} decomposition count {name} is invalid")
    if counts["entries_seen"] > validated_limits.max_entries:
        raise ValueError(f"{role} decomposition entry count exceeds its limit")
    if counts["regular_entries_seen"] > counts["entries_seen"]:
        raise ValueError(f"{role} decomposition regular entry count is inconsistent")

    children = value["children"]
    skipped = value["skipped"]
    warnings = value["warnings"]
    if not isinstance(children, list) or len(children) > validated_limits.max_entries:
        raise ValueError(f"{role} decomposition children must be a bounded array")
    if not isinstance(skipped, list) or len(skipped) > validated_limits.max_entries:
        raise ValueError(f"{role} decomposition skipped members must be bounded")
    if not isinstance(warnings, list) or len(warnings) > validated_limits.max_entries:
        raise ValueError(f"{role} decomposition warnings must be bounded")
    for warning in warnings:
        if not isinstance(warning, str) or not warning or "\x00" in warning:
            raise ValueError(f"{role} decomposition warning is invalid")

    ordinals: set[int] = set()
    emitted_bytes = 0
    for index, child in enumerate(children):
        if not isinstance(child, dict):
            raise TypeError(f"{role} decomposition child {index} must be an object")
        _require_exact_mapping_keys(
            child,
            {
                "ordinal",
                "member_path",
                "depth",
                "declared_size",
                "compressed_size",
                "artifact",
            },
            f"{role} decomposition child {index}",
        )
        ordinal = _decomposition_ordinal(child["ordinal"], role=role, index=index)
        if ordinal in ordinals:
            raise ValueError(f"{role} decomposition member ordinal is duplicated")
        ordinals.add(ordinal)
        member_path = child["member_path"]
        if not isinstance(member_path, str) or _unsafe_decomposition_member_path(
            member_path,
            validated_limits.max_path_bytes,
        ):
            raise ValueError(f"{role} decomposition child {index} path is unsafe")
        if child["depth"] != 1:
            raise ValueError(f"{role} decomposition child {index} is not depth one")
        artifact_record = child["artifact"]
        if not isinstance(artifact_record, dict):
            raise TypeError(
                f"{role} decomposition child {index} artifact must be an object"
            )
        _require_exact_mapping_keys(
            artifact_record,
            {
                "sha256",
                "size",
                "format",
                "media_type",
                "architecture",
                "identification",
            },
            f"{role} decomposition child {index} artifact",
        )
        digest = artifact_record["sha256"]
        size = artifact_record["size"]
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValueError(f"{role} decomposition child {index} digest is invalid")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"{role} decomposition child {index} size is invalid")
        if child["declared_size"] != size:
            raise ValueError(
                f"{role} decomposition child {index} declared size differs"
            )
        if size > validated_limits.max_member_bytes:
            raise ValueError(f"{role} decomposition child {index} exceeds its limit")
        for field in ("format", "media_type"):
            if (
                not isinstance(artifact_record[field], str)
                or not artifact_record[field]
            ):
                raise ValueError(
                    f"{role} decomposition child {index} {field} is invalid"
                )
        architecture = artifact_record["architecture"]
        if architecture is not None and (
            not isinstance(architecture, str) or not architecture
        ):
            raise ValueError(
                f"{role} decomposition child {index} architecture is invalid"
            )
        if not isinstance(artifact_record["identification"], dict):
            raise TypeError(
                f"{role} decomposition child {index} identification must be an object"
            )
        compressed_size = child["compressed_size"]
        if archive_kind == "zip":
            if (
                not isinstance(compressed_size, int)
                or isinstance(compressed_size, bool)
                or compressed_size < 0
            ):
                raise ValueError(
                    f"{role} decomposition child {index} compressed size is invalid"
                )
        elif compressed_size is not None:
            raise ValueError(
                f"{role} TAR decomposition child {index} has a compressed size"
            )
        emitted_bytes += size

    for index, member in enumerate(skipped):
        if not isinstance(member, dict):
            raise TypeError(
                f"{role} decomposition skipped member {index} must be an object"
            )
        _require_exact_mapping_keys(
            member,
            {"ordinal", "member_path", "reason", "declared_size"},
            f"{role} decomposition skipped member {index}",
        )
        ordinal = _decomposition_ordinal(member["ordinal"], role=role, index=index)
        if ordinal in ordinals:
            raise ValueError(f"{role} decomposition member ordinal is duplicated")
        ordinals.add(ordinal)
        if not isinstance(member["member_path"], str):
            raise TypeError(f"{role} decomposition skipped path must be text")
        if (
            not isinstance(member["reason"], str)
            or not member["reason"]
            or "\x00" in member["reason"]
        ):
            raise ValueError(f"{role} decomposition skipped reason is invalid")
        declared_size = member["declared_size"]
        if declared_size is not None and (
            not isinstance(declared_size, int)
            or isinstance(declared_size, bool)
            or declared_size < 0
        ):
            raise ValueError(f"{role} decomposition skipped size is invalid")

    if ordinals and max(ordinals) >= counts["entries_seen"]:
        raise ValueError(f"{role} decomposition member ordinal exceeds entries seen")
    if len(children) > counts["regular_entries_seen"]:
        raise ValueError(f"{role} decomposition emitted count is inconsistent")
    if len(children) + len(skipped) > counts["entries_seen"]:
        raise ValueError(f"{role} decomposition member counts are inconsistent")
    expected_counts = {
        "children_emitted": len(children),
        "members_skipped": len(skipped),
        "total_emitted_bytes": emitted_bytes,
    }
    for name, expected in expected_counts.items():
        if counts[name] != expected:
            raise ValueError(f"{role} decomposition count {name} is inconsistent")

    stop_reason = value["stop_reason"]
    if stop_reason is not None and (
        not isinstance(stop_reason, str) or not stop_reason or "\x00" in stop_reason
    ):
        raise ValueError(f"{role} decomposition stop reason is invalid")
    if status == "complete" and (
        archive_kind not in {"zip", "tar"} or skipped or stop_reason is not None
    ):
        raise ValueError(f"{role} complete decomposition has incomplete signals")
    if status == "partial" and (
        archive_kind not in {"zip", "tar"} or not (skipped or stop_reason)
    ):
        raise ValueError(f"{role} partial decomposition lacks a bounded gap")
    if status == "failed" and (
        archive_kind not in {"zip", "tar"} or stop_reason is None
    ):
        raise ValueError(f"{role} failed decomposition lacks a failure reason")
    if status == "unavailable" and (
        archive_kind is not None
        or children
        or skipped
        or stop_reason != "not-a-supported-archive"
        or any(counts.values())
    ):
        raise ValueError(f"{role} unavailable decomposition is inconsistent")
    return value


def _decomposition_ordinal(value: Any, *, role: str, index: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{role} decomposition member {index} ordinal is invalid")
    return value


def _unsafe_decomposition_member_path(value: str, maximum_bytes: int) -> bool:
    if not value or "\x00" in value or "\\" in value:
        return True
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return True
    if len(encoded) > maximum_bytes:
        return True
    logical = value
    if value.endswith("/"):
        logical = value[:-1]
    if not logical or logical.startswith("/") or _WINDOWS_ARCHIVE_MEMBER.match(logical):
        return True
    return any(part in {"", ".", ".."} for part in logical.split("/"))


def _require_exact_mapping_keys(
    value: dict[str, Any],
    expected: set[str],
    description: str,
) -> None:
    if set(value) != expected:
        raise ValueError(f"{description} has unexpected or missing fields")


def _require_verified_graph_record(
    records: dict[str, dict[str, Any]],
    expected: dict[str, Any],
    *,
    description: str,
) -> None:
    if records.get(str(expected["id"])) != expected:
        raise ValueError(f"{description} does not match verified receipt evidence")


def _verified_wheel_path_normalization(
    analysis: dict[str, Any],
    receipt: dict[str, Any],
    *,
    role: str,
) -> dict[str, str]:
    """Bind one wheel metadata root to its verified canonical distribution."""

    analysis_properties = analysis.get("properties")
    if not isinstance(analysis_properties, dict):
        raise ValueError(f"{role} analysis record lacks properties")
    ecosystem = analysis_properties.get("ecosystem")
    if not isinstance(ecosystem, dict) or ecosystem.get("selected") is not True:
        return {"kind": "none"}
    manifests = ecosystem.get("manifests")
    packages = ecosystem.get("packages")
    if not isinstance(manifests, list):
        raise ValueError(f"{role} ecosystem summary lacks a manifest array")
    if not isinstance(packages, list):
        raise ValueError(f"{role} ecosystem summary lacks a package array")
    child_paths = {
        str(child["member_path"])
        for child in receipt["children"]
        if isinstance(child, dict) and isinstance(child.get("member_path"), str)
    }
    roots_by_manifest: dict[str, str] = {}
    for manifest in manifests:
        if not isinstance(manifest, dict):
            raise TypeError(f"{role} ecosystem manifest must be an object")
        kind = manifest.get("kind")
        path = manifest.get("path")
        if (
            not isinstance(kind, str)
            or not kind.startswith("python-wheel-")
            or not isinstance(path, str)
            or "/" not in path
        ):
            continue
        root = path.split("/", 1)[0]
        if not root.endswith(".dist-info") or "/" in root:
            raise ValueError(f"{role} wheel manifest has an invalid metadata root")
        if any(
            child_path == root or child_path.startswith(root + "/")
            for child_path in child_paths
        ):
            manifest_id = manifest.get("id")
            if not isinstance(manifest_id, str) or not manifest_id:
                raise ValueError(f"{role} wheel manifest lacks an identifier")
            roots_by_manifest[manifest_id] = root

    bindings: set[tuple[str, str]] = set()
    for package in packages:
        if not isinstance(package, dict):
            raise TypeError(f"{role} ecosystem package must be an object")
        manifest_id = package.get("manifest_id")
        if manifest_id not in roots_by_manifest:
            continue
        ecosystem_name = package.get("ecosystem")
        distribution = package.get("canonical_name")
        if ecosystem_name != "PyPI" or not isinstance(distribution, str):
            raise ValueError(f"{role} wheel package identity is invalid")
        try:
            canonical_ecosystem, canonical_distribution = canonical_package_name(
                ecosystem_name,
                distribution,
            )
        except ValueError as error:
            raise ValueError(f"{role} wheel package identity is invalid") from error
        if canonical_ecosystem != "PyPI" or canonical_distribution != distribution:
            raise ValueError(f"{role} wheel package name is not canonical")
        bindings.add((distribution, roots_by_manifest[str(manifest_id)]))
    if not bindings:
        return {"kind": "none"}
    if len(bindings) != 1:
        raise ValueError(f"{role} wheel evidence has ambiguous distribution roots")
    distribution, root = next(iter(bindings))
    return {
        "kind": "python-wheel",
        "distribution": distribution,
        "dist_info_root": root,
    }


def _verified_artifact_analysis(
    case: CaseStore,
    graph: dict[str, Any],
    analysis: dict[str, Any],
    evidence_ids: tuple[str, ...],
    *,
    artifact_sha256: str,
    role: str,
) -> tuple[dict[str, Any], tuple[str, ...], str]:
    """Verify every analysis receipt cited by the selected analysis entity."""

    properties = analysis.get("properties")
    if not isinstance(properties, dict):
        raise ValueError(f"{role} analysis record lacks properties")
    expected_result_sha256 = properties.get("result_sha256")
    if not isinstance(expected_result_sha256, str) or not _SHA256.fullmatch(
        expected_result_sha256
    ):
        raise ValueError(f"{role} analysis record lacks a valid result digest")
    if analysis.get("key") != f"urn:resurgam:analysis:{expected_result_sha256}":
        raise ValueError(f"{role} analysis key does not match its result digest")

    observation_by_id = {str(record["id"]): record for record in graph["observations"]}
    observations = [
        observation_by_id[identifier]
        for identifier in evidence_ids
        if identifier in observation_by_id
        and observation_by_id[identifier].get("collector") == "analysis.artifact"
    ]
    if not observations:
        raise ValueError(f"{role} analysis has no linked analysis.artifact receipt")

    stable_result: dict[str, Any] | None = None
    verified_evidence_ids: list[str] = []
    observed_at_values: list[str] = []
    for observation in observations:
        result = _verified_analysis_observation(
            case,
            observation,
            artifact_sha256=artifact_sha256,
            result_sha256=expected_result_sha256,
            role=role,
        )
        if stable_result is None:
            stable_result = result
        elif result != stable_result:
            raise ValueError(
                f"{role} analysis receipts disagree about the stable result"
            )
        verified_evidence_ids.append(str(observation["id"]))
        observed_at_values.append(str(observation["retrieved_at"]))

    assert stable_result is not None
    output = stable_result.get("output")
    assert isinstance(output, dict)
    configuration = stable_result.get("configuration")
    assert isinstance(configuration, dict)
    verified_properties = {
        "artifact_sha256": artifact_sha256,
        "result_sha256": expected_result_sha256,
        "configuration_sha256": stable_result["configuration_sha256"],
        "output_sha256": output["sha256"],
        "output_manifest": output["manifest"],
        "inventory": stable_result["inventory"],
        "ecosystem": stable_result.get("ecosystem"),
        "container": stable_result.get("container"),
        "mobile": stable_result.get("mobile"),
        "ghidra": stable_result.get("ghidra"),
        "analyzer_results": stable_result.get("analyzer_results", []),
        "tool_runs": stable_result.get("tool_runs", []),
        "native_graph_configuration_sha256": stable_digest(
            configuration.get("native_graph")
        ),
        "comparison_methodologies": _verified_comparison_methodologies(
            stable_result,
            role=role,
        ),
        "output_path": str(
            Path("analysis")
            / "sha256"
            / expected_result_sha256[:2]
            / expected_result_sha256
        ),
    }
    # The immutable manifest is receipt evidence rather than a graph property.
    graph_properties = {
        name: value
        for name, value in verified_properties.items()
        if name not in {"output_manifest", "comparison_methodologies"}
    }
    verified_record = Entity(
        kind="analysis",
        key=f"urn:resurgam:analysis:{expected_result_sha256}",
        label=f"artifact analysis {artifact_sha256[:12]}",
        properties=graph_properties,
    ).to_dict()
    if verified_record != analysis:
        raise ValueError(
            f"{role} analysis graph record does not match its verified receipt"
        )
    # Static-document verification also needs the immutable manifest that was
    # intentionally not duplicated into the graph entity.
    verified_record["properties"] = verified_properties
    return (
        verified_record,
        tuple(sorted(verified_evidence_ids)),
        sorted(observed_at_values)[-1],
    )


def _verified_analysis_observation(
    case: CaseStore,
    observation: dict[str, Any],
    *,
    artifact_sha256: str,
    result_sha256: str,
    role: str,
) -> dict[str, Any]:
    raw_sha256 = observation.get("raw_sha256")
    if not isinstance(raw_sha256, str) or not _SHA256.fullmatch(raw_sha256):
        raise ValueError(f"{role} analysis observation lacks a valid raw digest")
    raw = _read_verified_raw_payload(
        case,
        collector="analysis.artifact",
        digest=raw_sha256,
    )
    receipt = strict_json_loads(raw)
    if not isinstance(receipt, dict):
        raise ValueError(f"{role} analysis receipt must contain an object")
    if receipt.get("schema_version") != "resurgam.artifact-analysis-run.v4":
        raise ValueError(f"{role} analysis receipt has an unsupported schema")
    if receipt.get("result_sha256") != result_sha256:
        raise ValueError(f"{role} analysis receipt result digest does not match")
    result = receipt.get("result")
    if not isinstance(result, dict):
        raise ValueError(f"{role} analysis receipt lacks a stable result")
    if result.get("schema_version") != "resurgam.artifact-analysis.v5":
        raise ValueError(f"{role} analysis result has an unsupported schema")
    if stable_digest(result) != result_sha256:
        raise ValueError(f"{role} analysis receipt failed its stable result digest")

    artifact = result.get("artifact")
    if not isinstance(artifact, dict) or artifact.get("sha256") != artifact_sha256:
        raise ValueError(f"{role} analysis receipt is not bound to its artifact")
    configuration = result.get("configuration")
    configuration_sha256 = result.get("configuration_sha256")
    if (
        not isinstance(configuration, dict)
        or not isinstance(configuration_sha256, str)
        or not _SHA256.fullmatch(configuration_sha256)
        or stable_digest(configuration) != configuration_sha256
    ):
        raise ValueError(f"{role} analysis configuration failed integrity checks")
    if not isinstance(result.get("inventory"), dict):
        raise ValueError(f"{role} analysis receipt lacks a static inventory")

    output = result.get("output")
    if not isinstance(output, dict):
        raise ValueError(f"{role} analysis receipt lacks an output record")
    output_sha256 = output.get("sha256")
    output_manifest = output.get("manifest")
    if (
        not isinstance(output_sha256, str)
        or not _SHA256.fullmatch(output_sha256)
        or not isinstance(output_manifest, dict)
        or stable_digest(output_manifest) != output_sha256
    ):
        raise ValueError(f"{role} analysis output manifest failed integrity checks")

    observation_properties = observation.get("properties")
    if not isinstance(observation_properties, dict):
        raise ValueError(f"{role} analysis observation lacks properties")
    expected_observation_properties = {
        "artifact_sha256": artifact_sha256,
        "result_sha256": result_sha256,
        "output_sha256": output_sha256,
        "ghidra_selected": _comparison_profile_selected(result.get("ghidra")),
        "native_graph_selected": _comparison_profile_selected(
            receipt.get("normalization")
        ),
        "ecosystem_selected": _comparison_profile_selected(result.get("ecosystem")),
        "ecosystem_graph_selected": _comparison_profile_selected(
            receipt.get("ecosystem_normalization")
        ),
        "container_selected": _comparison_profile_selected(result.get("container")),
        "mobile_selected": _comparison_profile_selected(result.get("mobile")),
        "container_graph_selected": _comparison_profile_selected(
            receipt.get("container_normalization")
        ),
        "mobile_graph_selected": _comparison_profile_selected(
            receipt.get("mobile_normalization")
        ),
        "tool_run_receipts": _comparison_tool_run_receipts(result, role=role),
    }
    verified_observation = Observation(
        collector="analysis.artifact",
        version="5",
        mode="derived",
        source_uri=f"sha256:{artifact_sha256}",
        retrieved_at=str(observation.get("retrieved_at", "")),
        raw_sha256=raw_sha256,
        properties=expected_observation_properties,
    ).to_dict()
    if verified_observation != observation:
        raise ValueError(
            f"{role} analysis observation does not match its verified receipt"
        )
    return result


def _comparison_profile_selected(value: Any) -> bool:
    if not isinstance(value, dict):
        raise ValueError("analysis receipt profile must contain an object")
    selected = value.get("selected")
    if type(selected) is not bool:
        raise ValueError("analysis receipt profile selected flag must be boolean")
    return selected


def _verified_comparison_methodologies(
    result: dict[str, Any],
    *,
    role: str,
) -> dict[str, dict[str, Any]]:
    """Build artifact-independent method fingerprints from a verified result."""

    configuration = result.get("configuration")
    analyzer_results = result.get("analyzer_results")
    if not isinstance(configuration, dict):
        raise ValueError(f"{role} analysis receipt configuration must be an object")
    if not isinstance(analyzer_results, list):
        raise ValueError(f"{role} analysis receipt analyzer_results must be an array")

    definitions = {
        "composition": (
            frozenset(
                {
                    ARTIFACT_DEPENDENCY_INVENTORY,
                    ARTIFACT_MANIFEST_INVENTORY,
                }
            ),
            ("ecosystem",),
        ),
        "static": (
            frozenset(
                {
                    ARTIFACT_STATIC_INVENTORY,
                    NATIVE_CALL_GRAPH,
                    NATIVE_CONTROL_FLOW,
                    NATIVE_DECOMPILE,
                    NATIVE_PCODE,
                }
            ),
            ("static", "ghidra"),
        ),
        "container": (
            frozenset({ARTIFACT_CONTAINER_INVENTORY}),
            ("container",),
        ),
        "mobile": (
            frozenset({ARTIFACT_MOBILE_METADATA}),
            ("mobile",),
        ),
    }
    methodologies: dict[str, dict[str, Any]] = {}
    for dimension, (capabilities, configuration_keys) in definitions.items():
        method_analyzers: list[dict[str, Any]] = []
        public_analyzers: list[dict[str, Any]] = []
        for index, value in enumerate(analyzer_results):
            if not isinstance(value, dict):
                raise ValueError(
                    f"{role} analysis receipt analyzer_results[{index}] must be an object"
                )
            try:
                validated = AnalysisResult.from_dict(value)
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"{role} analyzer result {index} failed validation"
                ) from error
            if validated.artifact_sha256 != result["artifact"]["sha256"]:
                raise ValueError(
                    f"{role} analyzer result {index} is not bound to its artifact"
                )
            relevant = sorted(
                capabilities.intersection(validated.requested_capabilities)
            )
            if not relevant:
                continue
            method_analyzers.append(
                {
                    "name": validated.analyzer_name,
                    "version": validated.analyzer_version,
                    "tool_sha256": validated.tool_sha256,
                    "limits_sha256": validated.limits_sha256,
                    "capabilities": relevant,
                }
            )
            public_analyzers.append(
                {
                    "name": validated.analyzer_name,
                    "version": validated.analyzer_version,
                    "tool_sha256": validated.tool_sha256,
                    "limits_sha256": validated.limits_sha256,
                }
            )
        method_analyzers.sort(key=canonical_json)
        public_analyzers.sort(key=canonical_json)
        semantic_configuration = {
            key: _without_artifact_bound_plan_fields(configuration.get(key))
            for key in configuration_keys
        }
        method = {
            "schema_version": "resurgam.comparison-methodology.v1",
            "dimension": dimension,
            "analyzers": method_analyzers,
            "semantic_configuration": semantic_configuration,
        }
        # Omit dimensions that were not selected. Their source profiles carry
        # an explicit selected=false record and are not compared.
        if method_analyzers or any(
            semantic_configuration[key] is not None for key in configuration_keys
        ):
            methodologies[dimension] = {
                "sha256": stable_digest(method),
                "analyzers": public_analyzers,
            }
    return methodologies


def _without_artifact_bound_plan_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _without_artifact_bound_plan_fields(item)
            for key, item in sorted(value.items())
            if key != "plan_sha256"
        }
    if isinstance(value, list):
        return [_without_artifact_bound_plan_fields(item) for item in value]
    return value


def _comparison_tool_run_receipts(
    result: dict[str, Any],
    *,
    role: str,
) -> list[str]:
    tool_runs = result.get("tool_runs")
    if not isinstance(tool_runs, list):
        raise ValueError(f"{role} analysis receipt tool_runs must be an array")
    receipts: list[str] = []
    for index, tool_run in enumerate(tool_runs):
        if not isinstance(tool_run, dict):
            raise ValueError(
                f"{role} analysis receipt tool_runs[{index}] must be an object"
            )
        digest = tool_run.get("receipt_sha256")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValueError(
                f"{role} analysis receipt tool_runs[{index}] lacks a valid receipt digest"
            )
        receipts.append(digest)
    return receipts


def _read_verified_raw_payload(
    case: CaseStore,
    *,
    collector: str,
    digest: str,
    max_bytes: int = 64 * 1024 * 1024,
) -> bytes:
    """Read a bounded raw receipt without following links or accepting races."""

    if not _SHA256.fullmatch(digest):
        raise ValueError("raw payload digest must be lowercase SHA-256")
    directory = case.root / "raw" / collector
    for candidate in (case.root / "raw", directory):
        try:
            directory_status = candidate.lstat()
        except OSError as error:
            raise ValueError(
                f"cannot inspect raw receipt directory: {candidate}"
            ) from error
        if stat.S_ISLNK(directory_status.st_mode) or not stat.S_ISDIR(
            directory_status.st_mode
        ):
            raise ValueError(f"raw receipt directory must be real: {candidate}")

    path = directory / digest
    return _read_verified_immutable_file(
        path,
        expected_sha256=digest,
        expected_size=None,
        max_bytes=max_bytes,
        description="raw analysis receipt",
    )


def _verified_static_comparison_documents(
    case: CaseStore,
    analysis: dict[str, Any],
) -> dict[str, Any] | None:
    properties = analysis.get("properties")
    if not isinstance(properties, dict):
        raise ValueError("analysis record lacks properties")
    result_sha256 = properties.get("result_sha256")
    output_sha256 = properties.get("output_sha256")
    output_manifest = properties.get("output_manifest")
    output_path = properties.get("output_path")
    if not isinstance(result_sha256, str) or not _SHA256.fullmatch(result_sha256):
        raise ValueError("analysis record lacks a valid result digest")
    if not isinstance(output_sha256, str) or not _SHA256.fullmatch(output_sha256):
        raise ValueError("analysis record lacks a valid output digest")
    if not isinstance(output_manifest, dict):
        raise ValueError("verified analysis record lacks its output manifest")
    expected_relative = Path("analysis") / "sha256" / result_sha256[:2] / result_sha256
    if output_path != str(expected_relative):
        raise ValueError("analysis output path does not match its result digest")
    output = case.root / expected_relative
    manifest = AnalysisStore(case.root / "analysis").manifest(output)
    if manifest.digest != output_sha256:
        raise ValueError("analysis output failed its recorded manifest digest")
    if manifest.to_dict() != output_manifest:
        raise ValueError("analysis output does not match its verified receipt manifest")
    entries = {entry.path: entry for entry in manifest.entries if entry.kind == "file"}
    documents: dict[str, Any] = {}
    for name in ("imports", "exports", "functions"):
        relative = f"static/{name}.json"
        entry = entries.get(relative)
        if entry is None:
            continue
        assert entry.size is not None
        assert entry.sha256 is not None
        payload = _read_verified_immutable_file(
            output / relative,
            expected_sha256=entry.sha256,
            expected_size=entry.size,
            max_bytes=AnalysisOutputLimits().max_file_bytes,
            description=f"analysis output {relative}",
        )
        value = strict_json_loads(payload)
        if not isinstance(value, dict):
            raise ValueError(f"analysis output {relative} must contain an object")
        documents[f"{name}.json"] = value
    return documents or None


def _read_verified_immutable_file(
    path: Path,
    *,
    expected_sha256: str,
    expected_size: int | None,
    max_bytes: int | None,
    description: str,
    retain_payload: bool = True,
    retained_prefix_bytes: int | None = None,
) -> bytes:
    """Read and hash one immutable regular file without accepting path races."""

    if not _SHA256.fullmatch(expected_sha256):
        raise ValueError(f"{description} has an invalid expected digest")
    if expected_size is not None and (
        isinstance(expected_size, bool) or expected_size < 0
    ):
        raise ValueError(f"{description} has an invalid expected size")
    if max_bytes is not None and (isinstance(max_bytes, bool) or max_bytes < 0):
        raise ValueError(f"{description} has an invalid byte limit")
    if retained_prefix_bytes is not None and (
        not retain_payload
        or not isinstance(retained_prefix_bytes, int)
        or isinstance(retained_prefix_bytes, bool)
        or retained_prefix_bytes < 0
    ):
        raise ValueError(f"{description} has an invalid retained prefix limit")

    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect {description}: {path}") from error
    if not _immutable_file_status_is_valid(
        before,
        expected_size=expected_size,
        max_bytes=max_bytes,
    ):
        raise ValueError(f"{description} failed integrity checks: {path}")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"cannot open {description}: {path}") from error

    payload = bytearray()
    observed_digest = hashlib.sha256()
    observed_size = 0
    try:
        opened = os.fstat(descriptor)
        if not _immutable_file_status_is_valid(
            opened,
            expected_size=expected_size,
            max_bytes=max_bytes,
        ) or _immutable_file_identity(opened) != _immutable_file_identity(before):
            raise ValueError(f"{description} failed integrity checks: {path}")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            observed_size += len(chunk)
            if max_bytes is not None and observed_size > max_bytes:
                raise ValueError(f"{description} exceeds its byte limit: {path}")
            observed_digest.update(chunk)
            if retain_payload:
                if retained_prefix_bytes is None:
                    payload.extend(chunk)
                else:
                    remaining = retained_prefix_bytes - len(payload)
                    if remaining > 0:
                        payload.extend(chunk[:remaining])
        opened_after = os.fstat(descriptor)
    finally:
        os.close(descriptor)

    try:
        after = path.lstat()
    except OSError as error:
        raise ValueError(f"{description} changed while reading: {path}") from error
    if (
        not _immutable_file_status_is_valid(
            opened_after,
            expected_size=expected_size,
            max_bytes=max_bytes,
        )
        or not _immutable_file_status_is_valid(
            after,
            expected_size=expected_size,
            max_bytes=max_bytes,
        )
        or len(
            {
                _immutable_file_identity(status)
                for status in (before, opened, opened_after, after)
            }
        )
        != 1
        or observed_size != after.st_size
        or observed_digest.hexdigest() != expected_sha256
    ):
        raise ValueError(f"{description} failed integrity checks: {path}")
    return bytes(payload)


def _immutable_file_status_is_valid(
    status: os.stat_result,
    *,
    expected_size: int | None,
    max_bytes: int | None,
) -> bool:
    return (
        stat.S_ISREG(status.st_mode)
        and status.st_nlink == 1
        and stat.S_IMODE(status.st_mode) == 0o400
        and (expected_size is None or status.st_size == expected_size)
        and (max_bytes is None or status.st_size <= max_bytes)
    )


def _immutable_file_identity(
    status: os.stat_result,
) -> tuple[int, int, int, int, int, int, int]:
    return (
        status.st_dev,
        status.st_ino,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
        status.st_mode,
        status.st_nlink,
    )


def _store_raw_payload(
    case: CaseStore,
    *,
    collector: str,
    digest: str,
    payload: bytes,
) -> tuple[Path, bool]:
    if not _SHA256.fullmatch(digest):
        raise ValueError("raw payload digest must be lowercase SHA-256")
    if hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError("raw payload does not match its declared digest")
    component = _RAW_COMPONENT.sub("-", collector).strip(".-")
    if not component:
        raise ValueError("collector name does not form a safe raw-data path")
    directory = case.root / "raw" / component
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    status = directory.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"raw collector path must be a real directory: {directory}")
    directory.chmod(0o700, follow_symlinks=False)
    destination = directory / digest
    try:
        destination_status = destination.lstat()
    except FileNotFoundError:
        destination_status = None
    if destination_status is not None:
        _read_verified_immutable_file(
            destination,
            expected_sha256=digest,
            expected_size=len(payload),
            max_bytes=len(payload),
            description="stored raw payload",
            retain_payload=False,
        )
        return destination, False

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".raw-",
        suffix=".tmp",
        dir=directory,
    )
    temporary = Path(temporary_name)
    created = False
    try:
        os.fchmod(descriptor, 0o400)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.write(descriptor, view[written:])
            if count <= 0:
                raise OSError("short write while storing raw collector payload")
            written += count
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        try:
            os.link(temporary, destination)
        except FileExistsError:
            _read_verified_immutable_file(
                destination,
                expected_sha256=digest,
                expected_size=len(payload),
                max_bytes=len(payload),
                description="stored raw payload",
                retain_payload=False,
            )
        else:
            created = True
        return destination, created
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _workspace_path(workspace: Path | str) -> Path:
    path = Path(workspace).expanduser()
    if path.is_absolute():
        return path
    return Path.cwd() / path


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("operation clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


__all__ = [
    "analyse_case_artifact",
    "artifact_entity",
    "compare_case_artifacts",
    "commit_collection_batch",
    "commit_collection_batches",
    "decompose_case_artifact",
    "decompose_case_artifact_tree",
    "get_case_artifact",
    "ingest_case_artifact",
    "list_case_artifacts",
    "list_cases",
    "plan_case_artifact_analysis",
    "plan_case_reconstruction",
]
