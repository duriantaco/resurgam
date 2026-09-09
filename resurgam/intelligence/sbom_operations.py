"""Case-bound SBOM export and import.

:mod:`sbom` is the pure interchange layer.  This module is the only place that
touches a :class:`CaseStore`: export is read-only, and import reuses the
collector batch machinery so a supplied document is committed atomically with
its raw payload, evidence links, and coverage.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from resurgam import __version__
from resurgam._json import strict_json_loads
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.operations import commit_collection_batch, get_case_artifact
from resurgam.intelligence.sbom import (
    SBOM_IMPORT_SCHEMA,
    SbomExportLimits,
    SbomExportResult,
    SbomImportLimits,
    build_cyclonedx_document,
    parse_cyclonedx_document,
)

SBOM_IMPORT_COLLECTOR = CollectorMetadata(
    name="sbom.supplied",
    version="1",
    seed_kinds=("sbom-document",),
    mode="supplied",
    network_required=False,
    description=(
        "Record a supplied CycloneDX document as asserted component claims "
        "without inspecting any artifact."
    ),
)
_SUPPLIED_GAPS = (
    "Components were accepted as supplied assertions; no artifact was "
    "inspected to confirm their presence.",
    "Versions, hashes, and licences were not verified against any artifact.",
)


def export_case_sbom(
    case: CaseStore,
    *,
    root_entity_id: str | None = None,
    timestamp: str | None = None,
    limits: SbomExportLimits | None = None,
) -> SbomExportResult:
    """Render the case package graph as CycloneDX without mutating the case."""

    if not isinstance(case, CaseStore):
        raise TypeError("case must be a CaseStore")
    with case.transaction():
        graph = case.export_graph()
        coverage = [record.to_dict() for record in case.list_coverage()]
    return build_cyclonedx_document(
        graph,
        coverage,
        root_entity_id=root_entity_id,
        timestamp=timestamp,
        limits=limits,
        tool_version=__version__,
    )


def import_case_sbom(
    case: CaseStore,
    source: Path,
    *,
    source_uri: str | None = None,
    artifact_reference: str | None = None,
    limits: SbomImportLimits | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Commit a supplied CycloneDX document as asserted component claims."""

    if not isinstance(case, CaseStore):
        raise TypeError("case must be a CaseStore")
    if limits is None:
        selected = SbomImportLimits()
    elif isinstance(limits, SbomImportLimits):
        selected = limits
    else:
        raise TypeError("limits must be SbomImportLimits")
    document = Path(source)
    payload = _read_bounded_document(document, selected.max_document_bytes)
    digest = hashlib.sha256(payload).hexdigest()
    parsed = parse_cyclonedx_document(payload, limits=selected)
    binding = _artifact_binding(case, artifact_reference, payload)
    bound_properties: dict[str, Any] = {}
    if binding is not None:
        bound_properties = {
            **binding,
            "document_sha256": digest,
            "format": "cyclonedx",
            "basis": "supplied-sbom",
            **_document_tool(payload),
        }

    seed = Entity(
        kind="sbom-document",
        key=f"urn:resurgam:sbom:{digest}",
        label=f"sbom {digest[:12]}",
        properties={
            "spec_version": parsed.spec_version,
            "component_count": parsed.component_count,
            "source_name": document.name,
            **bound_properties,
        },
    )
    selected_clock = _utc_now
    if clock is not None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        selected_clock = clock
    timestamp = _render_timestamp(selected_clock())
    # ``supplied`` is the honest mode here, and the case store maps it to the
    # ``asserted`` claim basis.  Nothing in this document was observed.
    observation = Observation(
        collector=SBOM_IMPORT_COLLECTOR.name,
        version=SBOM_IMPORT_COLLECTOR.version,
        mode=SBOM_IMPORT_COLLECTOR.mode,
        source_uri=source_uri or f"urn:resurgam:sbom:{digest}",
        retrieved_at=timestamp,
        raw_sha256=digest,
        properties={
            "spec_version": parsed.spec_version,
            "component_count": parsed.component_count,
            "entity_count": len(parsed.entities),
            "relationship_count": len(parsed.relationships),
            "skipped_count": len(parsed.skipped),
            "source_name": document.name,
            "document_bytes": len(payload),
            **bound_properties,
        },
    )

    entities_by_id = {entity.id: entity for entity in parsed.entities}
    relationships = {
        relationship.id: relationship for relationship in parsed.relationships
    }
    if binding is not None:
        attachment = Relationship(
            source_id=binding["artifact_id"],
            predicate="has-supplied-sbom",
            target_id=seed.id,
            properties={"basis": "supplied-sbom", **binding},
        )
        relationships[attachment.id] = attachment
    batch_entities = parsed.entities
    if binding is not None:
        artifact = get_case_artifact(case, binding["artifact_id"])
        batch_entities = (
            *batch_entities,
            Entity(
                kind=artifact["kind"],
                key=artifact["key"],
                label=artifact["label"],
                properties=artifact["properties"],
            ),
        )
    for entity_id in parsed.component_entity_ids:
        component = entities_by_id.get(entity_id)
        if component is None:
            continue
        relationship = Relationship(
            source_id=seed.id,
            predicate="declares-component",
            target_id=component.id,
            properties={"basis": "supplied-sbom"},
        )
        relationships[relationship.id] = relationship

    gaps = [*_SUPPLIED_GAPS, *_import_omission_gaps(parsed.skipped)]
    status = "complete"
    if parsed.skipped:
        status = "partial"
    coverage = Coverage(
        subject_id=Subject(seed.kind, seed.key).id,
        capability="sbom.supplied-import",
        status=status,
        started_at=timestamp,
        finished_at=timestamp,
        evidence_ids=(observation.id,),
        scope={
            "format": "CycloneDX",
            "spec_version": parsed.spec_version,
            "source_name": document.name,
            "document_sha256": digest,
            "components_declared": parsed.component_count,
            "records_skipped": len(parsed.skipped),
            "limits": selected.to_dict(),
            **bound_properties,
        },
        gaps=tuple(gaps),
        details=(
            "One supplied CycloneDX document was parsed and recorded as "
            "asserted component claims."
        ),
    )
    batch = CollectionBatch(
        collector=SBOM_IMPORT_COLLECTOR,
        seed=seed,
        observation=observation,
        entities=batch_entities,
        relationships=tuple(sorted(relationships.values(), key=lambda item: item.id)),
        coverage=(coverage,),
        raw_payload=payload,
        raw_media_type="application/vnd.cyclonedx+json",
        warnings=parsed.warnings,
    )
    receipt = commit_collection_batch(case, batch)
    result = {
        "schema_version": SBOM_IMPORT_SCHEMA,
        "case_slug": case.slug,
        "document": {
            "sha256": digest,
            "bytes": len(payload),
            "format": "CycloneDX",
            "spec_version": parsed.spec_version,
            "source_name": document.name,
        },
        "seed": seed.to_dict(),
        "counts": {
            "components": parsed.component_count,
            "entities": len(parsed.entities),
            "relationships": len(batch.relationships),
            "skipped": len(parsed.skipped),
        },
        "skipped": [dict(record) for record in parsed.skipped],
        "warnings": list(parsed.warnings),
        "collection": receipt,
    }
    if binding is not None:
        result["artifact_binding"] = binding
    return result


def _artifact_binding(
    case: CaseStore, reference: str | None, payload: bytes
) -> dict[str, str] | None:
    if reference is None:
        return None
    artifact = get_case_artifact(case, reference)
    digest = str(artifact["properties"].get("sha256", ""))
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Selected artifact does not have a valid SHA-256 digest")
    # The bounded parser has validated this document before the binding check.
    value = strict_json_loads(payload)
    metadata = value.get("metadata", {})
    component = metadata.get("component", {}) if isinstance(metadata, dict) else {}
    hashes = component.get("hashes", []) if isinstance(component, dict) else []
    declared: set[str] = set()
    if not isinstance(hashes, list):
        raise ValueError("CycloneDX root component hashes must be an array")
    for record in hashes:
        if not isinstance(record, dict):
            continue
        algorithm = record.get("alg")
        if (
            not isinstance(algorithm, str)
            or algorithm.upper().replace("-", "") != "SHA256"
        ):
            continue
        content = record.get("content")
        if (
            not isinstance(content, str)
            or re.fullmatch(r"[0-9a-fA-F]{64}", content) is None
        ):
            raise ValueError("CycloneDX root component has an invalid SHA-256 digest")
        declared.add(content.lower())
    if declared and declared != {digest}:
        raise ValueError(
            "The CycloneDX root SHA-256 does not match the selected software"
        )
    return {
        "artifact_id": str(artifact["id"]),
        "artifact_sha256": digest,
        "binding": "matched-digest" if declared else "user-associated",
    }


def _document_tool(payload: bytes) -> dict[str, str | None]:
    value = strict_json_loads(payload)
    metadata = value.get("metadata", {})
    tools = metadata.get("tools", []) if isinstance(metadata, dict) else []
    if isinstance(tools, dict):
        tools = tools.get("components", [])
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            version = tool.get("version")
            if isinstance(name, str) and name.strip():
                return {
                    "tool_name": name[:256],
                    "tool_version": version[:256] if isinstance(version, str) else None,
                }
    return {"tool_name": None, "tool_version": None}


def _read_bounded_document(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"SBOM document cannot be a symlink: {path}") from error
        raise
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise ValueError(f"SBOM document must be a regular file: {path}")
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            payload = handle.read(max_bytes + 1)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(payload) > max_bytes:
        raise ValueError(
            "SBOM document exceeds the configured max_document_bytes cap of "
            f"{max_bytes}"
        )
    if not payload:
        raise ValueError(f"SBOM document is empty: {path}")
    return payload


def _import_omission_gaps(
    skipped: tuple[Mapping[str, Any], ...],
) -> tuple[str, ...]:
    counts: dict[tuple[str, str], int] = {}
    for record in skipped:
        kind = str(record.get("kind", "record"))
        reason = _omission_reason_category(str(record.get("reason", "unknown reason")))
        key = (kind, reason)
        counts[key] = counts.get(key, 0) + 1
    rendered: list[str] = []
    for (kind, reason), count in sorted(counts.items()):
        if kind == "component" and reason == "component has no package URL":
            rendered.append(
                f"{count} components without a package URL were not imported."
            )
            continue
        rendered.append(f"{count} {kind} records were not imported: {reason}.")
    return tuple(rendered)


def _omission_reason_category(reason: str) -> str:
    categories = (
        "component is not a JSON object",
        "component has no package URL",
        "unparsable package URL",
        "unusable package identity",
        "dependency entry is not a JSON object",
        "dependsOn is not a JSON array",
        "dependency reference did not resolve to a component",
        "dependency resolves to the same canonical component",
    )
    for category in categories:
        if reason.startswith(category):
            return category
    return "the parser rejected an unsupported record shape"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("SBOM clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = [
    "SBOM_IMPORT_COLLECTOR",
    "export_case_sbom",
    "import_case_sbom",
]
