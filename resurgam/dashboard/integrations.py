"""Selected-file component inventories, supplied reports, and review exports.

Membership follows artifact-specific manifest or supplied-report relationships.
Shared package identities never expand the selected file's inventory, versions,
or provenance to include a different artifact in the same case.
"""

from __future__ import annotations

import re
import string
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from resurgam import __version__
from resurgam._json import canonical_json, stable_digest
from resurgam.dashboard.repository import (
    DashboardQueryError,
    _ensure_snapshot_within_limit,
)
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.model import Subject
from resurgam.intelligence.operations import get_case_artifact
from resurgam.intelligence.sbom import (
    SbomExportLimits,
    build_cyclonedx_document,
    parse_package_url,
)

INTEGRATIONS_SCHEMA = "resurgam.dashboard.integrations.v1"
MAX_COMPONENTS = 500
MAX_CAPABILITIES = 200
MAX_REPORTS = 50
MAX_EVIDENCE_IDS = 16
MAX_GAPS = 128
MAX_REPORT_GAPS = 16
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_EXPORT_COMPONENTS = 5_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MANIFEST_MEMBERSHIP = {
    "declares-package": "manifest",
    "declares-dependency": "manifest",
    "locks-dependency": "lockfile",
}
_REPORT_PREDICATES = {
    "has-supplied-sbom": ("sbom-document", "sbom.supplied", "cyclonedx"),
    "has-capability-report": ("capability-report", "capa.supplied", "capa"),
}


def _text(value: object, maximum: int = 2048) -> str:
    if not isinstance(value, str):
        return ""
    text = "".join(
        character
        for character in value
        if ord(character) >= 32 and ord(character) != 127
    )
    return text if len(text) <= maximum else text[:maximum] + "…"


def _optional_text(value: object, maximum: int = 2048) -> str | None:
    return _text(value, maximum) or None


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _records(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _evidence_index(records: Sequence[Mapping], key: str) -> dict[str, set[str]]:
    indexed: dict[str, set[str]] = {}
    for record in records:
        indexed.setdefault(str(record[key]), set()).add(str(record["evidence_id"]))
    return indexed


@dataclass
class _Inventory:
    artifact: dict[str, Any]
    graph: dict[str, Any]
    coverage: list[dict[str, Any]]
    components: list[dict[str, Any]]
    capabilities: list[dict[str, Any]]
    reports: list[dict[str, Any]]
    gaps: list[str]


def get_artifact_integrations(
    case: CaseStore, artifact_reference: str
) -> dict[str, Any]:
    """Project a bounded, evidence-linked inventory for exactly one artifact."""

    inventory = _artifact_inventory(case, artifact_reference)
    counts = {
        "components": len(inventory.components),
        "capabilities": len(inventory.capabilities),
        "reports": len(inventory.reports),
    }
    limits = {
        "components": MAX_COMPONENTS,
        "capabilities": MAX_CAPABILITIES,
        "reports": MAX_REPORTS,
    }
    previews = {
        "components": inventory.components[:MAX_COMPONENTS],
        "capabilities": inventory.capabilities[:MAX_CAPABILITIES],
        "reports": inventory.reports[:MAX_REPORTS],
    }
    # Row caps alone are insufficient when imported text and source lists are
    # long. Reserve space for root metadata, coverage gaps, and omission notes,
    # then trim complete rows in deterministic order to a serialized byte budget.
    row_sizes = {
        kind: [len(canonical_json(row).encode("utf-8")) + 1 for row in rows]
        for kind, rows in previews.items()
    }
    totals = {kind: sum(sizes) for kind, sizes in row_sizes.items()}
    gaps: list[str] = []
    gap_budget = 0
    for gap in inventory.gaps:
        size = len(canonical_json(gap).encode("utf-8")) + 1
        if len(gaps) >= MAX_GAPS - 4 or gap_budget + size > 256 * 1024:
            gaps.append("Additional coverage gaps remain in the case.")
            break
        gaps.append(gap)
        gap_budget += size
    row_budget = max(0, MAX_RESPONSE_BYTES - gap_budget - 16 * 1024)
    while sum(totals.values()) > row_budget:
        kind = max(totals, key=lambda key: (totals[key], key))
        if not previews[kind]:
            break
        previews[kind].pop()
        totals[kind] -= row_sizes[kind].pop()
    truncated = {kind: counts[kind] > len(previews[kind]) for kind in limits}
    for kind, is_truncated in truncated.items():
        if is_truncated:
            gaps.append(
                f"Showing {len(previews[kind])} of {counts[kind]} {kind}; additional records remain in the case."
            )
    if len(gaps) > MAX_GAPS:
        gaps = [*gaps[: MAX_GAPS - 1], "Additional coverage gaps remain in the case."]
    return {
        "schema_version": INTEGRATIONS_SCHEMA,
        "case_slug": case.slug,
        "artifact": inventory.artifact,
        **previews,
        "counts": counts,
        "gaps": gaps,
        "truncated": truncated,
    }


def _artifact_inventory(case: CaseStore, reference: str) -> _Inventory:
    if not isinstance(case, CaseStore):
        raise TypeError("case must be a CaseStore")
    with case.transaction():
        _ensure_snapshot_within_limit(case.summary(), include_coverage=True)
        artifact = get_case_artifact(case, reference)
        graph = case.export_graph()
        coverage = [record.to_dict() for record in case.list_coverage()]
    artifact_id = str(artifact["id"])
    digest = str(artifact["properties"].get("sha256", ""))
    if not _SHA256.fullmatch(digest):
        raise DashboardQueryError(
            "invalid_artifact", "Selected software has no valid SHA-256 digest"
        )
    entities = {record["id"]: record for record in graph["entities"]}
    observations = {record["id"]: record for record in graph["observations"]}
    entity_evidence = _evidence_index(graph["evidence_links"]["entities"], "entity_id")
    relation_evidence = _evidence_index(
        graph["evidence_links"]["relationships"], "relationship_id"
    )
    analysis_evidence = {
        identifier
        for identifier, observation in observations.items()
        if observation.get("collector") == "analysis.artifact"
        and observation.get("mode") == "derived"
        and _mapping(observation.get("properties")).get("artifact_sha256") == digest
    }
    root_evidence = {
        identifier
        for identifier in entity_evidence.get(artifact_id, set())
        if observations.get(identifier, {}).get("collector") == "artifact.supplied"
        and observations.get(identifier, {}).get("raw_sha256") == digest
    }
    names = sorted(
        (
            str(observations[identifier].get("retrieved_at", "")),
            identifier,
            _text(
                _mapping(observations[identifier].get("properties")).get("source_name"),
                240,
            ),
        )
        for identifier in root_evidence
    )
    label = next(
        (name for _, _, name in reversed(names) if name), _text(artifact["label"], 240)
    )
    artifact_summary = {"id": artifact_id, "label": label, "sha256": digest}
    scoped_entities = {artifact_id}
    scoped_relations: dict[str, dict[str, Any]] = {}
    scoped_evidence: dict[str, set[str]] = {artifact_id: root_evidence}
    sources: dict[str, tuple[str, str, set[str]]] = {}
    gaps: set[str] = set()
    reports: list[dict[str, Any]] = []
    capabilities: list[dict[str, Any]] = []

    for relationship in graph["relationships"]:
        if relationship["source_id"] != artifact_id:
            continue
        target = entities.get(relationship["target_id"])
        if target is None:
            continue
        if (
            relationship["predicate"] == "has-manifest"
            and target["kind"] == "package-manifest"
        ):
            evidence = (
                relation_evidence.get(relationship["id"], set()) & analysis_evidence
            )
            if not evidence:
                gaps.add(
                    "Some manifest links lack matching analysis evidence and were omitted."
                )
                continue
            sources[target["id"]] = (
                "manifest",
                _text(_mapping(target.get("properties")).get("path"), 512)
                or _text(target["label"], 512),
                evidence,
            )
        elif relationship["predicate"] in _REPORT_PREDICATES:
            report = _bound_report(
                relationship,
                target,
                observations,
                entity_evidence,
                relation_evidence,
                coverage,
                digest,
            )
            if report is None:
                gaps.add(
                    "Some supplied report links have incomplete artifact binding or provenance and were omitted."
                )
                continue
            reports.append(report)
            evidence = set(report["evidence_ids"])
            sources[target["id"]] = ("supplied", report["name"], evidence)
            gaps.update(report["gaps"])
            if report["format"] == "capa":
                capabilities.extend(_capabilities(target, report))
        else:
            continue
        scoped_entities.add(target["id"])
        scoped_relations[relationship["id"]] = relationship
        scoped_evidence.setdefault(target["id"], set()).update(evidence)

    components: list[dict[str, Any]] = []
    for relationship in graph["relationships"]:
        source = sources.get(relationship["source_id"])
        if source is None:
            continue
        source_basis, source_name, source_evidence = source
        predicate = relationship["predicate"]
        if source_basis == "supplied":
            if predicate != "declares-component":
                continue
            basis = "supplied"
        elif predicate in _MANIFEST_MEMBERSHIP:
            basis = _MANIFEST_MEMBERSHIP[predicate]
        else:
            continue
        target = entities.get(relationship["target_id"])
        if target is None or target["kind"] not in {"package", "package-version"}:
            continue
        evidence = relation_evidence.get(relationship["id"], set()) & source_evidence
        if not evidence:
            gaps.add(
                "Some component links lack matching source evidence and were omitted."
            )
            continue
        components.append(
            _component(target, relationship, basis, source_name, evidence)
        )
        scoped_entities.add(target["id"])
        scoped_relations[relationship["id"]] = relationship
        scoped_evidence.setdefault(target["id"], set()).update(evidence)

    all_evidence = set().union(*scoped_evidence.values())
    for relationship in graph["relationships"]:
        if relationship["predicate"] not in {"depends-on", "has-version"}:
            continue
        if (
            relationship["source_id"] not in scoped_entities
            or relationship["target_id"] not in scoped_entities
        ):
            continue
        if relation_evidence.get(relationship["id"], set()) & all_evidence:
            scoped_relations[relationship["id"]] = relationship
    root_subject_id = Subject(artifact["kind"], artifact["key"]).id
    selected_subjects = {
        Subject(entities[identifier]["kind"], entities[identifier]["key"]).id
        for identifier in scoped_entities
    }
    source_subjects = {
        Subject(entities[identifier]["kind"], entities[identifier]["key"]).id
        for identifier in sources
    }
    selected_coverage: list[dict[str, Any]] = []
    # Keep analysis coverage visible even when the analysis found no components.
    for record in coverage:
        if record["subject_id"] not in selected_subjects:
            continue
        if not set(record.get("evidence_ids", ())) & (all_evidence | analysis_evidence):
            continue
        selected_coverage.append(
            {
                **record,
                "subject_id": root_subject_id
                if record["subject_id"] in source_subjects
                else record["subject_id"],
            }
        )
        gaps.update(_text(gap) for gap in record.get("gaps", ()) if _text(gap))
    if not any(source[0] == "manifest" for source in sources.values()):
        gaps.add(
            "No component inventory from an inspected manifest is saved for this file. Run Analyze file or attach a supported inventory."
        )
    if any(component["basis"] in {"manifest", "lockfile"} for component in components):
        gaps.add(
            "Manifest and lockfile records describe declared software; they do not confirm which dependencies ran or shipped in the file."
        )
    if not capabilities:
        if any(report["format"] == "capa" for report in reports):
            gaps.add(
                "The attached capa reports contain no supported capability matches."
            )
        else:
            gaps.add(
                "No supported capability report is attached. This view does not infer program behavior from component names."
            )
    if any(len(evidence) > MAX_EVIDENCE_IDS for evidence in scoped_evidence.values()):
        gaps.add(
            f"Preview rows show at most {MAX_EVIDENCE_IDS} evidence references per source; additional provenance remains in the case."
        )
    gaps.add(
        "This inventory does not establish that the software is safe, complete, or free of vulnerabilities."
    )
    scoped_graph = {
        "schema": graph["schema"],
        "case": graph["case"],
        "entities": [entities[identifier] for identifier in sorted(scoped_entities)],
        "relationships": [
            scoped_relations[identifier] for identifier in sorted(scoped_relations)
        ],
        "observations": [
            observations[identifier] for identifier in sorted(all_evidence)
        ],
        "findings": [],
        "evidence_links": {
            "entities": [
                {"entity_id": identifier, "evidence_id": evidence_id}
                for identifier, ids in sorted(scoped_evidence.items())
                for evidence_id in sorted(ids)
            ],
            "relationships": [
                {"relationship_id": identifier, "evidence_id": evidence_id}
                for identifier in sorted(scoped_relations)
                for evidence_id in sorted(
                    relation_evidence.get(identifier, set()) & all_evidence
                )
            ],
        },
    }
    return _Inventory(
        artifact=artifact_summary,
        graph=scoped_graph,
        coverage=selected_coverage,
        components=sorted(
            components,
            key=lambda item: (
                item["name"],
                item["version"] or "",
                item["source_name"],
                item["id"],
            ),
        ),
        capabilities=sorted(capabilities, key=lambda item: (item["name"], item["id"])),
        reports=sorted(
            reports, key=lambda item: (item["imported_at"], item["id"]), reverse=True
        ),
        gaps=sorted(gaps),
    )


def _component(
    target: Mapping,
    relationship: Mapping,
    basis: str,
    source_name: str,
    evidence: set[str],
) -> dict[str, Any]:
    properties = _mapping(target.get("properties"))
    relation_properties = _mapping(relationship.get("properties"))
    purl = _optional_text(properties.get("purl"))
    name = _text(properties.get("name"), 512)
    if not name and purl:
        try:
            name = str(parse_package_url(purl)["name"])
        except ValueError:
            pass
    version = _optional_text(properties.get("version"), 256)
    if version is None and relationship.get("predicate") == "declares-package":
        version = _optional_text(relation_properties.get("version"), 256)
    return {
        "id": str(relationship["id"]),
        "name": name or _text(target.get("label"), 512),
        "version": version,
        "ecosystem": _optional_text(properties.get("ecosystem"), 64),
        "purl": purl,
        "basis": basis,
        "source_name": source_name,
        "declaration": _optional_text(relation_properties.get("declaration"), 512),
        "evidence_ids": sorted(evidence)[:MAX_EVIDENCE_IDS],
    }


def _bound_report(
    relationship: Mapping,
    target: Mapping,
    observations: Mapping,
    entity_evidence: Mapping,
    relation_evidence: Mapping,
    coverage: Sequence[Mapping],
    digest: str,
) -> dict[str, Any] | None:
    kind, collector, format_name = _REPORT_PREDICATES[relationship["predicate"]]
    properties = _mapping(target.get("properties"))
    relation_properties = _mapping(relationship.get("properties"))
    if (
        target.get("kind") != kind
        or properties.get("artifact_sha256") != digest
        or relation_properties.get("artifact_sha256") != digest
    ):
        return None
    document_digest = properties.get("document_sha256")
    if not isinstance(document_digest, str) or not _SHA256.fullmatch(document_digest):
        return None
    evidence = {
        identifier
        for identifier in relation_evidence.get(relationship["id"], set())
        & entity_evidence.get(target["id"], set())
        if observations.get(identifier, {}).get("collector") == collector
        and observations.get(identifier, {}).get("mode") == "supplied"
        and observations.get(identifier, {}).get("raw_sha256") == document_digest
        and _mapping(observations.get(identifier, {}).get("properties")).get(
            "artifact_sha256"
        )
        == digest
    }
    if not evidence:
        return None
    subject_id = Subject(str(target["kind"]), str(target["key"])).id
    records = [
        record
        for record in coverage
        if record["subject_id"] == subject_id
        and set(record.get("evidence_ids", ())) & evidence
    ]
    gaps = {
        _text(gap) for record in records for gap in record.get("gaps", ()) if _text(gap)
    }
    gaps.update(_text(gap) for gap in properties.get("gaps", ()) if _text(gap))
    if not records:
        gaps.add("No saved import coverage record is available for this report.")
    if len(evidence) > MAX_EVIDENCE_IDS:
        gaps.add(
            f"Showing {MAX_EVIDENCE_IDS} evidence references; additional report provenance remains in the case."
        )
    binding = (
        "matched-digest"
        if properties.get("binding") in {"matched-digest", "sample-sha256-match"}
        else "user-associated"
    )
    if binding == "user-associated":
        gaps.add(
            "This inventory has no declared root SHA-256; a user associated it with the selected file."
        )
    if format_name == "cyclonedx":
        gaps.add(
            "Supplied inventory components are assertions; their presence, versions, hashes, and licenses were not verified against this file."
        )
    return {
        "id": str(target["id"]),
        "format": format_name,
        "name": _text(properties.get("source_name"), 512)
        or _text(target.get("label"), 512),
        "sha256": document_digest,
        "imported_at": max(
            _text(observations[identifier].get("retrieved_at"), 64)
            for identifier in evidence
        ),
        "tool_name": _optional_text(properties.get("tool_name"), 256),
        "tool_version": _optional_text(properties.get("tool_version"), 256),
        "component_count": _count(properties.get("component_count")),
        "capability_count": _count(properties.get("capability_count")),
        "status": "partial"
        if not records or any(record.get("status") != "complete" for record in records)
        else "complete",
        "binding": binding,
        "gaps": sorted(gaps)[:MAX_REPORT_GAPS]
        + (
            ["Additional report gaps remain in the case."]
            if len(gaps) > MAX_REPORT_GAPS
            else []
        ),
        "evidence_ids": sorted(evidence)[:MAX_EVIDENCE_IDS],
    }


def _count(value: object) -> int:
    return value if type(value) is int and 0 <= value <= 1_000_000 else 0


def _capabilities(target: Mapping, report: Mapping) -> list[dict[str, Any]]:
    rows = []
    for index, capability in enumerate(
        _records(_mapping(target.get("properties")).get("capabilities"))
    ):
        name = _text(capability.get("name"), 512)
        if not name:
            continue
        rows.append(
            {
                "id": f"{target['id']}:{index}",
                "name": name,
                "namespace": _optional_text(capability.get("namespace"), 512),
                "description": _text(capability.get("description")),
                "scope": _text(capability.get("scope"), 64),
                "match_count": _count(capability.get("match_count")),
                "evidence_ids": list(report["evidence_ids"]),
                "report_sha256": report["sha256"],
                "basis": "supplied",
            }
        )
    return rows


def export_artifact_cyclonedx(
    case: CaseStore, artifact_reference: str
) -> dict[str, Any]:
    """Export scoped inventory evidence without importing case-wide packages."""

    inventory = _artifact_inventory(case, artifact_reference)
    result = build_cyclonedx_document(
        inventory.graph,
        inventory.coverage,
        root_entity_id=inventory.artifact["id"],
        limits=SbomExportLimits(max_components=MAX_EXPORT_COMPONENTS),
        tool_version=__version__,
    )
    document = dict(result.document)
    document["metadata"]["component"]["name"] = inventory.artifact["label"]
    document["properties"].extend(
        [
            {
                "name": "resurgam:inventory-scope",
                "value": canonical_json(inventory.artifact),
            },
            *(
                {"name": "resurgam:coverage-gap", "value": gap}
                for gap in sorted(
                    set(inventory.gaps)
                    | set(result.coverage_gaps)
                    | set(result.warnings)
                )
            ),
            *(
                {"name": "resurgam:supplied-report", "value": canonical_json(report)}
                for report in inventory.reports
            ),
        ]
    )
    relationships = {
        record["id"]: record for record in inventory.graph["relationships"]
    }
    source_properties: dict[str, list[dict[str, str]]] = {}
    for row in inventory.components:
        target_id = relationships[row["id"]]["target_id"]
        source_properties.setdefault(target_id, []).append(
            {
                "name": "resurgam:component-source",
                "value": canonical_json(
                    {
                        key: row[key]
                        for key in (
                            "basis",
                            "source_name",
                            "declaration",
                            "version",
                            "evidence_ids",
                        )
                    }
                ),
            }
        )
    for component in document["components"]:
        # Version entities use a human label such as "widget-lib 2.0.0".
        # Interchange keeps the canonical package name, namespace, and version
        # in separate fields instead of reusing that display label as identity.
        purl = component.get("purl")
        if isinstance(purl, str):
            try:
                identity = parse_package_url(purl)
            except ValueError:
                pass
            else:
                full_name = str(identity["name"])
                namespace, separator, name = full_name.rpartition("/")
                component["name"] = name if separator else full_name
                if namespace:
                    component["group"] = namespace
        component["properties"].extend(source_properties.get(component["bom-ref"], []))
        component["properties"].sort(key=lambda item: (item["name"], item["value"]))
    document["properties"].sort(key=lambda item: (item["name"], item["value"]))
    document.pop("serialNumber")
    document["serialNumber"] = uuid.UUID(
        hex=stable_digest(document)[:32], version=5
    ).urn
    return document


def _md(value: object, maximum: int = 2048) -> str:
    """Escape every punctuation character, including HTML and bare URL syntax."""

    value = _text(value, maximum)
    return "".join(
        "\\" + character if character in string.punctuation else character
        for character in value
    )


def render_artifact_review(data: Mapping, reviews: Sequence[Mapping] = ()) -> str:
    """Render an inert, portable Markdown review from the displayed projection."""

    artifact = _mapping(data.get("artifact"))
    lines = [
        "# Software review",
        "",
        f"Software: {_md(artifact.get('label'))}",
        "",
        f"Case: {_md(data.get('case_slug'))}",
        "",
        f"SHA-256: {_md(artifact.get('sha256'))}",
        "",
        "This report summarizes saved evidence and supplied assertions. It does not establish runtime behavior or a safety verdict.",
        "",
        "## Components",
        "",
        "| Name | Version | Evidence basis | Source |",
        "| --- | --- | --- | --- |",
    ]
    for component in _records(data.get("components"))[:MAX_COMPONENTS]:
        basis = {
            "manifest": "Manifest declaration",
            "lockfile": "Lockfile entry",
            "supplied": "Supplied inventory claim",
        }.get(component.get("basis"), "Not recorded")
        version = _md(component.get("version"))
        if not version and component.get("declaration"):
            version = "Declared requirement: " + _md(component.get("declaration"))
        lines.append(
            "| "
            + " | ".join(
                (
                    _md(component.get("name")) or "Not recorded",
                    version or "Not resolved",
                    basis,
                    _md(component.get("source_name")) or "Not recorded",
                )
            )
            + " |"
        )
    if not _records(data.get("components")):
        lines.extend(["", "No component records are shown in this review."])
    else:
        lines.extend(["", "### Component identifiers and evidence", ""])
        for component in _records(data.get("components"))[:MAX_COMPONENTS]:
            lines.append(
                f"- {_md(component.get('name'))}: {_md(component.get('purl')) or 'Package URL not recorded'}. "
                + "Evidence: "
                + ", ".join(
                    _md(identifier)
                    for identifier in component.get("evidence_ids", ())[
                        :MAX_EVIDENCE_IDS
                    ]
                )
            )
    lines.extend(["", "## Supplied capability matches", ""])
    for capability in _records(data.get("capabilities"))[:MAX_CAPABILITIES]:
        lines.append(
            f"- {_md(capability.get('name'))}: {_count(capability.get('match_count'))} matches; scope {_md(capability.get('scope'))}. {_md(capability.get('description'))}"
        )
        lines.append(f"  Report SHA-256: {_md(capability.get('report_sha256'))}")
    if not _records(data.get("capabilities")):
        if (
            _count(_mapping(data.get("counts")).get("capabilities")) > 0
            or _mapping(data.get("truncated")).get("reports") is True
        ):
            lines.append(
                "No supported capability matches are shown in this preview; additional records remain in the case."
            )
        elif any(
            report.get("format") == "capa" for report in _records(data.get("reports"))
        ):
            lines.append(
                "The attached capa reports contain no supported capability matches."
            )
        else:
            lines.append("No supported capability report is attached.")
    lines.extend(["", "## Evidence sources", ""])
    for report in _records(data.get("reports"))[:MAX_REPORTS]:
        lines.append(
            f"- {_md(report.get('name'))} ({_md(report.get('format'))}); binding {_md(report.get('binding'))}; imported {_md(report.get('imported_at'))}."
        )
        lines.append(
            f"  SHA-256: {_md(report.get('sha256'))}. Tool: {_md(report.get('tool_name')) or 'Not recorded'} {_md(report.get('tool_version'))}."
        )
        lines.append(
            "  Evidence: "
            + ", ".join(
                _md(identifier)
                for identifier in report.get("evidence_ids", ())[:MAX_EVIDENCE_IDS]
            )
        )
    lines.extend(["", "## What remains unknown", ""])
    for gap in data.get("gaps", ())[:MAX_GAPS]:
        lines.append(f"- {_md(gap)}")
    counts = _mapping(data.get("counts"))
    for key, value in _mapping(data.get("truncated")).items():
        if value is True:
            lines.append(
                f"- The {_md(key)} section is a preview of {_count(counts.get(key))} saved records. Additional records remain in the case."
            )
    lines.extend(["", "## Analyst notes", ""])
    selected_reviews = [
        review
        for review in reviews
        if isinstance(review, Mapping)
        and review.get("artifact_id") == artifact.get("id")
    ]
    for review in selected_reviews[:500]:
        outcome = {
            "reviewed": "Reviewed",
            "follow-up": "Needs follow-up",
        }.get(review.get("outcome"), "Assessment")
        lines.append(
            f"- {outcome} · {_md(review.get('created_at'))}: {_md(review.get('note'), 2000)}"
        )
    if not selected_reviews:
        lines.append("No analyst notes are saved for this file.")
    lines.extend(
        [
            "",
            "Analyst notes are assessments recorded separately from analysis evidence.",
            "",
        ]
    )
    return "\n".join(lines)


__all__ = [
    "get_artifact_integrations",
    "export_artifact_cyclonedx",
    "render_artifact_review",
]
