"""Deterministic CycloneDX 1.6 interchange for evidence-bound package graphs.

Export turns a case's package graph into a standard document that also carries
Resurgam's own provenance: every component's ``bom-ref`` is the case entity
identifier, namespaced properties identify the observations linked to it, and
each coverage record becomes an annotation that keeps its declared gaps
attached to the component it describes.

Resurgam observation modes describe how evidence entered the case.  They do
not establish a CycloneDX identity technique or a calibrated confidence score.
Export therefore does not populate ``evidence.identity`` from those modes.
Instead, each linked observation is preserved as a deterministic
``resurgam:evidence-observation`` property containing its exact observation ID,
mode, and source URI.

Import is the mirror image and is deliberately weaker: a supplied document is
an assertion about components, never an observation of them.  Package identity
is recovered from the Package URL alone, through the same canonicalisation used
by manifest analysis, so an imported component and a Resurgam-derived one share
one entity identifier instead of forking the graph.

This module is pure.  It never opens a case, a file, or a socket.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, unquote_to_bytes

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam.intelligence.ecosystem_graph import package_version_entity
from resurgam.intelligence.model import Entity, Relationship, Subject
from resurgam.intelligence.package_identity import canonical_package_entity

SBOM_EXPORT_SCHEMA = "resurgam.sbom-export.v1"
SBOM_IMPORT_SCHEMA = "resurgam.sbom-import.v1"
CYCLONEDX_SPEC_VERSION = "1.6"
SUPPORTED_IMPORT_SPEC_VERSIONS = frozenset({"1.4", "1.5", "1.6"})
SUPPORTED_EXPORT_FORMATS = ("cyclonedx-1.6",)

_ECOSYSTEM_BY_PURL_TYPE = {
    "npm": "npm",
    "pypi": "PyPI",
}
_HEX32 = re.compile(r"[0-9a-f]{32}")
_INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]*\Z")
_RFC3339_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_TRUNCATION_MARKER = "…[truncated]"
_OPENING_BYTES = frozenset(b"[{")
_CLOSING_BYTES = frozenset(b"]}")
_QUOTE_BYTE = 0x22
_BACKSLASH_BYTE = 0x5C


@dataclass(frozen=True, slots=True)
class SbomExportLimits:
    max_components: int = 20_000
    max_dependencies_per_component: int = 4_096
    max_annotations: int = 4_096
    max_text_bytes: int = 8 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_components",
            "max_dependencies_per_component",
            "max_annotations",
            "max_text_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_components": self.max_components,
            "max_dependencies_per_component": self.max_dependencies_per_component,
            "max_annotations": self.max_annotations,
            "max_text_bytes": self.max_text_bytes,
        }


@dataclass(frozen=True, slots=True)
class SbomImportLimits:
    max_document_bytes: int = 32 * 1024 * 1024
    max_components: int = 20_000
    max_dependencies: int = 100_000
    max_string_bytes: int = 4_096
    max_nesting_depth: int = 64

    def __post_init__(self) -> None:
        for name in (
            "max_document_bytes",
            "max_components",
            "max_dependencies",
            "max_string_bytes",
            "max_nesting_depth",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_document_bytes": self.max_document_bytes,
            "max_components": self.max_components,
            "max_dependencies": self.max_dependencies,
            "max_string_bytes": self.max_string_bytes,
            "max_nesting_depth": self.max_nesting_depth,
        }


@dataclass(frozen=True, slots=True)
class SbomExportResult:
    document: Mapping[str, Any]
    component_count: int
    dependency_count: int
    annotation_count: int
    coverage_gaps: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def digest(self) -> str:
        return stable_digest(self.document)

    @property
    def serial_number(self) -> str:
        return str(self.document["serialNumber"])


@dataclass(frozen=True, slots=True)
class SbomImportResult:
    entities: tuple[Entity, ...]
    relationships: tuple[Relationship, ...]
    spec_version: str
    component_count: int
    skipped: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    component_entity_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _ParsedComponent:
    package: Entity
    target: Entity
    purl: str
    reference: str | None
    version_relationship: Relationship | None


@dataclass(slots=True)
class _ImportedComponents:
    entities: dict[str, Entity]
    relationships: dict[str, Relationship]
    explicit_refs: dict[str, Entity]
    purl_refs: dict[str, dict[str, Entity]]
    entity_ids: list[str]
    skipped: list[dict[str, Any]]


def build_cyclonedx_document(
    graph: Mapping[str, Any],
    coverage: Iterable[Mapping[str, Any]],
    *,
    root_entity_id: str | None = None,
    timestamp: str | None = None,
    limits: SbomExportLimits | None = None,
    tool_version: str,
) -> SbomExportResult:
    """Render one case graph as a deterministic CycloneDX 1.6 document."""

    selected = _export_limits(graph, limits, tool_version, timestamp)
    entities = _entities_by_id(graph)
    relationships = _sequence(graph.get("relationships"), "relationships")
    _validate_export_root(entities, root_entity_id)
    observations = _observations_by_id(graph)
    entity_evidence = _entity_evidence_ids(graph)
    component_ids, package_ids, components = _export_components(
        entities,
        observations=observations,
        entity_evidence=entity_evidence,
        limits=selected,
    )
    dependencies, warnings = _export_dependencies(
        relationships,
        component_ids=component_ids,
        package_ids=package_ids,
        root_entity_id=root_entity_id,
        limits=selected,
    )
    subject_refs = _export_subject_references(
        entities,
        component_ids=component_ids,
        root_entity_id=root_entity_id,
    )
    annotations, gaps = _export_annotations(
        coverage,
        subject_refs=subject_refs,
        tool_version=tool_version,
        limits=selected,
    )
    root_record = None
    if root_entity_id is not None:
        root_record = entities[root_entity_id]
    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": _metadata(
            root_record,
            timestamp=timestamp,
            tool_version=tool_version,
        ),
        "components": components,
        "dependencies": dependencies,
        "annotations": annotations,
        "properties": [
            {"name": "resurgam:case-slug", "value": _case_slug(graph)},
            {"name": "resurgam:graph-digest", "value": stable_digest(graph)},
            {"name": "resurgam:coverage-gap-count", "value": str(len(gaps))},
        ],
    }
    document["serialNumber"] = _deterministic_urn_uuid(
        stable_digest(
            {
                "schema": SBOM_EXPORT_SCHEMA,
                "document": document,
            }
        )
    )
    return SbomExportResult(
        document=document,
        component_count=len(components),
        dependency_count=sum(len(entry["dependsOn"]) for entry in dependencies),
        annotation_count=len(annotations),
        coverage_gaps=tuple(sorted(gaps)),
        warnings=tuple(warnings),
    )


def _export_limits(
    graph: Mapping[str, Any],
    limits: SbomExportLimits | None,
    tool_version: str,
    timestamp: str | None,
) -> SbomExportLimits:
    if not isinstance(graph, Mapping):
        raise TypeError("graph must be a mapping")
    if limits is not None and not isinstance(limits, SbomExportLimits):
        raise TypeError("limits must be SbomExportLimits")
    if not isinstance(tool_version, str) or not tool_version.strip():
        raise ValueError("tool_version must be non-empty text")
    if timestamp is not None:
        _validate_timestamp(timestamp)
    if limits is None:
        return SbomExportLimits()
    return limits


def _validate_export_root(
    entities: Mapping[str, Mapping[str, Any]],
    root_entity_id: str | None,
) -> None:
    if root_entity_id is not None and root_entity_id not in entities:
        raise ValueError(f"root entity is not present in the graph: {root_entity_id}")


def _observations_by_id(graph: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    return {
        str(record["id"]): record
        for record in _sequence(graph.get("observations"), "observations")
        if isinstance(record, Mapping) and "id" in record
    }


def _entity_evidence_ids(graph: Mapping[str, Any]) -> dict[str, set[str]]:
    entity_evidence: dict[str, set[str]] = {}
    links = graph.get("evidence_links")
    if not isinstance(links, Mapping):
        return entity_evidence
    for link in _sequence(links.get("entities"), "evidence_links.entities"):
        if not isinstance(link, Mapping):
            continue
        entity_evidence.setdefault(str(link.get("entity_id")), set()).add(
            str(link.get("evidence_id"))
        )
    return entity_evidence


def _export_components(
    entities: Mapping[str, Mapping[str, Any]],
    *,
    observations: Mapping[str, Mapping[str, Any]],
    entity_evidence: Mapping[str, set[str]],
    limits: SbomExportLimits,
) -> tuple[tuple[str, ...], frozenset[str], list[dict[str, Any]]]:
    package_ids = frozenset(
        identifier
        for identifier, record in entities.items()
        if record["kind"] == "package"
    )
    version_ids = {
        identifier
        for identifier, record in entities.items()
        if record["kind"] == "package-version"
    }
    # Keep base package and package-version identities distinct. A package-level
    # edge is not proof that a version observed elsewhere satisfied it.
    component_ids = tuple(sorted(package_ids | version_ids))
    if len(component_ids) > limits.max_components:
        raise ValueError(
            "SBOM export exceeds the configured max_components cap of "
            f"{limits.max_components}"
        )
    components = [
        _component(
            entities[identifier],
            entity_evidence.get(identifier, frozenset()),
            observations,
        )
        for identifier in component_ids
    ]
    return component_ids, package_ids, components


def _export_dependencies(
    relationships: Sequence[Any],
    *,
    component_ids: tuple[str, ...],
    package_ids: frozenset[str],
    root_entity_id: str | None,
    limits: SbomExportLimits,
) -> tuple[list[dict[str, Any]], list[str]]:
    component_id_set = frozenset(component_ids)
    depends_on: dict[str, set[str]] = {}
    established: set[str] = set()
    unresolved_edges = 0
    package_level_edges = 0
    for relationship in relationships:
        if not isinstance(relationship, Mapping):
            continue
        if relationship.get("predicate") != "depends-on":
            continue
        source = _resolve_component_id(
            str(relationship.get("source_id")),
            component_id_set,
        )
        target = _resolve_component_id(
            str(relationship.get("target_id")),
            component_id_set,
        )
        if source is None or target is None:
            unresolved_edges += 1
            continue
        if source in package_ids or target in package_ids:
            package_level_edges += 1
        established.add(source)
        if target != source:
            depends_on.setdefault(source, set()).add(target)
    _add_root_dependencies(
        relationships,
        root_entity_id=root_entity_id,
        component_ids=component_id_set,
        depends_on=depends_on,
        established=established,
    )
    dependencies = _dependency_records(depends_on, established, limits)
    warnings = _dependency_warnings(
        package_level_edges=package_level_edges,
        unresolved_edges=unresolved_edges,
        omitted_components=len(component_id_set - established),
    )
    return dependencies, warnings


def _resolve_component_id(
    identifier: str,
    component_ids: frozenset[str],
) -> str | None:
    if identifier in component_ids:
        return identifier
    return None


def _add_root_dependencies(
    relationships: Sequence[Any],
    *,
    root_entity_id: str | None,
    component_ids: frozenset[str],
    depends_on: dict[str, set[str]],
    established: set[str],
) -> None:
    if root_entity_id is None:
        return
    manifest_ids = {
        str(relationship.get("target_id"))
        for relationship in relationships
        if isinstance(relationship, Mapping)
        and relationship.get("predicate") == "has-manifest"
        and str(relationship.get("source_id")) == root_entity_id
    }
    if not manifest_ids:
        return
    declared_packages: set[str] = set()
    declared_dependencies: set[str] = set()
    for relationship in relationships:
        if not isinstance(relationship, Mapping):
            continue
        predicate = relationship.get("predicate")
        if predicate not in {"declares-package", "declares-dependency"}:
            continue
        if str(relationship.get("source_id")) not in manifest_ids:
            continue
        resolved = _resolve_component_id(
            str(relationship.get("target_id")),
            component_ids,
        )
        if resolved is None:
            continue
        if predicate == "declares-package":
            declared_packages.add(resolved)
        else:
            declared_dependencies.add(resolved)

    # A project manifest normally exposes its own package as the artifact's
    # root component, with ordinary ``depends-on`` edges carrying that
    # package's dependency set. Requirements-only manifests have no project
    # package, so their declared dependencies are the artifact's direct
    # dependency set. If neither shape establishes a component, omit the root
    # dependency entry: an absent CycloneDX entry means unknown, whereas an
    # empty entry would incorrectly assert that the artifact is dependency-free.
    root_dependencies = declared_packages
    if not root_dependencies:
        root_dependencies = declared_dependencies
    if not root_dependencies:
        return
    established.add(root_entity_id)
    depends_on.setdefault(root_entity_id, set()).update(root_dependencies)


def _dependency_records(
    depends_on: Mapping[str, set[str]],
    established: set[str],
    limits: SbomExportLimits,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for reference in sorted(established):
        targets = sorted(depends_on.get(reference, ()))
        if len(targets) > limits.max_dependencies_per_component:
            raise ValueError(
                "SBOM export exceeds the configured "
                "max_dependencies_per_component cap of "
                f"{limits.max_dependencies_per_component}"
            )
        records.append({"ref": reference, "dependsOn": targets})
    return records


def _dependency_warnings(
    *,
    package_level_edges: int,
    unresolved_edges: int,
    omitted_components: int,
) -> list[str]:
    warnings: list[str] = []
    if package_level_edges:
        warnings.append(
            f"{package_level_edges} dependency edges remain at package-level "
            "identity because the graph did not establish a specific version."
        )
    if unresolved_edges:
        warnings.append(
            f"{unresolved_edges} depends-on edges referenced entities that are "
            "not exported components and were omitted."
        )
    if omitted_components:
        warnings.append(
            f"{omitted_components} components have no graph-established dependency "
            "set and therefore have no dependencies entry; CycloneDX reads a "
            "missing entry as unknown rather than as no dependencies."
        )
    return warnings


def _export_subject_references(
    entities: Mapping[str, Mapping[str, Any]],
    *,
    component_ids: tuple[str, ...],
    root_entity_id: str | None,
) -> dict[str, str]:
    references: dict[str, str] = {}
    for identifier in component_ids:
        record = entities[identifier]
        references[Subject(record["kind"], record["key"]).id] = identifier
    if root_entity_id is not None:
        record = entities[root_entity_id]
        references.setdefault(
            Subject(record["kind"], record["key"]).id,
            root_entity_id,
        )
    return references


def _export_annotations(
    coverage: Iterable[Mapping[str, Any]],
    *,
    subject_refs: Mapping[str, str],
    tool_version: str,
    limits: SbomExportLimits,
) -> tuple[list[dict[str, Any]], set[str]]:
    annotator = {
        "component": {
            "type": "application",
            "name": "resurgam",
            "version": tool_version,
        }
    }
    annotations: list[dict[str, Any]] = []
    gaps: set[str] = set()
    for record in coverage:
        if not isinstance(record, Mapping):
            raise TypeError("coverage records must be mappings")
        reference = subject_refs.get(str(record.get("subject_id")))
        if reference is None:
            continue
        if len(annotations) >= limits.max_annotations:
            raise ValueError(
                "SBOM export exceeds the configured max_annotations cap of "
                f"{limits.max_annotations}"
            )
        record_gaps = tuple(str(gap) for gap in record.get("gaps", ()))
        gaps.update(record_gaps)
        annotations.append(
            {
                "bom-ref": f"coverage-{record['id']}",
                "subjects": [reference],
                "annotator": annotator,
                "timestamp": str(record["finished_at"]),
                "text": _bounded_text(
                    _coverage_text(record, record_gaps),
                    limits.max_text_bytes,
                ),
            }
        )
    annotations.sort(key=lambda item: str(item["bom-ref"]))
    return annotations, gaps


def _case_slug(graph: Mapping[str, Any]) -> str:
    case = graph.get("case")
    if not isinstance(case, Mapping):
        return ""
    return str(case["slug"])


def parse_cyclonedx_document(
    payload: bytes,
    *,
    limits: SbomImportLimits | None = None,
) -> SbomImportResult:
    """Read a third-party CycloneDX document into asserted graph records."""

    selected = _import_limits(payload, limits)
    value, spec_version = _load_cyclonedx_document(payload, selected)
    raw_components = _import_array(
        value.get("components", []),
        "components",
        maximum=selected.max_components,
    )
    imported = _import_components(raw_components, selected)
    _validate_component_reference_aliases(imported)
    raw_dependencies = _import_array(
        value.get("dependencies", []),
        "dependencies",
        maximum=selected.max_dependencies,
    )
    unresolved, self_edges = _import_dependencies(
        raw_dependencies,
        imported,
        selected,
    )
    warnings = _import_warnings(imported.skipped, unresolved, self_edges)
    return SbomImportResult(
        entities=tuple(sorted(imported.entities.values(), key=lambda item: item.id)),
        relationships=tuple(
            sorted(imported.relationships.values(), key=lambda item: item.id)
        ),
        spec_version=spec_version,
        component_count=len(imported.entity_ids),
        skipped=tuple(imported.skipped),
        warnings=tuple(warnings),
        component_entity_ids=tuple(sorted(set(imported.entity_ids))),
    )


def _import_limits(
    payload: bytes,
    limits: SbomImportLimits | None,
) -> SbomImportLimits:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("SBOM payload must be bytes")
    if limits is not None and not isinstance(limits, SbomImportLimits):
        raise TypeError("limits must be SbomImportLimits")
    if limits is None:
        selected = SbomImportLimits()
    else:
        selected = limits
    if len(payload) > selected.max_document_bytes:
        raise ValueError(
            "SBOM document exceeds the configured max_document_bytes cap of "
            f"{selected.max_document_bytes}"
        )
    return selected


def _load_cyclonedx_document(
    payload: bytes,
    limits: SbomImportLimits,
) -> tuple[dict[str, Any], str]:
    raw = bytes(payload)
    # ``json`` and the strict post-parse walks both recurse over the document,
    # so the structural depth is bounded before anything descends into it.
    depth = _maximum_json_nesting_depth(raw)
    if depth > limits.max_nesting_depth:
        raise ValueError(
            "SBOM document exceeds the configured max_nesting_depth cap of "
            f"{limits.max_nesting_depth}"
        )
    try:
        value = strict_json_loads(raw)
    except RecursionError as error:
        # Belt and braces: the scan above is the intended guard, but a parser
        # that runs out of stack must still leave this boundary as a
        # ValueError rather than as an interpreter-level error.
        raise ValueError("SBOM document nests too deeply to parse") from error
    except ValueError as error:
        raise ValueError(f"SBOM document is not valid JSON: {error}") from error
    if not isinstance(value, dict):
        raise ValueError("SBOM document must be a JSON object")
    bom_format = value.get("bomFormat")
    if bom_format != "CycloneDX":
        raise ValueError(
            f"unsupported SBOM bomFormat: {bom_format!r}; expected 'CycloneDX'"
        )
    spec_version = value.get("specVersion")
    if (
        not isinstance(spec_version, str)
        or spec_version not in SUPPORTED_IMPORT_SPEC_VERSIONS
    ):
        supported = ", ".join(sorted(SUPPORTED_IMPORT_SPEC_VERSIONS))
        raise ValueError(
            f"unsupported CycloneDX specVersion: {spec_version!r}; "
            f"supported: {supported}"
        )
    return value, spec_version


def _import_array(
    value: Any,
    field_name: str,
    *,
    maximum: int | None = None,
) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"SBOM {field_name} must be a JSON array")
    if maximum is not None and len(value) > maximum:
        raise ValueError(
            f"SBOM document exceeds the configured max_{field_name} cap of {maximum}"
        )
    return value


def _import_components(
    raw_components: Sequence[Any],
    limits: SbomImportLimits,
) -> _ImportedComponents:
    imported = _ImportedComponents({}, {}, {}, {}, [], [])
    for index, component in enumerate(raw_components):
        parsed, skipped = _parse_component(component, index=index, limits=limits)
        if skipped is not None:
            imported.skipped.append(skipped)
            continue
        assert parsed is not None
        imported.entities[parsed.package.id] = parsed.package
        imported.entities[parsed.target.id] = parsed.target
        if parsed.version_relationship is not None:
            relationship = parsed.version_relationship
            imported.relationships[relationship.id] = relationship
        imported.entity_ids.append(parsed.target.id)
        if parsed.reference is not None:
            if parsed.reference in imported.explicit_refs:
                raise ValueError(
                    f"SBOM component bom-ref is duplicated: {parsed.reference!r}"
                )
            imported.explicit_refs[parsed.reference] = parsed.target
        imported.purl_refs.setdefault(parsed.purl, {})[parsed.target.id] = parsed.target
    return imported


def _parse_component(
    value: Any,
    *,
    index: int,
    limits: SbomImportLimits,
) -> tuple[_ParsedComponent | None, dict[str, Any] | None]:
    if not isinstance(value, dict):
        return None, {
            "kind": "component",
            "index": index,
            "reason": "component is not a JSON object",
        }
    purl = value.get("purl")
    if not isinstance(purl, str) or not purl.strip():
        return None, {
            "kind": "component",
            "index": index,
            "bom_ref": _optional_text(value.get("bom-ref")),
            "name": _optional_text(value.get("name")),
            "reason": "component has no package URL",
        }
    _require_bounded(purl, "component purl", limits.max_string_bytes)
    try:
        parsed_purl = parse_package_url(purl)
    except ValueError as error:
        return None, {
            "kind": "component",
            "index": index,
            "bom_ref": _optional_text(value.get("bom-ref")),
            "purl": purl,
            "reason": f"unparsable package URL: {error}",
        }
    try:
        package = canonical_package_entity(
            parsed_purl["ecosystem"],
            parsed_purl["name"],
            supplied_purl=_base_package_url(parsed_purl),
        )
    except ValueError as error:
        return None, {
            "kind": "component",
            "index": index,
            "bom_ref": _optional_text(value.get("bom-ref")),
            "purl": purl,
            "reason": f"unusable package identity: {error}",
        }
    try:
        target, version_relationship = _versioned_component(
            package,
            parsed_purl["version"],
            limits=limits,
        )
    except ValueError as error:
        return None, {
            "kind": "component",
            "index": index,
            "bom_ref": _optional_text(value.get("bom-ref")),
            "purl": purl,
            "reason": f"unusable package identity: {error}",
        }
    reference = _component_reference(value.get("bom-ref"), limits)
    return (
        _ParsedComponent(
            package=package,
            target=target,
            purl=purl,
            reference=reference,
            version_relationship=version_relationship,
        ),
        None,
    )


def _versioned_component(
    package: Entity,
    version: str | None,
    *,
    limits: SbomImportLimits,
) -> tuple[Entity, Relationship | None]:
    if not version:
        return package, None
    _require_bounded(version, "component version", limits.max_string_bytes)
    target = package_version_entity(package, version)
    relationship = Relationship(
        source_id=package.id,
        predicate="has-version",
        target_id=target.id,
        properties={"version": version},
    )
    return target, relationship


def _component_reference(
    value: Any,
    limits: SbomImportLimits,
) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    _require_bounded(value, "component bom-ref", limits.max_string_bytes)
    return value


def _validate_component_reference_aliases(imported: _ImportedComponents) -> None:
    for reference, target in imported.explicit_refs.items():
        aliases = imported.purl_refs.get(reference, {})
        if aliases and set(aliases) != {target.id}:
            raise ValueError(
                "SBOM component bom-ref collides with another component's "
                f"package URL: {reference!r}"
            )


def _resolve_import_reference(
    value: object,
    imported: _ImportedComponents,
) -> Entity | None:
    if not isinstance(value, str):
        return None
    explicit = imported.explicit_refs.get(value)
    if explicit is not None:
        return explicit
    aliases = imported.purl_refs.get(value, {})
    if len(aliases) != 1:
        return None
    return next(iter(aliases.values()))


def _import_dependencies(
    raw_dependencies: Sequence[Any],
    imported: _ImportedComponents,
    limits: SbomImportLimits,
) -> tuple[int, int]:
    dependency_count = 0
    unresolved = 0
    self_edges = 0
    for index, entry in enumerate(raw_dependencies):
        if not isinstance(entry, dict):
            imported.skipped.append(
                {
                    "kind": "dependency",
                    "index": index,
                    "reason": "dependency entry is not a JSON object",
                }
            )
            continue
        reference = entry.get("ref")
        source = _resolve_import_reference(reference, imported)
        targets = entry.get("dependsOn", [])
        if not isinstance(targets, list):
            imported.skipped.append(
                {
                    "kind": "dependency",
                    "index": index,
                    "ref": _optional_text(reference),
                    "reason": "dependsOn is not a JSON array",
                }
            )
            continue
        for target_reference in targets:
            dependency_count += 1
            if dependency_count > limits.max_dependencies:
                raise ValueError(
                    "SBOM document exceeds the configured max_dependencies cap "
                    f"of {limits.max_dependencies}"
                )
            target = _resolve_import_reference(target_reference, imported)
            if source is None or target is None:
                unresolved += 1
                imported.skipped.append(
                    {
                        "kind": "dependency-edge",
                        "index": index,
                        "ref": _optional_text(reference),
                        "depends_on": _optional_text(target_reference),
                        "reason": "dependency reference did not resolve to a component",
                    }
                )
                continue
            if source.id == target.id:
                self_edges += 1
                imported.skipped.append(
                    {
                        "kind": "dependency-edge",
                        "index": index,
                        "ref": _optional_text(reference),
                        "depends_on": _optional_text(target_reference),
                        "reason": "dependency resolves to the same canonical component",
                    }
                )
                continue
            relationship = Relationship(
                source_id=source.id,
                predicate="depends-on",
                target_id=target.id,
                properties={
                    "basis": "supplied-sbom",
                    "source_bom_ref": str(reference),
                },
            )
            imported.relationships[relationship.id] = relationship
    return unresolved, self_edges


def _import_warnings(
    skipped: Sequence[Mapping[str, Any]],
    unresolved: int,
    self_edges: int,
) -> list[str]:
    warnings: list[str] = []
    without_purl = sum(
        1
        for record in skipped
        if record["kind"] == "component"
        and record["reason"] == ("component has no package URL")
    )
    if without_purl:
        warnings.append(
            f"{without_purl} components without a package URL were not imported."
        )
    other_components = sum(
        1
        for record in skipped
        if record["kind"] == "component"
        and record["reason"] != ("component has no package URL")
    )
    if other_components:
        warnings.append(
            f"{other_components} components had an unusable package identity "
            "and were not imported."
        )
    if unresolved:
        warnings.append(
            f"{unresolved} dependency references did not resolve to an imported "
            "component and were not recorded."
        )
    if self_edges:
        warnings.append(
            f"{self_edges} dependency references resolved to the same canonical "
            "component and were not recorded."
        )
    return warnings


def parse_package_url(value: str) -> dict[str, str | None]:
    """Split a Package URL without depending on an external parser.

    The version boundary matches :mod:`package_identity` exactly: the first
    ``@`` after the final ``/``.  Any other rule would produce a versionless
    purl that no longer matches a Resurgam-derived package entity.
    """

    if not isinstance(value, str):
        raise TypeError("package URL must be a string")
    candidate = value.strip()
    if candidate != value or not candidate or len(candidate.encode("utf-8")) > 4_096:
        raise ValueError("package URL must be canonical bounded text")
    if _invalid_purl_text(candidate) or _INVALID_PERCENT_ESCAPE.search(candidate):
        raise ValueError(
            "package URL cannot contain control text or malformed percent encoding"
        )
    if not candidate.lower().startswith("pkg:"):
        raise ValueError("package URL must start with 'pkg:'")
    remainder = candidate[4:]
    if remainder.startswith("/"):
        raise ValueError("package URL type cannot start with a slash")
    remainder = remainder.partition("#")[0]
    remainder = remainder.partition("?")[0]
    if "/" not in remainder:
        raise ValueError("package URL must contain a type and a name")
    purl_type, _, path = remainder.partition("/")
    if not _PURL_TYPE.fullmatch(purl_type):
        raise ValueError("package URL type has invalid syntax")
    slash = path.rfind("/")
    marker = path.find("@", slash + 1)
    version: str | None = None
    if marker >= 0:
        raw_version = path[marker + 1 :]
        if not raw_version:
            raise ValueError("package URL version cannot be empty")
        version = _decode_purl_text(raw_version, "version")
        if not version or _invalid_purl_text(version):
            raise ValueError("package URL version has invalid syntax")
        path = path[:marker]
    raw_segments = path.split("/")
    if not raw_segments or any(not segment for segment in raw_segments):
        raise ValueError("package URL must contain a name")
    segments = [_decode_purl_segment(segment) for segment in raw_segments]
    name = "/".join(segments)
    if not name.strip():
        raise ValueError("package URL name cannot be empty")
    return {
        "type": purl_type,
        "ecosystem": _ECOSYSTEM_BY_PURL_TYPE.get(purl_type, purl_type),
        "name": name,
        "version": version,
    }


def _decode_purl_segment(value: str) -> str:
    decoded = _decode_purl_text(value, "name")
    if (
        not decoded
        or _invalid_purl_text(decoded)
        or any(separator in decoded for separator in "/?#")
    ):
        raise ValueError("package URL name segment has invalid syntax")
    return decoded


def _decode_purl_text(value: str, field_name: str) -> str:
    try:
        encoded = unquote_to_bytes(value)
        return encoded.decode("utf-8", errors="strict")
    except (UnicodeDecodeError, UnicodeEncodeError) as error:
        raise ValueError(
            f"package URL {field_name} is not valid UTF-8 percent encoding"
        ) from error


def _invalid_purl_text(value: str) -> bool:
    return any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in value
    )


def _maximum_json_nesting_depth(payload: bytes) -> int:
    """Return the deepest ``[``/``{`` nesting in one raw JSON payload.

    The scan is a single linear pass that never recurses, so it can bound a
    document before :mod:`json` walks it with the interpreter's own stack.
    Brackets inside JSON strings are punctuation, not structure, and are not
    counted; string boundaries honour backslash escapes.
    """

    depth = 0
    maximum = 0
    inside_string = False
    escaped = False
    for byte in payload:
        if inside_string:
            if escaped:
                escaped = False
            elif byte == _BACKSLASH_BYTE:
                escaped = True
            elif byte == _QUOTE_BYTE:
                inside_string = False
            continue
        if byte == _QUOTE_BYTE:
            inside_string = True
        elif byte in _OPENING_BYTES:
            depth += 1
            if depth > maximum:
                maximum = depth
        elif byte in _CLOSING_BYTES:
            depth -= 1
    return maximum


def _base_package_url(parsed: Mapping[str, str | None]) -> str:
    """Rebuild a purl as type, namespace, and name only.

    ``package_identity`` keys any ecosystem it does not canonicalise itself on
    the supplied purl, and its versionless form keeps qualifiers and subpaths.
    Feeding it a base purl is what keeps two documents describing one package
    on one entity instead of forking the graph.
    """

    name = str(parsed["name"])
    segments = "/".join(quote(segment, safe="._~-") for segment in name.split("/"))
    return f"pkg:{parsed['type']}/{segments}"


def _deterministic_urn_uuid(digest: str) -> str:
    """Render a digest as an RFC 4122 version-5-shaped URN, never at random."""

    if not isinstance(digest, str) or not _HEX32.match(digest):
        raise ValueError("deterministic UUID requires 32 lowercase hex digits")
    digits = list(digest[:32])
    digits[12] = "5"
    digits[16] = format((int(digits[16], 16) & 0x3) | 0x8, "x")
    rendered = "".join(digits)
    return (
        "urn:uuid:"
        f"{rendered[0:8]}-{rendered[8:12]}-{rendered[12:16]}-"
        f"{rendered[16:20]}-{rendered[20:32]}"
    )


def _metadata(
    root: Mapping[str, Any] | None,
    *,
    timestamp: str | None,
    tool_version: str,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "resurgam",
                    "version": tool_version,
                }
            ]
        }
    }
    # A wall-clock timestamp would make two exports of an unchanged case
    # differ.  CycloneDX permits omitting it, so it is opt-in.
    if timestamp is not None:
        metadata["timestamp"] = timestamp
    if root is not None:
        component: dict[str, Any] = {
            "type": "application",
            "bom-ref": str(root["id"]),
            "name": str(root["label"]),
        }
        properties = root.get("properties")
        sha256 = None
        if isinstance(properties, Mapping):
            sha256 = properties.get("sha256")
        if isinstance(sha256, str) and sha256:
            component["hashes"] = [{"alg": "SHA-256", "content": sha256}]
        metadata["component"] = component
    return metadata


def _component(
    entity: Mapping[str, Any],
    evidence_ids: Iterable[str],
    observations: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    properties = entity.get("properties")
    if not isinstance(properties, Mapping):
        properties = {}
    identifier = str(entity["id"])
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": identifier,
        "name": str(entity["label"]),
    }
    version = properties.get("version")
    if isinstance(version, str) and version:
        component["version"] = version
    purl = properties.get("purl")
    if isinstance(purl, str) and purl:
        component["purl"] = purl
    rendered_properties = [
        {"name": "resurgam:entity-id", "value": identifier},
    ]
    ecosystem = properties.get("ecosystem")
    if isinstance(ecosystem, str) and ecosystem:
        rendered_properties.append({"name": "resurgam:ecosystem", "value": ecosystem})
    rendered_properties.extend(
        _observation_provenance_properties(evidence_ids, observations)
    )
    component["properties"] = sorted(
        rendered_properties,
        key=lambda item: (item["name"], item["value"]),
    )
    return component


def _observation_provenance_properties(
    evidence_ids: Iterable[str],
    observations: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, str]]:
    records: dict[str, str] = {}
    for evidence_id in sorted(set(evidence_ids)):
        observation = observations.get(evidence_id)
        if observation is None:
            continue
        records[evidence_id] = canonical_json(
            {
                "id": evidence_id,
                "mode": str(observation.get("mode", "")),
                "source_uri": str(observation.get("source_uri", "")),
            }
        )
    return [
        {"name": "resurgam:evidence-observation", "value": value}
        for _, value in sorted(records.items())
    ]


def _coverage_text(
    record: Mapping[str, Any],
    gaps: Sequence[str],
) -> str:
    text = f"{record['capability']} ({record['status']}): {record['details']}"
    if gaps:
        text = f"{text} Gaps: {'; '.join(gaps)}"
    return text


def _bounded_text(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    marker = _TRUNCATION_MARKER.encode("utf-8")
    if max_bytes <= len(marker):
        return marker[:max_bytes].decode("utf-8", errors="ignore")
    budget = max(max_bytes - len(marker), 0)
    return encoded[:budget].decode("utf-8", errors="ignore") + _TRUNCATION_MARKER


def _entities_by_id(graph: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    entities: dict[str, dict[str, Any]] = {}
    for record in _sequence(graph.get("entities"), "entities"):
        if not isinstance(record, Mapping):
            raise TypeError("graph entities must be mappings")
        entities[str(record["id"])] = {
            "id": str(record["id"]),
            "kind": str(record["kind"]),
            "key": str(record["key"]),
            "label": str(record["label"]),
            "properties": record.get("properties") or {},
        }
    return entities


def _sequence(value: Any, name: str) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"graph {name} must be a sequence")
    return value


def _optional_text(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _require_bounded(value: str, name: str, max_bytes: int) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"SBOM {name} must be valid UTF-8 text") from error
    if len(encoded) > max_bytes:
        raise ValueError(
            f"SBOM {name} exceeds the configured max_string_bytes cap of {max_bytes}"
        )


def _validate_timestamp(value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be non-empty ISO 8601 text")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("timestamp must be an ISO 8601 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    if _RFC3339_TIMESTAMP.fullmatch(value) is None:
        raise ValueError("timestamp must use canonical RFC 3339 date-time syntax")


__all__ = [
    "CYCLONEDX_SPEC_VERSION",
    "SBOM_EXPORT_SCHEMA",
    "SBOM_IMPORT_SCHEMA",
    "SUPPORTED_EXPORT_FORMATS",
    "SUPPORTED_IMPORT_SPEC_VERSIONS",
    "SbomExportLimits",
    "SbomExportResult",
    "SbomImportLimits",
    "SbomImportResult",
    "build_cyclonedx_document",
    "parse_cyclonedx_document",
    "parse_package_url",
]
