"""Normalize ecosystem-manifest output into evidence-ready graph facts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from resurgam._json import stable_digest
from resurgam.intelligence.ecosystem_manifests import EcosystemInventoryResult
from resurgam.intelligence.model import Entity, Relationship
from resurgam.intelligence.package_identity import canonical_package_entity
from resurgam.intelligence.technology_identity import canonical_technology_entity

ECOSYSTEM_GRAPH_SCHEMA = "resurgam.ecosystem-graph.v1"


@dataclass(frozen=True, slots=True)
class EcosystemGraphResult:
    entities: tuple[Entity, ...]
    relationships: tuple[Relationship, ...]
    warnings: tuple[str, ...] = ()

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ECOSYSTEM_GRAPH_SCHEMA,
            "entities": [entity.to_dict() for entity in self.entities],
            "relationships": [item.to_dict() for item in self.relationships],
            "warnings": list(self.warnings),
        }


def normalise_ecosystem_graph(
    inventory: EcosystemInventoryResult,
    *,
    artifact_entity_id: str,
) -> EcosystemGraphResult:
    if not isinstance(inventory, EcosystemInventoryResult):
        raise TypeError("inventory must be EcosystemInventoryResult")
    entities: dict[str, Entity] = {}
    relationships: dict[str, Relationship] = {}
    manifest_entities: dict[str, Entity] = {}
    manifest_packages: dict[str, Entity] = {}

    for manifest in inventory.manifests:
        manifest_entity = Entity(
            kind="package-manifest",
            key=f"urn:resurgam:package-manifest:{manifest['id']}",
            label=str(manifest["path"]),
            properties={
                "root_artifact_sha256": inventory.root_artifact_sha256,
                "member_path": str(manifest["path"]),
                "member_sha256": str(manifest["sha256"]),
                "size": int(manifest["size"]),
                "manifest_kind": str(manifest["kind"]),
                "status": str(manifest["status"]),
            },
        )
        _add_entity(entities, manifest_entity)
        manifest_entities[str(manifest["id"])] = manifest_entity
        _add_relationship(
            relationships,
            Relationship(
                source_id=artifact_entity_id,
                predicate="has-manifest",
                target_id=manifest_entity.id,
                properties={
                    "member_path": str(manifest["path"]),
                    "member_sha256": str(manifest["sha256"]),
                    "manifest_kind": str(manifest["kind"]),
                },
            ),
        )

        package = manifest["package"]
        if package is not None:
            package_entity = canonical_package_entity(
                str(package["ecosystem"]),
                str(package["canonical_name"]),
                supplied_purl=str(package["purl"]),
            )
            _add_entity(entities, package_entity)
            manifest_packages[str(manifest["id"])] = package_entity
            _add_relationship(
                relationships,
                Relationship(
                    source_id=manifest_entity.id,
                    predicate="declares-package",
                    target_id=package_entity.id,
                    properties={
                        "raw_name": str(package["raw_name"]),
                        "version": package["version"],
                        "requires_runtime": package["requires_runtime"],
                        "private": package["private"],
                    },
                ),
            )

        for dependency in manifest["dependencies"]:
            dependency_entity = canonical_package_entity(
                str(dependency["ecosystem"]),
                str(dependency["canonical_name"]),
                supplied_purl=str(dependency["purl"]),
            )
            _add_entity(entities, dependency_entity)
            _add_relationship(
                relationships,
                Relationship(
                    source_id=manifest_entity.id,
                    predicate="declares-dependency",
                    target_id=dependency_entity.id,
                    properties={
                        "raw_name": str(dependency["raw_name"]),
                        "scope": str(dependency["scope"]),
                        "declaration": dependency["declaration"],
                        "direct": bool(dependency["direct"]),
                        "optional": bool(dependency["optional"]),
                        "conditional": bool(dependency.get("conditional", False)),
                        "marker": dependency.get("marker"),
                        "mentions_extra": bool(
                            dependency.get("mentions_extra", False)
                        ),
                        "source_field": str(dependency["source_field"]),
                    },
                ),
            )
            if package is not None:
                owner = manifest_packages[str(manifest["id"])]
                _add_relationship(
                    relationships,
                    Relationship(
                        source_id=owner.id,
                        predicate="depends-on",
                        target_id=dependency_entity.id,
                        properties={
                            "manifest_id": str(manifest["id"]),
                            "scope": str(dependency["scope"]),
                            "declaration": dependency["declaration"],
                            "optional": bool(dependency["optional"]),
                            "conditional": bool(
                                dependency.get("conditional", False)
                            ),
                            "marker": dependency.get("marker"),
                            "mentions_extra": bool(
                                dependency.get("mentions_extra", False)
                            ),
                        },
                    ),
                )

        for locked in manifest["locked_packages"]:
            package_entity = canonical_package_entity(
                str(locked["ecosystem"]),
                str(locked["canonical_name"]),
                supplied_purl=str(locked["purl"]),
            )
            _add_entity(entities, package_entity)
            version = locked["version"]
            target = package_entity
            if isinstance(version, str) and version:
                target = package_version_entity(package_entity, version)
                _add_entity(entities, target)
                _add_relationship(
                    relationships,
                    Relationship(
                        source_id=package_entity.id,
                        predicate="has-version",
                        target_id=target.id,
                        properties={"version": version},
                    ),
                )
            _add_relationship(
                relationships,
                Relationship(
                    source_id=manifest_entity.id,
                    predicate="locks-dependency",
                    target_id=target.id,
                    properties={
                        "install_path": str(locked["install_path"]),
                        "version": version,
                        "integrity": locked["integrity"],
                        "development": bool(locked["development"]),
                        "optional": bool(locked["optional"]),
                        "peer": bool(locked["peer"]),
                        "link": bool(locked["link"]),
                    },
                ),
            )

        for script in manifest["scripts"]:
            script_entity = _script_entity(manifest, script, kind="package-script")
            _add_entity(entities, script_entity)
            _add_relationship(
                relationships,
                Relationship(
                    source_id=manifest_entity.id,
                    predicate="declares-script",
                    target_id=script_entity.id,
                    properties={"execution": "not-run"},
                ),
            )

        for entry_point in manifest["entry_points"]:
            entry_entity = _script_entity(
                manifest,
                entry_point,
                kind="package-entry-point",
            )
            _add_entity(entities, entry_entity)
            source_entity = manifest_packages.get(str(manifest["id"]), manifest_entity)
            _add_relationship(
                relationships,
                Relationship(
                    source_id=source_entity.id,
                    predicate="declares-entry-point",
                    target_id=entry_entity.id,
                    properties={
                        "manifest_id": str(manifest["id"]),
                        "execution": "not-imported",
                    },
                ),
            )

    for signal in inventory.technologies:
        manifest_entity = manifest_entities.get(str(signal["manifest_id"]))
        if manifest_entity is None:
            continue
        technology = canonical_technology_entity(str(signal["technology"]))
        _add_entity(entities, technology)
        _add_relationship(
            relationships,
            Relationship(
                source_id=manifest_entity.id,
                predicate="indicates-technology",
                target_id=technology.id,
                properties={
                    "basis": str(signal["basis"]),
                    "category": str(signal["category"]),
                    "package": signal["package"],
                    "scope": signal["scope"],
                    "declaration": signal["declaration"],
                    "runtime_proven": False,
                },
            ),
        )

    return EcosystemGraphResult(
        entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
        relationships=tuple(
            sorted(relationships.values(), key=lambda item: item.id)
        ),
        warnings=(),
    )


def package_version_entity(package: Entity, version: str) -> Entity:
    """Return the one version node shape shared by every evidence source.

    Manifest analysis and supplied-SBOM import must agree byte-for-byte here.
    A divergence would silently fork the graph into two identities for the
    same package version.
    """

    if not isinstance(package, Entity):
        raise TypeError("package must be an Entity")
    if package.kind != "package":
        raise ValueError("package version entities require a package entity")
    if not isinstance(version, str):
        raise TypeError("package version must be a string")
    if (
        not version
        or version != version.strip()
        or any(
            character.isspace() or not character.isprintable()
            for character in version
        )
        or len(version.encode("utf-8")) > 512
    ):
        raise ValueError("package version must be non-empty canonical bounded text")
    purl = package.properties.get("purl")
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        raise ValueError("package entity must carry a canonical package URL")
    if package.key != purl:
        raise ValueError("package entity key must match its canonical package URL")
    if (
        purl != purl.strip()
        or "\x00" in purl
        or any(character.isspace() for character in purl)
        or len(purl.encode("utf-8")) > 2_048
    ):
        raise ValueError("package entity carries a malformed package URL")
    versioned_purl = _versioned_package_purl(purl, version)
    return Entity(
        kind="package-version",
        key=versioned_purl,
        label=f"{package.label} {version}",
        properties={
            "ecosystem": package.properties["ecosystem"],
            "purl": versioned_purl,
            "version": version,
        },
    )


def _versioned_package_purl(purl: str, version: str) -> str:
    path_and_query, fragment_separator, fragment = purl.partition("#")
    path, query_separator, query = path_and_query.partition("?")
    slash = path.rfind("/")
    if (
        slash < 4
        or slash == len(path) - 1
        or path.find("@", slash + 1) >= 0
        or (query_separator and not query)
        or (fragment_separator and not fragment)
    ):
        raise ValueError("package entity carries a malformed or versioned package URL")
    versioned = f"{path}@{quote(version, safe='._~-')}"
    if query_separator:
        versioned = f"{versioned}?{query}"
    if fragment_separator:
        versioned = f"{versioned}#{fragment}"
    return versioned


def _script_entity(
    manifest: dict[str, Any],
    record: dict[str, Any],
    *,
    kind: str,
) -> Entity:
    content = {
        "manifest_id": str(manifest["id"]),
        "kind": str(record["kind"]),
        "group": str(record["group"]),
        "name": str(record["name"]),
        "target": str(record["target"]),
    }
    return Entity(
        kind=kind,
        key=f"urn:resurgam:{kind}:{stable_digest(content)}",
        label=f"{record['group']}:{record['name']}",
        properties=content,
    )


def _add_entity(records: dict[str, Entity], entity: Entity) -> None:
    records[entity.id] = entity


def _add_relationship(
    records: dict[str, Relationship],
    relationship: Relationship,
) -> None:
    records[relationship.id] = relationship


__all__ = [
    "ECOSYSTEM_GRAPH_SCHEMA",
    "EcosystemGraphResult",
    "normalise_ecosystem_graph",
    "package_version_entity",
]
