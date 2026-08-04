"""Evidence-ready graph projections for container and mobile inventories."""

from __future__ import annotations

from dataclasses import dataclass

from resurgam._json import stable_digest, to_jsonable
from resurgam.intelligence.container_images import ContainerInventoryResult
from resurgam.intelligence.mobile_metadata import MobileMetadataResult
from resurgam.intelligence.model import Entity, Relationship


SPECIALIZED_GRAPH_SCHEMA = "resurgam.specialized-artifact-graph.v1"


@dataclass(frozen=True, slots=True)
class SpecializedGraphResult:
    profile: str
    entities: tuple[Entity, ...]
    relationships: tuple[Relationship, ...]
    warnings: tuple[str, ...] = ()

    @property
    def schema_version(self) -> str:
        return SPECIALIZED_GRAPH_SCHEMA

    @property
    def digest(self) -> str:
        return stable_digest(
            {
                "schema_version": self.schema_version,
                "profile": self.profile,
                "entities": [item.to_dict() for item in self.entities],
                "relationships": [item.to_dict() for item in self.relationships],
                "warnings": list(self.warnings),
            }
        )


def normalise_container_graph(
    result: ContainerInventoryResult,
    *,
    artifact_entity_id: str,
    max_entities: int = 10_000,
) -> SpecializedGraphResult:
    _validate_max_entities(max_entities)
    entities: dict[str, Entity] = {}
    relationships: dict[str, Relationship] = {}
    warnings: list[str] = []

    def add_entity(entity: Entity) -> bool:
        if entity.id in entities:
            return True
        if len(entities) >= max_entities:
            if "specialized-graph-entity-limit" not in warnings:
                warnings.append("specialized-graph-entity-limit")
            return False
        entities[entity.id] = entity
        return True

    def add_relationship(relationship: Relationship) -> None:
        relationships.setdefault(relationship.id, relationship)

    for image in result.images:
        image_key = image.image_digest or (
            f"urn:resurgam:container-image:{result.root_artifact_sha256}:{image.id}"
        )
        label = image.references[0] if image.references else image_key
        image_entity = Entity(
            kind="container-image",
            key=image_key,
            label=label,
            properties={
                "layout": image.layout,
                "references": image.references,
                "digest_basis": image.digest_basis,
                "config_digest": image.config_digest,
                "platform": {
                    "architecture": image.architecture,
                    "os": image.os,
                    "variant": image.variant,
                    "basis": image.platform_basis,
                },
                "created": image.created,
                "runtime_configuration": {
                    "entrypoint": image.entrypoint,
                    "cmd": image.cmd,
                    "env_keys": image.env_keys,
                    "working_dir": image.working_dir,
                    "user": image.user,
                    "ports": image.ports,
                    "volumes": image.volumes,
                    "execution_observed": False,
                },
            },
        )
        if not add_entity(image_entity):
            break
        add_relationship(
            Relationship(
                source_id=artifact_entity_id,
                predicate="contains-image",
                target_id=image_entity.id,
                properties={
                    "basis": "container-layout-metadata",
                    "runtime_observed": False,
                },
            )
        )
        for layer in image.layers:
            layer_key = layer.digest or (
                "urn:resurgam:container-layer:"
                f"{result.root_artifact_sha256}:{image.id}:{layer.ordinal}"
            )
            layer_entity = Entity(
                kind="container-layer",
                key=layer_key,
                label=layer.digest or layer.archive_path or f"layer {layer.ordinal}",
                properties={},
            )
            if not add_entity(layer_entity):
                break
            add_relationship(
                Relationship(
                    source_id=image_entity.id,
                    predicate="has-layer",
                    target_id=layer_entity.id,
                    properties={
                        "ordinal": layer.ordinal,
                        "digest_basis": layer.digest_basis,
                        "media_type": layer.media_type,
                        "declared_size": layer.declared_size,
                        "archive_member_size": layer.archive_member_size,
                        "archive_path": layer.archive_path,
                        "content_digest_verified": False,
                    },
                )
            )
    return SpecializedGraphResult(
        profile="container",
        entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
        relationships=tuple(sorted(relationships.values(), key=lambda item: item.id)),
        warnings=tuple(warnings),
    )


def normalise_mobile_graph(
    result: MobileMetadataResult,
    *,
    artifact_entity_id: str,
    max_entities: int = 10_000,
) -> SpecializedGraphResult:
    _validate_max_entities(max_entities)
    document = result.to_dict()
    entities: dict[str, Entity] = {}
    relationships: dict[str, Relationship] = {}
    warnings: list[str] = []

    def add_entity(entity: Entity) -> bool:
        if entity.id in entities:
            return True
        if len(entities) >= max_entities:
            if "specialized-graph-entity-limit" not in warnings:
                warnings.append("specialized-graph-entity-limit")
            return False
        entities[entity.id] = entity
        return True

    def add_relationship(relationship: Relationship) -> None:
        relationships.setdefault(relationship.id, relationship)

    application = document["application"]
    bundle_id = application.get("bundle_id")
    app_key = (
        f"{result.platform}:{bundle_id}"
        if isinstance(bundle_id, str) and bundle_id
        else f"urn:resurgam:mobile-application:{result.root_artifact_sha256}"
    )
    app_label = next(
        (
            str(value)
            for value in (
                application.get("display_name"),
                application.get("name"),
                bundle_id,
            )
            if isinstance(value, str) and value
        ),
        app_key,
    )
    app_entity = Entity(
        kind="mobile-application",
        key=app_key,
        label=app_label,
        properties={
            "platform": result.platform,
            "packaging": result.packaging,
            "bundle_id": bundle_id,
            "version": application.get("version"),
            "build_version": application.get("build_version"),
            "minimum_os": application.get("minimum_os"),
            "identity_basis": (
                "decoded-main-metadata" if bundle_id else "artifact-fallback"
            ),
            "runtime_observed": False,
        },
    )
    add_entity(app_entity)
    add_relationship(
        Relationship(
            source_id=artifact_entity_id,
            predicate="packages-application",
            target_id=app_entity.id,
            properties={"basis": "mobile-package-metadata"},
        )
    )

    for role, collection in (
        ("framework", document["frameworks"]),
        ("native-library", document["native_libraries"]),
        ("dex-file", document["dex_files"]),
    ):
        for record in collection:
            evidence = record.get("evidence")
            evidence = evidence if isinstance(evidence, dict) else {}
            path = str(record.get("path") or evidence.get("path") or "unknown")
            member_sha256 = evidence.get("sha256")
            component_key = (
                f"sha256:{member_sha256}"
                if isinstance(member_sha256, str) and member_sha256
                else f"urn:resurgam:embedded:{result.root_artifact_sha256}:{path}"
            )
            component = Entity(
                kind="embedded-component",
                key=component_key,
                label=f"{role} {path}",
                properties={"role": role, "sha256": member_sha256},
            )
            if not add_entity(component):
                break
            add_relationship(
                Relationship(
                    source_id=artifact_entity_id,
                    predicate="contains-component",
                    target_id=component.id,
                    properties={
                        "role": role,
                        "path": path,
                        "classification_basis": record.get(
                            "classification_basis", "path-pattern"
                        ),
                    },
                )
            )

    for extension in document["extensions"]:
        path = str(extension.get("path") or "unknown")
        extension_bundle = extension.get("bundle_id")
        extension_key = (
            f"{result.platform}:{extension_bundle}"
            if isinstance(extension_bundle, str) and extension_bundle
            else f"urn:resurgam:mobile-extension:{result.root_artifact_sha256}:{path}"
        )
        extension_entity = Entity(
            kind="mobile-extension",
            key=extension_key,
            label=str(extension.get("display_name") or extension_bundle or path),
            properties={
                "path": path,
                "bundle_id": extension_bundle,
                "version": extension.get("version"),
            },
        )
        if not add_entity(extension_entity):
            break
        add_relationship(
            Relationship(
                source_id=app_entity.id,
                predicate="includes-extension",
                target_id=extension_entity.id,
                properties={"path": path},
            )
        )

    for module in document["android_modules"]:
        name = str(module.get("name") or "unknown")
        module_entity = Entity(
            kind="android-module",
            key=f"{result.root_artifact_sha256}:{name}",
            label=name,
            properties={},
        )
        if not add_entity(module_entity):
            break
        add_relationship(
            Relationship(
                source_id=app_entity.id,
                predicate="includes-module",
                target_id=module_entity.id,
                properties=to_jsonable(module),
            )
        )
    return SpecializedGraphResult(
        profile="mobile",
        entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
        relationships=tuple(sorted(relationships.values(), key=lambda item: item.id)),
        warnings=tuple(warnings),
    )


def _validate_max_entities(value: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("max_entities must be a positive integer")


__all__ = [
    "SPECIALIZED_GRAPH_SCHEMA",
    "SpecializedGraphResult",
    "normalise_container_graph",
    "normalise_mobile_graph",
]
