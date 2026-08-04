"""Collector contracts shared by passive and explicitly active integrations."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol

from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)


COLLECTION_SCHEMA_VERSION = "resurgam.collection.v2"
_MODES = {"passive", "authenticated", "active", "supplied", "derived"}


@dataclass(frozen=True)
class CollectorMetadata:
    name: str
    version: str
    seed_kinds: tuple[str, ...]
    mode: str
    network_required: bool
    credentials_accepted: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.version:
            raise ValueError("collector name and version must be non-empty")
        if not self.seed_kinds:
            raise ValueError("collector must support at least one seed kind")
        if self.mode not in _MODES:
            raise ValueError(f"unsupported collector mode: {self.mode!r}")
        object.__setattr__(self, "seed_kinds", tuple(self.seed_kinds))


@dataclass(frozen=True)
class CollectionBatch:
    """One collector result that can be validated before a single commit."""

    collector: CollectorMetadata
    seed: Entity
    observation: Observation
    entities: tuple[Entity, ...] = ()
    relationships: tuple[Relationship, ...] = ()
    findings: tuple[Finding, ...] = ()
    coverage: tuple[Coverage, ...] = ()
    raw_payload: bytes = b""
    raw_media_type: str = "application/octet-stream"
    warnings: tuple[str, ...] = ()
    continuation: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "entities", tuple(self.entities))
        object.__setattr__(self, "relationships", tuple(self.relationships))
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "coverage", tuple(self.coverage))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        if not isinstance(self.raw_payload, bytes):
            raise TypeError("collector raw_payload must be bytes")
        if self.observation.collector != self.collector.name:
            raise ValueError("observation collector does not match batch metadata")
        if self.observation.version != self.collector.version:
            raise ValueError("observation version does not match batch metadata")
        if self.observation.mode != self.collector.mode:
            raise ValueError("observation mode does not match batch metadata")
        digest = hashlib.sha256(self.raw_payload).hexdigest()
        if self.observation.raw_sha256 != digest:
            raise ValueError("observation digest does not match raw collector payload")
        self.validate()

    def validate(
        self,
        *,
        existing_entity_ids: frozenset[str] = frozenset(),
        existing_observation_ids: frozenset[str] = frozenset(),
    ) -> None:
        entity_ids = existing_entity_ids | {
            self.seed.id,
            *(entity.id for entity in self.entities),
        }
        observation_ids = existing_observation_ids | {self.observation.id}
        subject_ids = {
            Subject(entity.kind, entity.key).id
            for entity in (self.seed, *self.entities)
        }
        for relationship in self.relationships:
            if relationship.source_id not in entity_ids:
                raise ValueError(
                    "collector relationship has an unknown source entity: "
                    f"{relationship.source_id}"
                )
            if relationship.target_id not in entity_ids:
                raise ValueError(
                    "collector relationship has an unknown target entity: "
                    f"{relationship.target_id}"
                )
        for finding in self.findings:
            unknown_entities = set(finding.entity_ids) - entity_ids
            if unknown_entities:
                raise ValueError(
                    "collector finding has unknown entities: "
                    + ", ".join(sorted(unknown_entities))
                )
            unknown_evidence = set(finding.evidence_ids) - observation_ids
            if unknown_evidence:
                raise ValueError(
                    "collector finding has unknown evidence: "
                    + ", ".join(sorted(unknown_evidence))
                )
        coverage_ids: set[str] = set()
        for record in self.coverage:
            if record.id in coverage_ids:
                raise ValueError("collector coverage cannot contain duplicate records")
            coverage_ids.add(record.id)
            if record.subject_id not in subject_ids:
                raise ValueError(
                    "collector coverage has an unknown subject: "
                    f"{record.subject_id}"
                )
            unknown_evidence = set(record.evidence_ids) - observation_ids
            if unknown_evidence:
                raise ValueError(
                    "collector coverage has unknown evidence: "
                    + ", ".join(sorted(unknown_evidence))
                )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": COLLECTION_SCHEMA_VERSION,
            "collector": {
                "name": self.collector.name,
                "version": self.collector.version,
                "mode": self.collector.mode,
                "seed_kinds": list(self.collector.seed_kinds),
                "network_required": self.collector.network_required,
                "credentials_accepted": self.collector.credentials_accepted,
                "description": self.collector.description,
            },
            "seed": self.seed.to_dict(),
            "observation": self.observation.to_dict(),
            "entities": [entity.to_dict() for entity in self.entities],
            "relationships": [
                relationship.to_dict() for relationship in self.relationships
            ],
            "findings": [finding.to_dict() for finding in self.findings],
            "coverage": [record.to_dict() for record in self.coverage],
            "raw_media_type": self.raw_media_type,
            "warnings": list(self.warnings),
            "continuation": self.continuation,
        }


class Collector(Protocol):
    metadata: CollectorMetadata

    def collect(self, seed: Entity) -> CollectionBatch: ...


__all__ = [
    "COLLECTION_SCHEMA_VERSION",
    "CollectionBatch",
    "Collector",
    "CollectorMetadata",
]
