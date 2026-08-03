"""Deterministic case agents that propose, but never directly mutate, findings."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from resurgam._json import canonical_json, stable_digest
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.model import Entity, Finding, Observation
from resurgam.intelligence.operations import commit_collection_batch


@dataclass(frozen=True)
class AgentProposal:
    """A finding proposal before provenance is attached by the orchestrator."""

    title: str
    category: str
    status: str
    severity: str
    entity_ids: tuple[str, ...]
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "severity": self.severity,
            "entity_ids": sorted(self.entity_ids),
            "details": self.details,
        }


class CaseAgent(Protocol):
    metadata: CollectorMetadata

    def propose(self, graph: Mapping[str, Any]) -> tuple[AgentProposal, ...]: ...


class PublicNetworkSurfaceAgent:
    """Turn confirmed public DNS graph edges into informational review findings."""

    metadata = CollectorMetadata(
        name="agent.public-network-surface",
        version="1",
        seed_kinds=("agent",),
        mode="derived",
        network_required=False,
        description=(
            "Identify domain-to-global-IP resolution already present in the case."
        ),
    )

    def propose(self, graph: Mapping[str, Any]) -> tuple[AgentProposal, ...]:
        entities = {
            str(entity["id"]): entity
            for entity in _records(graph.get("entities"))
        }
        existing = {
            (
                str(finding.get("category")),
                tuple(sorted(_string_items(finding.get("entity_ids")))),
            )
            for finding in _records(graph.get("findings"))
        }
        proposals: list[AgentProposal] = []
        for relationship in _records(graph.get("relationships")):
            if relationship.get("predicate") not in {
                "resolves-to",
                "resolves_to",
            }:
                continue
            source_id = relationship.get("source_id")
            target_id = relationship.get("target_id")
            if not isinstance(source_id, str) or not isinstance(target_id, str):
                continue
            source = entities.get(source_id)
            target = entities.get(target_id)
            if (
                source is None
                or target is None
                or source.get("kind") != "domain"
                or target.get("kind") != "ip"
            ):
                continue
            properties = target.get("properties")
            if not isinstance(properties, Mapping) or properties.get("public") is not True:
                continue
            entity_ids = tuple(sorted((source_id, target_id)))
            identity = ("network.public-resolution", entity_ids)
            if identity in existing:
                continue
            proposals.append(
                AgentProposal(
                    title=(
                        f"Public DNS resolution: {source.get('key')} "
                        f"to {target.get('key')}"
                    ),
                    category="network.public-resolution",
                    status="confirmed",
                    severity="informational",
                    entity_ids=entity_ids,
                    details=(
                        "Collected DNS evidence maps this domain to a globally "
                        "routable address. This describes public surface area; "
                        "it is not, by itself, a vulnerability."
                    ),
                )
            )
        return tuple(
            sorted(
                proposals,
                key=lambda proposal: (
                    proposal.category,
                    proposal.entity_ids,
                    proposal.title,
                ),
            )
        )


def agent_names() -> tuple[str, ...]:
    return ("public-surface",)


def build_agent(name: str) -> CaseAgent:
    if name == "public-surface":
        return PublicNetworkSurfaceAgent()
    raise ValueError(
        f"unknown case agent {name!r}; choose from: {', '.join(agent_names())}"
    )


def run_case_agent(
    case: CaseStore,
    agent: CaseAgent,
    *,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Validate an agent proposal and commit it through collection provenance."""

    graph = case.export_graph()
    proposals = tuple(agent.propose(graph))
    existing_entity_ids = {
        str(entity["id"]) for entity in _records(graph.get("entities"))
    }
    for proposal in proposals:
        unknown = set(proposal.entity_ids) - existing_entity_ids
        if unknown:
            raise ValueError(
                "agent proposed findings for unknown entities: "
                + ", ".join(sorted(unknown))
            )
    if not proposals:
        return {
            "agent": agent.metadata.name,
            "status": "no-change",
            "finding_count": 0,
            "case_slug": case.slug,
        }

    input_digest = stable_digest(graph)
    raw_payload = (
        canonical_json(
            {
                "schema_version": "resurgam.agent-result.v1",
                "agent": {
                    "name": agent.metadata.name,
                    "version": agent.metadata.version,
                },
                "input_graph_sha256": input_digest,
                "proposals": [proposal.to_dict() for proposal in proposals],
            }
        )
        + "\n"
    ).encode("utf-8")
    raw_digest = hashlib.sha256(raw_payload).hexdigest()
    observation = Observation(
        collector=agent.metadata.name,
        version=agent.metadata.version,
        mode="derived",
        source_uri=f"urn:resurgam:case:{case.slug}:agent:{agent.metadata.name}",
        retrieved_at=_render_timestamp((clock or _utc_now)()),
        raw_sha256=raw_digest,
        properties={"input_graph_sha256": input_digest},
    )
    findings = tuple(
        Finding(
            title=proposal.title,
            category=proposal.category,
            status=proposal.status,  # type: ignore[arg-type]
            severity=proposal.severity,  # type: ignore[arg-type]
            entity_ids=proposal.entity_ids,
            evidence_ids=(observation.id,),
            details=proposal.details,
        )
        for proposal in proposals
    )
    referenced_ids = {
        entity_id
        for proposal in proposals
        for entity_id in proposal.entity_ids
    }
    reviewed_entities = tuple(
        _entity_from_record(entity)
        for entity in _records(graph.get("entities"))
        if entity.get("id") in referenced_ids
    )
    agent_entity = Entity(
        kind="agent",
        key=f"{agent.metadata.name}@{agent.metadata.version}",
        label=agent.metadata.name,
        properties={
            "version": agent.metadata.version,
            "network_required": agent.metadata.network_required,
            "description": agent.metadata.description,
        },
    )
    batch = CollectionBatch(
        collector=agent.metadata,
        seed=agent_entity,
        observation=observation,
        entities=reviewed_entities,
        findings=findings,
        raw_payload=raw_payload,
        raw_media_type="application/json",
    )
    receipt = commit_collection_batch(case, batch)
    return {
        "agent": agent.metadata.name,
        "status": "committed",
        "finding_count": len(findings),
        "case_slug": case.slug,
        "receipt": receipt,
    }


def _records(value: object) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


def _string_items(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, str))


def _entity_from_record(record: Mapping[str, Any]) -> Entity:
    properties = record.get("properties")
    if not isinstance(properties, Mapping):
        raise ValueError("case graph entity properties must be an object")
    entity = Entity(
        kind=str(record.get("kind")),
        key=str(record.get("key")),
        label=str(record.get("label")),
        properties=properties,
    )
    if entity.id != record.get("id"):
        raise ValueError("case graph entity content does not match its identifier")
    return entity


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("agent clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


__all__ = [
    "AgentProposal",
    "CaseAgent",
    "PublicNetworkSurfaceAgent",
    "agent_names",
    "build_agent",
    "run_case_agent",
]
