"""Relationships and behavioural rules in the evidence graph."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Sequence

from .nodes import EvidenceStatus, coerce_status, enum_value


class EdgeRelation(str, Enum):
    DEPENDS_ON = "depends_on"
    CALLS = "calls"
    CONTROLS = "controls"
    PRODUCES = "produces"
    READS = "reads"
    WRITES = "writes"
    OBSERVED_DURING = "observed_during"
    SUPPORTED_BY = "supported_by"
    COMPARED_WITH = "compared_with"
    MULTIPLIED_BY = "multiplied_by"


EvidenceEdgeKind = EdgeRelation


def coerce_relation(value: EdgeRelation | str) -> EdgeRelation | str:
    if isinstance(value, EdgeRelation):
        return value
    if not isinstance(value, str) or not value:
        raise ValueError("evidence edge relation must be a non-empty string")
    try:
        return EdgeRelation(value)
    except ValueError:
        return value


@dataclass(slots=True, init=False)
class EvidenceEdge:
    """A directed relationship between two evidence nodes."""

    id: str
    source_id: str
    target_id: str
    relation: EdgeRelation | str
    status: EvidenceStatus | str = EvidenceStatus.INFERRED
    attributes: dict[str, Any] = field(default_factory=dict)

    def __init__(
        self,
        id: str,
        source_id: str | None = None,
        target_id: str | None = None,
        relation: EdgeRelation | str | None = None,
        status: EvidenceStatus | str = EvidenceStatus.INFERRED,
        attributes: Mapping[str, Any] | None = None,
        *,
        source: str | None = None,
        target: str | None = None,
        kind: EdgeRelation | str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if source is not None:
            if source_id is not None:
                raise ValueError("provide either source or source_id, not both")
            source_id = source
        if target is not None:
            if target_id is not None:
                raise ValueError("provide either target or target_id, not both")
            target_id = target
        if kind is not None:
            if relation is not None:
                raise ValueError("provide either relation or kind, not both")
            relation = kind
        if metadata is not None:
            if attributes is not None:
                raise ValueError("provide either attributes or metadata, not both")
            attributes = metadata
        self.id = id
        self.source_id = source_id  # type: ignore[assignment]
        self.target_id = target_id  # type: ignore[assignment]
        self.relation = relation  # type: ignore[assignment]
        self.status = status
        self.attributes = dict(attributes or {})
        self.__post_init__()

    def __post_init__(self) -> None:
        for field_name in ("id", "source_id", "target_id"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value:
                raise ValueError(
                    f"evidence edge {field_name} must be a non-empty string"
                )
        self.relation = coerce_relation(self.relation)
        self.status = coerce_status(self.status)
        if not isinstance(self.attributes, Mapping):
            raise TypeError("evidence edge attributes must be a mapping")
        self.attributes = dict(self.attributes)

    @property
    def source(self) -> str:
        return self.source_id

    @property
    def target(self) -> str:
        return self.target_id

    @property
    def kind(self) -> EdgeRelation | str:
        return self.relation

    @property
    def metadata(self) -> dict[str, Any]:
        return self.attributes

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "relation": enum_value(self.relation),
            "status": self.status.value,
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceEdge":
        return cls(
            id=value["id"],
            source_id=value.get("source", value.get("source_id")),
            target_id=value.get("target", value.get("target_id")),
            relation=value.get("relation", value.get("kind")),
            status=value.get("status", EvidenceStatus.INFERRED.value),
            attributes=value.get("attributes", value.get("metadata", {})),
        )


@dataclass(slots=True)
class BehaviourRule:
    """A reconstructed rule and the evidence which justifies it.

    ``condition`` and ``effects`` intentionally contain JSON values rather
    than importing the behavioural IR.  This keeps the evidence graph
    language-neutral and prevents an import cycle.  A synthesiser may store an
    IR reference (for example ``{"ir_id": "stmt.shipping"}``) in either field.
    """

    id: str | None = None
    condition: Any | None = None
    effects: list[Any] = field(default_factory=list)
    evidence_ids: tuple[str, ...] | Sequence[str] = ()
    confidence: float = 0.0
    verified_inputs: tuple[str, ...] | Sequence[str] = ()
    counterexamples: tuple[str, ...] | Sequence[str] = ()
    status: EvidenceStatus | str = EvidenceStatus.INFERRED
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.effects, list):
            self.effects = list(self.effects)
        self.evidence_ids = tuple(self.evidence_ids)
        if not self.evidence_ids:
            rule_label = self.id if self.id is not None else "<unidentified>"
            raise ValueError(
                f"behaviour rule {rule_label!r} requires at least one evidence id"
            )
        if any(not isinstance(item, str) or not item for item in self.evidence_ids):
            raise ValueError("behaviour rule evidence ids must be non-empty strings")
        if self.id is None:
            canonical = json.dumps(
                {
                    "condition": self.condition,
                    "effects": self.effects,
                    "evidence_ids": self.evidence_ids,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=repr,
            )
            self.id = (
                "rule:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
            )
        if not isinstance(self.id, str) or not self.id:
            raise ValueError("behaviour rule id must be a non-empty string")
        self.verified_inputs = tuple(self.verified_inputs)
        self.counterexamples = tuple(self.counterexamples)
        self.confidence = float(self.confidence)
        if not math.isfinite(self.confidence) or not 0.0 <= self.confidence <= 1.0:
            raise ValueError("behaviour rule confidence must be between 0 and 1")
        self.status = coerce_status(self.status)
        if not isinstance(self.metadata, Mapping):
            raise TypeError("behaviour rule metadata must be a mapping")
        self.metadata = dict(self.metadata)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "condition": self.condition,
            "effects": list(self.effects),
            "evidence_ids": list(self.evidence_ids),
            "confidence": self.confidence,
            "verified_inputs": list(self.verified_inputs),
            "counterexamples": list(self.counterexamples),
            "status": self.status.value,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "BehaviourRule":
        return cls(
            id=value["id"],
            condition=value.get("condition"),
            effects=list(value.get("effects", [])),
            evidence_ids=value.get("evidence_ids", ()),
            confidence=value.get("confidence", 0.0),
            verified_inputs=value.get("verified_inputs", ()),
            counterexamples=value.get("counterexamples", ()),
            status=value.get("status", EvidenceStatus.INFERRED.value),
            metadata=value.get("metadata", {}),
        )


BehaviorRule = BehaviourRule
