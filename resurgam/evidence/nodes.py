"""Nodes used by the behaviour evidence graph.

The graph deliberately keeps node payloads JSON-compatible.  Analysis
backends can therefore add backend-specific details without making the core
evidence format depend on Ghidra, a tracer, or a particular synthesiser.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping


class EvidenceStatus(str, Enum):
    """Whether an observation is directly confirmed or merely inferred."""

    CONFIRMED = "confirmed"
    INFERRED = "inferred"


class NodeKind(str, Enum):
    INPUT_FIELD = "input_field"
    CLI_ARGUMENT = "cli_argument"
    CONSTANT = "constant"
    FUNCTION = "function"
    COMPARISON = "comparison"
    BRANCH = "branch"
    SYSTEM_CALL = "system_call"
    OUTPUT = "output"
    FILESYSTEM_EFFECT = "filesystem_effect"
    EXCEPTION = "exception"
    OBSERVATION = "observation"


# The longer spelling is useful at call sites and preserves an obvious public
# name if another package also exports a NodeKind.
EvidenceNodeKind = NodeKind


def enum_value(value: str | Enum) -> str:
    return value.value if isinstance(value, Enum) else str(value)


def coerce_status(value: EvidenceStatus | str) -> EvidenceStatus:
    try:
        return EvidenceStatus(value)
    except ValueError as exc:
        choices = ", ".join(item.value for item in EvidenceStatus)
        raise ValueError(
            f"unknown evidence status {value!r}; expected {choices}"
        ) from exc


def coerce_node_kind(value: NodeKind | str) -> NodeKind | str:
    if isinstance(value, NodeKind):
        return value
    if not isinstance(value, str) or not value:
        raise ValueError("evidence node kind must be a non-empty string")
    try:
        return NodeKind(value)
    except ValueError:
        # Backends are expected to grow new node kinds.  Unknown kinds remain
        # round-trippable rather than making an older reader unusable.
        return value


@dataclass(slots=True)
class EvidenceNode:
    """A fact, observation, or inferred concept in the evidence graph."""

    id: str
    kind: NodeKind | str
    label: str = ""
    status: EvidenceStatus | str = EvidenceStatus.INFERRED
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Also accept the compact positional form
        # EvidenceNode(id, kind, status[, attributes]).
        if isinstance(self.label, EvidenceStatus) or self.label in {
            EvidenceStatus.CONFIRMED.value,
            EvidenceStatus.INFERRED.value,
        }:
            compact_status = self.label
            compact_attributes: Any = self.attributes
            if isinstance(self.status, Mapping):
                compact_attributes = self.status
            object.__setattr__(self, "label", "")
            object.__setattr__(self, "status", compact_status)
            object.__setattr__(self, "attributes", compact_attributes)
        if not isinstance(self.id, str) or not self.id:
            raise ValueError("evidence node id must be a non-empty string")
        self.kind = coerce_node_kind(self.kind)
        self.status = coerce_status(self.status)
        if not isinstance(self.label, str):
            raise TypeError("evidence node label must be a string")
        if not isinstance(self.attributes, Mapping):
            raise TypeError("evidence node attributes must be a mapping")
        self.attributes = dict(self.attributes)

    @property
    def metadata(self) -> dict[str, Any]:
        """Compatibility/readability alias for :attr:`attributes`."""

        return self.attributes

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": enum_value(self.kind),
            "label": self.label,
            "status": self.status.value,
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceNode":
        return cls(
            id=value["id"],
            kind=value["kind"],
            label=value.get("label", ""),
            status=value.get("status", EvidenceStatus.INFERRED.value),
            attributes=value.get("attributes", value.get("metadata", {})),
        )
