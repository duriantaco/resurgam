"""Versioned, validated behaviour evidence graph."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from resurgam._json import StrictJSONError, atomic_write_text, strict_json_loads

from .edges import BehaviourRule, EvidenceEdge
from .nodes import EvidenceNode


EVIDENCE_SCHEMA = "resurgam.behaviour_evidence_graph"
EVIDENCE_VERSION = 1


class EvidenceValidationError(ValueError):
    """Raised when graph references or identifiers are invalid."""


class EvidenceSerializationError(ValueError):
    """Raised when a serialized graph is not a supported graph document."""


class EvidenceGraph:
    """A collection of evidence nodes, edges, and justified rules."""

    schema = EVIDENCE_SCHEMA
    version = EVIDENCE_VERSION

    def __init__(
        self,
        nodes: Iterable[EvidenceNode] | Mapping[str, EvidenceNode] = (),
        edges: Iterable[EvidenceEdge] | Mapping[str, EvidenceEdge] = (),
        rules: Iterable[BehaviourRule] | Mapping[str, BehaviourRule] = (),
        *,
        validate: bool = True,
    ) -> None:
        self.nodes: dict[str, EvidenceNode] = {}
        self.edges: dict[str, EvidenceEdge] = {}
        self.rules: dict[str, BehaviourRule] = {}
        node_values = nodes.values() if isinstance(nodes, Mapping) else nodes
        edge_values = edges.values() if isinstance(edges, Mapping) else edges
        rule_values = rules.values() if isinstance(rules, Mapping) else rules
        for node in node_values:
            self.add_node(node)
        for edge in edge_values:
            self.add_edge(edge, validate_references=False)
        for rule in rule_values:
            self.add_rule(rule, validate_references=False)
        if validate:
            self.validate()

    def add_node(self, node: EvidenceNode) -> EvidenceNode:
        if not isinstance(node, EvidenceNode):
            raise TypeError("node must be an EvidenceNode")
        if node.id in self.nodes or node.id in self.edges or node.id in self.rules:
            raise EvidenceValidationError(f"duplicate graph object id {node.id!r}")
        self.nodes[node.id] = node
        return node

    def add_edge(
        self, edge: EvidenceEdge, *, validate_references: bool = True
    ) -> EvidenceEdge:
        if not isinstance(edge, EvidenceEdge):
            raise TypeError("edge must be an EvidenceEdge")
        if edge.id in self.nodes or edge.id in self.edges or edge.id in self.rules:
            raise EvidenceValidationError(f"duplicate graph object id {edge.id!r}")
        if validate_references:
            self._validate_edge(edge)
        self.edges[edge.id] = edge
        return edge

    def add_rule(
        self, rule: BehaviourRule, *, validate_references: bool = True
    ) -> BehaviourRule:
        if not isinstance(rule, BehaviourRule):
            raise TypeError("rule must be a BehaviourRule")
        if rule.id in self.nodes or rule.id in self.edges or rule.id in self.rules:
            raise EvidenceValidationError(f"duplicate graph object id {rule.id!r}")
        if validate_references:
            self._validate_rule(rule)
        self.rules[rule.id] = rule
        return rule

    def _validate_edge(self, edge: EvidenceEdge) -> None:
        missing = [
            node_id
            for node_id in (edge.source_id, edge.target_id)
            if node_id not in self.nodes
        ]
        if missing:
            joined = ", ".join(repr(item) for item in missing)
            raise EvidenceValidationError(
                f"edge {edge.id!r} has dangling node reference(s): {joined}"
            )

    def _validate_rule(self, rule: BehaviourRule) -> None:
        valid_ids = self.nodes.keys() | self.edges.keys()
        missing = [item for item in rule.evidence_ids if item not in valid_ids]
        if missing:
            joined = ", ".join(repr(item) for item in missing)
            raise EvidenceValidationError(
                f"rule {rule.id!r} has dangling evidence reference(s): {joined}"
            )

    def validate(self) -> None:
        overlaps = (
            (self.nodes.keys() & self.edges.keys())
            | (self.nodes.keys() & self.rules.keys())
            | (self.edges.keys() & self.rules.keys())
        )
        if overlaps:
            joined = ", ".join(repr(item) for item in sorted(overlaps))
            raise EvidenceValidationError(
                f"graph object ids must be globally unique; duplicated: {joined}"
            )
        for key, node in self.nodes.items():
            if key != node.id:
                raise EvidenceValidationError(
                    f"node dictionary key {key!r} does not match node id {node.id!r}"
                )
        for key, edge in self.edges.items():
            if key != edge.id:
                raise EvidenceValidationError(
                    f"edge dictionary key {key!r} does not match edge id {edge.id!r}"
                )
            self._validate_edge(edge)
        for key, rule in self.rules.items():
            if key != rule.id:
                raise EvidenceValidationError(
                    f"rule dictionary key {key!r} does not match rule id {rule.id!r}"
                )
            if not rule.evidence_ids:
                raise EvidenceValidationError(
                    f"behaviour rule {rule.id!r} requires evidence"
                )
            self._validate_rule(rule)

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "schema": self.schema,
            "version": self.version,
            "nodes": [self.nodes[key].to_dict() for key in sorted(self.nodes)],
            "edges": [self.edges[key].to_dict() for key in sorted(self.edges)],
            "rules": [self.rules[key].to_dict() for key in sorted(self.rules)],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceGraph":
        if not isinstance(value, Mapping):
            raise EvidenceSerializationError(
                "evidence graph document must be an object"
            )
        schema = value.get("schema")
        version = value.get("version")
        if schema != EVIDENCE_SCHEMA:
            raise EvidenceSerializationError(
                f"unsupported evidence schema {schema!r}; expected {EVIDENCE_SCHEMA!r}"
            )
        if version != EVIDENCE_VERSION:
            raise EvidenceSerializationError(
                f"unsupported evidence version {version!r}; expected {EVIDENCE_VERSION}"
            )
        try:
            nodes = [EvidenceNode.from_dict(item) for item in value.get("nodes", ())]
            edges = [EvidenceEdge.from_dict(item) for item in value.get("edges", ())]
            rules = [BehaviourRule.from_dict(item) for item in value.get("rules", ())]
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceSerializationError(f"invalid evidence graph: {exc}") from exc
        return cls(nodes=nodes, edges=edges, rules=rules)

    def to_json(self, *, indent: int | None = 2) -> str:
        try:
            return json.dumps(
                self.to_dict(),
                indent=indent,
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise EvidenceSerializationError(
                f"evidence graph contains a non-JSON value: {exc}"
            ) from exc

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "EvidenceGraph":
        try:
            decoded = strict_json_loads(value)
        except (json.JSONDecodeError, StrictJSONError, TypeError) as exc:
            raise EvidenceSerializationError(f"invalid evidence JSON: {exc}") from exc
        return cls.from_dict(decoded)

    def write_json(self, path: str | Path, *, indent: int | None = 2) -> None:
        atomic_write_text(Path(path), self.to_json(indent=indent) + "\n")

    @classmethod
    def read_json(cls, path: str | Path) -> "EvidenceGraph":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EvidenceGraph):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __len__(self) -> int:
        return len(self.nodes)
