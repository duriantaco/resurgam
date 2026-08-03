"""Deterministic, budget-shared recursive artifact decomposition.

The orchestrator deliberately owns only one capability: reviewed archive
decomposition.  Children are identified and routed as data, but no extracted
artifact is executed or passed to static/native tooling automatically.
"""

from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, TypeAlias

from resurgam._json import stable_digest
from resurgam.intelligence.analyzers import (
    ARTIFACT_DECOMPOSE,
    AnalysisLimits,
    AnalysisPlan,
    AnalysisRequest,
    AnalyzerRegistry,
    build_builtin_registry,
)
from resurgam.intelligence.artifacts import Artifact, ArtifactStore, inspect_artifact
from resurgam.intelligence.decomposition import (
    DecompositionBudget,
    DecompositionLimits,
    DecompositionResult,
    decompose_artifact,
)


RECURSIVE_DECOMPOSITION_SCHEMA = "resurgam.recursive-decomposition.v1"
RECURSIVE_EXPANSION_RATIO_LIMIT = "recursive-expansion-ratio-limit"

RecursiveDecompositionStatus: TypeAlias = Literal[
    "complete",
    "partial",
    "unavailable",
    "failed",
]
NodeDisposition: TypeAlias = Literal[
    "decomposed",
    "leaf",
    "depth-limited",
    "budget-limited",
    "unavailable",
    "failed",
]
OccurrenceDisposition: TypeAlias = Literal["discovered", "duplicate", "cycle"]


@dataclass(frozen=True, slots=True)
class RecursiveDecompositionNode:
    """One unique digest discovered during breadth-first traversal."""

    sequence: int
    depth: int
    parent_sequence: int | None
    artifact: Artifact = field(repr=False)
    disposition: NodeDisposition
    reason: str | None
    plan: AnalysisPlan | None = field(default=None, repr=False)
    layer: DecompositionResult | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        plan_record = self.plan.to_dict() if self.plan is not None else None
        layer_record = self.layer.to_dict() if self.layer is not None else None
        return {
            "sequence": self.sequence,
            "depth": self.depth,
            "parent_sequence": self.parent_sequence,
            "artifact": {
                "sha256": self.artifact.sha256,
                "size": self.artifact.size,
                "format": self.artifact.format,
                "media_type": self.artifact.media_type,
                "architecture": self.artifact.architecture,
                "identification": dict(self.artifact.properties),
            },
            "routing": {
                "plan_sha256": self.plan.digest if self.plan is not None else None,
                "plan": plan_record,
            },
            "execution": {
                "disposition": self.disposition,
                "reason": self.reason,
                "layer_receipt_sha256": (
                    stable_digest(layer_record) if layer_record is not None else None
                ),
                "layer": layer_record,
            },
        }


@dataclass(frozen=True, slots=True)
class RecursiveDecompositionOccurrence:
    """One parent/member/child lineage occurrence, including duplicates."""

    parent_sequence: int
    parent_sha256: str
    child_sequence: int
    child_sha256: str
    member_path: str
    ordinal: int
    depth: int
    declared_size: int
    compressed_size: int | None
    disposition: OccurrenceDisposition

    def to_dict(self) -> dict[str, Any]:
        return {
            "parent_sequence": self.parent_sequence,
            "parent_sha256": self.parent_sha256,
            "child_sequence": self.child_sequence,
            "child_sha256": self.child_sha256,
            "member_path": self.member_path,
            "ordinal": self.ordinal,
            "depth": self.depth,
            "declared_size": self.declared_size,
            "compressed_size": self.compressed_size,
            "disposition": self.disposition,
        }


@dataclass(frozen=True, slots=True)
class RecursiveDecompositionResult:
    """A path-free receipt for one bounded recursive traversal."""

    root_sha256: str
    status: RecursiveDecompositionStatus
    limits: DecompositionLimits
    max_expanded_bytes: int
    expanded_stop_reason: str
    entries_consumed: int
    expanded_bytes_consumed: int
    nodes: tuple[RecursiveDecompositionNode, ...]
    occurrences: tuple[RecursiveDecompositionOccurrence, ...]
    stop_reasons: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    schema_version: str = field(
        default=RECURSIVE_DECOMPOSITION_SCHEMA,
        init=False,
    )

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def stop_reason(self) -> str | None:
        return self.stop_reasons[0] if self.stop_reasons else None

    def to_dict(self) -> dict[str, Any]:
        layers = tuple(node for node in self.nodes if node.layer is not None)
        return {
            "schema_version": self.schema_version,
            "root_sha256": self.root_sha256,
            "status": self.status,
            "limits": self.limits.to_dict(),
            "budget": {
                "max_entries": self.limits.max_entries,
                "entries_consumed": self.entries_consumed,
                "entries_remaining": self.limits.max_entries - self.entries_consumed,
                "max_expanded_bytes": self.max_expanded_bytes,
                "expanded_bytes_consumed": self.expanded_bytes_consumed,
                "expanded_bytes_remaining": self.max_expanded_bytes
                - self.expanded_bytes_consumed,
                "expanded_stop_reason": self.expanded_stop_reason,
            },
            "counts": {
                "nodes_discovered": len(self.nodes),
                "nodes_routed": sum(node.plan is not None for node in self.nodes),
                "layers_executed": len(layers),
                "children_emitted": len(self.occurrences),
                "unique_children": max(0, len(self.nodes) - 1),
                "duplicate_occurrences": sum(
                    item.disposition == "duplicate" for item in self.occurrences
                ),
                "cycles": sum(item.disposition == "cycle" for item in self.occurrences),
                "depth_limited": sum(
                    node.disposition == "depth-limited" for node in self.nodes
                ),
            },
            "nodes": [node.to_dict() for node in self.nodes],
            "occurrences": [item.to_dict() for item in self.occurrences],
            "warnings": list(self.warnings),
            "stop_reason": self.stop_reason,
            "stop_reasons": list(self.stop_reasons),
        }


@dataclass(slots=True)
class _NodeState:
    sequence: int
    depth: int
    parent_sequence: int | None
    artifact: Artifact
    ancestry: tuple[str, ...]
    disposition: NodeDisposition | None = None
    reason: str | None = None
    plan: AnalysisPlan | None = None
    layer: DecompositionResult | None = None

    def finish(self) -> RecursiveDecompositionNode:
        if self.disposition is None:
            raise RuntimeError("recursive decomposition left a node unfinished")
        return RecursiveDecompositionNode(
            sequence=self.sequence,
            depth=self.depth,
            parent_sequence=self.parent_sequence,
            artifact=self.artifact,
            disposition=self.disposition,
            reason=self.reason,
            plan=self.plan,
            layer=self.layer,
        )


def decompose_artifact_tree(
    artifact: Artifact,
    store: ArtifactStore,
    *,
    limits: DecompositionLimits | None = None,
    registry: AnalyzerRegistry | None = None,
    monotonic: Callable[[], float] | None = None,
) -> RecursiveDecompositionResult:
    """Traverse archive children with one router and one shared resource budget.

    The root is depth zero.  ``max_depth=1`` therefore executes exactly the
    root archive layer and records any archive children as depth-limited.
    """

    if not isinstance(artifact, Artifact):
        raise TypeError("artifact must be an Artifact")
    if not isinstance(store, ArtifactStore):
        raise TypeError("store must be an ArtifactStore")
    selected_limits = limits or DecompositionLimits()
    if not isinstance(selected_limits, DecompositionLimits):
        raise TypeError("limits must be DecompositionLimits")
    selected_registry = registry or build_builtin_registry()
    if not isinstance(selected_registry, AnalyzerRegistry):
        raise TypeError("registry must be an AnalyzerRegistry")
    timer = monotonic or time.monotonic
    if not callable(timer):
        raise TypeError("monotonic must be callable")

    started = timer()
    resolved = store.resolve(artifact.sha256)
    resolved_size = resolved.stat().st_size
    if resolved_size != artifact.size:
        raise ValueError("artifact descriptor size does not match stored bytes")
    # Re-identify by bytes and digest only.  Structural inspection remains an
    # explicit bounded decomposition concern, not a side effect of scheduling.
    root = inspect_artifact(
        resolved,
        sha256=artifact.sha256,
        size=resolved_size,
        source_name=artifact.sha256,
        structural=False,
    )

    deadline = started + selected_limits.timeout_seconds
    ratio_limit = math.floor(root.size * selected_limits.max_expansion_ratio)
    max_expanded_bytes = min(selected_limits.max_total_bytes, ratio_limit)
    expanded_stop_reason = (
        RECURSIVE_EXPANSION_RATIO_LIMIT
        if ratio_limit < selected_limits.max_total_bytes
        else "total-expanded-byte-limit"
    )
    budget = DecompositionBudget(
        max_entries=selected_limits.max_entries,
        max_expanded_bytes=max_expanded_bytes,
        deadline=deadline,
        expanded_stop_reason=expanded_stop_reason,
    )
    analysis_limits = AnalysisLimits(
        timeout_seconds=selected_limits.timeout_seconds,
        max_output_bytes=selected_limits.max_total_bytes,
    )

    states = [
        _NodeState(
            sequence=0,
            depth=0,
            parent_sequence=None,
            artifact=root,
            ancestry=(root.sha256,),
        )
    ]
    scheduled = {root.sha256: 0}
    pending: deque[int] = deque((0,))
    occurrences: list[RecursiveDecompositionOccurrence] = []
    stop_reasons: list[str] = []
    warnings: list[str] = []
    router_contract_failed = False

    while pending:
        sequence = pending.popleft()
        state = states[sequence]
        if timer() > deadline:
            _append_unique(stop_reasons, "timeout")
            state.disposition = "budget-limited"
            state.reason = "timeout"
            for queued_sequence in pending:
                queued = states[queued_sequence]
                queued.disposition = "budget-limited"
                queued.reason = "timeout"
            pending.clear()
            break

        request = AnalysisRequest(
            artifact_sha256=state.artifact.sha256,
            artifact_format=state.artifact.format,
            requested_capabilities=(ARTIFACT_DECOMPOSE,),
            limits=analysis_limits,
        )
        try:
            plan = selected_registry.plan(request)
        except Exception as error:
            state.disposition = "failed"
            state.reason = f"router-error:{type(error).__name__}"
            router_contract_failed = True
            _append_unique(stop_reasons, state.reason)
            continue
        state.plan = plan

        if plan.status == "not-applicable":
            state.disposition = "leaf"
            state.reason = plan.reason
            continue
        if plan.status == "unavailable":
            state.disposition = "unavailable"
            state.reason = plan.reason
            _append_unique(stop_reasons, "decomposer-unavailable")
            continue
        if not _is_reviewed_decomposition_plan(plan):
            state.disposition = "failed"
            state.reason = "router-selected-unreviewed-decomposer"
            router_contract_failed = True
            _append_unique(stop_reasons, state.reason)
            continue
        if state.depth >= selected_limits.max_depth:
            state.disposition = "depth-limited"
            state.reason = "depth-limit"
            _append_unique(stop_reasons, "depth-limit")
            continue
        if budget.entries_remaining == 0:
            state.disposition = "budget-limited"
            state.reason = "entry-limit"
            _append_unique(stop_reasons, "entry-limit")
            continue

        try:
            layer = decompose_artifact(
                state.artifact,
                store,
                limits=selected_limits,
                monotonic=timer,
                budget=budget,
            )
        except Exception as error:
            state.disposition = "failed"
            state.reason = f"decomposition-error:{type(error).__name__}"
            _append_unique(stop_reasons, state.reason)
            continue
        state.layer = layer
        state.disposition = "failed" if layer.status == "failed" else "decomposed"
        state.reason = _layer_reason(layer)
        if layer.status != "complete":
            if layer.stop_reason is not None:
                _append_unique(stop_reasons, layer.stop_reason)
            for skipped in layer.skipped:
                _append_unique(stop_reasons, skipped.reason)
        for warning in layer.warnings:
            warnings.append(f"node {state.sequence}: {warning}")

        for child in layer.children:
            child_depth = state.depth + child.depth
            child_digest = child.artifact.sha256
            if child_digest in state.ancestry:
                child_sequence = scheduled[child_digest]
                occurrence_disposition: OccurrenceDisposition = "cycle"
                _append_unique(stop_reasons, "digest-cycle")
            elif child_digest in scheduled:
                child_sequence = scheduled[child_digest]
                occurrence_disposition = "duplicate"
            else:
                child_sequence = len(states)
                scheduled[child_digest] = child_sequence
                states.append(
                    _NodeState(
                        sequence=child_sequence,
                        depth=child_depth,
                        parent_sequence=state.sequence,
                        artifact=child.artifact,
                        ancestry=(*state.ancestry, child_digest),
                    )
                )
                pending.append(child_sequence)
                occurrence_disposition = "discovered"
            occurrences.append(
                RecursiveDecompositionOccurrence(
                    parent_sequence=state.sequence,
                    parent_sha256=state.artifact.sha256,
                    child_sequence=child_sequence,
                    child_sha256=child_digest,
                    member_path=child.member_path,
                    ordinal=child.ordinal,
                    depth=child_depth,
                    declared_size=child.declared_size,
                    compressed_size=child.compressed_size,
                    disposition=occurrence_disposition,
                )
            )

    nodes = tuple(state.finish() for state in states)
    status = _overall_status(
        nodes,
        occurrences,
        router_contract_failed=router_contract_failed,
    )
    return RecursiveDecompositionResult(
        root_sha256=root.sha256,
        status=status,
        limits=selected_limits,
        max_expanded_bytes=max_expanded_bytes,
        expanded_stop_reason=expanded_stop_reason,
        entries_consumed=budget.entries_consumed,
        expanded_bytes_consumed=budget.expanded_bytes_consumed,
        nodes=nodes,
        occurrences=tuple(occurrences),
        stop_reasons=tuple(stop_reasons),
        warnings=tuple(warnings),
    )


def _is_reviewed_decomposition_plan(plan: AnalysisPlan) -> bool:
    if plan.status != "ready" or plan.selected_analyzer != "resurgam.decompose":
        return False
    matches = tuple(
        candidate
        for candidate in plan.candidates
        if candidate.name == plan.selected_analyzer
    )
    if len(matches) != 1:
        return False
    selected = matches[0]
    return (
        selected.status == "eligible"
        and selected.version == "1"
        and selected.execution_kind == "in-process"
        and not selected.network_required
        and ARTIFACT_DECOMPOSE in selected.capabilities
    )


def _layer_reason(layer: DecompositionResult) -> str | None:
    if layer.stop_reason is not None:
        return layer.stop_reason
    if layer.status != "complete" and layer.skipped:
        return layer.skipped[0].reason
    return None


def _overall_status(
    nodes: tuple[RecursiveDecompositionNode, ...],
    occurrences: list[RecursiveDecompositionOccurrence],
    *,
    router_contract_failed: bool,
) -> RecursiveDecompositionStatus:
    root = nodes[0]
    if router_contract_failed:
        return "failed"
    if root.disposition == "failed":
        return "failed"
    if root.disposition in {"leaf", "unavailable"} and root.layer is None:
        return "unavailable"
    incomplete_dispositions = {
        "depth-limited",
        "budget-limited",
        "unavailable",
        "failed",
    }
    if any(node.disposition in incomplete_dispositions for node in nodes):
        return "partial"
    if any(
        node.layer is not None and node.layer.status != "complete" for node in nodes
    ):
        return "partial"
    if any(item.disposition == "cycle" for item in occurrences):
        return "partial"
    return "complete"


def _append_unique(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)


__all__ = [
    "RECURSIVE_DECOMPOSITION_SCHEMA",
    "RECURSIVE_EXPANSION_RATIO_LIMIT",
    "RecursiveDecompositionNode",
    "RecursiveDecompositionOccurrence",
    "RecursiveDecompositionResult",
    "decompose_artifact_tree",
]
