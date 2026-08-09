"""Case-bound orchestration for artifact-discovered infrastructure pivots.

The pure extractor and planner live in :mod:`artifact_indicators` and
:mod:`pivots`. This module is the narrow mutation boundary: it verifies the
artifact, graph, and complete coverage snapshot; requires the exact plan
digest; invokes only the registered DNS/HTTPS-root collectors; and commits the
resulting cross-layer graph in one transaction. Every execution disposition is
emitted as a typed outcome bound to the immutable capability-call fingerprint.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from resurgam._json import canonical_json, stable_digest
from resurgam.intelligence.artifact_indicators import (
    ArtifactIndicatorLimits,
    ArtifactIndicatorResult,
    extract_artifact_indicators,
)
from resurgam.intelligence.capabilities import (
    CapabilityCall,
    CapabilityOutcome,
    coverage_snapshot_sha256,
)
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.registry import select_collectors
from resurgam.intelligence.collectors.web_surface import (
    WebSurfaceCollector,
    approved_web_surface_action_contract,
)
from resurgam.intelligence.identifiers import normalize_identifier
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.operations import (
    _verified_case_artifact,
    commit_collection_batches,
)
from resurgam.intelligence.pivots import (
    ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS,
    InvestigationAction,
    InvestigationPlan,
    PivotCandidate,
    build_investigation_plan,
)

ARTIFACT_PIVOT_PLAN_SCHEMA = "resurgam.artifact-pivot-plan.v1"
ARTIFACT_PIVOT_RUN_SCHEMA = "resurgam.artifact-pivot-run.v1"
ARTIFACT_PIVOT_PUBLICATION_SCHEMA = "resurgam.artifact-pivot-publication.v1"
ARTIFACT_PIVOT_ATTEMPT_SCHEMA = "resurgam.artifact-pivot-attempt.v1"

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_APPROVAL_SHA256 = re.compile(r"(?:sha256:)?([0-9a-f]{64})\Z")
_MAX_DETAIL_CHARACTERS = 512
_PIVOT_STATUS_RANK = {
    "complete": 0,
    "partial": 1,
    "failed": 2,
    "unavailable": 3,
    "not-applicable": 4,
}
_DERIVED_COLLECTOR = CollectorMetadata(
    name="analysis.artifact-indicators",
    version="1",
    seed_kinds=("artifact",),
    mode="derived",
    network_required=False,
    description=(
        "Publish bounded URL and domain candidates recovered from an artifact "
        "without asserting runtime communication or ownership."
    ),
)
_FAILED_ACTION_COLLECTOR = CollectorMetadata(
    name="analysis.artifact-pivot-outcome",
    version="1",
    seed_kinds=("domain",),
    mode="derived",
    network_required=False,
    description=(
        "Record a bounded failed attempt against an approved artifact-pivot "
        "capability call."
    ),
)
_COLLECTOR_ALIASES = {
    "dns.system-resolver": "dns",
    "web-surface": "web-surface",
    "web.surface": "web-surface",
}

CollectorSelector = Callable[[str, Iterable[str] | None], tuple[Collector, ...]]


def plan_case_artifact_pivots(
    case: CaseStore,
    reference: str,
    *,
    collectors: Iterable[str] = ("dns",),
    limits: ArtifactIndicatorLimits | None = None,
) -> dict[str, Any]:
    """Build a deterministic collector plan from one verified case artifact."""

    # The graph export deliberately excludes coverage. Read both while one
    # SQLite snapshot is held so approval cannot combine states from different
    # moments.
    with case.transaction():
        graph = case.export_graph()
        coverage_records = case.list_coverage()
    artifact = _verified_case_artifact(
        case,
        _artifact_from_graph(graph, reference, case_slug=case.slug),
        role="pivot source",
    )
    artifact_id = str(artifact["id"])
    artifact_sha256 = str(artifact["properties"]["sha256"])
    indicators = extract_artifact_indicators(
        graph,
        artifact_id,
        limits=limits,
    )
    candidates = _pivot_candidates(
        indicators,
        artifact_sha256=artifact_sha256,
    )
    graph_sha256 = stable_digest(graph)
    selected_collectors = tuple(collectors)
    coverage_posture, non_actionable = _pivot_coverage_posture(
        graph,
        coverage_records,
        candidate_domains=frozenset(candidate.domain for candidate in candidates),
        selected_collectors=frozenset(selected_collectors),
    )
    plan = build_investigation_plan(
        case_slug=case.slug,
        graph_sha256=graph_sha256,
        candidates=_planning_candidates(candidates),
        collectors=selected_collectors,
        already_present=non_actionable,
    )
    coverage_sha256 = coverage_snapshot_sha256(coverage_records)
    approval_document = {
        "schema_version": ARTIFACT_PIVOT_PLAN_SCHEMA,
        "case_slug": case.slug,
        "artifact": artifact,
        "graph_sha256": graph_sha256,
        "coverage_sha256": coverage_sha256,
        "coverage_posture": coverage_posture,
        "indicators": indicators.to_dict(),
        "indicator_sha256": indicators.digest,
        "candidates": [candidate.to_dict() for candidate in candidates],
        "plan": plan.to_dict(),
        "investigation_plan_sha256": plan.digest,
        "approval_required": plan.approval_required,
    }
    return {
        **approval_document,
        "plan_sha256": stable_digest(approval_document),
    }


def execute_case_artifact_pivots(
    case: CaseStore,
    reference: str,
    *,
    approved_plan_sha256: str,
    collectors: Iterable[str] = ("dns",),
    limits: ArtifactIndicatorLimits | None = None,
    collector_selector: CollectorSelector | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Execute the exact approved plan through registered bounded collectors.

    Planning is recomputed from current case state.  A stale digest fails
    before any collector is invoked.  Collector results are fully materialised
    before the candidate publication and all collection batches are committed
    atomically.
    """

    approved_plan_sha256 = _normalize_approved_plan_sha256(approved_plan_sha256)
    selected_collectors = tuple(collectors)
    planned = plan_case_artifact_pivots(
        case,
        reference,
        collectors=selected_collectors,
        limits=limits,
    )
    expected_plan_sha256 = str(planned["plan_sha256"])
    if approved_plan_sha256 != expected_plan_sha256:
        raise ValueError(
            "approved plan is stale or does not match the current artifact, "
            "graph, and collector selection; current plan is "
            f"sha256:{expected_plan_sha256}"
        )
    plan = InvestigationPlan.from_dict(planned["plan"])

    artifact_record = planned["artifact"]
    artifact = _entity_from_record(artifact_record, role="pivot source artifact")
    with case.transaction():
        current_graph = case.export_graph()
        current_coverage = case.list_coverage()
    if stable_digest(current_graph) != plan.graph_sha256:
        raise ValueError(
            "case graph changed after approval validation and before collection; "
            "no collector was invoked"
        )
    if coverage_snapshot_sha256(current_coverage) != planned["coverage_sha256"]:
        raise ValueError(
            "case coverage changed after approval validation and before "
            "collection; no collector was invoked"
        )
    indicators = extract_artifact_indicators(
        current_graph,
        artifact.id,
        limits=limits,
    )
    candidates = _pivot_candidates(
        indicators,
        artifact_sha256=str(artifact_record["properties"]["sha256"]),
    )
    candidate_by_digest = {candidate.digest: candidate for candidate in candidates}
    selected_clock = _utc_now
    if clock is not None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        selected_clock = clock
    timestamp = _render_timestamp(selected_clock())
    production_registry = collector_selector is None
    selector = _select_collectors
    if collector_selector is not None:
        if not callable(collector_selector):
            raise TypeError("collector_selector must be callable")
        selector = collector_selector
    prepared_actions = _preflight_pivot_actions(
        plan,
        candidate_by_digest=candidate_by_digest,
        selector=selector,
        production_registry=production_registry,
    )
    collection_batches: list[CollectionBatch] = []
    outcomes: list[CapabilityOutcome] = []
    for action, call, seed, collector in prepared_actions:
        try:
            batch = collector.collect(seed)
            if batch.collector != collector.metadata:
                raise ValueError(
                    "collector returned a batch with different metadata from "
                    f"the approved action {action.ordinal}"
                )
            if batch.seed.id != seed.id:
                raise ValueError(
                    "collector changed the approved target for action "
                    f"{action.ordinal}"
                )
            _validate_batch_satisfies_call(action, batch)
            batch = _bind_batch_coverage(batch, action)
        except (OSError, TypeError, ValueError) as error:
            detail = _error_detail(error)
            failed = _failed_action_batch(
                case_slug=case.slug,
                action=action,
                detail=detail,
                attempt_number=_next_attempt_number(
                    current_coverage,
                    action,
                ),
                started_at=timestamp,
                finished_at=timestamp,
            )
            collection_batches.append(failed)
            outcomes.append(
                CapabilityOutcome(
                    call_sha256=call.digest,
                    status="failed",
                    detail=detail,
                )
            )
            continue
        collection_batches.append(batch)
        outcomes.append(
            CapabilityOutcome(
                call_sha256=call.digest,
                status="executed",
                detail=(
                    "The registered collector returned a validated collection "
                    "batch for the exact approved capability call."
                ),
                observation_id=batch.observation.id,
            )
        )

    _validate_outcomes(plan, outcomes)

    approval_document = {
        key: value for key, value in planned.items() if key != "plan_sha256"
    }
    publication = _candidate_publication_batch(
        artifact=artifact,
        indicators=indicators,
        candidates=candidates,
        source_entities=_indicator_source_entities(current_graph, indicators),
        plan=plan,
        approval_sha256=expected_plan_sha256,
        approval_document=approval_document,
        outcomes=outcomes,
        timestamp=timestamp,
    )

    # Refuse to attach results to a graph that changed while collectors ran.
    current_graph_sha256 = stable_digest(case.export_graph())
    if current_graph_sha256 != plan.graph_sha256:
        raise ValueError(
            "case graph changed while the approved collection was running; "
            "discarding results without committing them"
        )

    receipts = commit_collection_batches(
        case,
        (publication, *collection_batches),
        expected_graph_sha256=plan.graph_sha256,
        expected_coverage_sha256=str(planned["coverage_sha256"]),
    )
    return {
        "schema_version": ARTIFACT_PIVOT_RUN_SCHEMA,
        "case_slug": case.slug,
        "artifact": artifact_record,
        "plan_sha256": expected_plan_sha256,
        "investigation_plan_sha256": plan.digest,
        "graph_sha256": plan.graph_sha256,
        "indicator_sha256": indicators.digest,
        "coverage_sha256": planned["coverage_sha256"],
        "actions_executed": sum(
            1 for outcome in outcomes if outcome.status == "executed"
        ),
        "actions_failed": sum(
            1 for outcome in outcomes if outcome.status == "failed"
        ),
        "outcomes": [outcome.to_dict() for outcome in outcomes],
        "collections": list(receipts),
        "summary": case.summary(),
    }


def _preflight_pivot_actions(
    plan: InvestigationPlan,
    *,
    candidate_by_digest: Mapping[str, PivotCandidate],
    selector: CollectorSelector,
    production_registry: bool,
) -> tuple[tuple[InvestigationAction, CapabilityCall, Entity, Collector], ...]:
    prepared: list[tuple[InvestigationAction, CapabilityCall, Entity, Collector]] = []
    for action in plan.actions:
        _validate_action_candidates(action, candidate_by_digest)
        call = action.capability_call
        seed = Entity(
            kind=call.subject_kind,
            key=call.subject_key,
            label=call.subject_key,
            properties={},
        )
        selected = tuple(selector(call.subject_kind, (action.collector,)))
        if len(selected) != 1:
            raise ValueError(
                f"collector selector returned {len(selected)} collectors for "
                f"action {action.ordinal}; expected exactly one"
            )
        collector = selected[0]
        _validate_preflight_collector(
            action,
            call=call,
            collector=collector,
            production_registry=production_registry,
        )
        prepared.append((action, call, seed, collector))
    return tuple(prepared)


def _validate_preflight_collector(
    action: InvestigationAction,
    *,
    call: CapabilityCall,
    collector: Collector,
    production_registry: bool,
) -> None:
    canonical_name = _COLLECTOR_ALIASES.get(collector.metadata.name)
    if canonical_name != action.collector:
        raise ValueError(
            "collector selector returned a collector that does not match "
            f"action {action.ordinal}"
        )
    if (
        production_registry
        and action.collector == "dns"
        and type(collector) is not DNSCollector
    ):
        raise ValueError(
            "production DNS action requires the concrete built-in DNSCollector; "
            "collector_selector is an explicitly trusted test seam"
        )
    if call.subject_kind not in collector.metadata.seed_kinds:
        raise ValueError(
            "collector metadata does not satisfy the approved action contract"
        )
    if (
        collector.metadata.version != call.tool_version
        or collector.metadata.mode != call.mode
        or collector.metadata.network_required is not call.network_required
    ):
        raise ValueError(
            "collector version, mode, or network policy does not satisfy the "
            "approved capability call"
        )
    if action.collector == "web-surface":
        _validate_web_surface_collector_contract(action, collector)


def _validate_web_surface_collector_contract(
    action: InvestigationAction,
    collector: Collector,
) -> None:
    if type(collector) is not WebSurfaceCollector:
        raise ValueError(
            "web-surface action requires the concrete approved collector type"
        )
    contract_method = getattr(collector, "investigation_action_contract", None)
    if not callable(contract_method):
        raise ValueError(
            "web-surface collector does not expose its approved configuration contract"
        )
    actual = contract_method(action.target_key)
    expected = approved_web_surface_action_contract()
    expected["collector_version"] = action.capability_call.tool_version
    expected["limits"] = dict(action.limits)
    if not isinstance(actual, Mapping) or canonical_json(actual) != canonical_json(
        expected
    ):
        raise ValueError(
            "web-surface collector configuration differs from the approved action"
        )


def _pivot_candidates(
    result: ArtifactIndicatorResult,
    *,
    artifact_sha256: str,
) -> tuple[PivotCandidate, ...]:
    return tuple(
        PivotCandidate(
            source_artifact_sha256=artifact_sha256,
            source_artifact_entity_id=indicator.artifact_entity_id,
            source_entity_id=indicator.source_entity_id,
            candidate_kind=indicator.kind,
            candidate_key=indicator.key,
            source_location=indicator.source_location,
            source_basis=indicator.source_type,
        )
        for indicator in result.candidates
    )


def _planning_candidates(
    candidates: tuple[PivotCandidate, ...],
) -> tuple[PivotCandidate, ...]:
    """Retain one deterministic representative for each collector target.

    Publication still preserves every source-specific indicator.  Planning a
    DNS/HTTPS-root action needs only one representative per derived domain;
    this prevents repeated strings or URL paths from overflowing the action's
    bounded candidate-digest scope.
    """

    by_domain: dict[str, list[PivotCandidate]] = {}
    for candidate in candidates:
        by_domain.setdefault(candidate.domain, []).append(candidate)
    return tuple(
        min(
            by_domain[domain],
            key=_planning_candidate_sort_key,
        )
        for domain in sorted(by_domain)
    )


def _planning_candidate_sort_key(
    candidate: PivotCandidate,
) -> tuple[int, str, str, str, str]:
    kind_rank = 1
    if candidate.candidate_kind == "url":
        kind_rank = 0
    return (
        kind_rank,
        candidate.candidate_key,
        candidate.source_entity_id,
        candidate.source_location,
        candidate.source_basis,
    )


def _candidate_publication_batch(
    *,
    artifact: Entity,
    indicators: ArtifactIndicatorResult,
    candidates: tuple[PivotCandidate, ...],
    source_entities: Mapping[str, Entity],
    plan: InvestigationPlan,
    approval_sha256: str,
    approval_document: Mapping[str, Any],
    outcomes: Iterable[CapabilityOutcome],
    timestamp: str,
) -> CollectionBatch:
    if not _SHA256.fullmatch(approval_sha256):
        raise ValueError("approval_sha256 must be a lowercase SHA-256 digest")
    if stable_digest(approval_document) != approval_sha256:
        raise ValueError("approval document does not match approval_sha256")
    materialized_outcomes = tuple(outcomes)
    _validate_outcomes(plan, materialized_outcomes)
    entities: dict[str, Entity] = {}
    relationships: dict[str, Relationship] = {}
    candidate_by_identity = {
        (
            item.candidate_kind,
            item.candidate_key,
            item.source_entity_id,
            item.source_location,
            item.source_basis,
        ): item
        for item in candidates
    }
    for indicator in indicators.candidates:
        source_entity = source_entities.get(indicator.source_entity_id)
        if source_entity is None:
            raise ValueError(
                "artifact indicator source is not present in the verified graph"
            )
        entities.setdefault(source_entity.id, source_entity)
        candidate = candidate_by_identity[
            (
                indicator.kind,
                indicator.key,
                indicator.source_entity_id,
                indicator.source_location,
                indicator.source_type,
            )
        ]
        lead = Entity(
            kind=indicator.kind,
            key=indicator.key,
            label=indicator.key,
            properties={},
        )
        entities.setdefault(lead.id, lead)
        relation_properties = {
            "candidate_sha256": candidate.digest,
            "status": "candidate",
            "source_entity_id": indicator.source_entity_id,
            "source_type": indicator.source_type,
            "source_location": indicator.source_location,
            "runtime_observed": False,
            "ownership_observed": False,
        }
        artifact_edge = Relationship(
            source_id=artifact.id,
            predicate="references-network-lead",
            target_id=lead.id,
            properties=relation_properties,
        )
        source_edge = Relationship(
            source_id=indicator.source_entity_id,
            predicate="indicates-network-lead",
            target_id=lead.id,
            properties=relation_properties,
        )
        relationships.setdefault(artifact_edge.id, artifact_edge)
        relationships.setdefault(source_edge.id, source_edge)
        if indicator.kind == "url":
            hostname = urlsplit(indicator.key).hostname
            if hostname is None:  # Canonical extraction already requires it.
                raise ValueError("URL indicator does not contain a hostname")
            domain = Entity("domain", hostname, hostname, {})
            entities.setdefault(domain.id, domain)
            host_edge = Relationship(
                source_id=lead.id,
                predicate="has-host",
                target_id=domain.id,
                properties={"basis": "url-hostname"},
            )
            relationships.setdefault(host_edge.id, host_edge)

    payload_document = {
        "schema_version": ARTIFACT_PIVOT_PUBLICATION_SCHEMA,
        "artifact": {
            "entity_id": artifact.id,
            "sha256": artifact.properties["sha256"],
        },
        "graph_sha256": plan.graph_sha256,
        "indicator_sha256": indicators.digest,
        "indicators": indicators.to_dict(),
        "plan_sha256": approval_sha256,
        "investigation_plan_sha256": plan.digest,
        "approval_document": dict(approval_document),
        "outcomes": [outcome.to_dict() for outcome in materialized_outcomes],
    }
    raw_payload = (canonical_json(payload_document) + "\n").encode("utf-8")
    observation = Observation(
        collector=_DERIVED_COLLECTOR.name,
        version=_DERIVED_COLLECTOR.version,
        mode=_DERIVED_COLLECTOR.mode,
        source_uri=str(artifact.key),
        retrieved_at=timestamp,
        raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
        properties={
            "artifact_sha256": artifact.properties["sha256"],
            "graph_sha256": plan.graph_sha256,
            "indicator_sha256": indicators.digest,
            "plan_sha256": approval_sha256,
            "investigation_plan_sha256": plan.digest,
            "candidates_emitted": len(indicators.candidates),
            "truncated": indicators.truncated,
        },
    )
    coverage_status = "complete"
    coverage_gaps: tuple[str, ...] = ()
    if indicators.truncated:
        coverage_status = "partial"
        coverage_gaps = (
            "Candidate extraction reached a declared bound; inspect the receipt "
            "counts before treating the list as exhaustive.",
        )
    return CollectionBatch(
        collector=_DERIVED_COLLECTOR,
        seed=artifact,
        observation=observation,
        entities=tuple(entities[identifier] for identifier in sorted(entities)),
        relationships=tuple(
            relationships[identifier] for identifier in sorted(relationships)
        ),
        coverage=(
            Coverage(
                subject_id=Subject(artifact.kind, artifact.key).id,
                capability="artifact.extract-network-leads",
                status=coverage_status,
                started_at=timestamp,
                finished_at=timestamp,
                evidence_ids=(observation.id,),
                scope={
                    "sources": (
                        "native-string",
                        "mobile-ats-exception-domain",
                    ),
                    "candidate_limit": indicators.limits.max_candidates,
                },
                gaps=coverage_gaps,
                details=(
                    "Syntactically valid public-looking URL and domain leads "
                    "were recovered from bounded static outputs. They are not "
                    "runtime communication, public-delegation, or ownership claims."
                ),
            ),
        ),
        raw_payload=raw_payload,
        raw_media_type="application/json",
    )


def _pivot_coverage_posture(
    graph: Mapping[str, Any],
    coverage_records: Iterable[Coverage],
    *,
    candidate_domains: frozenset[str],
    selected_collectors: frozenset[str],
) -> tuple[dict[str, Any], frozenset[tuple[str, str]]]:
    """Classify exact-profile prior work and return calls not to repeat.

    Legacy capability/tool-name matches are intentionally insufficient here:
    the artifact-pivot approval fixes stricter limits and contact scope. Only
    coverage carrying all three fingerprints for that exact bound call can
    affect planning. Non-actionable unknowns remain explicit in the returned
    posture instead of masquerading as already collected.
    """

    case_record = graph.get("case")
    if not isinstance(case_record, Mapping) or not isinstance(
        case_record.get("slug"), str
    ):
        raise ValueError("case graph is missing its canonical case slug")
    case_slug = str(case_record["slug"])
    entities = {
        str(record["id"]): record
        for record in graph.get("entities", ())
        if isinstance(record, Mapping)
    }
    observation_ids = {
        str(record["id"])
        for record in graph.get("observations", ())
        if isinstance(record, Mapping)
    }
    domain_by_id = {
        entity_id: str(record["key"])
        for entity_id, record in entities.items()
        if record.get("kind") == "domain" and isinstance(record.get("key"), str)
    }
    domain_by_subject = {
        Subject("domain", domain).id: domain for domain in domain_by_id.values()
    }
    capability_definitions = {
        definition.capability: (collector, definition)
        for collector, definition in ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS.items()
    }
    evidence_links = graph.get("evidence_links")
    if not isinstance(evidence_links, Mapping):
        return _empty_pivot_coverage_posture(), frozenset()
    links = evidence_links.get("entities")
    if not isinstance(links, list):
        return _empty_pivot_coverage_posture(), frozenset()
    linked_evidence: set[tuple[str, str]] = set()
    for link in links:
        if not isinstance(link, Mapping):
            continue
        domain = domain_by_id.get(str(link.get("entity_id")))
        evidence_id = str(link.get("evidence_id"))
        if domain is None or evidence_id not in observation_ids:
            continue
        linked_evidence.add((domain, evidence_id))

    compatible: dict[tuple[str, str], list[Coverage]] = {}
    for coverage in coverage_records:
        domain = domain_by_subject.get(coverage.subject_id)
        registration = capability_definitions.get(coverage.capability)
        if domain is None or registration is None:
            continue
        collector, definition = registration
        if domain not in candidate_domains or collector not in selected_collectors:
            continue
        call = definition.bind(
            case_slug=case_slug,
            subject_id=coverage.subject_id,
            subject_key=domain,
        )
        if not _coverage_matches_call(coverage, call):
            continue
        if not any(
            (domain, evidence_id) in linked_evidence
            for evidence_id in coverage.evidence_ids
        ):
            continue
        compatible.setdefault((domain, collector), []).append(coverage)

    posture: dict[str, list[dict[str, Any]]] = {
        "satisfied": [],
        "retryable": [],
        "blocked": [],
        "unavailable": [],
        "not_applicable": [],
    }
    non_actionable: set[tuple[str, str]] = set()
    for identity, records in compatible.items():
        domain, collector = identity
        definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS[collector]
        latest = max(
            records,
            key=lambda record: (
                _timestamp_order_key(record.finished_at),
                _timestamp_order_key(record.started_at),
                -_PIVOT_STATUS_RANK[record.status],
                record.id,
            ),
        )
        retryable = (
            latest.status == "failed"
            and definition.retry_policy == "transient"
            and len(records) < definition.max_attempts
        )
        call = definition.bind(
            case_slug=case_slug,
            subject_id=Subject("domain", domain).id,
            subject_key=domain,
        )
        category = {
                "complete": "satisfied",
                "partial": "blocked",
                "failed": "blocked",
                "unavailable": "unavailable",
                "not-applicable": "not_applicable",
        }[latest.status]
        if retryable:
            category = "retryable"
        reason = _pivot_posture_reason(
            latest.status,
            definition.retry_policy,
            len(records),
            definition.max_attempts,
        )
        posture[category].append(
            {
                "target_kind": "domain",
                "target_key": domain,
                "collector": collector,
                "capability": definition.capability,
                "status": latest.status,
                "disposition": category.replace("_", "-"),
                "attempts": len(records),
                "max_attempts": definition.max_attempts,
                "retry_policy": definition.retry_policy,
                "coverage_ids": sorted(record.id for record in records),
                "gaps": sorted(
                    {gap for record in records for gap in record.gaps}
                ),
                "reason": reason,
                "capability_call_sha256": call.digest,
                "capability_execution_sha256": call.to_dict()[
                    "execution_sha256"
                ],
            }
        )
        if category != "retryable":
            non_actionable.add(identity)
    normalized: dict[str, Any] = {
        key: sorted(
            value,
            key=lambda record: (
                record["target_key"],
                record["collector"],
            ),
        )
        for key, value in posture.items()
    }
    normalized["counts"] = {
        key: len(value) for key, value in posture.items()
    }
    return normalized, frozenset(non_actionable)


def _empty_pivot_coverage_posture() -> dict[str, Any]:
    return {
        "satisfied": [],
        "retryable": [],
        "blocked": [],
        "unavailable": [],
        "not_applicable": [],
        "counts": {
            "satisfied": 0,
            "retryable": 0,
            "blocked": 0,
            "unavailable": 0,
            "not_applicable": 0,
        },
    }


def _pivot_posture_reason(
    status: str,
    retry_policy: str,
    attempts: int,
    max_attempts: int,
) -> str:
    if status == "complete":
        return "The exact approved capability profile completed its declared scope."
    if status == "partial":
        return (
            "The exact fixed profile returned a partial result; change its "
            "reviewed limits or scope before retrying."
        )
    if status == "failed":
        if retry_policy == "transient" and attempts < max_attempts:
            return (
                "The previous call failed transiently; this approval proposes "
                f"bounded retry {attempts + 1}/{max_attempts}."
            )
        if retry_policy == "transient":
            return (
                "The exact profile exhausted its bounded transient retries "
                f"({attempts}/{max_attempts})."
            )
        return (
            "The registered retry policy requires a reviewed profile or scope "
            "change before another attempt."
        )
    if status == "unavailable":
        return "The provider was unavailable for the exact approved profile."
    return "The provider recorded that the exact profile was not applicable."


def _coverage_matches_call(coverage: Coverage, call: CapabilityCall) -> bool:
    scope = coverage.scope
    return (
        scope.get("capability_definition_sha256") == call.definition_sha256
        and scope.get("capability_call_sha256") == call.digest
        and scope.get("capability_execution_sha256")
        == call.to_dict()["execution_sha256"]
    )


def _artifact_from_graph(
    graph: Mapping[str, Any],
    reference: str,
    *,
    case_slug: str,
) -> dict[str, Any]:
    records = graph.get("entities")
    if not isinstance(records, list):
        raise ValueError("case graph entities must be an array")
    artifacts = [
        record
        for record in records
        if isinstance(record, dict) and record.get("kind") == "artifact"
    ]
    if reference.startswith("entity_"):
        matches = [record for record in artifacts if record.get("id") == reference]
    else:
        normalized = normalize_identifier("artifact", reference)
        matches = [record for record in artifacts if record.get("key") == normalized]
    if not matches:
        raise ValueError(f"artifact is not attached to case {case_slug}: {reference}")
    if len(matches) != 1:
        raise ValueError(f"artifact reference is ambiguous: {reference}")
    return matches[0]


def _entity_from_record(record: Mapping[str, Any], *, role: str) -> Entity:
    try:
        entity = Entity(
            kind=str(record["kind"]),
            key=str(record["key"]),
            label=str(record["label"]),
            properties=dict(record["properties"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{role} is not a valid entity record") from error
    if record.get("id") != entity.id:
        raise ValueError(f"{role} identifier does not match its content")
    return entity


def _indicator_source_entities(
    graph: Mapping[str, Any],
    indicators: ArtifactIndicatorResult,
) -> dict[str, Entity]:
    requested = {indicator.source_entity_id for indicator in indicators.candidates}
    records = graph.get("entities")
    if not isinstance(records, list):
        raise ValueError("case graph entities must be an array")
    sources: dict[str, Entity] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        identifier = record.get("id")
        if identifier not in requested:
            continue
        source = _entity_from_record(record, role="artifact indicator source")
        sources[source.id] = source
    missing = requested - sources.keys()
    if missing:
        raise ValueError("artifact indicator source disappeared from the case graph")
    return sources


def _validate_action_candidates(
    action: InvestigationAction,
    candidates: Mapping[str, PivotCandidate],
) -> None:
    action_candidates = action.scope.get("candidate_sha256s")
    if not isinstance(action_candidates, tuple) or not action_candidates:
        raise ValueError(f"action {action.ordinal} has no candidate bindings")
    bound_candidates: list[PivotCandidate] = []
    for digest in action_candidates:
        candidate = candidates.get(str(digest))
        if candidate is None:
            raise ValueError(f"action {action.ordinal} references an unknown candidate")
        if candidate.domain != action.target_key:
            raise ValueError(
                f"action {action.ordinal} candidate does not match its target"
            )
        bound_candidates.append(candidate)
    primary_digest = action.scope.get("primary_candidate_sha256")
    primary = candidates.get(str(primary_digest))
    if primary is None or primary_digest not in action_candidates:
        raise ValueError(f"action {action.ordinal} primary candidate is not bound")
    expected_source = (
        primary.source_artifact_sha256,
        primary.source_artifact_entity_id,
        primary.source_entity_id,
    )
    if (
        action.source_artifact_sha256,
        action.source_artifact_entity_id,
        action.source_entity_id,
    ) != expected_source:
        raise ValueError(
            f"action {action.ordinal} source does not match its primary candidate"
        )
    expected_scope = {
        "candidate_kind": primary.candidate_kind,
        "candidate_key": primary.candidate_key,
        "source_location": primary.source_location,
        "source_basis": primary.source_basis,
    }
    if any(action.scope.get(key) != value for key, value in expected_scope.items()):
        raise ValueError(
            f"action {action.ordinal} scope does not match its primary candidate"
        )
    canonical_urls = sorted(
        candidate.candidate_key
        for candidate in bound_candidates
        if candidate.candidate_kind == "url"
    )
    expected_canonical_url = None
    if canonical_urls:
        expected_canonical_url = canonical_urls[0]
    if action.scope.get("canonical_url") != expected_canonical_url:
        raise ValueError(
            f"action {action.ordinal} canonical URL is not bound to its candidates"
        )


def _validate_batch_satisfies_call(
    action: InvestigationAction,
    batch: CollectionBatch,
) -> None:
    """Require the returned coverage to name the exact approved call."""

    call = action.capability_call
    matching = tuple(
        coverage
        for coverage in batch.coverage
        if coverage.subject_id == call.subject_id
        and coverage.capability == call.capability
    )
    if len(matching) != 1:
        raise ValueError(
            "collector batch does not contain exactly one coverage record for "
            f"approved capability call {action.ordinal}"
        )
    if batch.observation.id not in matching[0].evidence_ids:
        raise ValueError(
            "collector coverage is not bound to the returned observation for "
            f"approved capability call {action.ordinal}"
        )


def _bind_batch_coverage(
    batch: CollectionBatch,
    action: InvestigationAction,
) -> CollectionBatch:
    """Persist the exact reviewed definition and call on target coverage."""

    call = action.capability_call
    execution_sha256 = call.to_dict()["execution_sha256"]
    reserved = {
        "capability_call_sha256": call.digest,
        "capability_definition_sha256": call.definition_sha256,
        "capability_execution_sha256": execution_sha256,
    }
    bound: list[Coverage] = []
    matched = False
    for coverage_record in batch.coverage:
        bound_record = coverage_record
        if (
            coverage_record.subject_id == call.subject_id
            and coverage_record.capability == call.capability
        ):
            matched = True
            scope = dict(coverage_record.scope)
            collisions = set(scope) & set(reserved)
            if collisions:
                raise ValueError(
                    "collector coverage used reserved capability binding fields: "
                    + ", ".join(sorted(collisions))
                )
            bound_record = replace(
                coverage_record,
                scope={**scope, **reserved},
            )
        bound.append(bound_record)
    if not matched:
        raise ValueError(
            "collector batch does not contain coverage for the approved call"
        )
    return replace(batch, coverage=tuple(bound))


def _failed_action_batch(
    *,
    case_slug: str,
    action: InvestigationAction,
    detail: str,
    attempt_number: int,
    started_at: str,
    finished_at: str,
) -> CollectionBatch:
    """Record a collector exception without turning it into a target claim."""

    call = action.capability_call
    execution_sha256 = call.to_dict()["execution_sha256"]
    outcome = CapabilityOutcome(
        call_sha256=call.digest,
        status="failed",
        detail=detail,
    )
    payload = {
        "schema_version": ARTIFACT_PIVOT_ATTEMPT_SCHEMA,
        "case_slug": case_slug,
        "attempt_number": attempt_number,
        "call": call.to_dict(),
        "outcome": outcome.to_dict(),
    }
    raw_payload = (canonical_json(payload) + "\n").encode("utf-8")
    observation = Observation(
        collector=_FAILED_ACTION_COLLECTOR.name,
        version=_FAILED_ACTION_COLLECTOR.version,
        mode=_FAILED_ACTION_COLLECTOR.mode,
        source_uri=(
            f"urn:resurgam:case:{case_slug}:artifact-pivot-attempt:"
            f"{call.digest}:{attempt_number}"
        ),
        retrieved_at=finished_at,
        raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
        properties={
            "call_sha256": call.digest,
            "definition_sha256": call.definition_sha256,
            "execution_sha256": execution_sha256,
        },
    )
    seed = Entity(
        kind=call.subject_kind,
        key=call.subject_key,
        label=call.subject_key,
        properties={},
    )
    coverage = Coverage(
        subject_id=call.subject_id,
        capability=call.capability,
        status="failed",
        started_at=started_at,
        finished_at=finished_at,
        evidence_ids=(observation.id,),
        scope={
            "approval_required": call.approval_required,
            "attempt_number": attempt_number,
            "capability_call_sha256": call.digest,
            "capability_definition_sha256": call.definition_sha256,
            "capability_execution_sha256": execution_sha256,
            "limits": call.to_dict()["limits"],
            "mode": call.mode,
            "provider": call.provider,
            "risk_class": call.risk_class,
            "target": call.to_dict()["scope"],
            "tool_name": call.tool_name,
            "tool_version": call.tool_version,
        },
        gaps=(detail,),
        details=(
            "The approved artifact-pivot capability call failed before it "
            "returned a valid collection batch. This records the attempt, "
            "not a target claim."
        ),
    )
    return CollectionBatch(
        collector=_FAILED_ACTION_COLLECTOR,
        seed=seed,
        observation=observation,
        coverage=(coverage,),
        raw_payload=raw_payload,
        raw_media_type="application/json",
    )


def _validate_outcomes(
    plan: InvestigationPlan,
    outcomes: Iterable[CapabilityOutcome],
) -> None:
    materialized = tuple(outcomes)
    if len(materialized) != len(plan.actions):
        raise ValueError("capability outcomes do not match the approved action count")
    for action, outcome in zip(plan.actions, materialized, strict=True):
        outcome.validate_call(action.capability_call)


def _next_attempt_number(
    coverage_records: Iterable[Coverage],
    action: InvestigationAction,
) -> int:
    call = action.capability_call
    return 1 + sum(
        1
        for record in coverage_records
        if record.subject_id == call.subject_id
        and record.capability == call.capability
        and _coverage_matches_call(record, call)
    )


def _error_detail(error: BaseException) -> str:
    rendered = f"{type(error).__name__}: {error}"
    cleaned = "".join(
        character
        for character in rendered
        if ord(character) >= 0x20
        and not "\ud800" <= character <= "\udfff"
    ).strip()
    if len(cleaned) > _MAX_DETAIL_CHARACTERS:
        cleaned = cleaned[:_MAX_DETAIL_CHARACTERS] + "…"
    return cleaned or "The collector failed without a message."


def _select_collectors(
    seed_kind: str,
    requested: Iterable[str] | None,
) -> tuple[Collector, ...]:
    return select_collectors(seed_kind, requested)


def _normalize_approved_plan_sha256(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(
            "approved plan must be a lowercase SHA-256 digest, optionally "
            "prefixed with 'sha256:'"
        )
    match = _APPROVAL_SHA256.fullmatch(value)
    if match is None:
        raise ValueError(
            "approved plan must be a lowercase SHA-256 digest, optionally "
            "prefixed with 'sha256:'"
        )
    return match.group(1)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("pivot clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _timestamp_order_key(value: str) -> datetime:
    """Parse an aware ISO timestamp so ordering follows time, not spelling."""

    if not isinstance(value, str):
        raise TypeError("coverage timestamps must be text")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("coverage timestamps must be ISO 8601") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("coverage timestamps must include a UTC offset")
    return parsed


__all__ = [
    "ARTIFACT_PIVOT_PLAN_SCHEMA",
    "ARTIFACT_PIVOT_PUBLICATION_SCHEMA",
    "ARTIFACT_PIVOT_RUN_SCHEMA",
    "CollectorSelector",
    "execute_case_artifact_pivots",
    "plan_case_artifact_pivots",
]
