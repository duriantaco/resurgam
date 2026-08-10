"""Case-bound orchestration for the gap-driven investigation harness.

The ledger, planner, and report live in :mod:`investigation` and never touch a
case.  This module is the single mutation boundary: it reads the graph and the
coverage ledger from one snapshot, requires the exact plan digest that was
approved, executes only registered collectors for the steps the plan proposed,
and commits every successful batch in one transaction bound to the planned
graph and complete coverage-snapshot digests.

A stale plan is rejected, never silently refreshed.  In this version only
collector steps execute; analyser steps are returned as deferred work with the
command that performs them, and that limitation is disclosed as a gap on the
harness coverage record the run writes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from resurgam._json import canonical_json
from resurgam.intelligence.capabilities import CapabilityOutcome
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.registry import select_collectors
from resurgam.intelligence.investigation import (
    CAPABILITY_ROUTES,
    DEFAULT_MAX_INVESTIGATION_STEPS,
    DEFAULT_MAX_NETWORK_STEPS,
    CaseInvestigationPlan,
    CoverageLedger,
    InvestigationRequest,
    InvestigationStep,
    Planner,
    build_case_investigation_plan,
    build_coverage_ledger,
    build_investigation_report,
    validate_investigation_step,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Subject,
)
from resurgam.intelligence.operations import commit_collection_batches

CASE_INVESTIGATION_DOCUMENT_SCHEMA = "resurgam.case-investigation-plan-document.v1"
CASE_INVESTIGATION_RUN_SCHEMA = "resurgam.case-investigation-run.v1"

DEFAULT_MAX_EXECUTED_STEPS = 8
MAX_EXECUTED_STEPS = 64

INVESTIGATION_SUBJECT_KIND = "case-investigation"
INVESTIGATION_CAPABILITY = "investigation.gap-driven-run"

_DEFERRED_REASON = (
    "Analyser steps are not executed by the investigation harness in this "
    "version; run the printed command instead."
)
_REFUSED_REASON = (
    "The step requires network access and the run was not started with "
    "allow_network."
)
_SKIPPED_REASON = (
    "The step was beyond the executed-step bound for this run; re-plan and "
    "run again to continue."
)
_TRUNCATED_GAP = (
    "The approved plan was truncated at its step bound, so it does not list "
    "every open capability in the case."
)

_MAX_DETAIL_CHARACTERS = 512
_SHA256 = re.compile(r"(?:sha256:)?([0-9a-f]{64})\Z")
_HARNESS_COLLECTOR = CollectorMetadata(
    name="analysis.gap-driven-investigation",
    version="1",
    seed_kinds=(INVESTIGATION_SUBJECT_KIND,),
    mode="derived",
    network_required=False,
    description=(
        "Execute approved collector steps derived from the case coverage "
        "ledger and record what was deferred, refused, or failed."
    ),
)
_STEP_OUTCOME_COLLECTOR = CollectorMetadata(
    name="analysis.capability-outcome",
    version="1",
    seed_kinds=tuple(
        sorted({route.subject_kind for route in CAPABILITY_ROUTES})
    ),
    mode="derived",
    network_required=False,
    description=(
        "Record a bounded failed attempt against an approved capability call."
    ),
)
# Registered collectors report their own provider name; the plan names them by
# the registry alias the CLI accepts.
_COLLECTOR_ALIASES: Mapping[str, str] = {
    "certificate.transparency-crtsh": "certificate-transparency",
    "dns.system-resolver": "dns",
    "release.github": "github-releases",
    "vulnerability.osv": "osv",
    "vulnerability.osv-package": "osv-package",
    "web-surface": "web-surface",
}

CollectorSelector = Callable[[str, tuple[str, ...], str | None], tuple[Collector, ...]]


def plan_case_investigation(
    case: CaseStore,
    *,
    planner: Planner | None = None,
    request: InvestigationRequest | None = None,
    max_steps: int | None = None,
    max_network_steps: int | None = None,
) -> dict[str, Any]:
    """Compute the coverage ledger and a digest-gated plan; mutate nothing."""

    _graph, coverage_records, ledger, plan = _current_plan(
        case,
        planner=planner,
        request=request,
        max_steps=max_steps,
        max_network_steps=max_network_steps,
    )
    return {
        "schema_version": CASE_INVESTIGATION_DOCUMENT_SCHEMA,
        "case_slug": case.slug,
        "graph_sha256": ledger.graph_sha256,
        "ledger": ledger.to_dict(),
        "ledger_digest": ledger.digest,
        "coverage_sha256": ledger.coverage_sha256,
        "plan": plan.to_dict(),
        "plan_digest": plan.digest,
        "request": plan.request.to_dict(),
        "request_digest": plan.request.digest,
        "max_steps": plan.request.max_steps,
        "max_network_steps": plan.request.max_network_steps,
        "coverage_records": len(coverage_records),
    }


def report_case_investigation(
    case: CaseStore,
    *,
    planner: Planner | None = None,
    request: InvestigationRequest | None = None,
    max_steps: int | None = None,
    max_network_steps: int | None = None,
) -> dict[str, Any]:
    """Project what is known, what is not known, and what to do next."""

    graph, coverage_records, ledger, plan = _current_plan(
        case,
        planner=planner,
        request=request,
        max_steps=max_steps,
        max_network_steps=max_network_steps,
    )
    return build_investigation_report(ledger, graph, coverage_records, plan)


def run_case_investigation(
    case: CaseStore,
    *,
    plan_digest: str,
    max_steps: int = DEFAULT_MAX_EXECUTED_STEPS,
    plan_max_steps: int = DEFAULT_MAX_INVESTIGATION_STEPS,
    plan_max_network_steps: int = DEFAULT_MAX_NETWORK_STEPS,
    allow_network: bool = False,
    github_token: str | None = None,
    planner: Planner | None = None,
    request: InvestigationRequest | None = None,
    collector_selector: CollectorSelector | None = None,
    clock: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Execute the exact approved plan and record what it could not do.

    ``plan_max_steps`` must match the bound the approved plan was produced
    with, because the plan digest binds the steps it contains.  ``max_steps``
    bounds how many collector steps this single run executes.
    """

    approved = _normalize_digest(plan_digest)
    executed_limit = _validate_executed_limit(max_steps)
    if type(allow_network) is not bool:
        raise TypeError("allow_network must be a boolean")
    selected_clock = _utc_now
    if clock is not None:
        if not callable(clock):
            raise TypeError("clock must be callable")
        selected_clock = clock
    started_at = _render_timestamp(selected_clock())

    _graph, coverage_records, ledger, plan = _current_plan(
        case,
        planner=planner,
        request=request,
        max_steps=plan_max_steps,
        max_network_steps=plan_max_network_steps,
    )
    if plan.digest != approved:
        raise ValueError(
            "case changed since the approved plan was produced; re-run "
            f"investigate plan (current plan is sha256:{plan.digest})"
        )
    if plan.request.network_policy == "deny" and allow_network:
        raise ValueError(
            "approved request denies network calls but this run allows network"
        )
    if github_token is not None and any(
        step.provider == "github-releases" for step in plan.steps
    ):
        raise ValueError(
            "authenticated GitHub mode is not registered in the approved plan"
        )

    deferred: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    runnable: list[InvestigationStep] = []
    for step in plan.steps:
        validate_investigation_step(step, ledger=ledger, request=plan.request)
        if step.provider_kind != "collector":
            deferred.append(
                _step_record(step, outcome="deferred", detail=_DEFERRED_REASON)
            )
        elif step.network_required and not allow_network:
            refused.append(
                _step_record(step, outcome="refused", detail=_REFUSED_REASON)
            )
        else:
            runnable.append(step)
    skipped = [
        _step_record(step, outcome="skipped", detail=_SKIPPED_REASON)
        for step in runnable[executed_limit:]
    ]

    selector = _select_collectors
    if collector_selector is not None:
        if not callable(collector_selector):
            raise TypeError("collector_selector must be callable")
        selector = collector_selector
    prepared = [
        (
            step,
            _collector_for_step(
                step,
                selector=selector,
                github_token=github_token,
                allow_network=allow_network,
            ),
        )
        for step in runnable[:executed_limit]
    ]
    executed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    batches: list[CollectionBatch] = []
    attempt_numbers = {
        (subject.subject_id, state.capability): state.attempts + 1
        for subject in ledger.subjects
        for state in subject.capabilities
    }
    for step, collector in prepared:
        try:
            batch = collector.collect(
                Entity(
                    kind=step.subject_kind,
                    key=step.subject_key,
                    label=step.subject_key,
                    properties={},
                )
            )
            if batch.collector != collector.metadata:
                raise ValueError(
                    "collector returned a batch with different metadata from "
                    "its declared collector"
                )
            _validate_batch_for_step(batch, step)
            batch = _bind_batch_coverage(batch, step)
        except (OSError, TypeError, ValueError) as error:
            detail = _error_detail(error)
            failed.append(_step_record(step, outcome="failed", detail=detail))
            batches.append(
                _failed_step_batch(
                    case_slug=case.slug,
                    step=step,
                    detail=detail,
                    attempt_number=attempt_numbers[
                        (step.subject_id, step.capability)
                    ],
                    started_at=started_at,
                    finished_at=_render_timestamp(selected_clock()),
                )
            )
            continue
        batches.append(batch)
        executed.append(
            _step_record(
                step,
                outcome="executed",
                collector=batch.collector.name,
                collector_version=batch.collector.version,
                observation_id=batch.observation.id,
            )
        )

    finished_at = _render_timestamp(selected_clock())
    outcome = {
        "schema_version": CASE_INVESTIGATION_RUN_SCHEMA,
        "case_slug": case.slug,
        "planner": plan.planner,
        "planner_version": plan.planner_version,
        "graph_sha256": plan.graph_sha256,
        "ledger_digest": plan.ledger_digest,
        "coverage_sha256": plan.coverage_sha256,
        "plan_digest": plan.digest,
        "plan_truncated": plan.truncated,
        "allow_network": allow_network,
        "max_steps": executed_limit,
        "plan_max_steps": plan_max_steps,
        "plan_max_network_steps": plan_max_network_steps,
        "request": plan.request.to_dict(),
        "request_digest": plan.request.digest,
        "executed": executed,
        "failed": failed,
        "deferred": deferred,
        "refused": refused,
        "skipped": skipped,
    }
    harness = _harness_batch(
        case_slug=case.slug,
        outcome=outcome,
        plan=plan,
        started_at=started_at,
        finished_at=finished_at,
    )
    receipts = commit_collection_batches(
        case,
        (*batches, harness),
        expected_graph_sha256=plan.graph_sha256,
        expected_coverage_sha256=plan.coverage_sha256,
    )
    with case.transaction():
        committed_graph = case.export_graph()
        committed_coverage = case.list_coverage()
    after = build_coverage_ledger(committed_graph, committed_coverage)
    return {
        **outcome,
        "coverage": [record.to_dict() for record in harness.coverage],
        "receipts": list(receipts),
        "ledger_before": ledger.to_dict(),
        "ledger_after": after.to_dict(),
        "ledger_digest_before": ledger.digest,
        "ledger_digest_after": after.digest,
        "coverage_records_before": len(coverage_records),
    }


def _current_plan(
    case: CaseStore,
    *,
    planner: Planner | None,
    request: InvestigationRequest | None,
    max_steps: int | None,
    max_network_steps: int | None,
) -> tuple[
    dict[str, Any],
    tuple[Coverage, ...],
    CoverageLedger,
    CaseInvestigationPlan,
]:
    if not isinstance(case, CaseStore):
        raise TypeError("case must be a CaseStore")
    # export_graph() does not contain coverage; read both inside one
    # transaction so the ledger describes a single consistent snapshot.
    with case.transaction():
        graph = case.export_graph()
        coverage_records = case.list_coverage()
    ledger = build_coverage_ledger(graph, coverage_records)
    plan = build_case_investigation_plan(
        ledger,
        graph,
        planner=planner,
        request=request,
        max_steps=max_steps,
        max_network_steps=max_network_steps,
    )
    return graph, coverage_records, ledger, plan


def _collector_for_step(
    step: InvestigationStep,
    *,
    selector: CollectorSelector,
    github_token: str | None,
    allow_network: bool,
) -> Collector:
    selected = tuple(selector(step.subject_kind, (step.provider,), github_token))
    if len(selected) != 1:
        raise ValueError(
            f"collector selector returned {len(selected)} collectors for "
            f"{step.provider!r}; expected exactly one"
        )
    collector = selected[0]
    if collector.metadata.name != step.call.tool_name:
        raise ValueError(
            "collector selector returned a tool that does not match the "
            f"planned tool {step.call.tool_name!r}"
        )
    if collector.metadata.version != step.call.tool_version:
        raise ValueError(
            "collector version does not match the approved capability call"
        )
    if collector.metadata.mode != step.call.mode:
        raise ValueError(
            "collector mode does not match the approved capability call"
        )
    if collector.metadata.network_required != step.network_required:
        raise ValueError(
            "collector network declaration does not match the approved call"
        )
    if _COLLECTOR_ALIASES.get(collector.metadata.name) != step.provider:
        raise ValueError(
            "collector selector returned a collector that does not match the "
            f"planned provider {step.provider!r}"
        )
    if step.subject_kind not in collector.metadata.seed_kinds:
        raise ValueError(
            f"collector {step.provider!r} does not support seed kind "
            f"{step.subject_kind!r}"
        )
    if collector.metadata.network_required and not allow_network:
        raise ValueError(
            f"collector {step.provider!r} requires network access that this "
            "run did not allow"
        )
    return collector


def _validate_batch_for_step(
    batch: CollectionBatch,
    step: InvestigationStep,
) -> None:
    if batch.seed.kind != step.subject_kind or batch.seed.key != step.subject_key:
        raise ValueError("collector batch seed does not match the approved target")
    if len(batch.coverage) != 1:
        raise ValueError(
            "collector batch must contain exactly one coverage record for the "
            "approved capability and target"
        )
    record = batch.coverage[0]
    if (
        record.subject_id != step.subject_id
        or record.capability != step.capability
    ):
        raise ValueError(
            "collector batch did not account for the approved capability and target"
        )


def _bind_batch_coverage(
    batch: CollectionBatch,
    step: InvestigationStep,
) -> CollectionBatch:
    call_document = step.call.to_dict()
    record = batch.coverage[0]
    scope = dict(record.scope)
    reserved = {
        "capability_call_sha256": step.call.digest,
        "capability_definition_sha256": step.call.definition_sha256,
        "capability_execution_sha256": call_document["execution_sha256"],
    }
    collisions = set(scope) & set(reserved)
    if collisions:
        raise ValueError(
            "collector coverage used reserved capability binding fields: "
            + ", ".join(sorted(collisions))
        )
    bound = replace(record, scope={**scope, **reserved})
    return CollectionBatch(
        collector=batch.collector,
        seed=batch.seed,
        observation=batch.observation,
        entities=batch.entities,
        relationships=batch.relationships,
        findings=batch.findings,
        coverage=(bound,),
        raw_payload=batch.raw_payload,
        raw_media_type=batch.raw_media_type,
        warnings=batch.warnings,
        continuation=batch.continuation,
    )


def _failed_step_batch(
    *,
    case_slug: str,
    step: InvestigationStep,
    detail: str,
    attempt_number: int,
    started_at: str,
    finished_at: str,
) -> CollectionBatch:
    payload_document = {
        "schema_version": "resurgam.failed-capability-attempt.v1",
        "case_slug": case_slug,
        "call": step.call.to_dict(),
        "call_sha256": step.call.digest,
        "detail": detail,
        "attempt_number": attempt_number,
        "started_at": started_at,
        "finished_at": finished_at,
    }
    raw_payload = (canonical_json(payload_document) + "\n").encode("utf-8")
    observation = Observation(
        collector=_STEP_OUTCOME_COLLECTOR.name,
        version=_STEP_OUTCOME_COLLECTOR.version,
        mode=_STEP_OUTCOME_COLLECTOR.mode,
        source_uri=(
            f"urn:resurgam:case:{case_slug}:capability-attempt:"
            f"{step.call.digest}:{attempt_number}"
        ),
        retrieved_at=finished_at,
        raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
        properties={
            "call_sha256": step.call.digest,
            "definition_sha256": step.call.definition_sha256,
            "execution_sha256": step.call.to_dict()["execution_sha256"],
        },
    )
    seed = Entity(
        kind=step.subject_kind,
        key=step.subject_key,
        label=step.subject_key,
        properties={},
    )
    coverage = Coverage(
        subject_id=step.subject_id,
        capability=step.capability,
        status="failed",
        started_at=started_at,
        finished_at=finished_at,
        evidence_ids=(observation.id,),
        scope={
            "approval_required": step.call.approval_required,
            "capability_call_sha256": step.call.digest,
            "capability_definition_sha256": step.call.definition_sha256,
            "capability_execution_sha256": step.call.to_dict()[
                "execution_sha256"
            ],
            "limits": step.call.to_dict()["limits"],
            "mode": step.call.mode,
            "provider": step.call.provider,
            "risk_class": step.call.risk_class,
            "target": step.call.to_dict()["scope"],
            "tool_name": step.call.tool_name,
            "tool_version": step.call.tool_version,
            "attempt_number": attempt_number,
        },
        gaps=(detail,),
        details=(
            "The approved capability call failed before it returned a valid "
            "collection batch. This records the attempt, not a target claim."
        ),
    )
    return CollectionBatch(
        collector=_STEP_OUTCOME_COLLECTOR,
        seed=seed,
        observation=observation,
        coverage=(coverage,),
        raw_payload=raw_payload,
        raw_media_type="application/json",
    )


def _harness_batch(
    *,
    case_slug: str,
    outcome: Mapping[str, Any],
    plan: CaseInvestigationPlan,
    started_at: str,
    finished_at: str,
) -> CollectionBatch:
    gaps: list[str] = []
    if plan.truncated:
        gaps.append(_TRUNCATED_GAP)
    for label, records in (
        ("Deferred", outcome["deferred"]),
        ("Refused", outcome["refused"]),
        ("Failed", outcome["failed"]),
        ("Skipped", outcome["skipped"]),
    ):
        for record in records:
            gaps.append(
                f"{label}: {record['capability']} for "
                f"{record['subject_kind']} {record['subject_key']}. "
                f"{record['detail']} Command: {record['command']}"
            )
    status = "complete"
    if gaps:
        status = "partial"
    raw_payload = (canonical_json(outcome) + "\n").encode("utf-8")
    observation = Observation(
        collector=_HARNESS_COLLECTOR.name,
        version=_HARNESS_COLLECTOR.version,
        mode=_HARNESS_COLLECTOR.mode,
        source_uri=f"urn:resurgam:case:{case_slug}:investigation",
        retrieved_at=finished_at,
        raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
        properties={
            "plan_sha256": plan.digest,
            "graph_sha256": plan.graph_sha256,
            "ledger_sha256": plan.ledger_digest,
            "steps_planned": len(plan.steps),
            "steps_executed": len(outcome["executed"]),
        },
    )
    seed = Entity(
        kind=INVESTIGATION_SUBJECT_KIND,
        key=case_slug,
        label=case_slug,
        properties={},
    )
    coverage = Coverage(
        subject_id=Subject(seed.kind, seed.key).id,
        capability=INVESTIGATION_CAPABILITY,
        status=status,
        started_at=started_at,
        finished_at=finished_at,
        evidence_ids=(observation.id,),
        scope={
            "plan_sha256": plan.digest,
            "graph_sha256": plan.graph_sha256,
            "planner": plan.planner,
            "planner_version": plan.planner_version,
            "allow_network": bool(outcome["allow_network"]),
            "max_steps": int(outcome["max_steps"]),
            "steps_planned": len(plan.steps),
            "steps_executed": len(outcome["executed"]),
        },
        gaps=tuple(gaps),
        details=(
            "The gap-driven investigation harness executed "
            f"{len(outcome['executed'])} of {len(plan.steps)} planned steps "
            "for this approved plan. This record accounts for the run itself; "
            "it asserts nothing about the subjects the collectors examined."
        ),
    )
    return CollectionBatch(
        collector=_HARNESS_COLLECTOR,
        seed=seed,
        observation=observation,
        coverage=(coverage,),
        raw_payload=raw_payload,
        raw_media_type="application/json",
    )


def _step_record(step: InvestigationStep, **extra: Any) -> dict[str, Any]:
    """Return the planned step plus this run's outcome fields.

    ``reason`` stays the planner's reason for proposing the step; ``detail``
    carries why this run deferred, refused, skipped, or failed it, so an
    outcome record never contradicts the step schema it embeds.
    """

    outcome_status = extra.pop("outcome", None)
    if outcome_status is not None:
        detail = extra.get("detail")
        if not isinstance(detail, str):
            detail = (
                "The approved capability call completed and returned a valid "
                "collection batch."
            )
        observation_id = extra.get("observation_id")
        normalized_observation_id = None
        if isinstance(observation_id, str):
            normalized_observation_id = observation_id
        outcome = CapabilityOutcome(
            call_sha256=step.call.digest,
            status=outcome_status,
            detail=detail,
            observation_id=normalized_observation_id,
        )
        extra["outcome"] = outcome.to_dict()
    record = step.to_dict()
    collisions = record.keys() & extra.keys()
    if collisions:
        raise ValueError(
            "run outcome fields cannot overwrite planned step fields: "
            + ", ".join(sorted(collisions))
        )
    return {**record, **extra}


def _error_detail(error: BaseException) -> str:
    rendered = f"{type(error).__name__}: {error}"
    cleaned = "".join(
        character
        for character in rendered
        if ord(character) >= 0x20 and not "\ud800" <= character <= "\udfff"
    ).strip()
    if len(cleaned) > _MAX_DETAIL_CHARACTERS:
        cleaned = cleaned[:_MAX_DETAIL_CHARACTERS] + "…"
    return cleaned or "The collector failed without a message."


def _select_collectors(
    seed_kind: str,
    requested: tuple[str, ...],
    github_token: str | None,
) -> tuple[Collector, ...]:
    return select_collectors(seed_kind, requested, github_token=github_token)


def _normalize_digest(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(
            "plan digest must be a lowercase SHA-256 digest, optionally "
            "prefixed with 'sha256:'"
        )
    match = _SHA256.fullmatch(value.strip())
    if match is None:
        raise ValueError(
            "plan digest must be a lowercase SHA-256 digest, optionally "
            "prefixed with 'sha256:'"
        )
    return match.group(1)


def _validate_executed_limit(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("max_steps must be an integer")
    if not 1 <= value <= MAX_EXECUTED_STEPS:
        raise ValueError(f"max_steps must be between 1 and {MAX_EXECUTED_STEPS}")
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("investigation clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = [
    "CASE_INVESTIGATION_DOCUMENT_SCHEMA",
    "CASE_INVESTIGATION_RUN_SCHEMA",
    "DEFAULT_MAX_EXECUTED_STEPS",
    "INVESTIGATION_CAPABILITY",
    "INVESTIGATION_SUBJECT_KIND",
    "MAX_EXECUTED_STEPS",
    "CollectorSelector",
    "plan_case_investigation",
    "report_case_investigation",
    "run_case_investigation",
]
