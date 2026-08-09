"""Pure planning for artifact-discovered domain and URL pivots.

This module deliberately contains no collector invocation, network client,
filesystem path, subprocess, or case mutation primitive.  It converts already
supplied, provenance-bound candidate records into deterministic typed actions
for the existing DNS and HTTPS-root collectors.  Provider-controlled fields
are bound through the same immutable capability-definition and capability-call
contract used by the general investigation coordinator; artifact provenance
remains an additional, stricter binding here.  A separate orchestrator must
validate the plan digest against current case state and approve any required
action before execution.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, ClassVar, Literal, TypeAlias
from urllib.parse import urlsplit

from resurgam._json import canonical_json, stable_digest
from resurgam.intelligence.capabilities import (
    CapabilityCall,
    CapabilityDefinition,
    RiskClass,
    thaw_json,
)
from resurgam.intelligence.case import safe_case_slug
from resurgam.intelligence.collectors.web_surface import (
    WEB_SURFACE_ACTION_LIMITS,
    WEB_SURFACE_COLLECTOR_VERSION,
)
from resurgam.intelligence.identifiers import normalize_domain, normalize_url
from resurgam.intelligence.investigation import CAPABILITY_ROUTES
from resurgam.intelligence.model import Subject

PIVOT_CANDIDATE_SCHEMA = "resurgam.pivot-candidate.v1"
INVESTIGATION_ACTION_SCHEMA = "resurgam.investigation-action.v1"
INVESTIGATION_PLAN_SCHEMA = "resurgam.investigation-plan.v1"

MAX_PIVOT_CANDIDATES = 2_048
MAX_CANDIDATES_PER_DOMAIN = 256
MAX_INVESTIGATION_ACTIONS = 4_096
MAX_SOURCE_LOCATION_BYTES = 4_096
MAX_SOURCE_BASIS_BYTES = 256
MAX_LIMITS_BYTES = 16 * 1024
MAX_SCOPE_BYTES = 128 * 1024

PivotCandidateKind: TypeAlias = Literal["domain", "url"]
InvestigationCollector: TypeAlias = Literal["dns", "web-surface"]
InvestigationMode: TypeAlias = Literal["passive"]
InvestigationRiskClass: TypeAlias = RiskClass
JSONValue: TypeAlias = (
    None
    | bool
    | int
    | float
    | str
    | tuple["JSONValue", ...]
    | Mapping[str, "JSONValue"]
)

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_MAPPING_KEY = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_SOURCE_BASIS = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_DNS_CAPABILITY = next(
    route
    for route in CAPABILITY_ROUTES
    if route.subject_kind == "domain"
    and route.capability == "dns.resolve-addresses"
    and route.provider == "dns"
)
# HTTPS-root collection is intentionally exposed only through the stricter
# artifact-pivot workflow for now.  It uses the same immutable contract as the
# general investigation registry, but its definition remains local until the
# general harness can enforce this workflow's candidate and direct-contact
# approval bindings.
_WEB_SURFACE_CAPABILITY = CapabilityDefinition(
    capability="web.https-root",
    subject_kind="domain",
    provider="web-surface",
    provider_kind="collector",
    tool_name="web.surface",
    tool_version=WEB_SURFACE_COLLECTOR_VERSION,
    mode="passive",
    risk_class="direct-target",
    network_required=True,
    approval_required=True,
    retry_policy="scope-change",
    max_attempts=2,
    command_template=(
        "resurgam collect domain {key} --case {case} --collector web-surface"
    ),
    rationale=(
        "Inspect one recovered domain's public HTTPS root through the "
        "artifact-bound direct-contact approval workflow."
    ),
    limits=WEB_SURFACE_ACTION_LIMITS,
    scope_template={
        "contact": "direct-target",
        "endpoint": "https-root",
        "subject_kind": "domain",
        "target": "{key}",
    },
)
ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS: Mapping[
    str, CapabilityDefinition
] = MappingProxyType(
    {
        "dns": _DNS_CAPABILITY,
        "web-surface": _WEB_SURFACE_CAPABILITY,
    }
)
_BANNED_ACTION_KEYS = frozenset(
    {
        "argv",
        "command",
        "cwd",
        "environment",
        "executable",
        "host_path",
        "mount",
        "path",
        "shell",
    }
)


@dataclass(frozen=True, slots=True)
class PivotCandidate:
    """One canonical domain or URL recovered from a supplied artifact."""

    source_artifact_sha256: str
    source_artifact_entity_id: str
    source_entity_id: str
    candidate_kind: PivotCandidateKind
    candidate_key: str
    source_location: str
    source_basis: str

    schema_version: ClassVar[str] = PIVOT_CANDIDATE_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.source_artifact_sha256, "source_artifact_sha256")
        _validate_entity_id(
            self.source_artifact_entity_id,
            "source_artifact_entity_id",
        )
        _validate_entity_id(self.source_entity_id, "source_entity_id")
        if self.candidate_kind not in {"domain", "url"}:
            raise ValueError("candidate_kind must be 'domain' or 'url'")
        _validate_canonical_candidate(self.candidate_kind, self.candidate_key)
        _validate_bounded_text(
            self.source_location,
            "source_location",
            MAX_SOURCE_LOCATION_BYTES,
        )
        _validate_bounded_text(
            self.source_basis,
            "source_basis",
            MAX_SOURCE_BASIS_BYTES,
        )
        if _SOURCE_BASIS.fullmatch(self.source_basis) is None:
            raise ValueError("source_basis must be a lowercase dotted identifier")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def domain(self) -> str:
        if self.candidate_kind == "domain":
            return self.candidate_key
        hostname = urlsplit(self.candidate_key).hostname
        if hostname is None:  # Defensive; canonical URL validation already checks this.
            raise ValueError("candidate URL has no hostname")
        return normalize_domain(hostname)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source_artifact_sha256": self.source_artifact_sha256,
            "source_artifact_entity_id": self.source_artifact_entity_id,
            "source_entity_id": self.source_entity_id,
            "candidate_kind": self.candidate_kind,
            "candidate_key": self.candidate_key,
            "source_location": self.source_location,
            "source_basis": self.source_basis,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PivotCandidate:
        record = _record(
            value,
            cls.schema_version,
            {
                "source_artifact_sha256",
                "source_artifact_entity_id",
                "source_entity_id",
                "candidate_kind",
                "candidate_key",
                "source_location",
                "source_basis",
            },
        )
        return cls(
            source_artifact_sha256=record["source_artifact_sha256"],
            source_artifact_entity_id=record["source_artifact_entity_id"],
            source_entity_id=record["source_entity_id"],
            candidate_kind=record["candidate_kind"],
            candidate_key=record["candidate_key"],
            source_location=record["source_location"],
            source_basis=record["source_basis"],
        )


@dataclass(frozen=True, slots=True)
class InvestigationAction:
    """A single typed collector action proposed against a case snapshot."""

    ordinal: int
    case_slug: str
    graph_sha256: str
    source_artifact_sha256: str
    source_artifact_entity_id: str
    source_entity_id: str
    target_kind: str
    target_key: str
    capability: str
    collector: InvestigationCollector
    mode: InvestigationMode
    risk_class: InvestigationRiskClass
    approval_required: bool
    limits: Mapping[str, JSONValue]
    scope: Mapping[str, JSONValue]

    schema_version: ClassVar[str] = INVESTIGATION_ACTION_SCHEMA

    def __post_init__(self) -> None:
        if (
            not isinstance(self.ordinal, int)
            or isinstance(self.ordinal, bool)
            or self.ordinal < 0
        ):
            raise ValueError("ordinal must be a non-negative integer")
        _validate_case_slug(self.case_slug)
        _validate_sha256(self.graph_sha256, "graph_sha256")
        _validate_sha256(self.source_artifact_sha256, "source_artifact_sha256")
        _validate_entity_id(
            self.source_artifact_entity_id,
            "source_artifact_entity_id",
        )
        _validate_entity_id(self.source_entity_id, "source_entity_id")
        if self.target_kind != "domain":
            raise ValueError("investigation actions currently target domains only")
        _validate_concrete_domain(self.target_key)
        definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS.get(self.collector)
        if definition is None:
            raise ValueError("collector must be 'dns' or 'web-surface'")
        call = definition.bind(
            case_slug=self.case_slug,
            subject_id=Subject(self.target_kind, self.target_key).id,
            subject_key=self.target_key,
        )
        definition.validate_call(call)
        if self.capability != call.capability:
            raise ValueError("capability does not match the selected collector")
        if self.mode != call.mode:
            raise ValueError("mode does not match the selected collector")
        if self.risk_class != call.risk_class:
            raise ValueError("risk_class does not match the selected collector")
        if type(self.approval_required) is not bool:
            raise TypeError("approval_required must be a boolean")
        if self.approval_required is not call.approval_required:
            raise ValueError(
                "approval_required does not match the selected collector risk"
            )
        limits = _freeze_mapping(
            self.limits,
            "limits",
            maximum_bytes=MAX_LIMITS_BYTES,
        )
        scope = _freeze_mapping(
            self.scope,
            "scope",
            maximum_bytes=MAX_SCOPE_BYTES,
        )
        if not limits:
            raise ValueError("limits cannot be empty")
        if not scope:
            raise ValueError("scope cannot be empty")
        _reject_action_keys(limits, "limits")
        _reject_action_keys(scope, "scope")
        if canonical_json(_thaw_json(limits)) != canonical_json(
            thaw_json(call.limits)
        ):
            raise ValueError("limits do not match the selected capability definition")
        _validate_action_scope(
            scope,
            target_key=self.target_key,
            call=call,
        )
        object.__setattr__(self, "limits", limits)
        object.__setattr__(self, "scope", scope)

    @property
    def capability_call(self) -> CapabilityCall:
        """Return the exact reviewed call represented by this action."""

        definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS[self.collector]
        call = definition.bind(
            case_slug=self.case_slug,
            subject_id=Subject(self.target_kind, self.target_key).id,
            subject_key=self.target_key,
        )
        definition.validate_call(call)
        return call

    @property
    def call_sha256(self) -> str:
        return self.capability_call.digest

    @property
    def command(self) -> str:
        return self.capability_call.command

    @property
    def network_required(self) -> bool:
        return self.capability_call.network_required

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        call = self.capability_call
        return {
            "schema_version": self.schema_version,
            "ordinal": self.ordinal,
            "case_slug": self.case_slug,
            "graph_sha256": self.graph_sha256,
            "source_artifact_sha256": self.source_artifact_sha256,
            "source_artifact_entity_id": self.source_artifact_entity_id,
            "source_entity_id": self.source_entity_id,
            "target_kind": self.target_kind,
            "target_key": self.target_key,
            "capability": self.capability,
            "collector": self.collector,
            "mode": self.mode,
            "risk_class": self.risk_class,
            "approval_required": self.approval_required,
            "limits": _thaw_json(self.limits),
            "scope": _thaw_json(self.scope),
            "capability_call": call.to_dict(),
            "capability_call_sha256": call.digest,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> InvestigationAction:
        record = _record(
            value,
            cls.schema_version,
            {
                "ordinal",
                "case_slug",
                "graph_sha256",
                "source_artifact_sha256",
                "source_artifact_entity_id",
                "source_entity_id",
                "target_kind",
                "target_key",
                "capability",
                "collector",
                "mode",
                "risk_class",
                "approval_required",
                "limits",
                "scope",
                "capability_call",
                "capability_call_sha256",
            },
        )
        action = cls(
            ordinal=record["ordinal"],
            case_slug=record["case_slug"],
            graph_sha256=record["graph_sha256"],
            source_artifact_sha256=record["source_artifact_sha256"],
            source_artifact_entity_id=record["source_artifact_entity_id"],
            source_entity_id=record["source_entity_id"],
            target_kind=record["target_kind"],
            target_key=record["target_key"],
            capability=record["capability"],
            collector=record["collector"],
            mode=record["mode"],
            risk_class=record["risk_class"],
            approval_required=record["approval_required"],
            limits=_mapping(record["limits"], "limits"),
            scope=_mapping(record["scope"], "scope"),
        )
        encoded_call = CapabilityCall.from_dict(
            _mapping(record["capability_call"], "capability_call")
        )
        _validate_sha256(
            record["capability_call_sha256"],
            "capability_call_sha256",
        )
        if encoded_call.digest != record["capability_call_sha256"]:
            raise ValueError("capability call digest does not match its record")
        if encoded_call != action.capability_call:
            raise ValueError(
                "capability call does not match the selected definition and target"
            )
        return action


@dataclass(frozen=True, slots=True)
class InvestigationPlan:
    """A deterministic ordered set of actions bound to one graph snapshot."""

    case_slug: str
    graph_sha256: str
    candidate_sha256s: tuple[str, ...]
    collectors: tuple[InvestigationCollector, ...]
    actions: tuple[InvestigationAction, ...] = field(default_factory=tuple)

    schema_version: ClassVar[str] = INVESTIGATION_PLAN_SCHEMA

    def __post_init__(self) -> None:
        _validate_case_slug(self.case_slug)
        _validate_sha256(self.graph_sha256, "graph_sha256")
        candidate_sha256s = _digest_tuple(
            self.candidate_sha256s,
            "candidate_sha256s",
        )
        if len(candidate_sha256s) > MAX_PIVOT_CANDIDATES:
            raise ValueError(
                f"candidate_sha256s exceeds {MAX_PIVOT_CANDIDATES} records"
            )
        supplied_collectors = tuple(self.collectors)
        collectors = _collector_names(supplied_collectors)
        if supplied_collectors != collectors:
            raise ValueError(
                "collectors must be unique and use canonical definition order"
            )
        actions = tuple(self.actions)
        if len(actions) > MAX_INVESTIGATION_ACTIONS:
            raise ValueError(f"actions exceeds {MAX_INVESTIGATION_ACTIONS} records")
        if any(not isinstance(action, InvestigationAction) for action in actions):
            raise TypeError("actions must contain InvestigationAction records")
        if tuple(action.ordinal for action in actions) != tuple(range(len(actions))):
            raise ValueError("actions must have contiguous ordered ordinals from zero")
        action_digests = tuple(action.digest for action in actions)
        if len(set(action_digests)) != len(action_digests):
            raise ValueError("actions must have unique digests")
        identities = tuple(
            (action.target_kind, action.target_key, action.collector)
            for action in actions
        )
        if len(set(identities)) != len(identities):
            raise ValueError("actions must have unique target and collector identities")
        candidates = frozenset(candidate_sha256s)
        for action in actions:
            if action.case_slug != self.case_slug:
                raise ValueError("every action must belong to the plan case")
            if action.graph_sha256 != self.graph_sha256:
                raise ValueError("every action must bind the plan graph snapshot")
            if action.collector not in collectors:
                raise ValueError("every action collector must be selected by the plan")
            action_candidates = _scope_candidate_sha256s(action.scope)
            if not action_candidates or not set(action_candidates).issubset(candidates):
                raise ValueError("action candidate_sha256s must be present in the plan")
        object.__setattr__(self, "candidate_sha256s", candidate_sha256s)
        object.__setattr__(self, "collectors", collectors)
        object.__setattr__(self, "actions", actions)

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def approval_required(self) -> bool:
        return any(action.approval_required for action in self.actions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_slug": self.case_slug,
            "graph_sha256": self.graph_sha256,
            "candidate_sha256s": list(self.candidate_sha256s),
            "collectors": list(self.collectors),
            "actions": [
                {
                    "action": action.to_dict(),
                    "action_sha256": action.digest,
                }
                for action in self.actions
            ],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> InvestigationPlan:
        record = _record(
            value,
            cls.schema_version,
            {
                "case_slug",
                "graph_sha256",
                "candidate_sha256s",
                "collectors",
                "actions",
            },
        )
        actions_value = _array(record["actions"], "actions")
        actions: list[InvestigationAction] = []
        for index, action_value in enumerate(actions_value):
            envelope = _exact_mapping(
                action_value,
                f"actions[{index}]",
                {"action", "action_sha256"},
            )
            action = InvestigationAction.from_dict(
                _mapping(envelope["action"], f"actions[{index}].action")
            )
            _validate_sha256(
                envelope["action_sha256"],
                f"actions[{index}].action_sha256",
            )
            if envelope["action_sha256"] != action.digest:
                raise ValueError(f"actions[{index}] digest does not match its record")
            actions.append(action)
        return cls(
            case_slug=record["case_slug"],
            graph_sha256=record["graph_sha256"],
            candidate_sha256s=tuple(
                _array(record["candidate_sha256s"], "candidate_sha256s")
            ),
            collectors=tuple(_array(record["collectors"], "collectors")),
            actions=tuple(actions),
        )


def build_investigation_plan(
    *,
    case_slug: str,
    graph_sha256: str,
    candidates: Iterable[PivotCandidate | Mapping[str, Any]],
    collectors: Iterable[str] = ("dns", "web-surface"),
    already_present: Iterable[tuple[str, str]] = (),
) -> InvestigationPlan:
    """Plan DNS and HTTPS-root pivots without performing either operation.

    ``collectors`` is validated and deduplicated into the fixed definition order.
    ``already_present`` contains canonical ``(domain, collector)`` pairs for
    observations the caller considers satisfied on the selected graph
    snapshot.  Matching actions are omitted; the function never queries a
    case store itself.
    """

    _validate_case_slug(case_slug)
    _validate_sha256(graph_sha256, "graph_sha256")
    materialized = _candidate_records(candidates)
    selected_collectors = _collector_names(collectors)
    present = _already_present_pairs(already_present)

    by_domain: dict[str, list[PivotCandidate]] = {}
    for candidate in materialized:
        domain = candidate.domain
        _validate_concrete_domain(domain)
        group = by_domain.setdefault(domain, [])
        group.append(candidate)
        if len(group) > MAX_CANDIDATES_PER_DOMAIN:
            raise ValueError(
                f"domain {domain!r} exceeds {MAX_CANDIDATES_PER_DOMAIN} candidates"
            )

    actions: list[InvestigationAction] = []
    for domain in sorted(by_domain):
        records = tuple(sorted(by_domain[domain], key=_candidate_sort_key))
        primary = records[0]
        candidate_sha256s = tuple(sorted({item.digest for item in records}))
        canonical_url = next(
            (item.candidate_key for item in records if item.candidate_kind == "url"),
            None,
        )
        for collector in selected_collectors:
            if (domain, collector) in present:
                continue
            definition = ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS[collector]
            call = definition.bind(
                case_slug=case_slug,
                subject_id=Subject("domain", domain).id,
                subject_key=domain,
            )
            scope = {
                "candidate_sha256s": candidate_sha256s,
                "primary_candidate_sha256": primary.digest,
                "candidate_kind": primary.candidate_kind,
                "candidate_key": primary.candidate_key,
                "canonical_url": canonical_url,
                "derived_domain": domain,
                "source_location": primary.source_location,
                "source_basis": primary.source_basis,
                "contact": call.scope["contact"],
                "collector_version": call.tool_version,
            }
            actions.append(
                InvestigationAction(
                    ordinal=len(actions),
                    case_slug=case_slug,
                    graph_sha256=graph_sha256,
                    source_artifact_sha256=primary.source_artifact_sha256,
                    source_artifact_entity_id=primary.source_artifact_entity_id,
                    source_entity_id=primary.source_entity_id,
                    target_kind="domain",
                    target_key=domain,
                    capability=call.capability,
                    collector=collector,  # type: ignore[arg-type]
                    mode=call.mode,  # type: ignore[arg-type]
                    risk_class=call.risk_class,
                    approval_required=call.approval_required,
                    limits=call.limits,
                    scope=scope,
                )
            )

    return InvestigationPlan(
        case_slug=case_slug,
        graph_sha256=graph_sha256,
        candidate_sha256s=tuple(sorted(item.digest for item in materialized)),
        collectors=selected_collectors,
        actions=tuple(actions),
    )


def _candidate_records(
    candidates: Iterable[PivotCandidate | Mapping[str, Any]],
) -> tuple[PivotCandidate, ...]:
    if isinstance(candidates, (str, bytes)) or not isinstance(candidates, Iterable):
        raise TypeError("candidates must be an iterable of candidate records")
    unique: dict[str, PivotCandidate] = {}
    for index, value in enumerate(candidates):
        if index >= MAX_PIVOT_CANDIDATES:
            raise ValueError(f"candidates exceeds {MAX_PIVOT_CANDIDATES} records")
        if isinstance(value, PivotCandidate):
            candidate = value
        elif isinstance(value, Mapping):
            candidate = PivotCandidate.from_dict(value)
        else:
            raise TypeError("candidates must contain PivotCandidate records")
        unique.setdefault(candidate.digest, candidate)
    return tuple(sorted(unique.values(), key=_candidate_sort_key))


def _candidate_sort_key(candidate: PivotCandidate) -> tuple[Any, ...]:
    # Prefer a URL as the representative when available so the action scope
    # retains the exact recovered reference that led to the domain pivot.
    kind_rank = 1
    if candidate.candidate_kind == "url":
        kind_rank = 0
    return (
        kind_rank,
        candidate.candidate_key,
        candidate.source_artifact_sha256,
        candidate.source_artifact_entity_id,
        candidate.source_entity_id,
        candidate.source_location,
        candidate.source_basis,
    )


def _collector_names(values: Iterable[str]) -> tuple[InvestigationCollector, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError("collectors must be an iterable of collector names")
    selected: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise TypeError("collectors must contain strings")
        if value not in ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS:
            raise ValueError("collectors may contain only dns and web-surface")
        selected.add(value)
    return tuple(
        collector  # type: ignore[misc]
        for collector in ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS
        if collector in selected
    )


def _already_present_pairs(
    values: Iterable[tuple[str, str]],
) -> frozenset[tuple[str, str]]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError("already_present must be an iterable of pairs")
    output: set[tuple[str, str]] = set()
    for value in values:
        if not isinstance(value, (list, tuple)) or len(value) != 2:
            raise TypeError("already_present entries must be (domain, collector) pairs")
        domain, collector = value
        _validate_concrete_domain(domain)
        if collector not in ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS:
            raise ValueError("already_present collector must be dns or web-surface")
        output.add((domain, collector))
    return frozenset(output)


def _validate_action_scope(
    scope: Mapping[str, JSONValue],
    *,
    target_key: str,
    call: CapabilityCall,
) -> None:
    expected = {
        "candidate_sha256s",
        "primary_candidate_sha256",
        "candidate_kind",
        "candidate_key",
        "canonical_url",
        "derived_domain",
        "source_location",
        "source_basis",
        "contact",
        "collector_version",
    }
    if set(scope) != expected:
        raise ValueError("scope has invalid fields")
    candidate_sha256s = _scope_candidate_sha256s(scope)
    if not candidate_sha256s:
        raise ValueError("scope candidate_sha256s cannot be empty")
    primary = scope["primary_candidate_sha256"]
    _validate_sha256(primary, "scope.primary_candidate_sha256")
    if primary not in candidate_sha256s:
        raise ValueError("scope primary candidate must be in candidate_sha256s")
    candidate_kind = scope["candidate_kind"]
    candidate_key = scope["candidate_key"]
    if candidate_kind not in {"domain", "url"} or not isinstance(candidate_key, str):
        raise ValueError("scope candidate identity is invalid")
    _validate_canonical_candidate(candidate_kind, candidate_key)
    if _domain_for_candidate(candidate_kind, candidate_key) != target_key:
        raise ValueError("scope candidate does not derive the action target")
    canonical_url = scope["canonical_url"]
    if canonical_url is not None:
        if not isinstance(canonical_url, str):
            raise TypeError("scope canonical_url must be text or null")
        _validate_canonical_candidate("url", canonical_url)
        if _domain_for_candidate("url", canonical_url) != target_key:
            raise ValueError("scope canonical_url does not derive the action target")
    if scope["derived_domain"] != target_key:
        raise ValueError("scope derived_domain must match target_key")
    _validate_bounded_text(
        scope["source_location"],
        "scope.source_location",
        MAX_SOURCE_LOCATION_BYTES,
    )
    _validate_bounded_text(
        scope["source_basis"],
        "scope.source_basis",
        MAX_SOURCE_BASIS_BYTES,
    )
    if _SOURCE_BASIS.fullmatch(str(scope["source_basis"])) is None:
        raise ValueError("scope source_basis must be a lowercase dotted identifier")
    if scope["contact"] != call.scope.get("contact"):
        raise ValueError("scope contact does not match the collector")
    if scope["collector_version"] != call.tool_version:
        raise ValueError("scope collector version does not match the collector")


def _scope_candidate_sha256s(scope: Mapping[str, JSONValue]) -> tuple[str, ...]:
    value = scope.get("candidate_sha256s")
    if not isinstance(value, tuple):
        raise TypeError("scope candidate_sha256s must be an array")
    return _digest_tuple(value, "scope.candidate_sha256s")


def _validate_canonical_candidate(kind: str, key: Any) -> None:
    if not isinstance(key, str):
        raise TypeError("candidate_key must be a string")
    if kind == "domain":
        if normalize_domain(key) != key:
            raise ValueError("domain candidate_key must already be canonical")
        _validate_concrete_domain(key)
        return
    if kind == "url":
        if normalize_url(key) != key:
            raise ValueError("URL candidate_key must already be canonical")
        _validate_concrete_domain(_domain_for_candidate(kind, key))
        return
    raise ValueError("candidate kind is not supported")


def _domain_for_candidate(kind: str, key: str) -> str:
    if kind == "domain":
        return key
    hostname = urlsplit(key).hostname
    if hostname is None:
        raise ValueError("candidate URL has no hostname")
    return normalize_domain(hostname)


def _validate_concrete_domain(value: Any) -> None:
    if not isinstance(value, str):
        raise TypeError("domain must be a string")
    if normalize_domain(value) != value:
        raise ValueError("domain must already be canonical")
    if value.startswith("*."):
        raise ValueError("investigation pivots require a concrete domain")
    if "." not in value:
        raise ValueError("investigation pivots require a fully qualified domain")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return
    raise ValueError("investigation pivots require a domain, not an IP address")


def _validate_case_slug(value: Any) -> None:
    if not isinstance(value, str) or safe_case_slug(value) != value:
        raise ValueError("case_slug must be a canonical safe case slug")


def _validate_sha256(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")


def _validate_entity_id(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or _ENTITY_ID.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a deterministic entity identifier")


def _validate_bounded_text(value: Any, field_name: str, maximum_bytes: int) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value or value != value.strip():
        raise ValueError(f"{field_name} must be non-empty canonical text")
    if any(ord(character) < 0x20 for character in value):
        raise ValueError(f"{field_name} cannot contain control characters")
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError(f"{field_name} cannot contain Unicode surrogates")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise ValueError(f"{field_name} exceeds {maximum_bytes} UTF-8 bytes")


def _digest_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    output = tuple(value)
    for item in output:
        _validate_sha256(item, field_name)
    if tuple(sorted(set(output))) != output:
        raise ValueError(f"{field_name} must contain unique sorted digests")
    return output


def _freeze_mapping(
    value: Any,
    field_name: str,
    *,
    maximum_bytes: int,
) -> Mapping[str, JSONValue]:
    record = _mapping(value, field_name)
    frozen = _freeze_json(record, field_name, depth=0)
    if not isinstance(frozen, Mapping):
        raise TypeError(f"{field_name} must be an object")
    if len(canonical_json(_thaw_json(frozen)).encode("utf-8")) > maximum_bytes:
        raise ValueError(f"{field_name} exceeds {maximum_bytes} canonical JSON bytes")
    return frozen


def _freeze_json(value: Any, field_name: str, *, depth: int) -> JSONValue:
    if depth > 8:
        raise ValueError(f"{field_name} exceeds maximum nesting depth")
    if value is None or type(value) in {bool, int}:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} cannot contain non-finite numbers")
        return value
    if isinstance(value, str):
        _validate_bounded_text(value, field_name, 8_192)
        return value
    if isinstance(value, Mapping):
        items: dict[str, JSONValue] = {}
        for key, item in value.items():
            if not isinstance(key, str) or _MAPPING_KEY.fullmatch(key) is None:
                raise ValueError(
                    f"{field_name} keys must be lowercase dotted identifiers"
                )
            if key in items:
                raise ValueError(f"{field_name} contains duplicate keys")
            items[key] = _freeze_json(item, field_name, depth=depth + 1)
        return MappingProxyType(dict(sorted(items.items())))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item, field_name, depth=depth + 1) for item in value)
    raise TypeError(f"{field_name} contains a non-JSON value")


def _thaw_json(value: JSONValue) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _reject_action_keys(value: JSONValue, field_name: str) -> None:
    pending: list[JSONValue] = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            forbidden = set(item).intersection(_BANNED_ACTION_KEYS)
            if forbidden:
                raise ValueError(
                    f"{field_name} cannot contain executable or path field: "
                    + ", ".join(sorted(forbidden))
                )
            pending.extend(item.values())
        elif isinstance(item, tuple):
            pending.extend(item)


def _record(
    value: Mapping[str, Any],
    schema_version: str,
    fields: set[str],
) -> Mapping[str, Any]:
    record = _mapping(value, "record")
    expected = {"schema_version", *fields}
    observed = set(record)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        raise ValueError("invalid record fields: " + "; ".join(details))
    if record["schema_version"] != schema_version:
        raise ValueError(f"unsupported schema_version: {record['schema_version']!r}")
    return record


def _mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    if any(type(key) is not str for key in value):
        raise TypeError(f"{field_name} keys must be strings")
    return value


def _exact_mapping(
    value: Any,
    field_name: str,
    fields: set[str],
) -> Mapping[str, Any]:
    record = _mapping(value, field_name)
    if set(record) != fields:
        raise ValueError(f"{field_name} has invalid fields")
    return record


def _array(value: Any, field_name: str) -> tuple[Any, ...]:
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    return tuple(value)


__all__ = [
    "ARTIFACT_PIVOT_CAPABILITY_DEFINITIONS",
    "INVESTIGATION_ACTION_SCHEMA",
    "INVESTIGATION_PLAN_SCHEMA",
    "PIVOT_CANDIDATE_SCHEMA",
    "InvestigationAction",
    "InvestigationPlan",
    "PivotCandidate",
    "build_investigation_plan",
]
