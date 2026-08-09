"""Pure gap-driven coverage ledger, investigation planning, and reporting.

A :class:`~resurgam.intelligence.model.Coverage` record already states, for one
subject, which capability ran, what scope it declared, and what it did not
examine.  This module is the first component that reads that ledger back: it
computes, per subject, which applicable capabilities are complete, partial,
failed, unavailable, not applicable, or entirely **absent**, turns the open
entries into typed next steps, and projects both into a deterministic report
whose centrepiece is what is not known.

The module is deliberately pure.  It imports no case store, touches no
filesystem, opens no socket, and starts no subprocess.  Its inputs are the
plain mappings returned by ``CaseStore.export_graph()`` and the coverage
records returned by ``CaseStore.list_coverage()``; those are two separate
reads, because the graph export does not contain coverage.

:class:`Planner` is the documented extension point for a model-driven planner.
An adapter that asks a language model what to investigate next conforms to the
same protocol.  Whatever such a planner returns is a *plan*: a proposal about
what to do next.  It is never evidence, it asserts nothing about the target,
and it must still pass the digest gate in
:mod:`resurgam.intelligence.investigation_operations` before anything executes.
The planner shipped here is deterministic and rule-driven.

The names here are intentionally distinct from
:mod:`resurgam.intelligence.pivots`, which exports its own artifact-pivot
``InvestigationPlan``, ``InvestigationAction``, and ``build_investigation_plan``
through the :mod:`resurgam.intelligence` namespace.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, ClassVar, Literal, Protocol, TypeAlias

from resurgam._json import stable_digest
from resurgam.intelligence.capabilities import (
    PROVIDER_KINDS,
    RISK_CLASSES,
    CapabilityCall,
    CapabilityDefinition,
    ProviderKind,
    RetryPolicy,
    RiskClass,
    coverage_snapshot_sha256,
)
from resurgam.intelligence.collectors.osv import osv_package_coordinates
from resurgam.intelligence.model import Coverage, Subject

COVERAGE_LEDGER_SCHEMA = "resurgam.coverage-ledger.v1"
INVESTIGATION_STEP_SCHEMA = "resurgam.investigation-step.v1"
CASE_INVESTIGATION_PLAN_SCHEMA = "resurgam.case-investigation-plan.v1"
INVESTIGATION_REPORT_SCHEMA = "resurgam.investigation-report.v1"
INVESTIGATION_REQUEST_SCHEMA = "resurgam.investigation-request.v1"

DEFAULT_MAX_INVESTIGATION_STEPS = 64
DEFAULT_MAX_NETWORK_STEPS = 16
MAX_INVESTIGATION_STEPS = 4_096
MAX_REPORTED_GAPS = 4_096

CapabilityDisposition: TypeAlias = Literal[
    "ready",
    "retryable",
    "blocked",
    "satisfied",
    "unavailable",
    "unsupported",
    "not-applicable",
]
CapabilityStatus: TypeAlias = Literal[
    "complete",
    "partial",
    "failed",
    "unavailable",
    "not-applicable",
    "absent",
]
StepReason: TypeAlias = Literal["absent", "failed"]

# ``complete`` outranks ``partial`` outranks ``failed`` outranks
# ``unavailable`` outranks ``not-applicable``; ``absent`` means no record.
_STATUS_RANK: Mapping[str, int] = MappingProxyType(
    {
        "complete": 0,
        "partial": 1,
        "failed": 2,
        "unavailable": 3,
        "not-applicable": 4,
        "absent": 5,
    }
)
_OPEN_DISPOSITIONS = frozenset({"ready", "retryable"})
_REASON_RANK: Mapping[str, int] = MappingProxyType(
    {"absent": 0, "failed": 1}
)
_UNKNOWN_CASE_SLUG = "CASE"
_MAX_TEXT_BYTES = 8_192
DEFAULT_INVESTIGATION_GOAL = (
    "Improve declared capability coverage for the selected case scope."
)
MAX_IDENTICAL_FAILED_ATTEMPTS = 2
_EMPTY_COVERAGE_SHA256 = coverage_snapshot_sha256(())

UNROUTED_KIND_NOTE = (
    "No built-in capability applies to this entity kind; absence of an open "
    "item does not mean it was examined."
)
# ``unavailable`` is deliberately not an open status: the provider could not
# run in the recording environment, so a proposed step would fail identically
# every time.  The report lists these separately instead, so the open count
# never has to understate what is unknown.
UNAVAILABLE_CAPABILITY_NOTE = (
    "The capability could not run in the recording environment, so it is not "
    "planned as a next step; the subject was not examined for it."
)
BLOCKED_CAPABILITY_NOTE = (
    "The registered fixed execution profile cannot make progress from the "
    "recorded outcome. Change the capability profile or limits before retrying."
)


def _validate_text(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value or value != value.strip():
        raise ValueError(f"{field_name} must be non-empty canonical text")
    if any(ord(character) < 0x20 for character in value):
        raise ValueError(f"{field_name} cannot contain control characters")
    if any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError(f"{field_name} cannot contain Unicode surrogates")
    if len(value.encode("utf-8")) > _MAX_TEXT_BYTES:
        raise ValueError(f"{field_name} exceeds {_MAX_TEXT_BYTES} UTF-8 bytes")


def _validate_identifier(value: Any, field_name: str) -> None:
    _validate_text(value, field_name)
    rendered = str(value)
    if rendered != rendered.lower():
        raise ValueError(f"{field_name} must be lowercase")
    if any(character.isspace() for character in rendered):
        raise ValueError(f"{field_name} cannot contain whitespace")


@dataclass(frozen=True, slots=True)
class InvestigationRequest:
    """The analyst's bounded question and execution-planning policy.

    An empty capability/provider/risk allowlist means "all registered values";
    it never means an arbitrary value supplied by a planner.  ``target_kind``
    and ``target_key`` are paired and constrain the plan to one exact graph
    subject.  Omitting both retains the original whole-case behaviour.
    """

    goal: str = DEFAULT_INVESTIGATION_GOAL
    target_kind: str | None = None
    target_key: str | None = None
    allowed_capabilities: tuple[str, ...] = ()
    allowed_providers: tuple[str, ...] = ()
    allowed_provider_kinds: tuple[ProviderKind, ...] = (
        "analyzer",
        "collector",
    )
    allowed_risk_classes: tuple[RiskClass, ...] = ()
    max_steps: int = DEFAULT_MAX_INVESTIGATION_STEPS
    max_network_steps: int = DEFAULT_MAX_NETWORK_STEPS
    network_policy: Literal["propose", "deny"] = "propose"
    allow_active: bool = False

    schema_version: ClassVar[str] = INVESTIGATION_REQUEST_SCHEMA

    def __post_init__(self) -> None:
        _validate_text(self.goal, "goal")
        if (self.target_kind is None) != (self.target_key is None):
            raise ValueError("target_kind and target_key must be supplied together")
        if self.target_kind is not None:
            _validate_identifier(self.target_kind, "target_kind")
            _validate_text(self.target_key, "target_key")
        object.__setattr__(
            self,
            "allowed_capabilities",
            _sorted_identifiers(self.allowed_capabilities, "allowed_capabilities"),
        )
        object.__setattr__(
            self,
            "allowed_providers",
            _sorted_texts(self.allowed_providers, "allowed_providers"),
        )
        provider_kinds = _sorted_texts(
            self.allowed_provider_kinds,
            "allowed_provider_kinds",
        )
        if not provider_kinds or not set(provider_kinds) <= PROVIDER_KINDS:
            raise ValueError("allowed_provider_kinds contains an unsupported kind")
        object.__setattr__(self, "allowed_provider_kinds", provider_kinds)
        risks = _sorted_texts(
            self.allowed_risk_classes,
            "allowed_risk_classes",
        )
        if not set(risks) <= RISK_CLASSES:
            raise ValueError("allowed_risk_classes contains an unsupported class")
        object.__setattr__(self, "allowed_risk_classes", risks)
        _validate_step_limit(self.max_steps, "max_steps")
        _validate_network_step_limit(self.max_network_steps)
        if self.network_policy not in {"propose", "deny"}:
            raise ValueError("network_policy must be 'propose' or 'deny'")
        if type(self.allow_active) is not bool:
            raise TypeError("allow_active must be a boolean")

    @property
    def target_subject_id(self) -> str | None:
        if self.target_kind is None:
            return None
        assert self.target_key is not None
        return Subject(self.target_kind, self.target_key).id

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def allows(self, route: CapabilityRoute) -> bool:
        if self.allowed_capabilities and route.capability not in self.allowed_capabilities:
            return False
        if self.allowed_providers and route.provider not in self.allowed_providers:
            return False
        if route.provider_kind not in self.allowed_provider_kinds:
            return False
        if self.allowed_risk_classes and route.risk_class not in self.allowed_risk_classes:
            return False
        if self.network_policy == "deny" and route.network_required:
            return False
        if route.risk_class == "active" and not self.allow_active:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "goal": self.goal,
            "target_kind": self.target_kind,
            "target_key": self.target_key,
            "target_subject_id": self.target_subject_id,
            "allowed_capabilities": list(self.allowed_capabilities),
            "allowed_providers": list(self.allowed_providers),
            "allowed_provider_kinds": list(self.allowed_provider_kinds),
            "allowed_risk_classes": list(self.allowed_risk_classes),
            "max_steps": self.max_steps,
            "max_network_steps": self.max_network_steps,
            "network_policy": self.network_policy,
            "allow_active": self.allow_active,
        }


# Compatibility name retained while pivots migrate to the shared contract.
CapabilityRoute = CapabilityDefinition


# The single declarative table of what can be known about what.  Every
# ``capability`` here is the verbatim string emitted by the named provider;
# ``tests/test_intelligence_investigation.py`` runs the collectors against
# fakes and fails if either side drifts, because a typo would silently make a
# completed capability look absent forever.
CAPABILITY_ROUTES: tuple[CapabilityRoute, ...] = (
    CapabilityRoute(
        capability="analysis.resurgam.static",
        subject_kind="artifact",
        provider="resurgam.static",
        provider_kind="analyzer",
        tool_name="analysis.artifact",
        tool_version="5",
        mode="derived",
        risk_class="offline",
        network_required=False,
        approval_required=False,
        retry_policy="scope-change",
        max_attempts=1,
        command_template="resurgam artifact analyse {key} --case {case}",
        rationale=(
            "Offline header inventory and bounded strings are the base layer "
            "every other artifact question builds on."
        ),
        limits={
            "max_output_bytes": 64 * 1024 * 1024,
            "max_processes": 64,
            "memory_bytes": 1024 * 1024 * 1024,
            "timeout_milliseconds": 60_000,
        },
        scope_template={
            "contact": "local-artifact",
            "subject_kind": "artifact",
            "target": "{key}",
        },
        satisfied_by=("analysis.resurgam.native-inventory",),
    ),
    CapabilityRoute(
        capability="certificate.transparency-enumeration",
        subject_kind="domain",
        provider="certificate-transparency",
        provider_kind="collector",
        tool_name="certificate.transparency-crtsh",
        tool_version="1",
        mode="passive",
        risk_class="scope-expansion",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=2,
        command_template=(
            "resurgam collect domain {key} --case {case} "
            "--collector certificate-transparency"
        ),
        rationale=(
            "Certificate logs record issuance for a name and its subdomains "
            "without contacting the domain itself."
        ),
        limits={
            "max_domain_entities": 4_096,
            "max_entries": 2_000,
            "max_issuer_name_bytes": 512,
            "max_name_bytes": 253,
            "max_names_per_entry": 256,
            "max_response_bytes": 8 * 1024 * 1024,
            "max_same_origin_redirects": 0,
            "requests": 2,
        },
        scope_template={
            "contact_hosts": ["crt.sh"],
            "queries": ["apex", "wildcard-subdomain"],
            "subject_kind": "domain",
            "target": "{key}",
        },
    ),
    CapabilityRoute(
        capability="dns.resolve-addresses",
        subject_kind="domain",
        provider="dns",
        provider_kind="collector",
        tool_name="dns.system-resolver",
        tool_version="1",
        mode="passive",
        risk_class="resolver-query",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=MAX_IDENTICAL_FAILED_ATTEMPTS,
        command_template=(
            "resurgam collect domain {key} --case {case} --collector dns"
        ),
        rationale=(
            "One bounded A/AAAA lookup states whether the reviewed name "
            "currently resolves and to what."
        ),
        limits={"lookups": 1, "record_types": ["A", "AAAA"]},
        scope_template={
            "contact": "system-resolver",
            "record_types": ["A", "AAAA"],
            "subject_kind": "domain",
            "target": "{key}",
        },
    ),
    CapabilityRoute(
        capability="vulnerability.osv-package-query",
        subject_kind="package",
        provider="osv-package",
        provider_kind="collector",
        tool_name="vulnerability.osv-package",
        tool_version="3",
        mode="passive",
        risk_class="third-party-api",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=2,
        command_template=(
            "resurgam collect package {key} --case {case} "
            "--collector osv-package"
        ),
        rationale=(
            "Every artifact analysis produces package identities; asking OSV "
            "which advisories name them is what closes the loop between a "
            "dependency inventory and known vulnerabilities."
        ),
        limits={
            "max_references_per_vulnerability": 64,
            "max_page_token_bytes": 4_096,
            "max_pages": 4,
            "max_response_bytes": 8 * 1024 * 1024,
            "max_same_origin_redirects": 0,
            "max_vulnerabilities": 512,
            "requests": 4,
        },
        scope_template={
            "contact_hosts": ["api.osv.dev"],
            "query": "package-without-version",
            "subject_kind": "package",
            "target": "{key}",
        },
    ),
    CapabilityRoute(
        capability="vulnerability.osv-package-version-query",
        subject_kind="package-version",
        provider="osv-package",
        provider_kind="collector",
        tool_name="vulnerability.osv-package",
        tool_version="3",
        mode="passive",
        risk_class="third-party-api",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=2,
        command_template=(
            "resurgam collect package-version {key} --case {case} "
            "--collector osv-package"
        ),
        rationale=(
            "A version-bound OSV query tests published advisory ranges against "
            "the exact package version represented by this subject."
        ),
        limits={
            "max_references_per_vulnerability": 64,
            "max_page_token_bytes": 4_096,
            "max_pages": 4,
            "max_response_bytes": 8 * 1024 * 1024,
            "max_same_origin_redirects": 0,
            "max_vulnerabilities": 512,
            "requests": 4,
        },
        scope_template={
            "contact_hosts": ["api.osv.dev"],
            "query": "exact-package-version",
            "subject_kind": "package-version",
            "target": "{key}",
        },
    ),
    CapabilityRoute(
        capability="release.github-metadata",
        subject_kind="repository",
        provider="github-releases",
        provider_kind="collector",
        tool_name="release.github",
        tool_version="1",
        mode="passive",
        risk_class="third-party-api",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=2,
        command_template=(
            "resurgam collect repository {key} --case {case} "
            "--collector github-releases"
        ),
        rationale=(
            "Published release and release-asset metadata anchors artifact "
            "provenance to a named repository."
        ),
        limits={"max_releases": 100, "pages": 1},
        scope_template={
            "contact_hosts": ["api.github.com"],
            "endpoint": "public-releases",
            "subject_kind": "repository",
            "target": "{key}",
        },
    ),
    CapabilityRoute(
        capability="vulnerability.osv-record",
        subject_kind="vulnerability",
        provider="osv",
        provider_kind="collector",
        tool_name="vulnerability.osv",
        tool_version="3",
        mode="passive",
        risk_class="third-party-api",
        network_required=True,
        approval_required=True,
        retry_policy="transient",
        max_attempts=2,
        command_template=(
            "resurgam collect vulnerability {key} --case {case} --collector osv"
        ),
        rationale=(
            "The published advisory record supplies the affected package and "
            "reference set behind a vulnerability identifier."
        ),
        limits={
            "max_affected_packages": 2_048,
            "max_aliases": 512,
            "max_references": 2_048,
            "max_response_bytes": 8 * 1024 * 1024,
            "max_same_origin_redirects": 0,
            "requests": 1,
        },
        scope_template={
            "contact_hosts": ["api.osv.dev"],
            "endpoint": "vulnerability-record",
            "subject_kind": "vulnerability",
            "target": "{key}",
        },
    ),
)


def _routes_by_kind(
    routes: Iterable[CapabilityRoute],
) -> Mapping[str, tuple[CapabilityRoute, ...]]:
    materialized = tuple(routes)
    identities = tuple(
        (route.entity_kind, route.capability) for route in materialized
    )
    if len(set(identities)) != len(identities):
        raise ValueError("capability routes must be unique per entity kind")
    if tuple(sorted(identities)) != identities:
        raise ValueError("capability routes must be declared in sorted order")
    grouped: dict[str, list[CapabilityRoute]] = {}
    for route in materialized:
        grouped.setdefault(route.entity_kind, []).append(route)
    return MappingProxyType(
        {kind: tuple(value) for kind, value in sorted(grouped.items())}
    )


CAPABILITY_ROUTES_BY_KIND = _routes_by_kind(CAPABILITY_ROUTES)
CAPABILITY_ROUTES_BY_ID: Mapping[
    tuple[str, str], CapabilityRoute
] = MappingProxyType(
    {
        (route.subject_kind, route.capability): route
        for route in CAPABILITY_ROUTES
    }
)


@dataclass(frozen=True, slots=True)
class CapabilityState:
    """What one declared capability did, or did not, do for one subject."""

    capability: str
    status: CapabilityStatus
    coverage_ids: tuple[str, ...]
    incompatible_coverage_ids: tuple[str, ...]
    gaps: tuple[str, ...]
    provider: str
    provider_kind: ProviderKind
    network_required: bool
    command: str
    disposition: CapabilityDisposition
    retry_policy: RetryPolicy
    attempts: int
    definition_sha256: str
    blocked_reason: str | None = None
    last_finished_at: str | None = None
    temporal_basis: Literal["none", "historical", "artifact-bound"] = "none"

    schema_version: ClassVar[str] = COVERAGE_LEDGER_SCHEMA

    def __post_init__(self) -> None:
        _validate_identifier(self.capability, "capability")
        if self.status not in _STATUS_RANK:
            raise ValueError(f"unsupported capability status: {self.status!r}")
        object.__setattr__(
            self,
            "coverage_ids",
            _sorted_texts(self.coverage_ids, "coverage_ids"),
        )
        object.__setattr__(
            self,
            "incompatible_coverage_ids",
            _sorted_texts(
                self.incompatible_coverage_ids,
                "incompatible_coverage_ids",
            ),
        )
        object.__setattr__(self, "gaps", _sorted_texts(self.gaps, "gaps"))
        _validate_text(self.provider, "provider")
        if self.provider_kind not in PROVIDER_KINDS:
            raise ValueError("provider_kind must be 'collector' or 'analyzer'")
        if type(self.network_required) is not bool:
            raise TypeError("network_required must be a boolean")
        _validate_text(self.command, "command")
        if self.status == "absent" and self.coverage_ids:
            raise ValueError("absent capabilities cannot cite coverage records")
        if set(self.coverage_ids) & set(self.incompatible_coverage_ids):
            raise ValueError("compatible and incompatible coverage cannot overlap")
        if self.disposition not in {
            "ready",
            "retryable",
            "blocked",
            "satisfied",
            "unavailable",
            "unsupported",
            "not-applicable",
        }:
            raise ValueError("unsupported capability disposition")
        if self.retry_policy not in {"never", "transient", "scope-change"}:
            raise ValueError("unsupported retry policy")
        if (
            not isinstance(self.attempts, int)
            or isinstance(self.attempts, bool)
            or self.attempts < 0
        ):
            raise ValueError("attempts must be a non-negative integer")
        _validate_sha256(self.definition_sha256, "definition_sha256")
        if self.disposition == "blocked":
            _validate_text(self.blocked_reason, "blocked_reason")
        elif self.blocked_reason is not None:
            raise ValueError("blocked_reason is only valid for blocked states")
        if self.last_finished_at is not None:
            _validate_text(self.last_finished_at, "last_finished_at")
        if self.temporal_basis not in {"none", "historical", "artifact-bound"}:
            raise ValueError("unsupported temporal_basis")
        if (self.last_finished_at is None) != (self.temporal_basis == "none"):
            raise ValueError(
                "temporal_basis must disclose whether a compatible run exists"
            )

    @property
    def is_open(self) -> bool:
        return self.disposition in _OPEN_DISPOSITIONS

    @property
    def is_unknown(self) -> bool:
        return self.disposition not in {"satisfied", "not-applicable"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "status": self.status,
            "coverage_ids": list(self.coverage_ids),
            "incompatible_coverage_ids": list(self.incompatible_coverage_ids),
            "gaps": list(self.gaps),
            "provider": self.provider,
            "provider_kind": self.provider_kind,
            "network_required": self.network_required,
            "command": self.command,
            "disposition": self.disposition,
            "retry_policy": self.retry_policy,
            "attempts": self.attempts,
            "definition_sha256": self.definition_sha256,
            "blocked_reason": self.blocked_reason,
            "last_finished_at": self.last_finished_at,
            "temporal_basis": self.temporal_basis,
        }


@dataclass(frozen=True, slots=True)
class SubjectCoverage:
    """Every applicable capability for one subject, in capability order."""

    subject_id: str
    subject_kind: str
    subject_key: str
    entity_ids: tuple[str, ...]
    capabilities: tuple[CapabilityState, ...]

    def __post_init__(self) -> None:
        _validate_text(self.subject_id, "subject_id")
        _validate_identifier(self.subject_kind, "subject_kind")
        _validate_text(self.subject_key, "subject_key")
        object.__setattr__(
            self,
            "entity_ids",
            _sorted_texts(self.entity_ids, "entity_ids"),
        )
        capabilities = tuple(self.capabilities)
        if any(
            not isinstance(state, CapabilityState) for state in capabilities
        ):
            raise TypeError("capabilities must contain CapabilityState records")
        names = tuple(state.capability for state in capabilities)
        if tuple(sorted(set(names))) != names:
            raise ValueError("capabilities must be unique and sorted")
        object.__setattr__(self, "capabilities", capabilities)

    @property
    def open_capabilities(self) -> tuple[CapabilityState, ...]:
        return tuple(state for state in self.capabilities if state.is_open)

    @property
    def complete_capabilities(self) -> tuple[CapabilityState, ...]:
        return tuple(
            state for state in self.capabilities if state.status == "complete"
        )

    @property
    def unavailable_capabilities(self) -> tuple[CapabilityState, ...]:
        """Capabilities that could not run in the recording environment.

        These are deliberately **not** open: re-planning a step whose provider
        is missing would propose an action that fails identically every time.
        They are still unknowns, so the report lists them separately rather
        than letting them vanish between ``complete`` and ``absent``.
        """

        return tuple(
            state
            for state in self.capabilities
            if state.status == "unavailable"
        )

    @property
    def blocked_capabilities(self) -> tuple[CapabilityState, ...]:
        return tuple(
            state
            for state in self.capabilities
            if state.disposition == "blocked"
        )

    @property
    def unsupported_capabilities(self) -> tuple[CapabilityState, ...]:
        return tuple(
            state
            for state in self.capabilities
            if state.disposition == "unsupported"
        )

    @property
    def is_fully_covered(self) -> bool:
        return bool(self.capabilities) and all(
            state.disposition in {"satisfied", "not-applicable"}
            for state in self.capabilities
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_id": self.subject_id,
            "subject_kind": self.subject_kind,
            "subject_key": self.subject_key,
            "entity_ids": list(self.entity_ids),
            "capabilities": [state.to_dict() for state in self.capabilities],
            "open_capabilities": [
                state.capability for state in self.open_capabilities
            ],
        }


@dataclass(frozen=True, slots=True)
class UnroutedKind:
    """One entity kind present in the graph that no capability route covers.

    A kind without a route produces no subject entry and therefore no open
    capability, which would otherwise read as "nothing left to investigate"
    for a surface nothing has ever examined.  Recording the kind and its
    counts turns that silence into a disclosed unknown.
    """

    kind: str
    entity_count: int
    subject_count: int

    schema_version: ClassVar[str] = COVERAGE_LEDGER_SCHEMA

    def __post_init__(self) -> None:
        _validate_text(self.kind, "kind")
        for field_name in ("entity_count", "subject_count"):
            value = getattr(self, field_name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{field_name} must be an integer")
            if value < 1:
                raise ValueError(f"{field_name} must be positive")
        if self.subject_count > self.entity_count:
            raise ValueError("subject_count cannot exceed entity_count")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "entity_count": self.entity_count,
            "subject_count": self.subject_count,
        }


@dataclass(frozen=True, slots=True)
class CoverageLedger:
    """The complete applicable-capability state of one graph snapshot."""

    subjects: tuple[SubjectCoverage, ...]
    graph_sha256: str
    coverage_sha256: str = _EMPTY_COVERAGE_SHA256
    case_slug: str = _UNKNOWN_CASE_SLUG
    unrouted_kinds: tuple[UnroutedKind, ...] = ()

    schema_version: ClassVar[str] = COVERAGE_LEDGER_SCHEMA

    def __post_init__(self) -> None:
        subjects = tuple(self.subjects)
        if any(
            not isinstance(subject, SubjectCoverage) for subject in subjects
        ):
            raise TypeError("subjects must contain SubjectCoverage records")
        identifiers = tuple(subject.subject_id for subject in subjects)
        if tuple(sorted(set(identifiers))) != identifiers:
            raise ValueError("subjects must be unique and sorted by subject_id")
        object.__setattr__(self, "subjects", subjects)
        _validate_sha256(self.graph_sha256, "graph_sha256")
        _validate_sha256(self.coverage_sha256, "coverage_sha256")
        _validate_text(self.case_slug, "case_slug")
        unrouted = tuple(self.unrouted_kinds)
        if any(not isinstance(record, UnroutedKind) for record in unrouted):
            raise TypeError("unrouted_kinds must contain UnroutedKind records")
        kinds = tuple(record.kind for record in unrouted)
        if tuple(sorted(set(kinds))) != kinds:
            raise ValueError("unrouted_kinds must be unique and sorted by kind")
        object.__setattr__(self, "unrouted_kinds", unrouted)

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def open_states(
        self,
    ) -> tuple[tuple[SubjectCoverage, CapabilityState], ...]:
        return tuple(
            (subject, state)
            for subject in self.subjects
            for state in subject.open_capabilities
        )

    def to_dict(self) -> dict[str, Any]:
        states = [
            state for subject in self.subjects for state in subject.capabilities
        ]
        return {
            "schema_version": self.schema_version,
            "case_slug": self.case_slug,
            "graph_sha256": self.graph_sha256,
            "coverage_sha256": self.coverage_sha256,
            "counts": {
                "subjects": len(self.subjects),
                "capabilities": len(states),
                "open_capabilities": sum(1 for state in states if state.is_open),
                "blocked_capabilities": sum(
                    1 for state in states if state.disposition == "blocked"
                ),
                "unsupported_capabilities": sum(
                    1 for state in states if state.disposition == "unsupported"
                ),
                "unknown_capabilities": sum(
                    1 for state in states if state.is_unknown
                ),
                **{
                    status: sum(1 for state in states if state.status == status)
                    for status in sorted(_STATUS_RANK)
                },
                "unrouted_kinds": len(self.unrouted_kinds),
            },
            "subjects": [subject.to_dict() for subject in self.subjects],
            "unrouted_kinds": [
                record.to_dict() for record in self.unrouted_kinds
            ],
        }


@dataclass(frozen=True, slots=True)
class InvestigationStep:
    """One typed, digest-gated next action against an open capability."""

    call: CapabilityCall
    reason: StepReason
    gaps: tuple[str, ...] = ()

    schema_version: ClassVar[str] = INVESTIGATION_STEP_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.call, CapabilityCall):
            raise TypeError("call must be a CapabilityCall")
        if self.reason not in _REASON_RANK:
            raise ValueError("reason must be 'absent' or 'failed'")
        object.__setattr__(self, "gaps", _sorted_texts(self.gaps, "gaps"))

    @property
    def subject_id(self) -> str:
        return self.call.subject_id

    @property
    def subject_kind(self) -> str:
        return self.call.subject_kind

    @property
    def subject_key(self) -> str:
        return self.call.subject_key

    @property
    def capability(self) -> str:
        return self.call.capability

    @property
    def provider(self) -> str:
        return self.call.provider

    @property
    def provider_kind(self) -> ProviderKind:
        return self.call.provider_kind

    @property
    def network_required(self) -> bool:
        return self.call.network_required

    @property
    def approval_required(self) -> bool:
        return self.call.approval_required

    @property
    def command(self) -> str:
        return self.call.command

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def sort_key(self) -> tuple[Any, ...]:
        # Reason first (absent before partial before failed), then offline
        # before network so cheap steps precede anything that leaves the host,
        # then the plan's declared provider_kind/capability/subject ordering.
        network_rank = 0
        if self.network_required:
            network_rank = 1
        return (
            _REASON_RANK[self.reason],
            network_rank,
            self.provider_kind,
            self.capability,
            self.subject_key,
            self.subject_id,
        )

    def to_dict(self) -> dict[str, Any]:
        call = self.call.to_dict()
        call.pop("schema_version")
        return {
            "schema_version": self.schema_version,
            **call,
            "reason": self.reason,
            "gaps": list(self.gaps),
        }


@dataclass(frozen=True, slots=True)
class CaseInvestigationPlan:
    """An ordered set of steps bound to one ledger and graph snapshot."""

    planner: str
    planner_version: str
    graph_sha256: str
    ledger_digest: str
    coverage_sha256: str
    request: InvestigationRequest
    steps: tuple[InvestigationStep, ...] = ()
    truncated: bool = False
    omitted_by_policy: int = 0
    omitted_by_planner: int = 0
    omitted_by_budget: int = 0

    schema_version: ClassVar[str] = CASE_INVESTIGATION_PLAN_SCHEMA

    def __post_init__(self) -> None:
        _validate_text(self.planner, "planner")
        _validate_text(self.planner_version, "planner_version")
        _validate_sha256(self.graph_sha256, "graph_sha256")
        _validate_sha256(self.ledger_digest, "ledger_digest")
        _validate_sha256(self.coverage_sha256, "coverage_sha256")
        if not isinstance(self.request, InvestigationRequest):
            raise TypeError("request must be an InvestigationRequest")
        steps = tuple(self.steps)
        if any(not isinstance(step, InvestigationStep) for step in steps):
            raise TypeError("steps must contain InvestigationStep records")
        if len(steps) > MAX_INVESTIGATION_STEPS:
            raise ValueError(f"steps exceeds {MAX_INVESTIGATION_STEPS} records")
        identities = tuple((step.subject_id, step.capability) for step in steps)
        if len(set(identities)) != len(identities):
            raise ValueError("steps must be unique per subject and capability")
        if type(self.truncated) is not bool:
            raise TypeError("truncated must be a boolean")
        for field_name in (
            "omitted_by_policy",
            "omitted_by_planner",
            "omitted_by_budget",
        ):
            value = getattr(self, field_name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer")
        if self.truncated != (self.omitted_by_budget > 0):
            raise ValueError("truncated must reflect omitted_by_budget")
        object.__setattr__(self, "steps", steps)

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    @property
    def network_steps(self) -> tuple[InvestigationStep, ...]:
        return tuple(step for step in self.steps if step.network_required)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "planner": self.planner,
            "planner_version": self.planner_version,
            "graph_sha256": self.graph_sha256,
            "ledger_digest": self.ledger_digest,
            "coverage_sha256": self.coverage_sha256,
            "request": self.request.to_dict(),
            "request_digest": self.request.digest,
            "truncated": self.truncated,
            "omitted_by_policy": self.omitted_by_policy,
            "omitted_by_planner": self.omitted_by_planner,
            "omitted_by_budget": self.omitted_by_budget,
            "counts": {
                "steps": len(self.steps),
                "network_steps": len(self.network_steps),
                **{
                    f"{kind}_steps": sum(
                        1 for step in self.steps if step.provider_kind == kind
                    )
                    for kind in sorted(PROVIDER_KINDS)
                },
            },
            "steps": [step.to_dict() for step in self.steps],
        }


class Planner(Protocol):
    """The investigation-planning extension point.

    An implementation receives the computed ledger and the graph snapshot it
    was derived from, and returns proposed steps.  A deterministic rule-driven
    planner and a model-driven planner are interchangeable here; neither
    produces evidence, and both are gated on the plan digest before execution.
    """

    name: str
    version: str

    def propose(
        self,
        ledger: CoverageLedger,
        graph: Mapping[str, Any],
        request: InvestigationRequest,
    ) -> tuple[InvestigationStep, ...]: ...


class CoverageGapPlanner:
    """Emit one step for every open capability the ledger recorded."""

    name = "coverage-gap"
    version = "1"

    def propose(
        self,
        ledger: CoverageLedger,
        graph: Mapping[str, Any],
        request: InvestigationRequest,
    ) -> tuple[InvestigationStep, ...]:
        if not isinstance(ledger, CoverageLedger):
            raise TypeError("ledger must be a CoverageLedger")
        _mapping(graph, "graph")
        if not isinstance(request, InvestigationRequest):
            raise TypeError("request must be an InvestigationRequest")
        versioned_packages = _fully_version_resolved_package_subject_ids(graph)
        steps = [
            _canonical_step(ledger.case_slug, subject, state)
            for subject, state in ledger.open_states
            if _request_allows_state(request, subject, state)
            and not (
                subject.subject_kind == "package"
                and subject.subject_id in versioned_packages
            )
        ]
        return tuple(sorted(steps, key=lambda step: step.sort_key))


def _canonical_step(
    case_slug: str,
    subject: SubjectCoverage,
    state: CapabilityState,
) -> InvestigationStep:
    route = CAPABILITY_ROUTES_BY_ID.get(
        (subject.subject_kind, state.capability)
    )
    if route is None:
        raise ValueError("open capability has no registered route")
    if state.definition_sha256 != route.digest:
        raise ValueError("coverage state definition fingerprint is stale")
    if state.disposition not in _OPEN_DISPOSITIONS:
        raise ValueError("only ready or retryable capability states can be planned")
    if state.status not in _REASON_RANK:
        raise ValueError("open capability has no executable step reason")
    call = route.bind(
        case_slug=case_slug,
        subject_id=subject.subject_id,
        subject_key=subject.subject_key,
    )
    return InvestigationStep(
        call=call,
        reason=state.status,  # type: ignore[arg-type]
        gaps=state.gaps,
    )


def _request_allows_state(
    request: InvestigationRequest,
    subject: SubjectCoverage,
    state: CapabilityState,
) -> bool:
    route = CAPABILITY_ROUTES_BY_ID.get(
        (subject.subject_kind, state.capability)
    )
    if route is None or not request.allows(route):
        return False
    target = request.target_subject_id
    return target is None or subject.subject_id == target


def _resolve_request(
    request: InvestigationRequest | None,
    *,
    max_steps: int | None,
    max_network_steps: int | None,
) -> InvestigationRequest:
    if request is not None:
        if not isinstance(request, InvestigationRequest):
            raise TypeError("request must be an InvestigationRequest")
        if max_steps is not None and max_steps != request.max_steps:
            raise ValueError("max_steps conflicts with the InvestigationRequest")
        if (
            max_network_steps is not None
            and max_network_steps != request.max_network_steps
        ):
            raise ValueError(
                "max_network_steps conflicts with the InvestigationRequest"
            )
        return request
    selected_max_steps = max_steps
    if selected_max_steps is None:
        selected_max_steps = DEFAULT_MAX_INVESTIGATION_STEPS
    selected_max_network_steps = max_network_steps
    if selected_max_network_steps is None:
        selected_max_network_steps = DEFAULT_MAX_NETWORK_STEPS
    return InvestigationRequest(
        max_steps=selected_max_steps,
        max_network_steps=selected_max_network_steps,
    )


def _validate_request_against_registry(
    request: InvestigationRequest,
    graph: Mapping[str, Any],
) -> None:
    capabilities = {route.capability for route in CAPABILITY_ROUTES}
    providers = {route.provider for route in CAPABILITY_ROUTES}
    unknown_capabilities = set(request.allowed_capabilities) - capabilities
    if unknown_capabilities:
        raise ValueError(
            "request allows unknown capabilities: "
            + ", ".join(sorted(unknown_capabilities))
        )
    unknown_providers = set(request.allowed_providers) - providers
    if unknown_providers:
        raise ValueError(
            "request allows unknown providers: "
            + ", ".join(sorted(unknown_providers))
        )
    if request.target_subject_id is not None:
        assert request.target_kind is not None
        assert request.target_key is not None
        present = any(
            record.get("kind") == request.target_kind
            and record.get("key") == request.target_key
            for record in _graph_records(graph, "entities")
        )
        if not present:
            raise ValueError("investigation target is not present in the case graph")


def _validate_planner_steps(
    proposed: tuple[InvestigationStep, ...],
    *,
    allowed: tuple[InvestigationStep, ...],
    ledger: CoverageLedger,
    request: InvestigationRequest,
) -> None:
    canonical = {
        (step.subject_id, step.capability): step for step in allowed
    }
    seen: set[tuple[str, str]] = set()
    for step in proposed:
        identity = (step.subject_id, step.capability)
        if identity in seen:
            raise ValueError("planner returned a duplicate subject capability")
        seen.add(identity)
        expected = canonical.get(identity)
        if expected is None:
            raise ValueError(
                "planner proposed a capability outside the open request scope"
            )
        if step != expected:
            raise ValueError(
                "planner changed a registered capability call; provider, tool "
                "version, mode, risk, approval, command, limits, scope, and "
                "fingerprints must match exactly"
            )
        validate_investigation_step(step, ledger=ledger, request=request)


def validate_investigation_step(
    step: InvestigationStep,
    *,
    ledger: CoverageLedger,
    request: InvestigationRequest,
) -> None:
    """Revalidate one planned step against the registry, ledger, and request."""

    if not isinstance(step, InvestigationStep):
        raise TypeError("step must be an InvestigationStep")
    if not isinstance(ledger, CoverageLedger):
        raise TypeError("ledger must be a CoverageLedger")
    if not isinstance(request, InvestigationRequest):
        raise TypeError("request must be an InvestigationRequest")
    route = CAPABILITY_ROUTES_BY_ID.get((step.subject_kind, step.capability))
    if route is None:
        raise ValueError("step has no registered capability definition")
    route.validate_call(step.call)
    subject = next(
        (
            item
            for item in ledger.subjects
            if item.subject_id == step.subject_id
        ),
        None,
    )
    if subject is None:
        raise ValueError("step target is outside the case coverage ledger")
    state = next(
        (
            item
            for item in subject.capabilities
            if item.capability == step.capability
        ),
        None,
    )
    if state is None or not state.is_open:
        raise ValueError("step does not correspond to an open capability state")
    if not _request_allows_state(request, subject, state):
        raise ValueError("step target or provider is outside request policy")
    if step != _canonical_step(ledger.case_slug, subject, state):
        raise ValueError("step is not the canonical call for its open ledger state")


def _fully_version_resolved_package_subject_ids(
    graph: Mapping[str, Any],
) -> frozenset[str]:
    """Return packages whose observed use is represented only by exact versions."""

    entities = {
        str(record["id"]): record
        for record in _graph_records(graph, "entities")
        if isinstance(record.get("id"), str)
    }
    version_ids = {
        identifier
        for identifier, record in entities.items()
        if record.get("kind") == "package-version"
    }
    package_ids = {
        identifier
        for identifier, record in entities.items()
        if record.get("kind") == "package" and isinstance(record.get("key"), str)
    }
    versioned_package_ids: set[str] = set()
    unresolved_use_package_ids: set[str] = set()
    for relationship in _graph_records(graph, "relationships"):
        predicate = relationship.get("predicate")
        target_id = str(relationship.get("target_id"))
        if predicate in {
            "declares-dependency",
            "depends-on",
            "locks-dependency",
        } and target_id in package_ids:
            unresolved_use_package_ids.add(target_id)
        if predicate != "has-version":
            continue
        source = entities.get(str(relationship.get("source_id")))
        if source is None or target_id not in version_ids:
            continue
        if source.get("kind") != "package" or not isinstance(source.get("key"), str):
            continue
        versioned_package_ids.add(str(relationship.get("source_id")))
    package_subjects = {
        Subject("package", str(entities[identifier]["key"])).id
        for identifier in versioned_package_ids - unresolved_use_package_ids
    }
    return frozenset(package_subjects)


def build_coverage_ledger(
    graph: Mapping[str, Any],
    coverage_records: Iterable[Coverage | Mapping[str, Any]] = (),
) -> CoverageLedger:
    """Compute applicable-capability state for every subject in one graph.

    ``graph`` is a ``CaseStore.export_graph()`` document and
    ``coverage_records`` is a ``CaseStore.list_coverage()`` result; the graph
    export deliberately does not contain coverage, so both are required.  A
    capability with no matching record is ``absent``. When several compatible
    records describe one subject and capability, the latest finished record
    determines the current status and every compatible gap is retained.
    """

    _mapping(graph, "graph")
    coverage_values = tuple(coverage_records)
    observed: dict[tuple[str, str], list[_CoverageEntry]] = {}
    for entry in _coverage_entries(coverage_values):
        observed.setdefault((entry.subject_id, entry.capability), []).append(entry)

    observations = {
        str(record["id"]): record
        for record in _graph_records(graph, "observations")
        if isinstance(record.get("id"), str)
    }
    versioned_package_subjects = _fully_version_resolved_package_subject_ids(graph)

    case_slug = _case_slug(graph)
    identity: dict[str, tuple[str, str]] = {}
    members: dict[str, set[str]] = {}
    unrouted_entities: dict[str, int] = {}
    unrouted_keys: dict[str, set[str]] = {}
    for record in _graph_records(graph, "entities"):
        kind = record.get("kind")
        key = record.get("key")
        identifier = record.get("id")
        if (
            not isinstance(kind, str)
            or not isinstance(key, str)
            or not isinstance(identifier, str)
        ):
            continue
        if kind not in CAPABILITY_ROUTES_BY_KIND:
            # No route means no subject, no capability, and therefore no open
            # item.  Count the kind so the silence is reported instead of
            # reading as coverage.
            unrouted_entities[kind] = unrouted_entities.get(kind, 0) + 1
            unrouted_keys.setdefault(kind, set()).add(key)
            continue
        subject_id = Subject(kind, key).id
        identity[subject_id] = (kind, key)
        members.setdefault(subject_id, set()).add(identifier)

    subjects: list[SubjectCoverage] = []
    for subject_id in sorted(identity):
        kind, key = identity[subject_id]
        states: list[CapabilityState] = []
        for route in CAPABILITY_ROUTES_BY_KIND[kind]:
            candidates = [
                record
                for capability in route.satisfied_by
                for record in observed.get((subject_id, capability), ())
            ]
            expected_call = route.bind(
                case_slug=case_slug,
                subject_id=subject_id,
                subject_key=key,
            )
            matches = [
                record
                for record in candidates
                if _coverage_matches_call(
                    record,
                    route=route,
                    call=expected_call,
                    observations=observations,
                )
            ]
            incompatible = [
                record for record in candidates if record not in matches
            ]
            status: CapabilityStatus = "absent"
            disposition: CapabilityDisposition = "ready"
            blocked_reason: str | None = None
            gaps: tuple[str, ...] = ()
            last_finished_at: str | None = None
            applicability = _route_applicability(
                route,
                key,
                superseded_by_exact_version=(
                    kind == "package"
                    and subject_id in versioned_package_subjects
                ),
            )
            if applicability is not None:
                applicability_disposition, applicability_gap = applicability
                status = "not-applicable"
                disposition = applicability_disposition
                gaps = (applicability_gap,)
            elif matches:
                decisive = max(
                    matches,
                    key=lambda record: (
                        _timestamp_order_key(record.finished_at),
                        _timestamp_order_key(record.started_at),
                        -_STATUS_RANK[record.status],
                        record.id,
                    ),
                )
                status = decisive.status  # type: ignore[assignment]
                last_finished_at = decisive.finished_at
                gaps = tuple(record_gap for record in matches for record_gap in record.gaps)
                disposition, blocked_reason = _coverage_disposition(
                    status=status,
                    attempts=len(matches),
                    route=route,
                )
            temporal_basis: Literal["none", "historical", "artifact-bound"] = "none"
            if last_finished_at is not None:
                temporal_basis = "artifact-bound"
                if route.network_required:
                    temporal_basis = "historical"
            states.append(
                CapabilityState(
                    capability=route.capability,
                    status=status,
                    coverage_ids=tuple(record.id for record in matches),
                    incompatible_coverage_ids=tuple(
                        record.id for record in incompatible
                    ),
                    gaps=gaps,
                    provider=route.provider,
                    provider_kind=route.provider_kind,
                    network_required=route.network_required,
                    command=route.render_command(
                        case_slug=case_slug,
                        subject_key=key,
                    ),
                    disposition=disposition,
                    retry_policy=route.retry_policy,
                    attempts=len(matches),
                    definition_sha256=route.digest,
                    blocked_reason=blocked_reason,
                    last_finished_at=last_finished_at,
                    temporal_basis=temporal_basis,
                )
            )
        subjects.append(
            SubjectCoverage(
                subject_id=subject_id,
                subject_kind=kind,
                subject_key=key,
                entity_ids=tuple(members[subject_id]),
                capabilities=tuple(
                    sorted(states, key=lambda state: state.capability)
                ),
            )
        )

    return CoverageLedger(
        subjects=tuple(subjects),
        graph_sha256=stable_digest(graph),
        coverage_sha256=coverage_snapshot_sha256(coverage_values),
        case_slug=case_slug,
        unrouted_kinds=tuple(
            UnroutedKind(
                kind=kind,
                entity_count=unrouted_entities[kind],
                subject_count=len(unrouted_keys[kind]),
            )
            for kind in sorted(unrouted_entities)
        ),
    )


def build_case_investigation_plan(
    ledger: CoverageLedger,
    graph: Mapping[str, Any],
    *,
    planner: Planner | None = None,
    request: InvestigationRequest | None = None,
    max_steps: int | None = None,
    max_network_steps: int | None = None,
) -> CaseInvestigationPlan:
    """Turn the ledger's open capabilities into a bounded, ordered plan."""

    if not isinstance(ledger, CoverageLedger):
        raise TypeError("ledger must be a CoverageLedger")
    _validate_ledger_graph(ledger, graph)
    selected_request = _resolve_request(
        request,
        max_steps=max_steps,
        max_network_steps=max_network_steps,
    )
    _validate_request_against_registry(selected_request, graph)
    selected = CoverageGapPlanner()
    if planner is not None:
        selected = planner
    name = getattr(selected, "name", None)
    version = getattr(selected, "version", None)
    if not isinstance(name, str) or not isinstance(version, str):
        raise TypeError("planner must declare string name and version fields")
    proposed = tuple(selected.propose(ledger, graph, selected_request))
    if any(not isinstance(step, InvestigationStep) for step in proposed):
        raise TypeError("planner must return InvestigationStep records")
    allowed = CoverageGapPlanner().propose(ledger, graph, selected_request)
    _validate_planner_steps(
        proposed,
        allowed=allowed,
        ledger=ledger,
        request=selected_request,
    )
    budgeted: list[InvestigationStep] = []
    omitted_by_budget = 0
    network_steps = 0
    for step in proposed:
        if len(budgeted) >= selected_request.max_steps:
            omitted_by_budget += 1
            continue
        if step.network_required:
            if network_steps >= selected_request.max_network_steps:
                omitted_by_budget += 1
                continue
            network_steps += 1
        budgeted.append(step)
    all_open = sum(1 for _subject, _state in ledger.open_states)
    omitted_by_policy = max(0, all_open - len(allowed))
    return CaseInvestigationPlan(
        planner=name,
        planner_version=version,
        graph_sha256=ledger.graph_sha256,
        ledger_digest=ledger.digest,
        coverage_sha256=ledger.coverage_sha256,
        request=selected_request,
        steps=tuple(budgeted),
        truncated=omitted_by_budget > 0,
        omitted_by_policy=omitted_by_policy,
        omitted_by_planner=len(allowed) - len(proposed),
        omitted_by_budget=omitted_by_budget,
    )


def build_investigation_report(
    ledger: CoverageLedger,
    graph: Mapping[str, Any],
    coverage_records: Iterable[Coverage | Mapping[str, Any]],
    plan: CaseInvestigationPlan,
) -> dict[str, Any]:
    """Project the ledger, the recorded gaps, and the plan into one document.

    This is a projection, not a narrative.  Every ``unknown`` entry carries the
    coverage identifiers behind it, and every gap string is reproduced exactly
    as the emitting capability wrote it.
    """

    if not isinstance(ledger, CoverageLedger):
        raise TypeError("ledger must be a CoverageLedger")
    if not isinstance(plan, CaseInvestigationPlan):
        raise TypeError("plan must be a CaseInvestigationPlan")
    _validate_ledger_graph(ledger, graph)
    if plan.graph_sha256 != ledger.graph_sha256:
        raise ValueError("plan and ledger describe different graph snapshots")
    if plan.ledger_digest != ledger.digest:
        raise ValueError("plan was produced from a different coverage ledger")
    if plan.coverage_sha256 != ledger.coverage_sha256:
        raise ValueError("plan and ledger describe different coverage snapshots")

    coverage_values = tuple(coverage_records)
    if coverage_snapshot_sha256(coverage_values) != ledger.coverage_sha256:
        raise ValueError(
            "report coverage records describe a different coverage snapshot"
        )
    entries = _coverage_entries(coverage_values)
    recorded_gaps = [
        {
            "subject_id": subject_id,
            "capability": capability,
            "status": status,
            "coverage_ids": [coverage_id],
            "gap": gap,
        }
        for subject_id, capability, gap, coverage_id, status in sorted(
            (
                entry.subject_id,
                entry.capability,
                gap,
                entry.id,
                entry.status,
            )
            for entry in entries
            for gap in entry.gaps
        )
    ]
    open_capabilities = [
        {
            "subject_id": subject.subject_id,
            "subject_kind": subject.subject_kind,
            "subject_key": subject.subject_key,
            **state.to_dict(),
        }
        for subject, state in ledger.open_states
    ]
    unavailable_capabilities = [
        {
            "subject_id": subject.subject_id,
            "subject_kind": subject.subject_kind,
            "subject_key": subject.subject_key,
            **state.to_dict(),
            "note": UNAVAILABLE_CAPABILITY_NOTE,
        }
        for subject in ledger.subjects
        for state in subject.unavailable_capabilities
    ]
    blocked_capabilities = [
        {
            "subject_id": subject.subject_id,
            "subject_kind": subject.subject_kind,
            "subject_key": subject.subject_key,
            **state.to_dict(),
            "note": BLOCKED_CAPABILITY_NOTE,
        }
        for subject in ledger.subjects
        for state in subject.blocked_capabilities
    ]
    unsupported_capabilities = [
        {
            "subject_id": subject.subject_id,
            "subject_kind": subject.subject_kind,
            "subject_key": subject.subject_key,
            **state.to_dict(),
        }
        for subject in ledger.subjects
        for state in subject.unsupported_capabilities
    ]
    known_subjects = [
        {
            "subject_id": subject.subject_id,
            "subject_kind": subject.subject_kind,
            "subject_key": subject.subject_key,
            "entity_ids": list(subject.entity_ids),
            "complete_capabilities": [
                {
                    "capability": state.capability,
                    "coverage_ids": list(state.coverage_ids),
                }
                for state in subject.complete_capabilities
            ],
        }
        for subject in ledger.subjects
    ]
    return {
        "schema_version": INVESTIGATION_REPORT_SCHEMA,
        "case_slug": ledger.case_slug,
        "known": {
            "subjects": known_subjects,
            "entity_counts": _counts(_graph_records(graph, "entities"), "kind"),
            "relationship_counts": _counts(
                _graph_records(graph, "relationships"),
                "predicate",
            ),
            "coverage_counts": {
                status: sum(1 for entry in entries if entry.status == status)
                for status in sorted({entry.status for entry in entries})
            },
            "counts": {
                "subjects": len(ledger.subjects),
                "subjects_fully_covered": sum(
                    1 for subject in ledger.subjects if subject.is_fully_covered
                ),
                "coverage_records": len(entries),
            },
        },
        "unknown": {
            "open_capabilities": open_capabilities,
            "unavailable_capabilities": unavailable_capabilities,
            "blocked_capabilities": blocked_capabilities,
            "unsupported_capabilities": unsupported_capabilities,
            "unrouted_kinds": [
                {**record.to_dict(), "note": UNROUTED_KIND_NOTE}
                for record in ledger.unrouted_kinds
            ],
            "recorded_gaps": recorded_gaps[:MAX_REPORTED_GAPS],
            "counts": {
                "open_capabilities": len(open_capabilities),
                "blocked_capabilities": len(blocked_capabilities),
                "unavailable_capabilities": len(unavailable_capabilities),
                "unsupported_capabilities": len(unsupported_capabilities),
                "subjects_with_open_capabilities": sum(
                    1 for subject in ledger.subjects if subject.open_capabilities
                ),
                "recorded_gaps": len(recorded_gaps),
            },
            "truncated": len(recorded_gaps) > MAX_REPORTED_GAPS,
        },
        "next_actions": {
            "planner": plan.planner,
            "planner_version": plan.planner_version,
            "request": plan.request.to_dict(),
            "request_digest": plan.request.digest,
            "truncated": plan.truncated,
            "omitted_by_policy": plan.omitted_by_policy,
            "omitted_by_planner": plan.omitted_by_planner,
            "omitted_by_budget": plan.omitted_by_budget,
            "steps": [step.to_dict() for step in plan.steps],
        },
        "provenance": {
            "graph_sha256": ledger.graph_sha256,
            "ledger_digest": ledger.digest,
            "coverage_sha256": ledger.coverage_sha256,
            "plan_digest": plan.digest,
            "observations": _observation_provenance(graph),
        },
    }


@dataclass(frozen=True, slots=True)
class _CoverageEntry:
    id: str
    subject_id: str
    capability: str
    status: str
    started_at: str
    finished_at: str
    evidence_ids: tuple[str, ...]
    gaps: tuple[str, ...]
    scope: Mapping[str, Any]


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


def _coverage_entries(
    values: Iterable[Coverage | Mapping[str, Any]],
) -> tuple[_CoverageEntry, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError("coverage_records must be an iterable of records")
    entries: dict[str, _CoverageEntry] = {}
    for value in values:
        if isinstance(value, Coverage):
            entry = _CoverageEntry(
                id=value.id,
                subject_id=value.subject_id,
                capability=value.capability,
                status=str(value.status),
                started_at=value.started_at,
                finished_at=value.finished_at,
                evidence_ids=tuple(value.evidence_ids),
                gaps=tuple(value.gaps),
                scope=value.scope,
            )
        elif isinstance(value, Mapping):
            entry = _CoverageEntry(
                id=str(value["id"]),
                subject_id=str(value["subject_id"]),
                capability=str(value["capability"]),
                status=str(value["status"]),
                started_at=str(value["started_at"]),
                finished_at=str(value["finished_at"]),
                evidence_ids=tuple(
                    str(identifier)
                    for identifier in _array(value["evidence_ids"], "evidence_ids")
                ),
                gaps=tuple(
                    str(gap) for gap in _array(value.get("gaps", ()), "gaps")
                ),
                scope=_mapping(value["scope"], "scope"),
            )
        else:
            raise TypeError("coverage_records must contain Coverage records")
        if entry.status not in _STATUS_RANK or entry.status == "absent":
            raise ValueError(f"unsupported coverage status: {entry.status!r}")
        entries.setdefault(entry.id, entry)
    return tuple(
        sorted(
            entries.values(),
            key=lambda entry: (entry.subject_id, entry.capability, entry.id),
        )
    )


def _observation_provenance(graph: Mapping[str, Any]) -> list[dict[str, Any]]:
    counts: dict[tuple[str, str, str], int] = {}
    for record in _graph_records(graph, "observations"):
        identity = (
            str(record.get("collector")),
            str(record.get("version")),
            str(record.get("mode")),
        )
        counts[identity] = counts.get(identity, 0) + 1
    return [
        {
            "collector": collector,
            "version": version,
            "mode": mode,
            "observations": counts[(collector, version, mode)],
        }
        for collector, version, mode in sorted(counts)
    ]


def _coverage_disposition(
    *,
    status: CapabilityStatus,
    attempts: int,
    route: CapabilityRoute,
) -> tuple[CapabilityDisposition, str | None]:
    if status == "complete":
        return "satisfied", None
    if status == "not-applicable":
        return "not-applicable", None
    if status == "unavailable":
        return "unavailable", None
    if status == "partial":
        return (
            "blocked",
            "A partial result already used this fixed registered profile; "
            "repeating identical limits cannot close its declared gaps.",
        )
    if status == "failed":
        if route.retry_policy == "transient" and attempts < route.max_attempts:
            return "retryable", None
        return (
            "blocked",
            "The identical registered profile exhausted its bounded retry policy.",
        )
    return "ready", None


def _coverage_matches_call(
    entry: _CoverageEntry,
    *,
    route: CapabilityRoute,
    call: CapabilityCall,
    observations: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Accept exact coordinator fingerprints or strict legacy tool metadata."""

    definition = entry.scope.get("capability_definition_sha256")
    call_sha256 = entry.scope.get("capability_call_sha256")
    execution = entry.scope.get("capability_execution_sha256")
    if any(value is not None for value in (definition, call_sha256, execution)):
        return (
            definition == route.digest
            and call_sha256 == call.digest
            and execution == call.to_dict()["execution_sha256"]
        )
    return any(
        observation.get("collector") == route.tool_name
        and observation.get("version") == route.tool_version
        and observation.get("mode") == route.mode
        for identifier in entry.evidence_ids
        if (observation := observations.get(identifier)) is not None
    )


def _route_applicability(
    route: CapabilityRoute,
    subject_key: str,
    *,
    superseded_by_exact_version: bool,
) -> tuple[CapabilityDisposition, str] | None:
    if superseded_by_exact_version and route.provider == "osv-package":
        return (
            "not-applicable",
            (
                "Versionless OSV discovery is superseded by a linked exact "
                "package-version subject in this graph."
            ),
        )
    if route.provider != "osv-package":
        return None
    try:
        osv_package_coordinates(
            subject_key,
            require_version=route.subject_kind == "package-version",
        )
    except (TypeError, ValueError) as error:
        return "unsupported", f"OSV route is unsupported: {error}"
    return None


def _counts(
    records: tuple[Mapping[str, Any], ...],
    field_name: str,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        value = record.get(field_name)
        if isinstance(value, str):
            counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _validate_ledger_graph(
    ledger: CoverageLedger,
    graph: Mapping[str, Any],
) -> None:
    _mapping(graph, "graph")
    if stable_digest(graph) != ledger.graph_sha256:
        raise ValueError("ledger and graph describe different graph snapshots")


def _graph_records(
    graph: Mapping[str, Any],
    field_name: str,
) -> tuple[Mapping[str, Any], ...]:
    value = graph.get(field_name, ())
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"graph {field_name} must be an array")
    return tuple(record for record in value if isinstance(record, Mapping))


def _case_slug(graph: Mapping[str, Any]) -> str:
    case = graph.get("case")
    if case is None:
        return _UNKNOWN_CASE_SLUG
    if not isinstance(case, Mapping):
        raise TypeError("graph case must be an object")
    slug = case.get("slug")
    if slug is None:
        return _UNKNOWN_CASE_SLUG
    if not isinstance(slug, str) or not slug:
        raise ValueError("graph case slug must be non-empty text")
    return slug


def _validate_step_limit(value: Any, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be an integer")
    if not 1 <= value <= MAX_INVESTIGATION_STEPS:
        raise ValueError(
            f"{field_name} must be between 1 and {MAX_INVESTIGATION_STEPS}"
        )
    return value


def _validate_network_step_limit(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("max_network_steps must be an integer")
    if not 0 <= value <= MAX_INVESTIGATION_STEPS:
        raise ValueError(
            "max_network_steps must be between 0 and "
            f"{MAX_INVESTIGATION_STEPS}"
        )
    return value


def _validate_sha256(value: Any, field_name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")


def _sorted_texts(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    for item in value:
        _validate_text(item, field_name)
    return tuple(sorted(set(value)))


def _sorted_identifiers(value: Any, field_name: str) -> tuple[str, ...]:
    rendered = _sorted_texts(value, field_name)
    for item in rendered:
        _validate_identifier(item, field_name)
    return rendered


def _mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    return value


def _array(value: Any, field_name: str) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    return tuple(value)


__all__ = [
    "BLOCKED_CAPABILITY_NOTE",
    "CAPABILITY_ROUTES",
    "CAPABILITY_ROUTES_BY_ID",
    "CAPABILITY_ROUTES_BY_KIND",
    "CASE_INVESTIGATION_PLAN_SCHEMA",
    "COVERAGE_LEDGER_SCHEMA",
    "DEFAULT_INVESTIGATION_GOAL",
    "DEFAULT_MAX_INVESTIGATION_STEPS",
    "DEFAULT_MAX_NETWORK_STEPS",
    "INVESTIGATION_REPORT_SCHEMA",
    "INVESTIGATION_REQUEST_SCHEMA",
    "INVESTIGATION_STEP_SCHEMA",
    "MAX_INVESTIGATION_STEPS",
    "UNAVAILABLE_CAPABILITY_NOTE",
    "UNROUTED_KIND_NOTE",
    "CapabilityRoute",
    "CapabilityState",
    "CaseInvestigationPlan",
    "CoverageGapPlanner",
    "CoverageLedger",
    "InvestigationRequest",
    "InvestigationStep",
    "Planner",
    "SubjectCoverage",
    "UnroutedKind",
    "build_case_investigation_plan",
    "build_coverage_ledger",
    "build_investigation_report",
    "validate_investigation_step",
]
