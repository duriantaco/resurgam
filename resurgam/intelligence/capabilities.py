"""Pure immutable capability definitions, bound calls, and typed outcomes.

This module is deliberately independent of case storage, collectors, pivots,
and investigation planning.  A definition is the reviewed registry entry.  A
call is produced only by binding that definition to one exact subject, so a
planner cannot independently choose a provider version, mode, risk, command,
limits, or contact scope.  Consumers must additionally check that the subject
is inside their own approved graph/request scope.
"""

from __future__ import annotations

import math
import shlex
import string
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Literal, TypeAlias

from resurgam._json import canonical_json, stable_digest
from resurgam.intelligence.model import Coverage, Subject

CAPABILITY_DEFINITION_SCHEMA = "resurgam.capability-definition.v1"
CAPABILITY_CALL_SCHEMA = "resurgam.capability-call.v1"
CAPABILITY_OUTCOME_SCHEMA = "resurgam.capability-outcome.v1"
COVERAGE_SNAPSHOT_SCHEMA = "resurgam.coverage-snapshot.v1"

ProviderKind: TypeAlias = Literal["collector", "analyzer"]
RiskClass: TypeAlias = Literal[
    "offline",
    "resolver-query",
    "third-party-api",
    "scope-expansion",
    "direct-target",
    "authenticated",
    "active",
]
RetryPolicy: TypeAlias = Literal["never", "transient", "scope-change"]
OutcomeStatus: TypeAlias = Literal[
    "executed",
    "failed",
    "refused",
    "deferred",
    "skipped",
    "blocked",
    "unavailable",
]

PROVIDER_KINDS = frozenset({"collector", "analyzer"})
RISK_CLASSES = frozenset(
    {
        "offline",
        "resolver-query",
        "third-party-api",
        "scope-expansion",
        "direct-target",
        "authenticated",
        "active",
    }
)
RETRY_POLICIES = frozenset({"never", "transient", "scope-change"})
OUTCOME_STATUSES = frozenset(
    {
        "executed",
        "failed",
        "refused",
        "deferred",
        "skipped",
        "blocked",
        "unavailable",
    }
)
_OBSERVATION_ID_PREFIX = "observation_"
_MAX_TEXT_BYTES = 8_192
_MAX_JSON_DEPTH = 64
_MAX_JSON_ENTRIES = 4_096
_MAX_JSON_BYTES = 256 * 1024
_MAX_JSON_KEY_BYTES = 512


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


def _validate_sha256(value: Any, field_name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")


def _freeze_json(
    value: Any,
    field_name: str,
    *,
    depth: int,
    counter: list[int],
) -> Any:
    if depth > _MAX_JSON_DEPTH:
        raise ValueError(f"{field_name} exceeds maximum nesting depth")
    counter[0] += 1
    if counter[0] > _MAX_JSON_ENTRIES:
        raise ValueError(f"{field_name} exceeds maximum entry count")
    if value is None or type(value) in {bool, int}:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} cannot contain non-finite numbers")
        return value
    if isinstance(value, str):
        if any("\ud800" <= character <= "\udfff" for character in value):
            raise ValueError(f"{field_name} cannot contain Unicode surrogates")
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{field_name} keys must be strings")
            if (
                not key
                or key != key.strip()
                or any(ord(character) < 0x20 for character in key)
                or any("\ud800" <= character <= "\udfff" for character in key)
                or len(key.encode("utf-8")) > _MAX_JSON_KEY_BYTES
            ):
                raise ValueError(f"{field_name} contains an invalid object key")
            frozen[key] = _freeze_json(
                item,
                field_name,
                depth=depth + 1,
                counter=counter,
            )
        return MappingProxyType(dict(sorted(frozen.items())))
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_json(
                item,
                field_name,
                depth=depth + 1,
                counter=counter,
            )
            for item in value
        )
    raise TypeError(f"{field_name} must contain only canonical JSON values")


def freeze_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    try:
        frozen = _freeze_json(
            value,
            field_name,
            depth=0,
            counter=[0],
        )
        serialized_bytes = len(
            canonical_json(thaw_json(frozen)).encode("utf-8")
        )
    except RecursionError as error:
        raise ValueError(f"{field_name} exceeds maximum nesting depth") from error
    if serialized_bytes > _MAX_JSON_BYTES:
        raise ValueError(f"{field_name} exceeds maximum serialized size")
    assert isinstance(frozen, Mapping)
    return frozen


def thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(item) for item in value]
    return value


def coverage_snapshot_sha256(
    values: Iterable[Coverage | Mapping[str, Any]],
) -> str:
    """Digest a complete deterministic coverage-table snapshot."""

    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError("coverage snapshot must be an iterable of records")
    records: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    for value in values:
        if isinstance(value, Coverage):
            record = value.to_dict()
        elif isinstance(value, Mapping):
            expected_fields = {
                "id",
                "subject_id",
                "capability",
                "status",
                "started_at",
                "finished_at",
                "evidence_ids",
                "scope",
                "gaps",
                "details",
            }
            if set(value) != expected_fields:
                raise ValueError("coverage snapshot record has invalid fields")
            materialized = Coverage(
                subject_id=value["subject_id"],
                capability=value["capability"],
                status=value["status"],
                started_at=value["started_at"],
                finished_at=value["finished_at"],
                evidence_ids=value["evidence_ids"],
                scope=value["scope"],
                gaps=value["gaps"],
                details=value["details"],
            )
            if value["id"] != materialized.id:
                raise ValueError("coverage snapshot record id does not match its content")
            record = materialized.to_dict()
        else:
            raise TypeError("coverage snapshot contains an unsupported record")
        identifier = record.get("id")
        if not isinstance(identifier, str):
            raise ValueError("coverage snapshot records require string ids")
        if identifier in identifiers:
            raise ValueError("coverage snapshot contains a duplicate record id")
        identifiers.add(identifier)
        records.append(record)
    records.sort(key=lambda record: str(record["id"]))
    return stable_digest(
        {
            "schema_version": COVERAGE_SNAPSHOT_SCHEMA,
            "coverage": records,
        }
    )


def _render_template(value: Any, *, subject_key: str) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _render_template(item, subject_key=subject_key)
            for key, item in value.items()
        }
    if isinstance(value, tuple):
        return [_render_template(item, subject_key=subject_key) for item in value]
    if value == "{key}":
        return subject_key
    return value


def _validate_command_template(value: str) -> None:
    counts = {"case": 0, "key": 0}
    try:
        parsed = tuple(string.Formatter().parse(value))
    except ValueError as error:
        raise ValueError("command_template contains malformed braces") from error
    for literal, field_name, format_spec, conversion in parsed:
        if "{" in literal or "}" in literal:
            raise ValueError(
                "command_template cannot contain escaped or literal braces"
            )
        if field_name is None:
            continue
        if field_name not in counts:
            raise ValueError("command_template contains an unknown format field")
        if format_spec or conversion:
            raise ValueError(
                "command_template fields cannot use conversions or format specs"
            )
        counts[field_name] += 1
    if counts != {"case": 1, "key": 1}:
        raise ValueError(
            "command_template must contain exactly one {key} and one {case} field"
        )


def _validate_scope_template(value: Any) -> None:
    exact_key_leaves = 0

    def visit(item: Any) -> None:
        nonlocal exact_key_leaves
        if isinstance(item, Mapping):
            for key, child in item.items():
                if "{" in key or "}" in key:
                    raise ValueError("scope_template keys cannot contain braces")
                visit(child)
            return
        if isinstance(item, tuple):
            for child in item:
                visit(child)
            return
        if not isinstance(item, str):
            return
        if item == "{key}":
            exact_key_leaves += 1
            return
        if "{" in item or "}" in item:
            raise ValueError(
                "scope_template placeholders must be an exact {key} leaf"
            )

    visit(value)
    if exact_key_leaves != 1:
        raise ValueError(
            "scope_template must contain exactly one exact {key} leaf"
        )


@dataclass(frozen=True, slots=True)
class CapabilityDefinition:
    """One reviewed provider profile in the shared capability registry."""

    capability: str
    subject_kind: str
    provider: str
    provider_kind: ProviderKind
    tool_name: str
    tool_version: str
    mode: str
    risk_class: RiskClass
    network_required: bool
    approval_required: bool
    retry_policy: RetryPolicy
    max_attempts: int
    command_template: str
    rationale: str
    limits: Mapping[str, Any]
    scope_template: Mapping[str, Any]
    satisfied_by: tuple[str, ...] = ()

    schema_version: ClassVar[str] = CAPABILITY_DEFINITION_SCHEMA

    def __post_init__(self) -> None:
        _validate_identifier(self.capability, "capability")
        _validate_identifier(self.subject_kind, "subject_kind")
        _validate_text(self.provider, "provider")
        if self.provider_kind not in PROVIDER_KINDS:
            raise ValueError("provider_kind must be 'collector' or 'analyzer'")
        _validate_text(self.tool_name, "tool_name")
        _validate_text(self.tool_version, "tool_version")
        _validate_text(self.mode, "mode")
        if self.risk_class not in RISK_CLASSES:
            raise ValueError("risk_class is unsupported")
        if type(self.network_required) is not bool:
            raise TypeError("network_required must be a boolean")
        if type(self.approval_required) is not bool:
            raise TypeError("approval_required must be a boolean")
        if self.network_required and not self.approval_required:
            raise ValueError("network capabilities must require approval")
        if self.risk_class == "offline" and self.network_required:
            raise ValueError("offline capabilities cannot require network")
        if self.risk_class != "offline" and not self.network_required:
            raise ValueError("non-offline capabilities must require network")
        if self.retry_policy not in RETRY_POLICIES:
            raise ValueError("retry_policy is unsupported")
        if (
            not isinstance(self.max_attempts, int)
            or isinstance(self.max_attempts, bool)
            or self.max_attempts < 1
        ):
            raise ValueError("max_attempts must be a positive integer")
        _validate_text(self.command_template, "command_template")
        _validate_command_template(self.command_template)
        _validate_text(self.rationale, "rationale")
        limits = freeze_mapping(self.limits, "limits")
        scope = freeze_mapping(self.scope_template, "scope_template")
        if not limits or not scope:
            raise ValueError("limits and scope_template cannot be empty")
        _validate_scope_template(scope)
        object.__setattr__(self, "limits", limits)
        object.__setattr__(self, "scope_template", scope)
        satisfied = tuple(sorted({self.capability, *self.satisfied_by}))
        for capability in satisfied:
            _validate_identifier(capability, "satisfied_by")
        object.__setattr__(self, "satisfied_by", satisfied)

    @property
    def entity_kind(self) -> str:
        """Compatibility alias for the original investigation route name."""

        return self.subject_kind

    @property
    def command(self) -> str:
        """Compatibility alias for the original route template field."""

        return self.command_template

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def render_command(self, *, case_slug: str, subject_key: str) -> str:
        return self.command_template.format(
            case=shlex.quote(case_slug),
            key=shlex.quote(subject_key),
        )

    def bind(
        self,
        *,
        case_slug: str,
        subject_id: str,
        subject_key: str,
    ) -> CapabilityCall:
        expected_subject = Subject(self.subject_kind, subject_key).id
        if subject_id != expected_subject:
            raise ValueError("subject_id does not match the bound kind and key")
        return CapabilityCall(
            case_slug=case_slug,
            subject_id=subject_id,
            subject_kind=self.subject_kind,
            subject_key=subject_key,
            capability=self.capability,
            provider=self.provider,
            provider_kind=self.provider_kind,
            tool_name=self.tool_name,
            tool_version=self.tool_version,
            mode=self.mode,
            risk_class=self.risk_class,
            network_required=self.network_required,
            approval_required=self.approval_required,
            retry_policy=self.retry_policy,
            command=self.render_command(
                case_slug=case_slug,
                subject_key=subject_key,
            ),
            limits=self.limits,
            scope=_render_template(self.scope_template, subject_key=subject_key),
            definition_sha256=self.digest,
        )

    def validate_call(self, call: CapabilityCall) -> None:
        if not isinstance(call, CapabilityCall):
            raise TypeError("call must be a CapabilityCall")
        expected = self.bind(
            case_slug=call.case_slug,
            subject_id=call.subject_id,
            subject_key=call.subject_key,
        )
        if call != expected:
            raise ValueError(
                "capability call does not exactly match its registered definition"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "capability": self.capability,
            "subject_kind": self.subject_kind,
            "provider": self.provider,
            "provider_kind": self.provider_kind,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "mode": self.mode,
            "risk_class": self.risk_class,
            "network_required": self.network_required,
            "approval_required": self.approval_required,
            "retry_policy": self.retry_policy,
            "max_attempts": self.max_attempts,
            "command_template": self.command_template,
            "rationale": self.rationale,
            "limits": thaw_json(self.limits),
            "scope_template": thaw_json(self.scope_template),
            "satisfied_by": list(self.satisfied_by),
        }


@dataclass(frozen=True, slots=True)
class CapabilityCall:
    """One exact subject-bound invocation derived from a definition."""

    case_slug: str
    subject_id: str
    subject_kind: str
    subject_key: str
    capability: str
    provider: str
    provider_kind: ProviderKind
    tool_name: str
    tool_version: str
    mode: str
    risk_class: RiskClass
    network_required: bool
    approval_required: bool
    retry_policy: RetryPolicy
    command: str
    limits: Mapping[str, Any]
    scope: Mapping[str, Any]
    definition_sha256: str

    schema_version: ClassVar[str] = CAPABILITY_CALL_SCHEMA

    def __post_init__(self) -> None:
        _validate_text(self.case_slug, "case_slug")
        _validate_text(self.subject_id, "subject_id")
        _validate_identifier(self.subject_kind, "subject_kind")
        _validate_text(self.subject_key, "subject_key")
        if self.subject_id != Subject(self.subject_kind, self.subject_key).id:
            raise ValueError("subject_id does not match subject_kind and subject_key")
        _validate_identifier(self.capability, "capability")
        _validate_text(self.provider, "provider")
        if self.provider_kind not in PROVIDER_KINDS:
            raise ValueError("provider_kind must be 'collector' or 'analyzer'")
        _validate_text(self.tool_name, "tool_name")
        _validate_text(self.tool_version, "tool_version")
        _validate_text(self.mode, "mode")
        if self.risk_class not in RISK_CLASSES:
            raise ValueError("risk_class is unsupported")
        if type(self.network_required) is not bool:
            raise TypeError("network_required must be a boolean")
        if type(self.approval_required) is not bool:
            raise TypeError("approval_required must be a boolean")
        if self.network_required and not self.approval_required:
            raise ValueError("network capability calls must require approval")
        if self.risk_class == "offline" and self.network_required:
            raise ValueError("offline capability calls cannot require network")
        if self.risk_class != "offline" and not self.network_required:
            raise ValueError("non-offline capability calls must require network")
        if self.retry_policy not in RETRY_POLICIES:
            raise ValueError("retry_policy is unsupported")
        _validate_text(self.command, "command")
        object.__setattr__(self, "limits", freeze_mapping(self.limits, "limits"))
        object.__setattr__(self, "scope", freeze_mapping(self.scope, "scope"))
        _validate_sha256(self.definition_sha256, "definition_sha256")

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        content = {
            "schema_version": self.schema_version,
            "case_slug": self.case_slug,
            "subject_id": self.subject_id,
            "subject_kind": self.subject_kind,
            "subject_key": self.subject_key,
            "capability": self.capability,
            "provider": self.provider,
            "provider_kind": self.provider_kind,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "mode": self.mode,
            "risk_class": self.risk_class,
            "network_required": self.network_required,
            "approval_required": self.approval_required,
            "retry_policy": self.retry_policy,
            "command": self.command,
            "limits": thaw_json(self.limits),
            "scope": thaw_json(self.scope),
            "definition_sha256": self.definition_sha256,
        }
        content["execution_sha256"] = stable_digest(content)
        return content

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> CapabilityCall:
        if not isinstance(value, Mapping):
            raise TypeError("capability call document must be an object")
        expected = {
            "schema_version",
            "case_slug",
            "subject_id",
            "subject_kind",
            "subject_key",
            "capability",
            "provider",
            "provider_kind",
            "tool_name",
            "tool_version",
            "mode",
            "risk_class",
            "network_required",
            "approval_required",
            "retry_policy",
            "command",
            "limits",
            "scope",
            "definition_sha256",
            "execution_sha256",
        }
        if set(value) != expected:
            missing = sorted(expected - set(value))
            extra = sorted(set(value) - expected)
            raise ValueError(
                f"invalid capability call fields; missing={missing}, extra={extra}"
            )
        if value["schema_version"] != cls.schema_version:
            raise ValueError("unsupported capability call schema version")
        supplied_execution = value["execution_sha256"]
        _validate_sha256(supplied_execution, "execution_sha256")
        call = cls(
            case_slug=value["case_slug"],
            subject_id=value["subject_id"],
            subject_kind=value["subject_kind"],
            subject_key=value["subject_key"],
            capability=value["capability"],
            provider=value["provider"],
            provider_kind=value["provider_kind"],
            tool_name=value["tool_name"],
            tool_version=value["tool_version"],
            mode=value["mode"],
            risk_class=value["risk_class"],
            network_required=value["network_required"],
            approval_required=value["approval_required"],
            retry_policy=value["retry_policy"],
            command=value["command"],
            limits=freeze_mapping(value["limits"], "limits"),
            scope=freeze_mapping(value["scope"], "scope"),
            definition_sha256=value["definition_sha256"],
        )
        if call.to_dict()["execution_sha256"] != supplied_execution:
            raise ValueError("capability call execution_sha256 does not match content")
        return call


@dataclass(frozen=True, slots=True)
class CapabilityOutcome:
    """A typed run disposition bound to one exact capability-call digest."""

    call_sha256: str
    status: OutcomeStatus
    detail: str
    observation_id: str | None = None

    schema_version: ClassVar[str] = CAPABILITY_OUTCOME_SCHEMA

    def __post_init__(self) -> None:
        _validate_sha256(self.call_sha256, "call_sha256")
        if self.status not in OUTCOME_STATUSES:
            raise ValueError("unsupported capability outcome status")
        _validate_text(self.detail, "detail")
        if self.status == "executed":
            _validate_observation_id(self.observation_id)
        elif self.observation_id is not None:
            raise ValueError(
                "only executed outcomes may carry an observation_id"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "call_sha256": self.call_sha256,
            "status": self.status,
            "detail": self.detail,
            "observation_id": self.observation_id,
        }

    def validate_call(self, call: CapabilityCall) -> None:
        if not isinstance(call, CapabilityCall):
            raise TypeError("call must be a CapabilityCall")
        if self.call_sha256 != call.digest:
            raise ValueError("capability outcome does not match the supplied call")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> CapabilityOutcome:
        if not isinstance(value, Mapping):
            raise TypeError("capability outcome document must be an object")
        expected = {
            "schema_version",
            "call_sha256",
            "status",
            "detail",
            "observation_id",
        }
        if set(value) != expected:
            missing = sorted(expected - set(value))
            extra = sorted(set(value) - expected)
            raise ValueError(
                f"invalid capability outcome fields; missing={missing}, extra={extra}"
            )
        if value["schema_version"] != cls.schema_version:
            raise ValueError("unsupported capability outcome schema version")
        return cls(
            call_sha256=value["call_sha256"],
            status=value["status"],
            detail=value["detail"],
            observation_id=value["observation_id"],
        )


def _validate_observation_id(value: Any) -> None:
    if not isinstance(value, str) or not value.startswith(_OBSERVATION_ID_PREFIX):
        raise ValueError("executed outcomes require a valid observation_id")
    digest = value.removeprefix(_OBSERVATION_ID_PREFIX)
    if len(digest) != 64 or any(
        character not in "0123456789abcdef" for character in digest
    ):
        raise ValueError("executed outcomes require a valid observation_id")


__all__ = [
    "CAPABILITY_CALL_SCHEMA",
    "CAPABILITY_DEFINITION_SCHEMA",
    "CAPABILITY_OUTCOME_SCHEMA",
    "COVERAGE_SNAPSHOT_SCHEMA",
    "OUTCOME_STATUSES",
    "PROVIDER_KINDS",
    "RETRY_POLICIES",
    "RISK_CLASSES",
    "CapabilityCall",
    "CapabilityDefinition",
    "CapabilityOutcome",
    "OutcomeStatus",
    "ProviderKind",
    "RetryPolicy",
    "RiskClass",
    "coverage_snapshot_sha256",
    "freeze_mapping",
    "thaw_json",
]
