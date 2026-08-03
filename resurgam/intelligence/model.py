"""Immutable, content-addressed records for technical-intelligence cases."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Literal, TypeAlias
from urllib.parse import urlsplit

from resurgam._json import stable_digest


SCHEMA_NAME = "resurgam.intelligence.case"
SCHEMA_VERSION = 1

ObservationMode: TypeAlias = Literal[
    "passive",
    "authenticated",
    "active",
    "supplied",
    "derived",
]
FindingStatus: TypeAlias = Literal[
    "candidate",
    "confirmed",
    "rejected",
    "resolved",
]
FindingSeverity: TypeAlias = Literal[
    "informational",
    "low",
    "medium",
    "high",
    "critical",
]
JSONValue: TypeAlias = (
    None
    | bool
    | int
    | float
    | str
    | tuple["JSONValue", ...]
    | Mapping[str, "JSONValue"]
)

_OBSERVATION_MODES = frozenset(
    {"passive", "authenticated", "active", "supplied", "derived"}
)
_FINDING_STATUSES = frozenset(
    {"candidate", "confirmed", "rejected", "resolved"}
)
_FINDING_SEVERITIES = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class Entity:
    """A typed graph node identified by its complete canonical content."""

    kind: str
    key: str
    label: str
    properties: Mapping[str, JSONValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_text(self.kind, "kind")
        _validate_text(self.key, "key")
        _validate_text(self.label, "label")
        object.__setattr__(
            self,
            "properties",
            _freeze_properties(self.properties, "properties"),
        )

    @property
    def id(self) -> str:
        return _content_id("entity", self._content())

    def _content(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "key": self.key,
            "label": self.label,
            "properties": _thaw_json(self.properties),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, **self._content()}


@dataclass(frozen=True)
class Relationship:
    """A directed, typed graph edge between two entities."""

    source_id: str
    predicate: str
    target_id: str
    properties: Mapping[str, JSONValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_content_id(self.source_id, "entity", "source_id")
        _validate_text(self.predicate, "predicate")
        _validate_content_id(self.target_id, "entity", "target_id")
        object.__setattr__(
            self,
            "properties",
            _freeze_properties(self.properties, "properties"),
        )

    @property
    def id(self) -> str:
        return _content_id("relationship", self._content())

    def _content(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "predicate": self.predicate,
            "target_id": self.target_id,
            "properties": _thaw_json(self.properties),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, **self._content()}


@dataclass(frozen=True)
class Observation:
    """Provenance for collected or derived evidence, without artifact bytes."""

    collector: str
    version: str
    mode: ObservationMode
    source_uri: str
    retrieved_at: str
    raw_sha256: str
    properties: Mapping[str, JSONValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_text(self.collector, "collector")
        _validate_text(self.version, "version")
        if self.mode not in _OBSERVATION_MODES:
            choices = ", ".join(sorted(_OBSERVATION_MODES))
            raise ValueError(f"mode must be one of: {choices}")
        _validate_source_uri(self.source_uri)
        _validate_retrieved_at(self.retrieved_at)
        if not isinstance(self.raw_sha256, str) or not _SHA256.fullmatch(
            self.raw_sha256
        ):
            raise ValueError("raw_sha256 must be 64 lowercase hexadecimal digits")
        object.__setattr__(
            self,
            "properties",
            _freeze_properties(self.properties, "properties"),
        )

    @property
    def id(self) -> str:
        return _content_id("observation", self._content())

    def _content(self) -> dict[str, Any]:
        return {
            "collector": self.collector,
            "version": self.version,
            "mode": self.mode,
            "source_uri": self.source_uri,
            "retrieved_at": self.retrieved_at,
            "raw_sha256": self.raw_sha256,
            "properties": _thaw_json(self.properties),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, **self._content()}


@dataclass(frozen=True)
class Finding:
    """An assessed claim linked to graph entities and observation evidence."""

    title: str
    category: str
    status: FindingStatus
    severity: FindingSeverity
    entity_ids: Iterable[str]
    evidence_ids: Iterable[str]
    details: str

    def __post_init__(self) -> None:
        _validate_text(self.title, "title")
        _validate_text(self.category, "category")
        if self.status not in _FINDING_STATUSES:
            choices = ", ".join(sorted(_FINDING_STATUSES))
            raise ValueError(f"status must be one of: {choices}")
        if self.severity not in _FINDING_SEVERITIES:
            choices = ", ".join(sorted(_FINDING_SEVERITIES))
            raise ValueError(f"severity must be one of: {choices}")
        object.__setattr__(
            self,
            "entity_ids",
            _normalise_ids(self.entity_ids, "entity", "entity_ids"),
        )
        object.__setattr__(
            self,
            "evidence_ids",
            _normalise_ids(
                self.evidence_ids,
                "observation",
                "evidence_ids",
            ),
        )
        _validate_text(self.details, "details")

    @property
    def id(self) -> str:
        return _content_id("finding", self._content())

    def _content(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "severity": self.severity,
            "entity_ids": list(self.entity_ids),
            "evidence_ids": list(self.evidence_ids),
            "details": self.details,
        }

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, **self._content()}


def _content_id(record_type: str, content: Mapping[str, Any]) -> str:
    digest = stable_digest(
        {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "record_type": record_type,
            "content": dict(content),
        }
    )
    return f"{record_type}_{digest}"


def _validate_content_id(value: Any, prefix: str, field_name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(
        rf"{re.escape(prefix)}_[0-9a-f]{{64}}",
        value,
    ):
        raise ValueError(
            f"{field_name} must be a deterministic {prefix} identifier"
        )


def _normalise_ids(
    values: Iterable[str],
    prefix: str,
    field_name: str,
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be an iterable of identifiers")
    identifiers = tuple(values)
    for identifier in identifiers:
        _validate_content_id(identifier, prefix, field_name)
    if len(set(identifiers)) != len(identifiers):
        raise ValueError(f"{field_name} cannot contain duplicate identifiers")
    return tuple(sorted(identifiers))


def _validate_text(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} cannot be empty")
    if "\x00" in value:
        raise ValueError(f"{field_name} cannot contain a NUL character")
    if _has_unicode_surrogate(value):
        raise ValueError(f"{field_name} cannot contain Unicode surrogates")


def _validate_source_uri(value: Any) -> None:
    _validate_text(value, "source_uri")
    if any(character.isspace() for character in value):
        raise ValueError("source_uri cannot contain whitespace")
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValueError("source_uri must be a valid absolute URI") from error
    if not parsed.scheme:
        raise ValueError("source_uri must be an absolute URI with a scheme")


def _validate_retrieved_at(value: Any) -> None:
    _validate_text(value, "retrieved_at")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(
            "retrieved_at must be an ISO 8601 timestamp"
        ) from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("retrieved_at must include a UTC offset")


def _freeze_properties(
    properties: Mapping[str, JSONValue],
    field_name: str,
) -> Mapping[str, JSONValue]:
    if not isinstance(properties, Mapping):
        raise TypeError(f"{field_name} must be a mapping")
    frozen = _freeze_json(properties, field_name, set())
    if not isinstance(frozen, Mapping):
        raise TypeError(f"{field_name} must be a mapping")
    return frozen


def _freeze_json(value: Any, path: str, active: set[int]) -> JSONValue:
    if value is None or type(value) in {bool, int}:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{path} cannot contain non-finite numbers")
        return value
    if type(value) is str:
        if _has_unicode_surrogate(value):
            raise ValueError(f"{path} cannot contain Unicode surrogates")
        return value
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in active:
            raise ValueError(f"{path} cannot contain a reference cycle")
        active.add(identity)
        try:
            for key in value:
                if type(key) is not str:
                    raise TypeError(f"{path} object keys must be strings")
                if _has_unicode_surrogate(key):
                    raise ValueError(
                        f"{path} object keys cannot contain Unicode surrogates"
                    )
            frozen_mapping = {
                key: _freeze_json(value[key], f"{path}.{key}", active)
                for key in sorted(value)
            }
        finally:
            active.remove(identity)
        return MappingProxyType(frozen_mapping)
    if type(value) in {list, tuple}:
        identity = id(value)
        if identity in active:
            raise ValueError(f"{path} cannot contain a reference cycle")
        active.add(identity)
        try:
            return tuple(
                _freeze_json(item, f"{path}[{index}]", active)
                for index, item in enumerate(value)
            )
        finally:
            active.remove(identity)
    raise TypeError(
        f"{path} contains a non-JSON value of type "
        f"{type(value).__name__}"
    )


def _thaw_json(value: JSONValue) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _thaw_json(value[key])
            for key in sorted(value)
        }
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _has_unicode_surrogate(value: str) -> bool:
    return any("\ud800" <= character <= "\udfff" for character in value)
