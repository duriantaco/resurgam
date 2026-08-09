"""Bounded technical-lead extraction from an already committed case graph.

This module is deliberately a pure projection.  It does not resolve names,
contact targets, mutate a case, or turn a syntactic match into a finding.  The
only accepted sources are structured iOS ATS exception domains and native
string records directly linked to the selected artifact by the case graph.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Literal
from urllib.parse import urlsplit

from resurgam._json import stable_digest
from resurgam.intelligence.identifiers import normalize_identifier

ARTIFACT_INDICATOR_SCHEMA = "resurgam.artifact-indicator.v1"
ARTIFACT_INDICATORS_SCHEMA = "resurgam.artifact-indicators.v1"

IndicatorKind = Literal["domain", "url"]
IndicatorStatus = Literal["candidate"]

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_URL = re.compile(r"(?i)(?<![a-z0-9+.-])https?://[^\s\x00<>\"'`]+")
_URL_TRAILING_PUNCTUATION = ".,;!?)}"
_SUPPORTED_NATIVE_SOURCES = frozenset({"ghidra", "static"})
_MAX_GRAPH_IDENTIFIER_BYTES = 512
_MAX_GRAPH_PREDICATE_BYTES = 128
_MAX_INDICATOR_KEY_BYTES = 4_096
_INDICATOR_LIMIT_FIELDS = frozenset(
    {
        "max_entities",
        "max_relationships",
        "max_linked_sources",
        "max_values_per_source",
        "max_text_bytes",
        "max_url_matches_per_text",
        "max_candidate_occurrences",
        "max_candidates",
    }
)
_INDICATOR_COUNT_FIELDS = frozenset(
    {
        "entities_examined",
        "relationships_examined",
        "linked_sources",
        "sources_examined",
        "sources_omitted",
        "sources_rejected",
        "native_string_sources",
        "mobile_analysis_sources",
        "values_examined",
        "values_rejected",
        "values_omitted",
        "candidate_occurrences",
        "candidates_emitted",
        "candidates_omitted",
        "candidates_deduplicated",
    }
)
_LOCAL_DOMAIN_SUFFIXES = frozenset(
    {
        "alt",
        "arpa",
        "example",
        "home",
        "home.arpa",
        "internal",
        "invalid",
        "lan",
        "local",
        "localdomain",
        "localhost",
        "onion",
        "test",
    }
)


class ArtifactIndicatorError(ValueError):
    """The supplied graph does not satisfy the extractor's bounded contract."""


@dataclass(frozen=True, slots=True)
class ArtifactIndicatorLimits:
    """Hard resource bounds for one in-memory graph projection."""

    max_entities: int = 100_000
    max_relationships: int = 250_000
    max_linked_sources: int = 4_096
    max_values_per_source: int = 32
    max_text_bytes: int = 4_096
    max_url_matches_per_text: int = 8
    max_candidate_occurrences: int = 20_000
    max_candidates: int = 2_000

    def __post_init__(self) -> None:
        maxima = {
            "max_entities": 1_000_000,
            "max_relationships": 2_000_000,
            "max_linked_sources": 100_000,
            "max_values_per_source": 1_024,
            "max_text_bytes": 65_536,
            "max_url_matches_per_text": 128,
            "max_candidate_occurrences": 200_000,
            "max_candidates": 10_000,
        }
        for name, maximum in maxima.items():
            value = getattr(self, name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= maximum
            ):
                raise ValueError(f"{name} must be between 1 and {maximum}")
        if self.max_candidates > self.max_candidate_occurrences:
            raise ValueError("max_candidates cannot exceed max_candidate_occurrences")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_entities": self.max_entities,
            "max_relationships": self.max_relationships,
            "max_linked_sources": self.max_linked_sources,
            "max_values_per_source": self.max_values_per_source,
            "max_text_bytes": self.max_text_bytes,
            "max_url_matches_per_text": self.max_url_matches_per_text,
            "max_candidate_occurrences": self.max_candidate_occurrences,
            "max_candidates": self.max_candidates,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ArtifactIndicatorLimits:
        record = _strict_mapping(value, "limits")
        if set(record) != _INDICATOR_LIMIT_FIELDS:
            raise ValueError("limits has invalid fields")
        return cls(**record)


@dataclass(frozen=True, slots=True)
class ArtifactIndicator:
    """One source-specific URL or domain lead, never a confirmed observation."""

    artifact_entity_id: str
    kind: IndicatorKind
    key: str
    source_entity_id: str
    source_type: str
    source_location: str
    status: IndicatorStatus = "candidate"

    schema_version: ClassVar[str] = ARTIFACT_INDICATOR_SCHEMA

    def __post_init__(self) -> None:
        for name in (
            "artifact_entity_id",
            "key",
            "source_entity_id",
            "source_type",
            "source_location",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or "\x00" in value:
                raise ValueError(f"{name} must be non-empty text without NUL bytes")
        if self.kind not in {"domain", "url"}:
            raise ValueError("kind must be 'domain' or 'url'")
        if self.status != "candidate":
            raise ValueError("artifact indicators can only have candidate status")
        if self.kind == "domain":
            canonical = _canonical_public_domain(
                self.key,
                _MAX_INDICATOR_KEY_BYTES,
            )
        else:
            canonical = _canonical_public_url(
                self.key,
                _MAX_INDICATOR_KEY_BYTES,
            )
        if canonical != self.key:
            raise ValueError(
                "artifact indicator key must be canonical and eligible for a "
                "reviewed network pivot"
            )

    @property
    def id(self) -> str:
        return "lead_" + stable_digest(self._content())

    def _content(self) -> dict[str, str]:
        return {
            "artifact_entity_id": self.artifact_entity_id,
            "kind": self.kind,
            "key": self.key,
            "status": self.status,
            "source_entity_id": self.source_entity_id,
            "source_type": self.source_type,
            "source_location": self.source_location,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "kind": self.kind,
            "key": self.key,
            "status": self.status,
            "artifact_entity_id": self.artifact_entity_id,
            "source": {
                "entity_id": self.source_entity_id,
                "type": self.source_type,
                "location": self.source_location,
            },
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ArtifactIndicator:
        record = _strict_record(
            value,
            cls.schema_version,
            {
                "id",
                "kind",
                "key",
                "status",
                "artifact_entity_id",
                "source",
            },
        )
        source = _strict_mapping(record["source"], "source")
        if set(source) != {"entity_id", "type", "location"}:
            raise ValueError("source has invalid fields")
        candidate = cls(
            artifact_entity_id=record["artifact_entity_id"],
            kind=record["kind"],
            key=record["key"],
            source_entity_id=source["entity_id"],
            source_type=source["type"],
            source_location=source["location"],
            status=record["status"],
        )
        if record["id"] != candidate.id:
            raise ValueError("artifact indicator id does not match its content")
        return candidate


@dataclass(frozen=True, slots=True)
class ArtifactIndicatorResult:
    """Deterministic bounded output from :func:`extract_artifact_indicators`."""

    artifact_entity_id: str
    candidates: tuple[ArtifactIndicator, ...]
    counts: Mapping[str, int]
    truncated: bool
    limits: ArtifactIndicatorLimits

    schema_version: ClassVar[str] = ARTIFACT_INDICATORS_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_entity_id, str) or not self.artifact_entity_id:
            raise ValueError("artifact_entity_id must be non-empty text")
        if not isinstance(self.limits, ArtifactIndicatorLimits):
            raise TypeError("limits must be ArtifactIndicatorLimits")
        candidates = _validate_result_candidates(
            self.candidates,
            artifact_entity_id=self.artifact_entity_id,
            maximum=self.limits.max_candidates,
        )
        counts = _validate_result_counts(self.counts)
        if counts["candidates_emitted"] != len(candidates):
            raise ValueError("candidates_emitted does not match candidates")
        if type(self.truncated) is not bool:
            raise TypeError("truncated must be a boolean")
        object.__setattr__(self, "candidates", candidates)
        object.__setattr__(self, "counts", MappingProxyType(counts))

    @property
    def digest(self) -> str:
        return stable_digest(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_entity_id": self.artifact_entity_id,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "counts": dict(self.counts),
            "truncated": self.truncated,
            "limits": self.limits.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ArtifactIndicatorResult:
        record = _strict_record(
            value,
            cls.schema_version,
            {
                "artifact_entity_id",
                "candidates",
                "counts",
                "truncated",
                "limits",
            },
        )
        limits = ArtifactIndicatorLimits.from_dict(
            _strict_mapping(record["limits"], "limits")
        )
        candidate_records = _strict_array(record["candidates"], "candidates")
        if len(candidate_records) > limits.max_candidates:
            raise ValueError("candidates exceeds the declared result limit")
        candidates = tuple(
            ArtifactIndicator.from_dict(
                _strict_mapping(candidate, f"candidates[{index}]")
            )
            for index, candidate in enumerate(candidate_records)
        )
        counts = _strict_mapping(record["counts"], "counts")
        if set(counts) != _INDICATOR_COUNT_FIELDS:
            raise ValueError("counts has invalid fields")
        result = cls(
            artifact_entity_id=record["artifact_entity_id"],
            candidates=candidates,
            counts=counts,
            truncated=record["truncated"],
            limits=limits,
        )
        return result


def _validate_result_candidates(
    values: Sequence[ArtifactIndicator],
    *,
    artifact_entity_id: str,
    maximum: int,
) -> tuple[ArtifactIndicator, ...]:
    candidates = tuple(values)
    if any(not isinstance(item, ArtifactIndicator) for item in candidates):
        raise TypeError("candidates must contain ArtifactIndicator records")
    if len(candidates) > maximum:
        raise ValueError("candidates exceeds the declared result limit")
    ordered = tuple(sorted(candidates, key=_indicator_sort_key))
    if candidates != ordered:
        raise ValueError("candidates must be in canonical order")
    if any(item.artifact_entity_id != artifact_entity_id for item in candidates):
        raise ValueError("every candidate must belong to the result artifact")
    return candidates


def _validate_result_counts(values: Mapping[str, int]) -> dict[str, int]:
    if not isinstance(values, Mapping):
        raise TypeError("counts must be a mapping")
    counts = dict(values)
    if set(counts) != _INDICATOR_COUNT_FIELDS:
        raise ValueError("counts has invalid fields")
    if any(
        not isinstance(name, str)
        or not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        for name, value in counts.items()
    ):
        raise ValueError("counts must contain non-negative integer values")
    return counts


@dataclass(slots=True)
class _Accumulator:
    artifact_entity_id: str
    limits: ArtifactIndicatorLimits
    candidates: list[ArtifactIndicator]
    seen: set[tuple[str, ...]]
    candidate_occurrences: int = 0
    candidates_omitted: int = 0
    candidates_deduplicated: int = 0
    values_examined: int = 0
    values_rejected: int = 0
    values_omitted: int = 0
    sources_rejected: int = 0
    native_string_sources: int = 0
    mobile_analysis_sources: int = 0
    truncated: bool = False

    def add(
        self,
        *,
        kind: IndicatorKind,
        key: str,
        source_entity_id: str,
        source_type: str,
        source_location: str,
    ) -> None:
        identity = (
            kind,
            key,
            source_entity_id,
            source_type,
            source_location,
        )
        if identity in self.seen:
            self.candidates_deduplicated += 1
            return
        if self.candidate_occurrences >= self.limits.max_candidate_occurrences:
            self.candidates_omitted += 1
            self.truncated = True
            return
        self.seen.add(identity)
        self.candidate_occurrences += 1
        candidate = ArtifactIndicator(
            artifact_entity_id=self.artifact_entity_id,
            kind=kind,
            key=key,
            source_entity_id=source_entity_id,
            source_type=source_type,
            source_location=source_location,
        )
        if len(self.candidates) < self.limits.max_candidates:
            self.candidates.append(candidate)
        else:
            self.candidates_omitted += 1
            self.truncated = True


def extract_artifact_indicators(
    graph: Mapping[str, Any],
    artifact_entity_id: str,
    *,
    limits: ArtifactIndicatorLimits | None = None,
) -> ArtifactIndicatorResult:
    """Extract bounded URL/domain leads directly tied to one artifact.

    ``graph`` is expected to be the result of ``CaseStore.export_graph()``.
    Only direct ``contains-native-string`` and ``analysed-by`` relationships are
    traversed.  A matching artifact digest on every source entity is also
    required before its values are considered.
    """

    if not isinstance(graph, Mapping):
        raise TypeError("graph must be a mapping")
    if not isinstance(artifact_entity_id, str) or not _bounded_text(
        artifact_entity_id, _MAX_GRAPH_IDENTIFIER_BYTES
    ):
        raise ValueError("artifact_entity_id must be non-empty text")
    if limits is None:
        selected_limits = ArtifactIndicatorLimits()
    else:
        selected_limits = limits
    if not isinstance(selected_limits, ArtifactIndicatorLimits):
        raise TypeError("limits must be ArtifactIndicatorLimits")

    entity_records = _bounded_sequence(
        graph.get("entities"),
        "entities",
        selected_limits.max_entities,
    )
    relationship_records = _bounded_sequence(
        graph.get("relationships"),
        "relationships",
        selected_limits.max_relationships,
    )
    entities = _entity_index(entity_records)
    artifact_sha256 = _artifact_sha256(entities, artifact_entity_id)
    source_references = _linked_source_references(
        relationship_records,
        artifact_entity_id,
    )
    sources_omitted = max(
        0, len(source_references) - selected_limits.max_linked_sources
    )
    selected_sources = source_references[: selected_limits.max_linked_sources]
    accumulator = _Accumulator(
        artifact_entity_id=artifact_entity_id,
        limits=selected_limits,
        candidates=[],
        seen=set(),
        truncated=sources_omitted > 0,
    )
    for source_kind, source_entity_id in selected_sources:
        _extract_linked_source(
            accumulator,
            entities=entities,
            artifact_sha256=artifact_sha256,
            source_kind=source_kind,
            source_entity_id=source_entity_id,
        )

    candidates = tuple(sorted(accumulator.candidates, key=_indicator_sort_key))
    counts = {
        "entities_examined": len(entity_records),
        "relationships_examined": len(relationship_records),
        "linked_sources": len(source_references),
        "sources_examined": len(selected_sources),
        "sources_omitted": sources_omitted,
        "sources_rejected": accumulator.sources_rejected,
        "native_string_sources": accumulator.native_string_sources,
        "mobile_analysis_sources": accumulator.mobile_analysis_sources,
        "values_examined": accumulator.values_examined,
        "values_rejected": accumulator.values_rejected,
        "values_omitted": accumulator.values_omitted,
        "candidate_occurrences": accumulator.candidate_occurrences,
        "candidates_emitted": len(candidates),
        "candidates_omitted": accumulator.candidates_omitted,
        "candidates_deduplicated": accumulator.candidates_deduplicated,
    }
    return ArtifactIndicatorResult(
        artifact_entity_id=artifact_entity_id,
        candidates=candidates,
        counts=counts,
        truncated=accumulator.truncated,
        limits=selected_limits,
    )


def _entity_index(
    entity_records: Sequence[Any],
) -> dict[str, Mapping[str, Any]]:
    entities: dict[str, Mapping[str, Any]] = {}
    for index, record in enumerate(entity_records):
        entity = _mapping(record, f"entities[{index}]")
        entity_id = _required_text(
            entity.get("id"),
            f"entities[{index}].id",
            _MAX_GRAPH_IDENTIFIER_BYTES,
        )
        if entity_id in entities:
            raise ArtifactIndicatorError(f"duplicate graph entity id: {entity_id}")
        entities[entity_id] = entity
    return entities


def _artifact_sha256(
    entities: Mapping[str, Mapping[str, Any]],
    artifact_entity_id: str,
) -> str:
    artifact = entities.get(artifact_entity_id)
    if artifact is None:
        raise ArtifactIndicatorError(
            f"artifact entity is not present in graph: {artifact_entity_id}"
        )
    if artifact.get("kind") != "artifact":
        raise ArtifactIndicatorError("selected graph entity is not an artifact")
    properties = _mapping(artifact.get("properties"), "artifact.properties")
    digest = properties.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ArtifactIndicatorError("artifact entity has an invalid SHA-256 property")
    return digest


def _linked_source_references(
    relationship_records: Sequence[Any],
    artifact_entity_id: str,
) -> tuple[tuple[str, str], ...]:
    linked_native: set[str] = set()
    linked_analyses: set[str] = set()
    for index, record in enumerate(relationship_records):
        relationship = _mapping(record, f"relationships[{index}]")
        source_id = _required_text(
            relationship.get("source_id"),
            f"relationships[{index}].source_id",
            _MAX_GRAPH_IDENTIFIER_BYTES,
        )
        predicate = _required_text(
            relationship.get("predicate"),
            f"relationships[{index}].predicate",
            _MAX_GRAPH_PREDICATE_BYTES,
        )
        target_id = _required_text(
            relationship.get("target_id"),
            f"relationships[{index}].target_id",
            _MAX_GRAPH_IDENTIFIER_BYTES,
        )
        if source_id != artifact_entity_id:
            continue
        if predicate == "contains-native-string":
            linked_native.add(target_id)
        elif predicate == "analysed-by":
            linked_analyses.add(target_id)
    return tuple(
        sorted(
            (
                *(("analysis", entity_id) for entity_id in linked_analyses),
                *(("native-string", entity_id) for entity_id in linked_native),
            )
        )
    )


def _extract_linked_source(
    accumulator: _Accumulator,
    *,
    entities: Mapping[str, Mapping[str, Any]],
    artifact_sha256: str,
    source_kind: str,
    source_entity_id: str,
) -> None:
    entity = entities.get(source_entity_id)
    if entity is None:
        accumulator.sources_rejected += 1
        return
    if source_kind == "analysis":
        _extract_mobile_analysis_source(
            accumulator,
            entity=entity,
            artifact_sha256=artifact_sha256,
            source_entity_id=source_entity_id,
        )
        return
    _extract_native_string_source(
        accumulator,
        entity=entity,
        artifact_sha256=artifact_sha256,
        source_entity_id=source_entity_id,
    )


def _extract_mobile_analysis_source(
    accumulator: _Accumulator,
    *,
    entity: Mapping[str, Any],
    artifact_sha256: str,
    source_entity_id: str,
) -> None:
    if entity.get("kind") != "analysis":
        accumulator.sources_rejected += 1
        return
    properties = _mapping_or_none(entity.get("properties"))
    if properties is None or properties.get("artifact_sha256") != artifact_sha256:
        accumulator.sources_rejected += 1
        return
    domains = _ios_ats_exception_domains(properties)
    if domains is None:
        accumulator.sources_rejected += 1
        return
    accumulator.mobile_analysis_sources += 1
    selected_values, omitted, rejected = _bounded_sorted_text_values(
        domains,
        accumulator.limits.max_values_per_source,
    )
    accumulator.values_omitted += omitted
    accumulator.values_rejected += rejected
    if omitted > 0:
        accumulator.truncated = True
    for value in selected_values:
        accumulator.values_examined += 1
        domain = _canonical_public_domain(value, accumulator.limits.max_text_bytes)
        if domain is None:
            accumulator.values_rejected += 1
            continue
        accumulator.add(
            kind="domain",
            key=domain,
            source_entity_id=source_entity_id,
            source_type="mobile-ats-exception-domain",
            source_location="mobile.application.ats.exception_domains",
        )


def _ios_ats_exception_domains(
    properties: Mapping[str, Any],
) -> Sequence[Any] | None:
    mobile = _mapping_or_none(properties.get("mobile"))
    if mobile is None:
        return None
    if mobile.get("selected") is not True:
        return None
    if mobile.get("schema_version") != "resurgam.mobile-summary.v1":
        return None
    if mobile.get("platform") != "ios":
        return None
    application = _mapping_or_none(mobile.get("application"))
    if application is None:
        return None
    ats = _mapping_or_none(application.get("ats"))
    if ats is None:
        return None
    return _sequence_or_none(ats.get("exception_domains"))


def _extract_native_string_source(
    accumulator: _Accumulator,
    *,
    entity: Mapping[str, Any],
    artifact_sha256: str,
    source_entity_id: str,
) -> None:
    if entity.get("kind") != "native-string":
        accumulator.sources_rejected += 1
        return
    properties = _mapping_or_none(entity.get("properties"))
    if properties is None or properties.get("artifact_sha256") != artifact_sha256:
        accumulator.sources_rejected += 1
        return
    coordinate = properties.get("coordinate")
    if not _valid_source_coordinate(coordinate):
        accumulator.sources_rejected += 1
        return
    records = _sequence_or_none(properties.get("records"))
    if records is None:
        accumulator.sources_rejected += 1
        return
    accumulator.native_string_sources += 1
    selected_records = records[: accumulator.limits.max_values_per_source]
    omitted = max(0, len(records) - len(selected_records))
    accumulator.values_omitted += omitted
    if omitted > 0:
        accumulator.truncated = True
    for value in selected_records:
        _extract_native_string_record(
            accumulator,
            value=value,
            source_entity_id=source_entity_id,
            coordinate=coordinate,
        )


def _valid_source_coordinate(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value:
        return False
    return len(value.encode("utf-8", errors="surrogatepass")) <= 512


def _extract_native_string_record(
    accumulator: _Accumulator,
    *,
    value: Any,
    source_entity_id: str,
    coordinate: str,
) -> None:
    record = _mapping_or_none(value)
    if record is None:
        accumulator.values_rejected += 1
        return
    source = record.get("source")
    text = record.get("value")
    if source not in _SUPPORTED_NATIVE_SOURCES or not isinstance(text, str):
        accumulator.values_rejected += 1
        return
    if source == "static" and record.get("truncated") is not False:
        accumulator.values_rejected += 1
        return
    accumulator.values_examined += 1
    if not _bounded_text(text, accumulator.limits.max_text_bytes):
        accumulator.values_rejected += 1
        return
    found = _extract_urls_from_text(
        accumulator,
        text=text,
        source_entity_id=source_entity_id,
        source_type=f"native-string-{source}",
        coordinate=coordinate,
    )
    domain = _canonical_public_domain(text.strip(), accumulator.limits.max_text_bytes)
    if domain is not None:
        found = True
        accumulator.add(
            kind="domain",
            key=domain,
            source_entity_id=source_entity_id,
            source_type=f"native-string-{source}",
            source_location=coordinate,
        )
    if not found:
        accumulator.values_rejected += 1


def _extract_urls_from_text(
    accumulator: _Accumulator,
    *,
    text: str,
    source_entity_id: str,
    source_type: str,
    coordinate: str,
) -> bool:
    found = False
    matches = 0
    for match in _URL.finditer(text):
        if matches >= accumulator.limits.max_url_matches_per_text:
            accumulator.truncated = True
            accumulator.values_omitted += 1
            break
        matches += 1
        candidate = _trim_url_match(match.group(0))
        url = _canonical_public_url(candidate, accumulator.limits.max_text_bytes)
        if url is None:
            accumulator.values_rejected += 1
            continue
        found = True
        accumulator.add(
            kind="url",
            key=url,
            source_entity_id=source_entity_id,
            source_type=source_type,
            source_location=coordinate,
        )
    return found


def _bounded_sequence(value: Any, name: str, maximum: int) -> Sequence[Any]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise ArtifactIndicatorError(f"graph {name} must be an array")
    if len(value) > maximum:
        raise ArtifactIndicatorError(f"graph {name} exceeds limit {maximum}")
    return value


def _sequence_or_none(value: Any) -> Sequence[Any] | None:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        return None
    return value


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ArtifactIndicatorError(f"{name} must be an object")
    return value


def _mapping_or_none(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    return None


def _required_text(value: Any, name: str, maximum_bytes: int) -> str:
    if not isinstance(value, str) or not _bounded_text(value, maximum_bytes):
        raise ArtifactIndicatorError(
            f"{name} must be non-empty bounded text without controls"
        )
    return value


def _bounded_sorted_text_values(
    values: Sequence[Any], maximum: int
) -> tuple[tuple[str, ...], int, int]:
    bounded = values[:maximum]
    strings = tuple(sorted(value for value in bounded if isinstance(value, str)))
    omitted = max(0, len(values) - len(bounded))
    rejected = len(bounded) - len(strings)
    return strings, omitted, rejected


def _bounded_text(value: str, maximum_bytes: int) -> bool:
    if (
        not value
        or "\x00" in value
        or any(ord(character) < 0x20 for character in value)
    ):
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return len(encoded) <= maximum_bytes


def _trim_url_match(value: str) -> str:
    candidate = value.rstrip(_URL_TRAILING_PUNCTUATION)
    while candidate.endswith("]") and candidate.count("]") > candidate.count("["):
        candidate = candidate[:-1]
    return candidate


def _canonical_public_url(value: str, maximum_bytes: int) -> str | None:
    if not _bounded_text(value, maximum_bytes) or "\\" in value:
        return None
    try:
        canonical = normalize_identifier("url", value)
        parsed = urlsplit(canonical)
        port = parsed.port
    except (TypeError, ValueError):
        return None
    # The first pivot planner has domain-only DNS/HTTPS-root capabilities.
    # Keep literal IP URLs out of this candidate contract until a separately
    # scoped IP action exists, even when the address itself is globally routed.
    if port == 0 or parsed.hostname is None or not _public_domain(parsed.hostname):
        return None
    return canonical


def _canonical_public_domain(value: str, maximum_bytes: int) -> str | None:
    if not _bounded_text(value, maximum_bytes) or value.startswith("*."):
        return None
    try:
        canonical = normalize_identifier("domain", value)
    except (TypeError, ValueError):
        return None
    if not _public_domain(canonical):
        return None
    return canonical


def _public_domain(value: str) -> bool:
    if value.startswith("*.") or "." not in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return False
    labels = value.casefold().rstrip(".").split(".")
    registrable_suffix = ""
    if len(labels) > 1:
        registrable_suffix = ".".join(labels[-2:])
    suffixes = {labels[-1], registrable_suffix}
    if suffixes & _LOCAL_DOMAIN_SUFFIXES:
        return False
    top_level = labels[-1]
    return bool(
        re.fullmatch(r"[a-z]{2,63}", top_level)
        or re.fullmatch(r"xn--[a-z0-9-]{1,59}", top_level)
    )


def _indicator_sort_key(value: ArtifactIndicator) -> tuple[str, ...]:
    return (
        value.kind,
        value.key,
        value.source_entity_id,
        value.source_type,
        value.source_location,
    )


def _strict_record(
    value: Any,
    schema_version: str,
    fields: set[str],
) -> Mapping[str, Any]:
    record = _strict_mapping(value, "record")
    expected = {"schema_version", *fields}
    if set(record) != expected:
        raise ValueError("record has invalid fields")
    if record["schema_version"] != schema_version:
        raise ValueError(f"unsupported schema_version: {record['schema_version']!r}")
    return record


def _strict_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    if any(type(key) is not str for key in value):
        raise TypeError(f"{field_name} keys must be strings")
    return value


def _strict_array(value: Any, field_name: str) -> tuple[Any, ...]:
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{field_name} must be an array")
    return tuple(value)


__all__ = [
    "ARTIFACT_INDICATORS_SCHEMA",
    "ARTIFACT_INDICATOR_SCHEMA",
    "ArtifactIndicator",
    "ArtifactIndicatorError",
    "ArtifactIndicatorLimits",
    "ArtifactIndicatorResult",
    "extract_artifact_indicators",
]
