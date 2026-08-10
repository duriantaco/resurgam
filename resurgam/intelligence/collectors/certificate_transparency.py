"""Certificate Transparency name collection for a reviewed concrete domain."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from resurgam._json import canonical_json
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import BoundedHTTPClient
from resurgam.intelligence.identifiers import normalize_domain
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)

CERTIFICATE_TRANSPARENCY_SCHEMA = "resurgam.certificate-transparency.v1"
CERTIFICATE_TRANSPARENCY_PROVIDER = "crt.sh"
_ENDPOINT = "https://crt.sh/?"
_ISSUANCE_GAP = (
    "Certificate Transparency records issuance, not current existence: "
    "no name was resolved or contacted."
)
_INDEX_GAP = (
    "Only certificates indexed by crt.sh at retrieval time are represented; "
    "unlogged, pre-Certificate-Transparency, and private-PKI certificates are "
    "not."
)
_EXPIRY_GAP = "Expired certificates were excluded from the query."
_UNRELATED_GAP = (
    "Certificates may carry names for unrelated domains; those names were "
    "recorded without a subdomain relationship."
)
_ROW_SKIP_GAP = (
    "Malformed crt.sh result rows were skipped and could not contribute "
    "certificate or name records."
)


@dataclass(frozen=True, slots=True)
class CertificateTransparencyLimits:
    """Explicit bounds on everything derived from one crt.sh result set."""

    max_entries: int = 2_000
    max_names_per_entry: int = 256
    max_domain_entities: int = 4_096
    max_response_bytes: int = 8 * 1024 * 1024
    max_name_bytes: int = 253
    max_issuer_name_bytes: int = 512

    def __post_init__(self) -> None:
        for name in (
            "max_entries",
            "max_names_per_entry",
            "max_domain_entities",
            "max_response_bytes",
            "max_name_bytes",
            "max_issuer_name_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_entries": self.max_entries,
            "max_names_per_entry": self.max_names_per_entry,
            "max_domain_entities": self.max_domain_entities,
            "max_response_bytes": self.max_response_bytes,
            "max_name_bytes": self.max_name_bytes,
            "max_issuer_name_bytes": self.max_issuer_name_bytes,
        }


class CertificateTransparencyCollector:
    """Publish crt.sh certificate names as candidate infrastructure only."""

    metadata = CollectorMetadata(
        name="certificate.transparency-crtsh",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        credentials_accepted=False,
        description="Enumerate certificate-log names for a domain from crt.sh.",
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        clock: Callable[[], datetime] | None = None,
        limits: CertificateTransparencyLimits | None = None,
    ) -> None:
        if limits is not None and not isinstance(limits, CertificateTransparencyLimits):
            raise TypeError("limits must be CertificateTransparencyLimits")
        if limits is None:
            self._limits = CertificateTransparencyLimits()
        else:
            self._limits = limits
        if client is None:
            self._client = BoundedHTTPClient(
                allowed_hosts=frozenset({CERTIFICATE_TRANSPARENCY_PROVIDER}),
                max_response_bytes=self._limits.max_response_bytes,
                max_same_origin_redirects=0,
            )
        else:
            self._client = client
        if clock is None:
            self._clock = lambda: datetime.now(timezone.utc)
        elif callable(clock):
            self._clock = clock
        else:
            raise TypeError("clock must be callable")

    def collect(self, seed: Entity) -> CollectionBatch:
        domain = _validated_domain_seed(seed)
        limits = self._limits
        started_at = _render_timestamp(self._clock())

        identity_url = _query_url(domain)
        subdomain_url = _query_url(f"%.{domain}")
        query_result = _collect_certificate_queries(
            self._client,
            urls=(identity_url, subdomain_url),
            limits=limits,
        )
        counters = query_result.counters
        conflicts = query_result.conflicts
        truncated = query_result.truncated
        queries = list(query_result.queries)
        ordered = query_result.certificates
        name_sources: dict[str, str] = {}
        for record in ordered:
            for name, source in record["name_sources"].items():
                if name_sources.get(name) != "common-name":
                    name_sources[name] = source
        all_names = tuple(sorted(name_sources))
        retained_names = all_names[: limits.max_domain_entities]
        names_truncated = len(all_names) > len(retained_names)
        entry_names_truncated = counters.truncated_name_lists > 0
        name_values_lost = bool(counters.name_loss_entry_ids)
        scalar_values_lost = bool(
            counters.omitted_scalar_fields or counters.malformed_scalar_fields
        )
        skipped_rows = counters.skipped_rows > 0
        conflicting_entries = bool(conflicts)
        incomplete = (
            truncated
            or names_truncated
            or entry_names_truncated
            or name_values_lost
            or scalar_values_lost
            or skipped_rows
            or conflicting_entries
        )
        retained_name_set = frozenset(retained_names)

        rendered = {
            "schema_version": CERTIFICATE_TRANSPARENCY_SCHEMA,
            "domain": domain,
            "queries": queries,
            "certificates": [_rendered_certificate(record) for record in ordered],
        }
        raw_payload = (canonical_json(rendered) + "\n").encode("utf-8")

        domain_entity, entities, relationships, unrelated_names = _certificate_graph(
            seed,
            domain=domain,
            certificates=ordered,
            retained_names=retained_names,
            retained_name_set=retained_name_set,
        )

        finished_at = _render_timestamp(self._clock())
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=subdomain_url,
            retrieved_at=finished_at,
            raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
            properties={
                "certificate_count": len(ordered),
                "name_count": len(retained_names),
                "queries": len(queries),
                "truncated": incomplete,
            },
        )
        status = "complete"
        if incomplete:
            status = "partial"
        gaps = _coverage_gaps(
            limits=limits,
            counters=counters,
            unrelated_names=unrelated_names,
            result_truncated=truncated,
            names_truncated=names_truncated,
            conflicts=conflicts,
        )
        coverage = Coverage(
            subject_id=Subject(domain_entity.kind, domain_entity.key).id,
            capability="certificate.transparency-enumeration",
            status=status,
            started_at=started_at,
            finished_at=finished_at,
            evidence_ids=(observation.id,),
            scope={
                "provider": CERTIFICATE_TRANSPARENCY_PROVIDER,
                "queries": (identity_url, subdomain_url),
                "excluded": "expired-certificates",
                "certificates_retained": len(ordered),
                "names_retained": len(retained_names),
                "limits": limits.to_dict(),
            },
            gaps=tuple(gaps),
            details=(
                "Two bounded crt.sh queries returned the certificate-log name "
                "surface for this domain and its subdomains."
            ),
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=domain_entity,
            observation=observation,
            entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships.values(), key=lambda item: item.id)
            ),
            coverage=(coverage,),
            raw_payload=raw_payload,
            raw_media_type="application/json",
            warnings=_collection_warnings(counters, conflicts),
        )


@dataclass
class _SkipCounters:
    non_object_rows: int = 0
    rows_without_entry_id: int = 0
    non_string_name_value_entry_ids: set[int] = field(default_factory=set)
    non_string_common_name_entry_ids: set[int] = field(default_factory=set)
    unparsable_name_entry_ids: set[int] = field(default_factory=set)
    overlong_name_entry_ids: set[int] = field(default_factory=set)
    truncated_name_entry_ids: set[int] = field(default_factory=set)
    omitted_scalar_fields: dict[int, set[str]] = field(default_factory=dict)
    malformed_scalar_fields: dict[int, set[str]] = field(default_factory=dict)

    @property
    def skipped_rows(self) -> int:
        return self.non_object_rows + self.rows_without_entry_id

    @property
    def truncated_name_lists(self) -> int:
        return len(self.truncated_name_entry_ids)

    @property
    def name_loss_entry_ids(self) -> frozenset[int]:
        return frozenset(
            self.non_string_name_value_entry_ids
            | self.non_string_common_name_entry_ids
            | self.unparsable_name_entry_ids
            | self.overlong_name_entry_ids
        )

    def warnings(self) -> tuple[str, ...]:
        rendered: list[str] = []
        if self.non_object_rows:
            rendered.append(
                f"{self.non_object_rows} crt.sh rows were skipped because they "
                "were not JSON objects."
            )
        if self.rows_without_entry_id:
            rendered.append(
                f"{self.rows_without_entry_id} crt.sh rows were skipped because "
                "they had no integer log entry identifier."
            )
        if self.non_string_name_value_entry_ids:
            rendered.append(
                f"{len(self.non_string_name_value_entry_ids)} crt.sh certificate "
                "entries had a non-string name_value field."
            )
        if self.non_string_common_name_entry_ids:
            rendered.append(
                f"{len(self.non_string_common_name_entry_ids)} crt.sh certificate "
                "entries had a non-string common_name field."
            )
        if self.unparsable_name_entry_ids:
            rendered.append(
                f"{len(self.unparsable_name_entry_ids)} crt.sh certificate "
                "entries had names dropped because they were not valid domain "
                "names."
            )
        if self.overlong_name_entry_ids:
            rendered.append(
                f"{len(self.overlong_name_entry_ids)} crt.sh certificate entries "
                "had names dropped because they exceeded the configured "
                "max_name_bytes cap."
            )
        if self.truncated_name_lists:
            rendered.append(
                f"{self.truncated_name_lists} certificates carried more "
                "certificate names than the configured max_names_per_entry "
                "cap and were truncated."
            )
        if self.omitted_scalar_fields:
            rendered.append(
                f"{len(self.omitted_scalar_fields)} crt.sh certificate entries "
                "had overlong scalar fields withheld at the configured text cap."
            )
        if self.malformed_scalar_fields:
            rendered.append(
                f"{len(self.malformed_scalar_fields)} crt.sh certificate entries "
                "had malformed scalar fields withheld."
            )
        return tuple(rendered)


@dataclass(frozen=True, slots=True)
class _CertificateQueryResult:
    certificates: tuple[dict[str, Any], ...]
    queries: tuple[dict[str, Any], ...]
    conflicts: dict[int, set[str]]
    counters: _SkipCounters
    truncated: bool


def _validated_domain_seed(seed: Entity) -> str:
    if seed.kind != "domain":
        raise ValueError("certificate-transparency collector requires a domain seed")
    domain = normalize_domain(seed.key)
    if domain.startswith("*."):
        raise ValueError(
            "certificate-transparency collection requires a concrete domain, "
            "not a wildcard"
        )
    return domain


def _collect_certificate_queries(
    client: BoundedHTTPClient,
    *,
    urls: tuple[str, str],
    limits: CertificateTransparencyLimits,
) -> _CertificateQueryResult:
    counters = _SkipCounters()
    certificates: dict[int, dict[str, Any]] = {}
    queries: list[dict[str, Any]] = []
    conflicts: dict[int, set[str]] = {}
    truncated = False
    for url in urls:
        response = client.get(url)
        rows = response.json()
        if not isinstance(rows, list):
            raise ValueError("crt.sh returned a non-array certificate result")
        retained = rows[: limits.max_entries]
        query_truncated = len(rows) > limits.max_entries
        if query_truncated:
            truncated = True
        queries.append(
            {
                "url": url,
                "response_sha256": response.sha256,
                "entries": len(retained),
                "truncated": query_truncated,
            }
        )
        for row in retained:
            _merge_certificate_row(
                row,
                certificates=certificates,
                conflicts=conflicts,
                counters=counters,
                limits=limits,
            )
    ordered = tuple(certificates[entry_id] for entry_id in sorted(certificates))
    return _CertificateQueryResult(
        certificates=ordered,
        queries=tuple(queries),
        conflicts=conflicts,
        counters=counters,
        truncated=truncated,
    )


def _merge_certificate_row(
    row: Any,
    *,
    certificates: dict[int, dict[str, Any]],
    conflicts: dict[int, set[str]],
    counters: _SkipCounters,
    limits: CertificateTransparencyLimits,
) -> None:
    if not isinstance(row, dict):
        counters.non_object_rows += 1
        return
    canonical = _canonical_certificate(row, limits, counters)
    if canonical is None:
        return
    entry_id = int(canonical["entry_id"])
    existing = certificates.get(entry_id)
    if existing is None:
        certificates[entry_id] = canonical
        return
    merged, conflict_fields = _merge_certificate(
        existing,
        canonical,
        existing_conflicts=frozenset(conflicts.get(entry_id, ())),
        limits=limits,
        counters=counters,
    )
    certificates[entry_id] = merged
    if conflict_fields:
        conflicts[entry_id] = set(conflict_fields)


def _certificate_graph(
    seed: Entity,
    *,
    domain: str,
    certificates: tuple[dict[str, Any], ...],
    retained_names: tuple[str, ...],
    retained_name_set: frozenset[str],
) -> tuple[Entity, dict[str, Entity], dict[str, Relationship], tuple[str, ...]]:
    domain_entity = seed
    if seed.key != domain:
        domain_entity = Entity(
            kind="domain",
            key=domain,
            label=domain,
            properties=dict(seed.properties),
        )
    domain_entities: dict[str, Entity] = {domain: domain_entity}
    for name in retained_names:
        if name in domain_entities:
            continue
        domain_entities[name] = Entity(
            kind="domain",
            key=name,
            label=name,
            properties={"wildcard": name.startswith("*.")},
        )
    entities: dict[str, Entity] = {}
    relationships: dict[str, Relationship] = {}
    for name in retained_names:
        entity = domain_entities[name]
        if entity.id != domain_entity.id:
            entities[entity.id] = entity
        if _is_proper_subdomain(name, domain):
            relation = Relationship(
                source_id=domain_entity.id,
                predicate="has-subdomain",
                target_id=entity.id,
                properties={"basis": "certificate-transparency"},
            )
            relationships[relation.id] = relation
    _add_certificate_graph_records(
        certificates,
        domain_entities=domain_entities,
        retained_name_set=retained_name_set,
        entities=entities,
        relationships=relationships,
    )
    unrelated_names = tuple(
        name
        for name in retained_names
        if not _is_proper_subdomain(name, domain) and _base_name(name) != domain
    )
    return domain_entity, entities, relationships, unrelated_names


def _add_certificate_graph_records(
    certificates: tuple[dict[str, Any], ...],
    *,
    domain_entities: Mapping[str, Entity],
    retained_name_set: frozenset[str],
    entities: dict[str, Entity],
    relationships: dict[str, Relationship],
) -> None:
    for record in certificates:
        certificate_entity = _certificate_entity(record)
        entities[certificate_entity.id] = certificate_entity
        authority = _authority_entity(record)
        if authority is not None:
            entities[authority.id] = authority
            relation = Relationship(
                source_id=certificate_entity.id,
                predicate="issued-by",
                target_id=authority.id,
                properties={},
            )
            relationships[relation.id] = relation
        for name, source in sorted(record["name_sources"].items()):
            if name not in retained_name_set:
                continue
            relation = Relationship(
                source_id=certificate_entity.id,
                predicate="certifies",
                target_id=domain_entities[name].id,
                properties={
                    "name_source": source,
                    "wildcard": name.startswith("*."),
                },
            )
            relationships[relation.id] = relation


def _coverage_gaps(
    *,
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
    unrelated_names: tuple[str, ...],
    result_truncated: bool,
    names_truncated: bool,
    conflicts: Mapping[int, set[str]],
) -> list[str]:
    gaps = [_ISSUANCE_GAP, _INDEX_GAP, _EXPIRY_GAP]
    if unrelated_names:
        gaps.append(_UNRELATED_GAP)
    if result_truncated:
        gaps.append(
            "The crt.sh result set was truncated at the configured "
            f"max_entries cap of {limits.max_entries} rows per query."
        )
    if names_truncated:
        gaps.append(
            "The certificate name surface was truncated at the configured "
            f"max_domain_entities cap of {limits.max_domain_entities} names."
        )
    if counters.truncated_name_lists:
        gaps.append(
            f"The name list of {counters.truncated_name_lists} certificates "
            "was truncated at the configured max_names_per_entry cap of "
            f"{limits.max_names_per_entry} names per certificate."
        )
    if counters.name_loss_entry_ids:
        gaps.append(_name_loss_gap(counters, limits))
    if counters.omitted_scalar_fields:
        fields = sorted(
            {
                field_name
                for values in counters.omitted_scalar_fields.values()
                for field_name in values
            }
        )
        gaps.append(
            f"{len(counters.omitted_scalar_fields)} certificate entries had "
            "overlong scalar values withheld at the configured "
            f"max_issuer_name_bytes cap of {limits.max_issuer_name_bytes} UTF-8 "
            f"bytes. Fields affected: {', '.join(fields)}."
        )
    if counters.malformed_scalar_fields:
        fields = sorted(
            {
                field_name
                for values in counters.malformed_scalar_fields.values()
                for field_name in values
            }
        )
        gaps.append(
            f"{len(counters.malformed_scalar_fields)} certificate entries had "
            "malformed scalar values withheld. Fields affected: "
            f"{', '.join(fields)}."
        )
    if counters.skipped_rows:
        gaps.append(
            f"{_ROW_SKIP_GAP} Skipped rows: {counters.non_object_rows} non-object "
            f"and {counters.rows_without_entry_id} without an integer log entry "
            "identifier."
        )
    if conflicts:
        fields = sorted({field for values in conflicts.values() for field in values})
        gaps.append(
            f"{len(conflicts)} duplicate crt.sh log entries disagreed across the "
            "two query responses. Conflicting scalar fields were withheld: "
            f"{', '.join(fields)}."
        )
    return gaps


def _name_loss_gap(
    counters: _SkipCounters,
    limits: CertificateTransparencyLimits,
) -> str:
    return (
        "Certificate-name coverage is partial because retained certificate "
        "entries lost one or more name values. Unique entries affected: "
        f"{len(counters.name_loss_entry_ids)}; non-string name_value fields: "
        f"{len(counters.non_string_name_value_entry_ids)}; non-string "
        f"common_name fields: {len(counters.non_string_common_name_entry_ids)}; "
        "invalid or unparsable names: "
        f"{len(counters.unparsable_name_entry_ids)}; names exceeding the "
        f"configured max_name_bytes cap of {limits.max_name_bytes} UTF-8 bytes: "
        f"{len(counters.overlong_name_entry_ids)}."
    )


def _collection_warnings(
    counters: _SkipCounters,
    conflicts: Mapping[int, set[str]],
) -> tuple[str, ...]:
    warnings = list(counters.warnings())
    if conflicts:
        warnings.append(
            f"{len(conflicts)} duplicate crt.sh log entries had conflicting "
            "scalar fields."
        )
    return tuple(warnings)


def _query_url(query: str) -> str:
    return _ENDPOINT + urlencode({"q": query, "output": "json", "exclude": "expired"})


def _canonical_certificate(
    row: dict[str, Any],
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
) -> dict[str, Any] | None:
    entry_id = row.get("id")
    if not isinstance(entry_id, int) or isinstance(entry_id, bool):
        counters.rows_without_entry_id += 1
        return None
    issuer_ca_id = row.get("issuer_ca_id")
    if issuer_ca_id is not None and (
        isinstance(issuer_ca_id, bool) or not isinstance(issuer_ca_id, int)
    ):
        _record_malformed_scalar(counters, entry_id, "issuer_ca_id")
        issuer_ca_id = None
    issuer_name = _optional_bounded_text(
        row.get("issuer_name"),
        limits.max_issuer_name_bytes,
        counters=counters,
        entry_id=entry_id,
        field_name="issuer_name",
    )
    name_sources, rendered_common_name = _certificate_name_sources(
        row,
        limits=limits,
        counters=counters,
        entry_id=entry_id,
    )
    return {
        "entry_id": entry_id,
        "issuer_ca_id": issuer_ca_id,
        "issuer_name": issuer_name,
        "common_name": rendered_common_name,
        "name_sources": name_sources,
        "not_before": _optional_bounded_text(
            row.get("not_before"),
            limits.max_issuer_name_bytes,
            counters=counters,
            entry_id=entry_id,
            field_name="not_before",
        ),
        "not_after": _optional_bounded_text(
            row.get("not_after"),
            limits.max_issuer_name_bytes,
            counters=counters,
            entry_id=entry_id,
            field_name="not_after",
        ),
        "serial_number": _optional_bounded_text(
            row.get("serial_number"),
            limits.max_issuer_name_bytes,
            counters=counters,
            entry_id=entry_id,
            field_name="serial_number",
        ),
        "entry_timestamp": _optional_bounded_text(
            row.get("entry_timestamp"),
            limits.max_issuer_name_bytes,
            counters=counters,
            entry_id=entry_id,
            field_name="entry_timestamp",
        ),
    }


def _certificate_name_sources(
    row: Mapping[str, Any],
    *,
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
    entry_id: int,
) -> tuple[dict[str, str], str | None]:
    name_sources = _certificate_san_names(
        row.get("name_value"),
        limits=limits,
        counters=counters,
        entry_id=entry_id,
    )
    rendered_common_name = _certificate_common_name(
        row.get("common_name"),
        limits=limits,
        counters=counters,
        entry_id=entry_id,
    )
    if rendered_common_name is not None:
        if rendered_common_name in name_sources:
            name_sources[rendered_common_name] = "common-name"
        elif len(name_sources) < limits.max_names_per_entry:
            name_sources[rendered_common_name] = "common-name"
        else:
            counters.truncated_name_entry_ids.add(entry_id)
    return name_sources, rendered_common_name


def _certificate_san_names(
    raw_name_value: Any,
    *,
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
    entry_id: int,
) -> dict[str, str]:
    name_sources: dict[str, str] = {}
    if raw_name_value is not None and not isinstance(raw_name_value, str):
        counters.non_string_name_value_entry_ids.add(entry_id)
    elif isinstance(raw_name_value, str):
        # Blank lines are dropped before the cap is applied so trailing
        # newlines never consume budget and never report a false truncation.
        lines = [line for line in raw_name_value.split("\n") if line.strip()]
        candidates = lines[: limits.max_names_per_entry]
        if len(lines) > len(candidates):
            counters.truncated_name_entry_ids.add(entry_id)
        for candidate in candidates:
            name = _canonical_name(
                candidate,
                limits,
                counters,
                entry_id=entry_id,
            )
            if name is not None:
                name_sources.setdefault(name, "subject-alternative-name")
    return name_sources


def _certificate_common_name(
    common_name: Any,
    *,
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
    entry_id: int,
) -> str | None:
    if common_name is not None and not isinstance(common_name, str):
        counters.non_string_common_name_entry_ids.add(entry_id)
        return None
    if not isinstance(common_name, str):
        return None
    return _canonical_name(
        common_name,
        limits,
        counters,
        entry_id=entry_id,
    )


def _rendered_certificate(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "entry_id": record["entry_id"],
        "issuer_ca_id": record["issuer_ca_id"],
        "issuer_name": record["issuer_name"],
        "common_name": record["common_name"],
        "names": sorted(record["name_sources"]),
        "not_before": record["not_before"],
        "not_after": record["not_after"],
        "serial_number": record["serial_number"],
        "entry_timestamp": record["entry_timestamp"],
    }


def _merge_certificate(
    existing: dict[str, Any],
    incoming: dict[str, Any],
    *,
    existing_conflicts: frozenset[str],
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
) -> tuple[dict[str, Any], frozenset[str]]:
    """Merge two representations of one crt.sh entry without choosing a winner."""

    if existing["entry_id"] != incoming["entry_id"]:
        raise ValueError("cannot merge different crt.sh log entries")
    conflicts = set(existing_conflicts)
    merged: dict[str, Any] = {"entry_id": existing["entry_id"]}
    for scalar_field in (
        "issuer_ca_id",
        "issuer_name",
        "common_name",
        "not_before",
        "not_after",
        "serial_number",
        "entry_timestamp",
    ):
        if scalar_field in conflicts:
            merged[scalar_field] = None
            continue
        left = existing[scalar_field]
        right = incoming[scalar_field]
        if left is None:
            merged[scalar_field] = right
        elif right is None or left == right:
            merged[scalar_field] = left
        else:
            conflicts.add(scalar_field)
            merged[scalar_field] = None

    name_sources: dict[str, str] = {}
    for record in (existing, incoming):
        for name, source in record["name_sources"].items():
            if name_sources.get(name) != "common-name":
                name_sources[name] = source
    ordered_names = sorted(name_sources.items(), key=_name_source_sort_key)
    if len(ordered_names) > limits.max_names_per_entry:
        counters.truncated_name_entry_ids.add(int(existing["entry_id"]))
        ordered_names = ordered_names[: limits.max_names_per_entry]
    merged["name_sources"] = dict(ordered_names)
    return merged, frozenset(conflicts)


def _name_source_sort_key(item: tuple[str, str]) -> tuple[int, str]:
    name, source = item
    source_rank = 1
    if source == "common-name":
        source_rank = 0
    return source_rank, name


def _certificate_entity(record: dict[str, Any]) -> Entity:
    entry_id = int(record["entry_id"])
    return Entity(
        kind="x509-certificate",
        key=f"urn:resurgam:crtsh-certificate:{entry_id}",
        label=f"certificate {entry_id}",
        properties={
            "entry_id": entry_id,
            "issuer_ca_id": record["issuer_ca_id"],
            "serial_number": record["serial_number"],
            "not_before": record["not_before"],
            "not_after": record["not_after"],
            "entry_timestamp": record["entry_timestamp"],
            # crt.sh's search API does not return the certificate's SHA-256,
            # so this node is keyed on a third-party database identifier
            # rather than on the certificate bytes.
            "identity_basis": "crt.sh-log-entry-id",
        },
    )


def _authority_entity(record: dict[str, Any]) -> Entity | None:
    issuer_ca_id = record["issuer_ca_id"]
    if not isinstance(issuer_ca_id, int):
        return None
    issuer_name = record["issuer_name"]
    label = issuer_name or f"certificate authority {issuer_ca_id}"
    return Entity(
        kind="certificate-authority",
        key=f"urn:resurgam:crtsh-ca:{issuer_ca_id}",
        label=label,
        properties={
            "issuer_ca_id": issuer_ca_id,
            "issuer_name": issuer_name,
        },
    )


def _canonical_name(
    value: str,
    limits: CertificateTransparencyLimits,
    counters: _SkipCounters,
    *,
    entry_id: int,
) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    try:
        encoded = candidate.encode("utf-8")
    except UnicodeError:
        counters.unparsable_name_entry_ids.add(entry_id)
        return None
    if len(encoded) > limits.max_name_bytes:
        counters.overlong_name_entry_ids.add(entry_id)
        return None
    try:
        return normalize_domain(candidate)
    except (UnicodeError, ValueError):
        counters.unparsable_name_entry_ids.add(entry_id)
        return None


def _base_name(name: str) -> str:
    if name.startswith("*."):
        return name[2:]
    return name


def _is_proper_subdomain(name: str, domain: str) -> bool:
    return _base_name(name).endswith(f".{domain}")


def _optional_bounded_text(
    value: object,
    max_bytes: int,
    *,
    counters: _SkipCounters,
    entry_id: int,
    field_name: str,
) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        _record_malformed_scalar(counters, entry_id, field_name)
        return None
    rendered = " ".join(str(value).replace("\x00", "").split())
    if not rendered:
        _record_malformed_scalar(counters, entry_id, field_name)
        return None
    try:
        encoded = rendered.encode("utf-8")
    except UnicodeError:
        _record_malformed_scalar(counters, entry_id, field_name)
        return None
    if len(encoded) <= max_bytes:
        return rendered
    counters.omitted_scalar_fields.setdefault(entry_id, set()).add(field_name)
    return None


def _record_malformed_scalar(
    counters: _SkipCounters,
    entry_id: int,
    field_name: str,
) -> None:
    counters.malformed_scalar_fields.setdefault(entry_id, set()).add(field_name)


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = [
    "CERTIFICATE_TRANSPARENCY_PROVIDER",
    "CERTIFICATE_TRANSPARENCY_SCHEMA",
    "CertificateTransparencyCollector",
    "CertificateTransparencyLimits",
]
