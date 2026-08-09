"""OSV vulnerability-record and package-advisory collectors.

Two collectors share one advisory schema and one set of entity shapes.
:class:`OSVVulnerabilityCollector` starts from a known advisory identifier;
:class:`OSVPackageCollector` starts from a package identity and asks which
advisories name it.  They build their ``vulnerability`` entities through the
same helper so both paths converge on one identifier per advisory instead of
forking the graph.
"""

from __future__ import annotations

import base64
import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from resurgam._json import canonical_json
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import BoundedHTTPClient
from resurgam.intelligence.ecosystem_graph import package_version_entity
from resurgam.intelligence.identifiers import normalize_identifier, normalize_url
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.package_identity import (
    canonical_package_entity,
    canonical_package_name,
)
from resurgam.intelligence.sbom import parse_package_url

OSV_PACKAGE_QUERY_ENDPOINT = "https://api.osv.dev/v1/query"
OSV_PACKAGE_QUERY_CAPABILITY = "vulnerability.osv-package-query"
OSV_PACKAGE_VERSION_QUERY_CAPABILITY = (
    "vulnerability.osv-package-version-query"
)
OSV_PACKAGE_QUERY_SCHEMA = "resurgam.osv-package-query-pages.v1"

# Package URL types are not OSV ecosystem identifiers.  Keep the conversion
# explicit and allowlisted so a misspelled or unsupported type cannot become an
# upstream request with misleading empty-result coverage.
_OSV_ECOSYSTEM_BY_PURL_TYPE = {
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "golang": "Go",
    "maven": "Maven",
    "gem": "RubyGems",
    "nuget": "NuGet",
}
_PURL_TYPE_BY_OSV_ECOSYSTEM = {
    ecosystem.casefold(): purl_type
    for purl_type, ecosystem in _OSV_ECOSYSTEM_BY_PURL_TYPE.items()
}

_VERSION_GAP = (
    "Advisories were matched by package identity only; the installed version "
    "was not supplied, so applicability to any specific version was not "
    "evaluated."
)
_EXACT_VERSION_GAP = (
    "OSV matched the supplied package version, but whether that version is "
    "present in a reviewed artifact was not established by this query."
)
_REACHABILITY_GAP = "Reachability and exploitability were not evaluated."
_INDEX_GAP = (
    "Only advisories indexed by OSV at retrieval time are represented."
)
_DETAIL_GAP = (
    "Only advisory identity, severity, and references were retained; the "
    "affected-range, alias, and database-specific detail of each advisory was "
    "not. Collect the vulnerability identifier with the osv collector for the "
    "complete record."
)


@dataclass(frozen=True, slots=True)
class OSVVulnerabilityLimits:
    """Bounds for records expanded from one OSV advisory response."""

    max_aliases: int = 512
    max_affected_packages: int = 2_048
    max_references: int = 2_048
    max_response_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_aliases",
            "max_affected_packages",
            "max_references",
            "max_response_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_aliases": self.max_aliases,
            "max_affected_packages": self.max_affected_packages,
            "max_references": self.max_references,
            "max_response_bytes": self.max_response_bytes,
        }


class OSVVulnerabilityCollector:
    metadata = CollectorMetadata(
        name="vulnerability.osv",
        version="3",
        seed_kinds=("cve", "vulnerability"),
        mode="passive",
        network_required=True,
        description="Retrieve a published vulnerability record from OSV.dev.",
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        clock: Callable[[], datetime] | None = None,
        limits: OSVVulnerabilityLimits | None = None,
    ) -> None:
        if limits is not None and not isinstance(limits, OSVVulnerabilityLimits):
            raise TypeError("limits must be OSVVulnerabilityLimits")
        if limits is None:
            self._limits = OSVVulnerabilityLimits()
        else:
            self._limits = limits
        if client is None:
            self._client = BoundedHTTPClient(
                allowed_hosts=frozenset({"api.osv.dev"}),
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
        if seed.kind not in self.metadata.seed_kinds:
            raise ValueError("OSV collector requires a CVE or vulnerability seed")
        identifier = normalize_identifier("vulnerability", seed.key)
        started_at = _render_timestamp(self._clock())
        endpoint = "https://api.osv.dev/v1/vulns/" + quote(identifier, safe="-")
        response = self._client.get(endpoint)
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("OSV returned a non-object vulnerability record")
        vulnerability = _vulnerability_entity(value)
        finding_status = _osv_finding_status(value.get("withdrawn"))
        observed_identifier = vulnerability.key
        summary = vulnerability.label
        limits = self._limits
        entities: dict[str, Entity] = {vulnerability.id: vulnerability}
        relationships: dict[str, Relationship] = {}
        if vulnerability.id != seed.id:
            seed_relation = Relationship(
                source_id=seed.id,
                predicate="describes",
                target_id=vulnerability.id,
                properties={"source": "OSV"},
            )
            relationships[seed_relation.id] = seed_relation

        aliases, invalid_aliases, aliases_omitted = _bounded_string_records(
            value.get("aliases"),
            maximum=limits.max_aliases,
        )
        for alias in aliases:
            alias_entity = Entity(
                kind="vulnerability",
                key=alias,
                label=alias,
                properties={},
            )
            entities[alias_entity.id] = alias_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="aliases",
                target_id=alias_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        affected_records, invalid_affected, affected_omitted = (
            _bounded_object_records(
                value.get("affected"),
                maximum=limits.max_affected_packages,
            )
        )
        invalid_affected_packages = 0
        for affected in affected_records:
            package = affected.get("package")
            if not isinstance(package, dict):
                invalid_affected_packages += 1
                continue
            try:
                package_entity = _package_entity_from_osv_record(package)
            except ValueError:
                invalid_affected_packages += 1
                continue
            entities[package_entity.id] = package_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="affects",
                target_id=package_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        reference_records, invalid_references, references_omitted = (
            _bounded_object_records(
                value.get("references"),
                maximum=limits.max_references,
            )
        )
        unusable_references = 0
        for reference in reference_records:
            reference_entity = _reference_entity(reference)
            if reference_entity is None:
                unusable_references += 1
                continue
            entities[reference_entity.id] = reference_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="references",
                target_id=reference_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        finished_at = _render_timestamp(self._clock())
        affected_skipped = invalid_affected + invalid_affected_packages
        reference_skipped = invalid_references + unusable_references
        incomplete = any(
            count > 0
            for count in (
                invalid_aliases,
                aliases_omitted,
                affected_skipped,
                affected_omitted,
                reference_skipped,
                references_omitted,
            )
        )
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=response.url,
            retrieved_at=finished_at,
            raw_sha256=response.sha256,
            properties={
                "record_id": observed_identifier,
                "http_status": response.status,
                "limits": limits.to_dict(),
                "aliases_retained": len(aliases),
                "aliases_skipped": invalid_aliases,
                "aliases_omitted": aliases_omitted,
                "affected_packages_retained": len(affected_records)
                - invalid_affected_packages,
                "affected_packages_skipped": affected_skipped,
                "affected_packages_omitted": affected_omitted,
                "references_retained": len(reference_records)
                - unusable_references,
                "references_skipped": reference_skipped,
                "references_omitted": references_omitted,
            },
        )
        finding = Finding(
            title=summary,
            category="known-vulnerability",
            status=finding_status,
            severity=_severity(value),
            entity_ids=tuple(sorted({seed.id, vulnerability.id})),
            evidence_ids=(observation.id,),
            details=_optional_string(value.get("details")) or summary,
        )
        coverage_status = "complete"
        if incomplete:
            coverage_status = "partial"
        gaps = [
            "Artifact presence, affected-version matching, reachability, and "
            "exploitability were not evaluated."
        ]
        if aliases_omitted:
            gaps.append(
                f"{aliases_omitted} aliases were omitted at the configured "
                f"max_aliases cap of {limits.max_aliases}."
            )
        if affected_omitted:
            gaps.append(
                f"{affected_omitted} affected-package records were omitted at "
                "the configured max_affected_packages cap of "
                f"{limits.max_affected_packages}."
            )
        if references_omitted:
            gaps.append(
                f"{references_omitted} references were omitted at the configured "
                f"max_references cap of {limits.max_references}."
            )
        malformed = invalid_aliases + affected_skipped + reference_skipped
        if malformed:
            gaps.append(
                f"{malformed} malformed nested OSV records were skipped while "
                "building the advisory graph."
            )
        warnings: tuple[str, ...] = ()
        if incomplete:
            warnings = (
                "The OSV advisory graph is partial because nested records were "
                "invalid or exceeded configured expansion limits.",
            )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships.values(), key=lambda item: item.id)
            ),
            findings=(finding,),
            coverage=(
                Coverage(
                    subject_id=Subject(
                        vulnerability.kind,
                        vulnerability.key,
                    ).id,
                    capability="vulnerability.osv-record",
                    status=coverage_status,
                    started_at=started_at,
                    finished_at=finished_at,
                    evidence_ids=(observation.id,),
                    scope={
                        "provider": "OSV",
                        "requested_identifier": identifier,
                        "record_identifier": observed_identifier,
                        "limits": limits.to_dict(),
                        "aliases_retained": len(aliases),
                        "aliases_skipped": invalid_aliases,
                        "aliases_omitted": aliases_omitted,
                        "affected_packages_retained": len(affected_records)
                        - invalid_affected_packages,
                        "affected_packages_skipped": affected_skipped,
                        "affected_packages_omitted": affected_omitted,
                        "references_retained": len(reference_records)
                        - unusable_references,
                        "references_skipped": reference_skipped,
                        "references_omitted": references_omitted,
                    },
                    gaps=tuple(gaps),
                    details="One published OSV advisory record was retrieved.",
                ),
            ),
            raw_payload=response.body,
            raw_media_type=response.headers.get(
                "content-type",
                "application/json",
            ).split(";", 1)[0],
            warnings=warnings,
        )


@dataclass(frozen=True, slots=True)
class OSVPackageQueryLimits:
    """Explicit bounds on everything derived from one OSV package query."""

    max_vulnerabilities: int = 512
    max_references_per_vulnerability: int = 64
    max_pages: int = 4
    max_page_token_bytes: int = 4_096
    max_response_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in (
            "max_vulnerabilities",
            "max_references_per_vulnerability",
            "max_pages",
            "max_page_token_bytes",
            "max_response_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_vulnerabilities": self.max_vulnerabilities,
            "max_references_per_vulnerability": (
                self.max_references_per_vulnerability
            ),
            "max_pages": self.max_pages,
            "max_page_token_bytes": self.max_page_token_bytes,
            "max_response_bytes": self.max_response_bytes,
        }


@dataclass(frozen=True, slots=True)
class OSVPackageCoordinates:
    """A validated Package URL rendered for the graph and for OSV."""

    purl_type: str
    graph_ecosystem: str
    graph_name: str
    osv_ecosystem: str
    osv_name: str
    base_purl: str
    versioned_purl: str | None
    version: str | None


@dataclass(frozen=True, slots=True)
class _OSVPackageQueryResult:
    retained: tuple[Any, ...]
    raw_payload: bytes
    page_count: int
    returned_record_count: int
    response_sha256s: tuple[str, ...]
    http_statuses: tuple[int, ...]
    vulnerabilities_truncated: bool
    pagination_truncated: bool
    page_limit_reached: bool
    duplicate_record_count: int
    conflicting_advisory_ids: tuple[str, ...]


def _collect_osv_package_pages(
    client: BoundedHTTPClient,
    *,
    query_payload: dict[str, object],
    limits: OSVPackageQueryLimits,
) -> _OSVPackageQueryResult:
    retained: list[Any] = []
    pages: list[dict[str, Any]] = []
    response_sha256s: list[str] = []
    http_statuses: list[int] = []
    seen_page_tokens: set[str] = set()
    retained_advisory_payloads: dict[str, dict[str, Any]] = {}
    conflicting_advisory_ids: set[str] = set()
    request_payload = dict(query_payload)
    returned_record_count = 0
    duplicate_record_count = 0
    vulnerabilities_truncated = False
    pagination_truncated = False
    page_limit_reached = False

    for page_index in range(limits.max_pages):
        response = client.post_json(
            OSV_PACKAGE_QUERY_ENDPOINT,
            request_payload,
        )
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("OSV returned a non-object package query result")
        supplied = value.get("vulns", [])
        if supplied is None:
            supplied = []
        if not isinstance(supplied, list):
            raise ValueError("OSV package query returned a non-array vulns field")
        next_page_token = _validated_next_page_token(
            value,
            maximum_bytes=limits.max_page_token_bytes,
        )
        if next_page_token is not None:
            if next_page_token in seen_page_tokens:
                raise ValueError("OSV package query repeated a page token")
            seen_page_tokens.add(next_page_token)

        returned_record_count += len(supplied)
        for item in supplied:
            advisory_id = None
            canonical_advisory_payload = None
            if isinstance(item, dict):
                try:
                    advisory_id = _canonical_vulnerability_identifier(item)
                except ValueError:
                    advisory_id = None
                if advisory_id is not None:
                    canonical_advisory_payload = dict(item)
                    canonical_advisory_payload["id"] = advisory_id
            if (
                advisory_id is not None
                and advisory_id in retained_advisory_payloads
            ):
                duplicate_record_count += 1
                retained_payload = retained_advisory_payloads[advisory_id]
                if canonical_advisory_payload != retained_payload:
                    conflicting_advisory_ids.add(advisory_id)
                continue
            if len(retained) >= limits.max_vulnerabilities:
                vulnerabilities_truncated = True
                continue
            retained.append(item)
            if advisory_id is not None and canonical_advisory_payload is not None:
                retained_advisory_payloads[advisory_id] = (
                    canonical_advisory_payload
                )

        pages.append(
            {
                "http_status": response.status,
                "page": page_index + 1,
                "request": dict(request_payload),
                "response_body_base64": base64.b64encode(response.body).decode(
                    "ascii"
                ),
                "response_sha256": response.sha256,
                "url": response.url,
            }
        )
        response_sha256s.append(response.sha256)
        http_statuses.append(response.status)

        if next_page_token is None:
            break
        if len(retained) >= limits.max_vulnerabilities:
            vulnerabilities_truncated = True
        if page_index + 1 >= limits.max_pages:
            page_limit_reached = True
        if vulnerabilities_truncated or page_limit_reached:
            pagination_truncated = True
            break
        request_payload = dict(query_payload)
        request_payload["page_token"] = next_page_token

    raw_document = {
        "endpoint": OSV_PACKAGE_QUERY_ENDPOINT,
        "pages": pages,
        "schema_version": OSV_PACKAGE_QUERY_SCHEMA,
    }
    raw_payload = (canonical_json(raw_document) + "\n").encode("utf-8")
    return _OSVPackageQueryResult(
        retained=tuple(retained),
        raw_payload=raw_payload,
        page_count=len(pages),
        returned_record_count=returned_record_count,
        response_sha256s=tuple(response_sha256s),
        http_statuses=tuple(http_statuses),
        vulnerabilities_truncated=vulnerabilities_truncated,
        pagination_truncated=pagination_truncated,
        page_limit_reached=page_limit_reached,
        duplicate_record_count=duplicate_record_count,
        conflicting_advisory_ids=tuple(sorted(conflicting_advisory_ids)),
    )


def _validated_next_page_token(
    value: dict[str, Any],
    *,
    maximum_bytes: int,
) -> str | None:
    if "next_page_token" not in value:
        return None
    token = value["next_page_token"]
    if not isinstance(token, str):
        raise ValueError("OSV package query returned a non-string page token")
    stripped = token.strip()
    if not stripped:
        raise ValueError("OSV package query returned an empty page token")
    if stripped != token:
        raise ValueError("OSV package query returned a whitespace-padded page token")
    try:
        encoded = token.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("OSV package query returned an invalid page token") from error
    if len(encoded) > maximum_bytes:
        raise ValueError(
            "OSV package query page token exceeds the configured "
            f"max_page_token_bytes cap of {maximum_bytes}"
        )
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in token):
        raise ValueError("OSV package query returned a page token with control bytes")
    return token


class OSVPackageCollector:
    """List OSV advisories for a package identity or exact package version.

    A ``package`` seed performs deliberately versionless discovery.  A
    ``package-version`` seed performs OSV's exact Package URL query.  Findings
    from both modes remain ``candidate`` because this collector does not prove
    artifact presence, runtime reachability, or exploitability.
    """

    metadata = CollectorMetadata(
        name="vulnerability.osv-package",
        version="3",
        seed_kinds=("package", "package-version"),
        mode="passive",
        network_required=True,
        credentials_accepted=False,
        description=(
            "List published OSV advisories naming a package or matching an "
            "exact package version."
        ),
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        clock: Callable[[], datetime] | None = None,
        limits: OSVPackageQueryLimits | None = None,
    ) -> None:
        if limits is not None and not isinstance(limits, OSVPackageQueryLimits):
            raise TypeError("limits must be OSVPackageQueryLimits")
        if limits is None:
            self._limits = OSVPackageQueryLimits()
        else:
            self._limits = limits
        if client is None:
            self._client = BoundedHTTPClient(
                allowed_hosts=frozenset({"api.osv.dev"}),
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
        if seed.kind not in self.metadata.seed_kinds:
            raise ValueError(
                "OSV package collector requires a package or package-version seed"
            )
        limits = self._limits
        identifier = normalize_identifier("package", seed.key)
        coordinates = osv_package_coordinates(identifier)
        exact = seed.kind == "package-version"
        if exact and coordinates.version is None:
            raise ValueError(
                "OSV package-version collector seed must contain a PURL version"
            )
        if not exact and coordinates.version is not None:
            raise ValueError(
                "versioned PURLs must use the package-version seed kind"
            )

        package = canonical_package_entity(
            coordinates.graph_ecosystem,
            coordinates.graph_name,
            supplied_purl=coordinates.base_purl,
        )
        target = package
        query_payload: dict[str, object]
        capability = OSV_PACKAGE_QUERY_CAPABILITY
        if exact:
            assert coordinates.version is not None
            assert coordinates.versioned_purl is not None
            target = package_version_entity(package, coordinates.version)
            # OSV accepts an exact versioned Package URL directly.  Supplying
            # that canonical identity avoids a second ecosystem/name parser at
            # the network boundary and must not be combined with ``version``.
            query_payload = {
                "package": {"purl": coordinates.versioned_purl},
            }
            capability = OSV_PACKAGE_VERSION_QUERY_CAPABILITY
        else:
            query_payload = {
                "package": {
                    "ecosystem": coordinates.osv_ecosystem,
                    "name": coordinates.osv_name,
                }
            }
        started_at = _render_timestamp(self._clock())

        query_result = _collect_osv_package_pages(
            self._client,
            query_payload=query_payload,
            limits=limits,
        )
        retained = query_result.retained
        vulnerabilities_truncated = query_result.vulnerabilities_truncated
        pagination_truncated = query_result.pagination_truncated
        page_limit_reached = query_result.page_limit_reached
        duplicate_record_count = query_result.duplicate_record_count
        conflicting_advisory_ids = query_result.conflicting_advisory_ids

        entities: dict[str, Entity] = {package.id: package, target.id: target}
        relationships: dict[str, Relationship] = {}
        if exact:
            has_version = Relationship(
                source_id=package.id,
                predicate="has-version",
                target_id=target.id,
                properties={"version": coordinates.version},
            )
            relationships[has_version.id] = has_version
        advisories: list[tuple[Entity, dict[str, Any]]] = []
        skipped = 0
        reference_truncations = 0
        references_omitted = 0
        malformed_references = 0
        for item in retained:
            if not isinstance(item, dict):
                skipped += 1
                continue
            try:
                vulnerability = _vulnerability_entity(item)
            except ValueError:
                skipped += 1
                continue
            entities[vulnerability.id] = vulnerability
            predicate = "potentially-affects"
            relation_properties: dict[str, Any] = {
                "basis": "osv-package-identity-query",
                "match": "package-identity-only",
                "candidate": True,
                "version_evaluated": False,
                "artifact_applicability": "not-evaluated",
            }
            if exact:
                predicate = "affects"
                relation_properties = {
                    "basis": "osv-exact-package-version-query",
                    "match": "exact-package-version",
                    "artifact_applicability": "not-evaluated",
                }
            relation = Relationship(
                source_id=vulnerability.id,
                predicate=predicate,
                target_id=target.id,
                properties=relation_properties,
            )
            relationships[relation.id] = relation
            kept_references, invalid_references, omitted_references = (
                _bounded_object_records(
                    item.get("references"),
                    maximum=limits.max_references_per_vulnerability,
                )
            )
            malformed_references += invalid_references
            references_omitted += omitted_references
            if omitted_references:
                reference_truncations += 1
            for reference in kept_references:
                reference_entity = _reference_entity(reference)
                if reference_entity is None:
                    malformed_references += 1
                    continue
                entities[reference_entity.id] = reference_entity
                reference_relation = Relationship(
                    source_id=vulnerability.id,
                    predicate="references",
                    target_id=reference_entity.id,
                    properties={},
                )
                relationships[reference_relation.id] = reference_relation
            advisories.append((vulnerability, item))

        finished_at = _render_timestamp(self._clock())
        truncated = (
            vulnerabilities_truncated
            or pagination_truncated
            or bool(reference_truncations)
        )
        query_kind = "package-identity"
        if exact:
            query_kind = "exact-package-version"
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=OSV_PACKAGE_QUERY_ENDPOINT,
            retrieved_at=finished_at,
            raw_sha256=hashlib.sha256(query_result.raw_payload).hexdigest(),
            properties={
                "package_purl": target.key,
                "query_kind": query_kind,
                "query_payload": query_payload,
                "advisory_count": len(advisories),
                "duplicate_advisory_record_count": duplicate_record_count,
                "conflicting_advisory_ids": conflicting_advisory_ids,
                "returned_advisory_record_count": (
                    query_result.returned_record_count
                ),
                "malformed_reference_count": malformed_references,
                "references_omitted": references_omitted,
                "http_statuses": query_result.http_statuses,
                "page_count": query_result.page_count,
                "page_limit_reached": page_limit_reached,
                "pagination_truncated": pagination_truncated,
                "response_sha256s": query_result.response_sha256s,
                "limits": limits.to_dict(),
                "truncated": truncated,
            },
        )
        findings = tuple(
            Finding(
                title=vulnerability.label,
                category="known-vulnerability",
                # Even an exact OSV version match is not by itself an artifact,
                # runtime-reachability, exploitability, or remediation verdict.
                status="candidate",
                severity=_severity(record),
                entity_ids=tuple(sorted({target.id, vulnerability.id})),
                evidence_ids=(observation.id,),
                details=(
                    _optional_string(record.get("details")) or vulnerability.label
                ),
            )
            for vulnerability, record in advisories
        )
        incomplete = (
            vulnerabilities_truncated
            or pagination_truncated
            or bool(skipped)
            or bool(reference_truncations)
            or bool(malformed_references)
            or bool(conflicting_advisory_ids)
        )
        version_gap = _VERSION_GAP
        if exact:
            version_gap = _EXACT_VERSION_GAP
        gaps = [
            version_gap,
            _REACHABILITY_GAP,
            _INDEX_GAP,
            _DETAIL_GAP,
        ]
        if vulnerabilities_truncated:
            gaps.append(
                "The OSV advisory result set was truncated at the configured "
                f"max_vulnerabilities cap of {limits.max_vulnerabilities} "
                "advisories."
            )
        if page_limit_reached:
            gaps.append(
                "OSV returned another page token after the configured "
                f"max_pages cap of {limits.max_pages} requests; later pages "
                "were not retrieved."
            )
        if conflicting_advisory_ids:
            gaps.append(
                f"{len(conflicting_advisory_ids)} canonical OSV advisory "
                "identifiers had conflicting duplicate records; the first "
                "record in response order was retained."
            )
        if reference_truncations:
            gaps.append(
                f"The reference list of {reference_truncations} advisories was "
                "truncated at the configured max_references_per_vulnerability "
                f"cap of {limits.max_references_per_vulnerability} references "
                "per advisory."
            )
        if skipped:
            gaps.append(
                f"{skipped} malformed OSV advisory records were skipped and "
                "could not contribute vulnerability records."
            )
        if malformed_references:
            gaps.append(
                f"{malformed_references} malformed OSV reference records were "
                "skipped and could not contribute URL entities."
            )
        coverage_status = "complete"
        if incomplete:
            coverage_status = "partial"
        coverage_details = (
            f"{query_result.page_count} bounded OSV package-query pages "
            "returned the advisories indexed against this package identity."
        )
        if exact:
            coverage_details = (
                f"{query_result.page_count} bounded exact-version OSV query "
                "pages returned the advisories indexed against this Package URL."
            )
        warnings: tuple[str, ...] = ()
        if skipped or malformed_references:
            warnings = (
                f"{skipped} malformed advisory records and "
                f"{malformed_references} malformed reference records were "
                "skipped.",
            )
        coverage = Coverage(
            subject_id=Subject(target.kind, target.key).id,
            capability=capability,
            status=coverage_status,
            started_at=started_at,
            finished_at=finished_at,
            evidence_ids=(observation.id,),
            scope={
                "provider": "OSV",
                "endpoint": OSV_PACKAGE_QUERY_ENDPOINT,
                "requested_identifier": identifier,
                "query_payload": query_payload,
                "queried_package": {
                    "purl_type": coordinates.purl_type,
                    "ecosystem": coordinates.osv_ecosystem,
                    "name": coordinates.osv_name,
                },
                "queried_version": coordinates.version,
                "advisories_retained": len(advisories),
                "duplicate_advisory_record_count": duplicate_record_count,
                "conflicting_advisory_ids": conflicting_advisory_ids,
                "returned_advisory_record_count": (
                    query_result.returned_record_count
                ),
                "malformed_reference_count": malformed_references,
                "pages_retrieved": query_result.page_count,
                "page_limit_reached": page_limit_reached,
                "pagination_truncated": pagination_truncated,
                "references_omitted": references_omitted,
                "limits": limits.to_dict(),
            },
            gaps=tuple(gaps),
            details=coverage_details,
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=target,
            observation=observation,
            entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships.values(), key=lambda item: item.id)
            ),
            findings=findings,
            coverage=(coverage,),
            raw_payload=query_result.raw_payload,
            raw_media_type="application/json",
            warnings=warnings,
        )


def osv_package_coordinates(
    identifier: str,
    *,
    require_version: bool | None = None,
) -> OSVPackageCoordinates:
    """Validate and adapt one Package URL without performing network work."""

    if require_version is not None and type(require_version) is not bool:
        raise TypeError("require_version must be a boolean or None")

    parsed = parse_package_url(identifier)
    purl_type = str(parsed["type"])
    osv_ecosystem = _OSV_ECOSYSTEM_BY_PURL_TYPE.get(purl_type)
    if osv_ecosystem is None:
        choices = ", ".join(sorted(_OSV_ECOSYSTEM_BY_PURL_TYPE))
        raise ValueError(
            f"OSV package queries do not support PURL type {purl_type!r}; "
            f"supported types: {choices}"
        )

    graph_ecosystem, graph_name = canonical_package_name(
        str(parsed["ecosystem"]),
        str(parsed["name"]),
    )
    osv_name = graph_name
    if purl_type == "maven":
        components = graph_name.split("/")
        if len(components) < 2 or any(not component for component in components):
            raise ValueError(
                "Maven Package URLs require a group namespace and artifact name"
            )
        group = ".".join(components[:-1])
        osv_name = f"{group}:{components[-1]}"

    base_purl = _render_package_url(purl_type, graph_name, version=None)
    version_value = parsed["version"]
    version = None
    if version_value is not None:
        version = str(version_value)
    versioned_purl = None
    if version is not None:
        versioned_purl = _render_package_url(purl_type, graph_name, version=version)
    coordinates = OSVPackageCoordinates(
        purl_type=purl_type,
        graph_ecosystem=graph_ecosystem,
        graph_name=graph_name,
        osv_ecosystem=osv_ecosystem,
        osv_name=osv_name,
        base_purl=base_purl,
        versioned_purl=versioned_purl,
        version=version,
    )
    if require_version is True and coordinates.version is None:
        raise ValueError("OSV package-version queries require a PURL version")
    if require_version is False and coordinates.version is not None:
        raise ValueError("OSV package identity queries require a versionless PURL")
    return coordinates


def _render_package_url(
    purl_type: str,
    name: str,
    *,
    version: str | None,
) -> str:
    segments = "/".join(
        quote(component, safe="._~-") for component in name.split("/")
    )
    rendered = f"pkg:{purl_type}/{segments}"
    if version is not None:
        rendered += "@" + quote(version, safe="._~-")
    return rendered


def _package_entity_from_osv_record(value: dict[str, Any]) -> Entity:
    """Canonicalise an OSV ``affected.package`` without forking PURL nodes."""

    package_name = value.get("name")
    ecosystem = value.get("ecosystem")
    if not isinstance(ecosystem, str) or not isinstance(package_name, str):
        raise ValueError("OSV affected package requires ecosystem and name")

    supplied_purl = value.get("purl")
    if isinstance(supplied_purl, str):
        parsed = parse_package_url(supplied_purl)
        purl_type = str(parsed["type"])
        if purl_type in _OSV_ECOSYSTEM_BY_PURL_TYPE:
            coordinates = osv_package_coordinates(supplied_purl)
            return canonical_package_entity(
                coordinates.graph_ecosystem,
                coordinates.graph_name,
                supplied_purl=coordinates.base_purl,
            )
        return canonical_package_entity(
            ecosystem,
            package_name,
            supplied_purl=supplied_purl,
        )

    purl_type = _PURL_TYPE_BY_OSV_ECOSYSTEM.get(ecosystem.casefold())
    if purl_type is None:
        return canonical_package_entity(ecosystem, package_name)
    graph_name = package_name
    if purl_type == "maven":
        if package_name.count(":") != 1:
            raise ValueError("OSV Maven names require group:artifact syntax")
        group, artifact = package_name.split(":", 1)
        if not group or not artifact:
            raise ValueError("OSV Maven names require group:artifact syntax")
        graph_name = f"{group}/{artifact}"
    graph_ecosystem = purl_type
    if purl_type == "pypi":
        graph_ecosystem = "PyPI"
    base_purl = _render_package_url(purl_type, graph_name, version=None)
    return canonical_package_entity(
        graph_ecosystem,
        graph_name,
        supplied_purl=base_purl,
    )


def _canonical_vulnerability_identifier(value: dict[str, Any]) -> str:
    observed_identifier = value.get("id")
    if not isinstance(observed_identifier, str) or not observed_identifier:
        raise ValueError("OSV vulnerability record is missing its identifier")
    canonical = normalize_identifier("vulnerability", observed_identifier)
    if canonical.startswith("GHSA-"):
        canonical = "GHSA-" + canonical.removeprefix("GHSA-").lower()
    return canonical


def _vulnerability_entity(value: dict[str, Any]) -> Entity:
    """Build the one advisory entity both OSV collectors must agree on."""

    observed_identifier = _canonical_vulnerability_identifier(value)
    summary = value.get("summary")
    if not isinstance(summary, str) or not summary:
        summary = observed_identifier
    return Entity(
        kind="vulnerability",
        key=observed_identifier,
        label=summary,
        properties={
            "published": _optional_string(value.get("published")),
            "modified": _optional_string(value.get("modified")),
            "withdrawn": _optional_string(value.get("withdrawn")),
            "schema_version": _optional_string(value.get("schema_version")),
        },
    )


def _reference_entity(reference: dict[str, Any]) -> Entity | None:
    url = reference.get("url")
    if not isinstance(url, str) or not url:
        return None
    try:
        canonical_url = normalize_url(url)
    except ValueError:
        return None
    return Entity(
        kind="url",
        key=canonical_url,
        label=canonical_url,
        properties={"reference_type": _optional_string(reference.get("type"))},
    )


def _severity(value: dict[str, Any]) -> str:
    database_specific = value.get("database_specific")
    candidates: list[str] = []
    if isinstance(database_specific, dict):
        candidate = database_specific.get("severity")
        if isinstance(candidate, str):
            candidates.append(candidate.lower())
    for item in _object_list(value.get("severity")):
        score = item.get("score")
        if isinstance(score, str):
            candidates.append(score.lower())
    for severity in ("critical", "high", "medium", "low"):
        if any(severity in candidate for candidate in candidates):
            return severity
    for candidate in candidates:
        score = _cvss_v3_base_score(candidate)
        if score is None:
            continue
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    return "informational"


def _cvss_v3_base_score(vector: str) -> float | None:
    """Calculate the CVSS v3.0/v3.1 base score without an optional dependency."""

    if not vector.startswith(("cvss:3.0/", "cvss:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for component in vector.upper().split("/")[1:]:
        if ":" not in component:
            return None
        name, selected = component.split(":", 1)
        if name in metrics:
            return None
        metrics[name] = selected
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        return None
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return None
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    privileges = {"N": 0.85, "L": 0.68, "H": 0.50}
    if scope == "U":
        privileges = {"N": 0.85, "L": 0.62, "H": 0.27}
    try:
        exploitability = (
            8.22
            * weights["AV"][metrics["AV"]]
            * weights["AC"][metrics["AC"]]
            * privileges[metrics["PR"]]
            * weights["UI"][metrics["UI"]]
        )
        impact_base = 1.0
        for name in ("C", "I", "A"):
            impact_base *= 1.0 - weights[name][metrics[name]]
        impact_base = 1.0 - impact_base
    except KeyError:
        return None
    if scope == "U":
        impact = 6.42 * impact_base
    else:
        impact = (
            7.52 * (impact_base - 0.029)
            - 3.25 * (impact_base - 0.02) ** 15
        )
    if impact <= 0:
        return 0.0
    combined = impact + exploitability
    adjusted = 1.08 * combined
    if scope == "U":
        adjusted = combined
    base = min(adjusted, 10.0)
    return math.ceil((base * 10.0) - 1e-10) / 10.0


def _optional_string(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _osv_finding_status(value: object) -> str:
    if value is None:
        return "confirmed"
    if isinstance(value, str) and value:
        return "resolved"
    raise ValueError("OSV withdrawn must be a non-empty timestamp string or null")


def _bounded_string_records(
    value: object,
    *,
    maximum: int,
) -> tuple[tuple[str, ...], int, int]:
    if value is None:
        return (), 0, 0
    if not isinstance(value, list):
        return (), 1, 0
    retained = value[:maximum]
    omitted = len(value) - len(retained)
    strings: list[str] = []
    invalid = 0
    for item in retained:
        if isinstance(item, str) and item:
            strings.append(item)
        else:
            invalid += 1
    return tuple(strings), invalid, omitted


def _bounded_object_records(
    value: object,
    *,
    maximum: int,
) -> tuple[tuple[dict[str, Any], ...], int, int]:
    if value is None:
        return (), 0, 0
    if not isinstance(value, list):
        return (), 1, 0
    retained = value[:maximum]
    omitted = len(value) - len(retained)
    records: list[dict[str, Any]] = []
    invalid = 0
    for item in retained:
        if isinstance(item, dict):
            records.append(item)
        else:
            invalid += 1
    return tuple(records), invalid, omitted


def _object_list(value: object) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, dict))


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = [
    "OSV_PACKAGE_QUERY_CAPABILITY",
    "OSV_PACKAGE_QUERY_ENDPOINT",
    "OSV_PACKAGE_VERSION_QUERY_CAPABILITY",
    "OSVPackageCollector",
    "OSVPackageCoordinates",
    "OSVPackageQueryLimits",
    "OSVVulnerabilityCollector",
    "OSVVulnerabilityLimits",
    "osv_package_coordinates",
]
