"""Bounded passive HTTPS surface collection for a concrete public domain."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from urllib.parse import urlsplit

from resurgam._json import canonical_json
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import (
    MAX_SAME_ORIGIN_REDIRECTS,
    BoundedHTTPClient,
    HTTPResponse,
)
from resurgam.intelligence.identifiers import normalize_domain
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.technology_identity import canonical_technology_entity
from resurgam.intelligence.web_exposure import (
    WebExposureLimits,
    inventory_html_exposure,
)

_DEFAULT_TIMEOUT_SECONDS = 10.0
_DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
WEB_SURFACE_COLLECTOR_VERSION = "3"
WEB_SURFACE_ACTION_CONTRACT_SCHEMA = "resurgam.web-surface-action-contract.v1"
MAX_RESOLVED_ADDRESSES = 16
MAX_TLS_CONNECTION_ATTEMPTS = MAX_RESOLVED_ADDRESSES
MAX_HTTP_REQUESTS = 1 + MAX_SAME_ORIGIN_REDIRECTS
MAX_HTTP_CONNECTION_ATTEMPTS = MAX_HTTP_REQUESTS * MAX_RESOLVED_ADDRESSES
MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS = (
    MAX_HTTP_CONNECTION_ATTEMPTS + MAX_TLS_CONNECTION_ATTEMPTS
)
MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE = _DEFAULT_MAX_RESPONSE_BYTES + 1
MAX_TOTAL_HTTP_RESPONSE_BODY_BYTES_READ = (
    MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE * MAX_HTTP_REQUESTS
)
_MAX_CERTIFICATE_NAME_ENTRIES = 64
_MAX_EVIDENCE_TEXT = 256
_CERTIFICATE_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_BASE_COVERAGE_GAPS = (
    "Referenced resources and origins were inventoried but not fetched.",
    "Redirect history, browser-rendered DOM, routes, and source maps were not collected.",
    "No ports, origin infrastructure, private backend, or authenticated surface was inspected.",
)

_SELECTED_HEADERS = (
    "alt-svc",
    "cache-control",
    "content-language",
    "content-length",
    "content-security-policy",
    "content-type",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "permissions-policy",
    "referrer-policy",
    "server",
    "strict-transport-security",
    "via",
    "x-content-type-options",
    "x-frame-options",
    "x-powered-by",
)
_SIGNAL_HEADERS = (
    "x-nextjs-cache",
    "x-nextjs-matched-path",
    "x-vercel-cache",
    "x-vercel-id",
)

WEB_SURFACE_ACTION_LIMITS: Mapping[str, object] = MappingProxyType(
    {
        "crawl_depth": 0,
        "initial_https_root_requests": 1,
        "max_same_origin_redirects": MAX_SAME_ORIGIN_REDIRECTS,
        "max_http_requests": MAX_HTTP_REQUESTS,
        "max_http_connection_attempts": MAX_HTTP_CONNECTION_ATTEMPTS,
        "max_total_direct_connection_attempts": (MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS),
        "max_retained_final_response_bytes": _DEFAULT_MAX_RESPONSE_BYTES,
        "max_http_response_body_bytes_read_per_response": (
            MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE
        ),
        "max_total_http_response_body_bytes_read": (
            MAX_TOTAL_HTTP_RESPONSE_BODY_BYTES_READ
        ),
        "http_per_io_timeout_seconds": _DEFAULT_TIMEOUT_SECONDS,
        "http_action_wall_clock_timeout_seconds": None,
        "dns_resolution_calls": 1,
        "dns_resolution_wall_clock_timeout_seconds": None,
        "max_resolved_addresses": MAX_RESOLVED_ADDRESSES,
        "tls_probe_operations": 1,
        "max_tls_connection_attempts": MAX_TLS_CONNECTION_ATTEMPTS,
        "tls_per_io_timeout_ceiling_seconds": _DEFAULT_TIMEOUT_SECONDS,
        "tls_phase_wall_clock_timeout_seconds": None,
        "action_wall_clock_timeout_seconds": None,
        "http_transport_address_pinning_required": True,
    }
)


def approved_web_surface_action_contract() -> dict[str, object]:
    return {
        "schema_version": WEB_SURFACE_ACTION_CONTRACT_SCHEMA,
        "collector": "web-surface",
        "collector_version": WEB_SURFACE_COLLECTOR_VERSION,
        "mode": "passive",
        "seed_kind": "domain",
        "network_required": True,
        "limits": dict(WEB_SURFACE_ACTION_LIMITS),
    }


def _http_action_limits(
    *,
    timeout_seconds: float,
    max_response_bytes: int,
) -> dict[str, object]:
    max_http_requests = 1 + MAX_SAME_ORIGIN_REDIRECTS
    bytes_per_response = max_response_bytes + 1
    return {
        "http_per_io_timeout_seconds": timeout_seconds,
        "http_action_wall_clock_timeout_seconds": None,
        "max_same_origin_redirects": MAX_SAME_ORIGIN_REDIRECTS,
        "max_http_requests": max_http_requests,
        "max_http_connection_attempts": MAX_HTTP_CONNECTION_ATTEMPTS,
        "max_retained_final_response_bytes": max_response_bytes,
        "max_http_response_body_bytes_read_per_response": bytes_per_response,
        "max_total_http_response_body_bytes_read": (
            bytes_per_response * max_http_requests
        ),
    }


def _configured_action_limits(
    *,
    timeout_seconds: float,
    max_response_bytes: int,
    http_limits: Mapping[str, object],
) -> dict[str, object]:
    limits = {
        "crawl_depth": 0,
        "initial_https_root_requests": 1,
        "dns_resolution_calls": 1,
        "dns_resolution_wall_clock_timeout_seconds": None,
        "max_resolved_addresses": MAX_RESOLVED_ADDRESSES,
        "tls_probe_operations": 1,
        "max_tls_connection_attempts": MAX_TLS_CONNECTION_ATTEMPTS,
        "max_total_direct_connection_attempts": (MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS),
        "tls_per_io_timeout_ceiling_seconds": timeout_seconds,
        "tls_phase_wall_clock_timeout_seconds": None,
        "action_wall_clock_timeout_seconds": None,
        "http_transport_address_pinning_required": True,
    }
    limits.update(http_limits)
    if limits["max_retained_final_response_bytes"] != max_response_bytes:
        raise ValueError("HTTP client and web-surface body limits differ")
    return limits


@dataclass(frozen=True)
class TLSCertificateSnapshot:
    """Selected, non-secret fields from one verified leaf certificate."""

    leaf_sha256: str
    subject: tuple[str, ...]
    issuer: tuple[str, ...]
    san_dns_names: tuple[str, ...]
    not_before: str | None
    not_after: str | None
    subject_names_omitted: int = 0
    issuer_names_omitted: int = 0
    san_dns_names_omitted: int = 0
    subject_names_skipped: int = 0
    issuer_names_skipped: int = 0
    san_dns_names_skipped: int = 0
    subject_values_truncated: int = 0
    issuer_values_truncated: int = 0
    san_dns_values_truncated: int = 0

    def __post_init__(self) -> None:
        if not _CERTIFICATE_DIGEST.fullmatch(self.leaf_sha256):
            raise ValueError("TLS leaf digest must be lowercase SHA-256")
        for field_name, omitted_name, truncated_name in (
            ("subject", "subject_names_omitted", "subject_values_truncated"),
            ("issuer", "issuer_names_omitted", "issuer_values_truncated"),
            (
                "san_dns_names",
                "san_dns_names_omitted",
                "san_dns_values_truncated",
            ),
        ):
            declared_omitted = _validated_counter(getattr(self, omitted_name), omitted_name)
            declared_truncated = _validated_counter(
                getattr(self, truncated_name),
                truncated_name,
            )
            retained, omitted, truncated = _bounded_certificate_names(
                getattr(self, field_name)
            )
            object.__setattr__(self, field_name, retained)
            object.__setattr__(self, omitted_name, declared_omitted + omitted)
            object.__setattr__(
                self,
                truncated_name,
                declared_truncated + truncated,
            )
        for field_name in (
            "subject_names_skipped",
            "issuer_names_skipped",
            "san_dns_names_skipped",
        ):
            _validated_counter(getattr(self, field_name), field_name)
        for field_name in ("not_before", "not_after"):
            value = getattr(self, field_name)
            if value is not None and (not value or "\x00" in value):
                raise ValueError(f"TLS {field_name} must be non-empty text or null")

    def name_counts(self) -> dict[str, dict[str, int]]:
        return {
            "retained": {
                "subject": len(self.subject),
                "issuer": len(self.issuer),
                "san_dns": len(self.san_dns_names),
            },
            "omitted": {
                "subject": self.subject_names_omitted,
                "issuer": self.issuer_names_omitted,
                "san_dns": self.san_dns_names_omitted,
            },
            "skipped": {
                "subject": self.subject_names_skipped,
                "issuer": self.issuer_names_skipped,
                "san_dns": self.san_dns_names_skipped,
            },
            "values_truncated": {
                "subject": self.subject_values_truncated,
                "issuer": self.issuer_values_truncated,
                "san_dns": self.san_dns_values_truncated,
            },
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "leaf_sha256": self.leaf_sha256,
            "subject": list(self.subject),
            "issuer": list(self.issuer),
            "san_dns_names": list(self.san_dns_names),
            "not_before": self.not_before,
            "not_after": self.not_after,
            "name_counts": self.name_counts(),
        }


@dataclass(frozen=True)
class _TechnologySignal:
    key: str
    label: str
    category: str
    confidence: str
    rule_id: str
    indicators: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "technology": self.label,
            "category": self.category,
            "confidence": self.confidence,
            "assertion": "indicated",
            "rule_id": self.rule_id,
            "indicators": list(self.indicators),
        }


def _surface_completeness(
    html: Mapping[str, object],
    certificate: TLSCertificateSnapshot,
) -> tuple[str, tuple[str, ...], dict[str, object]]:
    html_status = html.get("status")
    if html_status not in {"complete", "not-applicable", "partial"}:
        raise ValueError("web-surface HTML inventory returned an invalid status")
    raw_limits_hit = html.get("limits_hit")
    if not isinstance(raw_limits_hit, (list, tuple)):
        raise ValueError("web-surface HTML limits_hit must be a sequence")
    limits_hit = tuple(
        sorted(value for value in raw_limits_hit if isinstance(value, str))
    )
    if len(limits_hit) != len(raw_limits_hit):
        raise ValueError("web-surface HTML limits_hit must contain text")
    skipped_references = _inventory_counter(
        html.get("skipped_references"),
        "skipped_references",
    )
    parse_failures = _inventory_counter(
        html.get("parse_failures"),
        "parse_failures",
    )
    omitted = _inventory_omission_counts(html.get("omitted"))
    resources_retained = _inventory_sequence_count(html.get("resources"), "resources")
    origins_retained = _inventory_sequence_count(
        html.get("referenced_origins"),
        "referenced_origins",
    )
    name_counts = certificate.name_counts()
    gaps = list(_BASE_COVERAGE_GAPS)
    incomplete = False
    if html_status == "partial":
        incomplete = True
    if parse_failures:
        gaps.append(
            f"HTML parsing failed {parse_failures} time, so document-derived "
            "resources and technology signals may be incomplete."
        )
    if limits_hit:
        incomplete = True
        gaps.append(
            "HTML inventory reached configured retention limits: "
            f"{', '.join(limits_hit)}. Retained {resources_retained} resources "
            f"and {origins_retained} referenced origins. Omitted bounded records: "
            f"{_render_name_counts(omitted)}."
        )
    elif html_status == "partial" and not parse_failures:
        gaps.append(
            "HTML parsing or bounded inventory was partial, so document-derived "
            "resources and technology signals may be incomplete."
        )
    elif sum(omitted.values()) > 0:
        incomplete = True
        gaps.append(
            "HTML inventory omitted bounded records: "
            f"{_render_name_counts(omitted)}."
        )
    if skipped_references:
        incomplete = True
        gaps.append(
            f"{skipped_references} HTML references could not be parsed as safe "
            "bounded HTTP(S) references and were skipped."
        )
    for counter_name, disclosure in (
        (
            "omitted",
            "TLS certificate name retention reached the configured 64-entry cap",
        ),
        (
            "skipped",
            "TLS certificate name entries could not be parsed and were skipped",
        ),
        (
            "values_truncated",
            "TLS certificate name values exceeded the configured text cap and were truncated",
        ),
    ):
        counter = name_counts[counter_name]
        if sum(counter.values()) == 0:
            continue
        incomplete = True
        gaps.append(f"{disclosure}: {_render_name_counts(counter)}.")
    status = "complete"
    if incomplete:
        status = "partial"
    counters: dict[str, object] = {
        "html": {
            "status": html_status,
            "limits_hit": list(limits_hit),
            "limits_hit_count": len(limits_hit),
            "skipped_references": skipped_references,
            "parse_failures": parse_failures,
            "omitted": omitted,
            "resources_retained": resources_retained,
            "referenced_origins_retained": origins_retained,
        },
        "tls_certificate_names": name_counts,
    }
    return status, tuple(gaps), counters


def _inventory_counter(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(
            f"web-surface HTML {field_name} must be a non-negative integer"
        )
    return value


def _inventory_sequence_count(value: object, field_name: str) -> int:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"web-surface HTML {field_name} must be a sequence")
    return len(value)


def _inventory_omission_counts(value: object) -> dict[str, int]:
    if not isinstance(value, Mapping):
        raise ValueError("web-surface HTML omitted counters must be a mapping")
    counters: dict[str, int] = {}
    for field_name in (
        "resources",
        "referenced_origins",
        "inline_scripts",
        "generators",
    ):
        counters[field_name] = _inventory_counter(
            value.get(field_name),
            f"omitted.{field_name}",
        )
    return counters


def _render_name_counts(counts: Mapping[str, int]) -> str:
    return ", ".join(
        f"{name}={count}" for name, count in counts.items() if count > 0
    )


class WebSurfaceCollector:
    """Inspect only the HTTPS root exposed by a concrete public domain."""

    metadata = CollectorMetadata(
        name="web-surface",
        version=WEB_SURFACE_COLLECTOR_VERSION,
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description=(
            "Inspect a public domain's HTTPS root, verified leaf certificate, "
            "and direct web-technology signals without crawling."
        ),
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        resolver: Callable[..., Iterable[tuple[object, ...]]] = socket.getaddrinfo,
        tls_inspector: Callable[[str, tuple[str, ...], float], TLSCertificateSnapshot]
        | None = None,
        clock: Callable[[], datetime] | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("web-surface timeout must be positive")
        if (
            not isinstance(max_response_bytes, int)
            or isinstance(max_response_bytes, bool)
            or max_response_bytes < 1
        ):
            raise ValueError("web-surface response limit must be positive")
        self._client = client
        if not callable(resolver):
            raise TypeError("web-surface resolver must be callable")
        self._resolver = resolver
        if tls_inspector is None:
            self._tls_inspector = _inspect_tls_certificate
        elif callable(tls_inspector):
            self._tls_inspector = tls_inspector
        else:
            raise TypeError("web-surface TLS inspector must be callable")
        if clock is None:
            self._clock = lambda: datetime.now(timezone.utc)
        elif callable(clock):
            self._clock = clock
        else:
            raise TypeError("web-surface clock must be callable")
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes

    def investigation_action_contract(
        self,
        target_key: str,
    ) -> dict[str, object] | None:
        if self._client is None:
            http_limits = _http_action_limits(
                timeout_seconds=self._timeout_seconds,
                max_response_bytes=self._max_response_bytes,
            )
        elif type(self._client) is BoundedHTTPClient:
            if (
                not self._client.is_pinned_for(target_key)
                or self._client.timeout_seconds != self._timeout_seconds
                or self._client.max_response_bytes != self._max_response_bytes
            ):
                return None
            http_limits = self._client.action_http_limits()
        else:
            return None
        if (
            self._resolver is not socket.getaddrinfo
            or self._tls_inspector is not _inspect_tls_certificate
        ):
            return None
        limits = _configured_action_limits(
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            http_limits=http_limits,
        )
        return {
            "schema_version": WEB_SURFACE_ACTION_CONTRACT_SCHEMA,
            "collector": self.metadata.name,
            "collector_version": self.metadata.version,
            "mode": self.metadata.mode,
            "seed_kind": "domain",
            "network_required": self.metadata.network_required,
            "limits": limits,
        }

    def collect(self, seed: Entity) -> CollectionBatch:
        if seed.kind != "domain":
            raise ValueError("web-surface collector requires a domain seed")
        domain = _concrete_domain(seed.key)
        started_at = _render_timestamp(self._clock())
        addresses = _resolve_public_addresses(domain, self._resolver)
        certificate = self._tls_inspector(
            domain,
            addresses,
            self._timeout_seconds,
        )
        endpoint = f"https://{domain}/"
        client = self._client
        if client is None:
            client = BoundedHTTPClient(
                allowed_hosts=frozenset({domain}),
                timeout_seconds=self._timeout_seconds,
                max_response_bytes=self._max_response_bytes,
                max_same_origin_redirects=MAX_SAME_ORIGIN_REDIRECTS,
                max_http_connection_attempts=MAX_HTTP_CONNECTION_ATTEMPTS,
                pinned_addresses={domain: addresses},
            )
        response = client.get(
            endpoint,
            headers={
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            },
        )
        _validate_final_response(response, domain)

        selected_headers = _select_headers(response.headers)
        present_signal_headers = tuple(
            name for name in _SIGNAL_HEADERS if name in response.headers
        )
        html = inventory_html_exposure(
            response.body,
            document_url=response.url,
            content_type=response.headers.get("content-type"),
            limits=WebExposureLimits(max_body_bytes=self._max_response_bytes),
        )
        coverage_status, coverage_gaps, completeness = _surface_completeness(
            html,
            certificate,
        )
        final_reference = html["document_url"]
        if not isinstance(final_reference, Mapping):
            raise ValueError(
                "web-surface HTML inventory returned an invalid document URL"
            )
        safe_final_url = (
            f"{str(final_reference['origin'])}{str(final_reference['path'])}"
        )
        signals = _detect_technologies(response, html)
        evidence_document = {
            "schema_version": "resurgam.web-surface.v3",
            "domain": domain,
            "request_url": endpoint,
            "final_url": safe_final_url,
            "final_url_reference": dict(final_reference),
            "contact": "direct-target",
            "resolved_addresses": list(addresses),
            "resolution": {
                "method": "system-getaddrinfo",
                "ttl_available": False,
                "cname_chain_available": False,
            },
            "http": {
                "status": response.status,
                "body_bytes": len(response.body),
                "body_sha256": response.sha256,
                "body_complete": True,
                "header_names": sorted(response.headers),
                "selected_headers": selected_headers,
                "signal_header_presence": list(present_signal_headers),
                "redirect_chain_available": False,
            },
            "tls": {
                **certificate.to_dict(),
                "probe_scope": "separate-verified-probe",
                "http_connection_binding": False,
            },
            "html": html,
            "completeness": completeness,
            "technology_signals": [signal.to_dict() for signal in signals],
        }
        raw_payload = (canonical_json(evidence_document) + "\n").encode("utf-8")

        domain_entity = seed
        if seed.key != domain:
            domain_entity = Entity(
                kind="domain",
                key=domain,
                label=domain,
                properties=dict(seed.properties),
            )
        service = Entity(
            kind="web-service",
            key=endpoint,
            label=f"HTTPS service at {domain}",
            properties={
                "scheme": "https",
                "port": 443,
                "http_status": response.status,
                "content_type": selected_headers.get("content-type"),
                "response_body_bytes": len(response.body),
                "response_body_sha256": response.sha256,
                "final_url": safe_final_url,
                "final_url_query_present": (
                    final_reference.get("query_present") is True
                ),
                "final_url_query_sha256": final_reference.get("query_sha256"),
                "final_url_fragment_present": (
                    final_reference.get("fragment_present") is True
                ),
                "contact": "direct-target",
            },
        )
        certificate_entity = Entity(
            kind="tls-certificate",
            key=f"sha256:{certificate.leaf_sha256}",
            label=f"TLS leaf certificate {certificate.leaf_sha256[:12]}",
            properties={
                "leaf_sha256": certificate.leaf_sha256,
                "subject": certificate.subject,
                "issuer": certificate.issuer,
                "san_dns_names": certificate.san_dns_names,
                "not_before": certificate.not_before,
                "not_after": certificate.not_after,
                "name_counts": certificate.name_counts(),
            },
        )
        address_entities = tuple(
            Entity(
                kind="ip",
                key=address,
                label=address,
                properties={
                    "version": ipaddress.ip_address(address).version,
                    "public": True,
                },
            )
            for address in addresses
        )
        resource_entities = tuple(
            _web_resource_entity(resource) for resource in html["resources"]
        )
        origin_entities = tuple(
            Entity(
                kind="web-origin",
                key=str(origin),
                label=str(origin),
                properties={"fetched": False},
            )
            for origin in html["referenced_origins"]
            if origin != html["document_url"]["origin"]
        )
        technology_entities = tuple(
            canonical_technology_entity(signal.key) for signal in signals
        )
        entities = (
            service,
            certificate_entity,
            *address_entities,
            *resource_entities,
            *origin_entities,
            *technology_entities,
        )
        relationships = [
            Relationship(
                source_id=domain_entity.id,
                predicate="exposes",
                target_id=service.id,
                properties={"scheme": "https", "port": 443},
            ),
            Relationship(
                source_id=service.id,
                predicate="presents-certificate",
                target_id=certificate_entity.id,
                properties={"verified": True},
            ),
        ]
        relationships.extend(
            Relationship(
                source_id=domain_entity.id,
                predicate="resolves-to",
                target_id=address.id,
                properties={},
            )
            for address in address_entities
        )
        relationships.extend(
            Relationship(
                source_id=service.id,
                predicate="references-resource",
                target_id=resource_entity.id,
                properties={
                    "fetched": False,
                    "kind": resource["kind"],
                    "same_origin": resource["same_origin"],
                },
            )
            for resource, resource_entity in zip(
                html["resources"],
                resource_entities,
                strict=True,
            )
        )
        relationships.extend(
            Relationship(
                source_id=service.id,
                predicate="references-origin",
                target_id=origin.id,
                properties={"fetched": False},
            )
            for origin in origin_entities
        )
        relationships.extend(
            Relationship(
                source_id=service.id,
                predicate="indicates-technology",
                target_id=technology.id,
                properties={
                    "basis": "direct-public-signal",
                    "category": signal.category,
                    "confidence": signal.confidence,
                    "rule_id": signal.rule_id,
                    "signals": signal.indicators,
                },
            )
            for signal, technology in zip(signals, technology_entities, strict=True)
        )

        finished_at = _render_timestamp(self._clock())
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=endpoint,
            retrieved_at=finished_at,
            raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
            properties={
                "http_status": response.status,
                "response_body_sha256": response.sha256,
                "tls_leaf_sha256": certificate.leaf_sha256,
                "technology_signal_count": len(signals),
                "referenced_resource_count": len(html["resources"]),
                "referenced_origin_count": len(html["referenced_origins"]),
                "html_status": html["status"],
                "completeness": completeness,
                "scope": "https-root-only",
                "contact": "direct-target",
            },
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=domain_entity,
            observation=observation,
            entities=tuple(sorted(entities, key=lambda item: item.id)),
            relationships=tuple(sorted(relationships, key=lambda item: item.id)),
            coverage=(
                Coverage(
                    subject_id=Subject(domain_entity.kind, domain_entity.key).id,
                    capability="web.https-root",
                    status=coverage_status,
                    started_at=started_at,
                    finished_at=finished_at,
                    evidence_ids=(observation.id,),
                    scope={
                        "url": endpoint,
                        "method": "GET",
                        "maximum_response_bytes": self._max_response_bytes,
                        "crawl_depth": 0,
                        "completeness": completeness,
                    },
                    gaps=coverage_gaps,
                    details=(
                        "One public HTTPS root response and a separate verified "
                        "TLS leaf probe completed within the declared bounds."
                    ),
                ),
            ),
            raw_payload=raw_payload,
            raw_media_type="application/json",
            warnings=coverage_gaps[len(_BASE_COVERAGE_GAPS) :],
        )


def _concrete_domain(value: str) -> str:
    domain = normalize_domain(value)
    if domain.startswith("*."):
        raise ValueError(
            "web-surface collection requires a concrete domain, not a wildcard"
        )
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("web-surface collection requires a domain, not an IP address")
    if "." not in domain:
        raise ValueError("web-surface collection requires a fully qualified domain")
    return domain


def _resolve_public_addresses(
    domain: str,
    resolver: Callable[..., Iterable[tuple[object, ...]]],
) -> tuple[str, ...]:
    try:
        answers = resolver(
            domain,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as error:
        raise ValueError(
            f"web-surface DNS resolution failed for {domain}: {error}"
        ) from error

    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for answer in answers:
        if len(answer) < 5:
            continue
        socket_address = answer[4]
        if not isinstance(socket_address, tuple) or not socket_address:
            continue
        try:
            address = ipaddress.ip_address(socket_address[0])
        except ValueError:
            continue
        addresses.add(address)
        if len(addresses) > MAX_RESOLVED_ADDRESSES:
            raise ValueError("web-surface domain resolved to too many addresses")
    if not addresses:
        raise ValueError(
            f"web-surface DNS resolution returned no addresses for {domain}"
        )
    non_public = tuple(address for address in addresses if not address.is_global)
    if non_public:
        rendered = ", ".join(
            str(address)
            for address in sorted(
                non_public, key=lambda item: (item.version, item.packed)
            )
        )
        raise ValueError(
            "web-surface collection refuses non-public resolved addresses: " + rendered
        )
    return tuple(
        str(address)
        for address in sorted(addresses, key=lambda item: (item.version, item.packed))
    )


def _inspect_tls_certificate(
    domain: str,
    addresses: tuple[str, ...],
    timeout_seconds: float,
) -> TLSCertificateSnapshot:
    context = ssl.create_default_context()
    deadline = time.monotonic() + timeout_seconds
    last_error: OSError | ssl.SSLError | None = None
    for rendered_address in addresses[:MAX_TLS_CONNECTION_ATTEMPTS]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        address = ipaddress.ip_address(rendered_address)
        family = socket.AF_INET6
        if address.version == 4:
            family = socket.AF_INET
        destination: tuple[object, ...]
        if address.version == 4:
            destination = (rendered_address, 443)
        else:
            destination = (rendered_address, 443, 0, 0)
        try:
            with socket.socket(family, socket.SOCK_STREAM) as transport:
                transport.settimeout(remaining)
                transport.connect(destination)
                with context.wrap_socket(
                    transport,
                    server_hostname=domain,
                ) as secured:
                    encoded = secured.getpeercert(binary_form=True)
                    decoded = secured.getpeercert()
            if not isinstance(encoded, bytes) or not encoded:
                raise ValueError("verified TLS peer did not provide a leaf certificate")
            if not isinstance(decoded, dict):
                raise ValueError("verified TLS peer certificate could not be decoded")
            subject, subject_skipped = _certificate_name(decoded.get("subject"))
            issuer, issuer_skipped = _certificate_name(decoded.get("issuer"))
            san_dns_names, san_dns_skipped = _certificate_sans(
                decoded.get("subjectAltName")
            )
            return TLSCertificateSnapshot(
                leaf_sha256=hashlib.sha256(encoded).hexdigest(),
                subject=subject,
                issuer=issuer,
                san_dns_names=san_dns_names,
                not_before=_certificate_time(decoded.get("notBefore")),
                not_after=_certificate_time(decoded.get("notAfter")),
                subject_names_skipped=subject_skipped,
                issuer_names_skipped=issuer_skipped,
                san_dns_names_skipped=san_dns_skipped,
            )
        except (OSError, ssl.SSLError) as error:
            last_error = error
            continue
    if last_error is None:
        raise ValueError(f"verified TLS connection timed out for {domain}")
    raise ValueError(
        f"verified TLS connection failed for {domain}: {last_error}"
    ) from last_error


def _certificate_name(value: object) -> tuple[tuple[str, ...], int]:
    rendered: list[str] = []
    skipped = 0
    if value is None:
        return (), skipped
    if not isinstance(value, (tuple, list)):
        return (), 1
    for distinguished_name in value:
        if not isinstance(distinguished_name, (tuple, list)):
            skipped += 1
            continue
        for attribute in distinguished_name:
            if (
                not isinstance(attribute, (tuple, list))
                or len(attribute) != 2
                or not all(isinstance(item, str) for item in attribute)
            ):
                skipped += 1
                continue
            name, attribute_value = attribute
            rendered.append(f"{name}={attribute_value}")
    return tuple(rendered), skipped


def _certificate_sans(value: object) -> tuple[tuple[str, ...], int]:
    names: set[str] = set()
    skipped = 0
    if value is None:
        return (), skipped
    if not isinstance(value, (tuple, list)):
        return (), 1
    for item in value:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            skipped += 1
            continue
        if item[0] != "DNS":
            continue
        if not isinstance(item[1], str):
            skipped += 1
            continue
        name = " ".join(item[1].replace("\x00", "").split()).lower().rstrip(".")
        if not name:
            skipped += 1
            continue
        names.add(name)
    return tuple(sorted(names)), skipped


def _certificate_time(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        timestamp = ssl.cert_time_to_seconds(value)
    except (OverflowError, ValueError):
        return None
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _validate_final_response(response: HTTPResponse, domain: str) -> None:
    try:
        parsed = urlsplit(response.url)
        port = parsed.port
    except ValueError as error:
        raise ValueError("web-surface response URL is invalid") from error
    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() != domain
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("web-surface response escaped the scoped HTTPS origin")


def _select_headers(headers: Mapping[str, str]) -> dict[str, str]:
    selected: dict[str, str] = {}
    for name in _SELECTED_HEADERS:
        value = headers.get(name)
        if value is not None:
            selected[name] = _bounded_header_value(value)
    return selected


def _detect_technologies(
    response: HTTPResponse,
    html: Mapping[str, object],
) -> tuple[_TechnologySignal, ...]:
    headers = response.headers
    server = headers.get("server", "").lower()
    powered_by = headers.get("x-powered-by", "").lower()
    resources = tuple(
        item for item in html.get("resources", ()) if isinstance(item, Mapping)
    )
    resource_paths = tuple(
        str(url.get("path", "")).casefold()
        for item in resources
        if isinstance((url := item.get("url")), Mapping)
    )
    generators = tuple(str(value).casefold() for value in html.get("generators", ()))
    html_markers = {str(value).casefold() for value in html.get("markers", ())}

    detected: list[_TechnologySignal] = []
    vercel_indicators: list[str] = []
    if "vercel" in server:
        vercel_indicators.append("header:server=vercel")
    if "x-vercel-id" in headers:
        vercel_indicators.append("header:x-vercel-id-present")
    if "x-vercel-cache" in headers:
        vercel_indicators.append("header:x-vercel-cache-present")
    if vercel_indicators:
        detected.append(
            _TechnologySignal(
                key="vercel",
                label="Vercel",
                category="hosting-platform",
                confidence="high",
                rule_id="web-tech.vercel.v1",
                indicators=tuple(vercel_indicators),
            )
        )

    next_indicators: list[str] = []
    strong_next_signal = False
    if "next.js" in powered_by or "nextjs" in powered_by:
        next_indicators.append("header:x-powered-by=next.js")
        strong_next_signal = True
    for header in ("x-nextjs-cache", "x-nextjs-matched-path"):
        if header in headers:
            next_indicators.append(f"header:{header}-present")
            strong_next_signal = True
    if any(path.startswith("/_next/static/") for path in resource_paths):
        next_indicators.append("html-resource:path-prefix=/_next/static/")
    if "element-id:__next" in html_markers:
        next_indicators.append("html-marker:element-id=__next")
    if "script-id:__next_data__" in html_markers:
        next_indicators.append("html-marker:script-id=__next_data__")
    if next_indicators:
        confidence = "medium"
        if strong_next_signal:
            confidence = "high"
        detected.append(
            _TechnologySignal(
                key="next.js",
                label="Next.js",
                category="web-framework",
                confidence=confidence,
                rule_id="web-tech.nextjs.v1",
                indicators=tuple(next_indicators),
            )
        )

    inferred_html_rules = (
        (
            "wordpress",
            "WordPress",
            "content-management-system",
            any("wordpress" in value for value in generators)
            or any(path.startswith("/wp-content/") for path in resource_paths),
            "web-tech.wordpress.v1",
            "html:generator-or-wp-content-resource",
        ),
        (
            "nuxt",
            "Nuxt",
            "web-framework",
            any(path.startswith("/_nuxt/") for path in resource_paths),
            "web-tech.nuxt.v1",
            "html-resource:path-prefix=/_nuxt/",
        ),
        (
            "vite",
            "Vite",
            "build-tool",
            any(path == "/@vite/client" for path in resource_paths),
            "web-tech.vite-dev.v1",
            "html-resource:path=/@vite/client",
        ),
    )
    for key, label, category, matched, rule_id, indicator in inferred_html_rules:
        if matched:
            detected.append(
                _TechnologySignal(
                    key=key,
                    label=label,
                    category=category,
                    confidence="medium",
                    rule_id=rule_id,
                    indicators=(indicator,),
                )
            )
    return tuple(sorted(detected, key=lambda item: item.key))


def _web_resource_entity(resource: Mapping[str, object]) -> Entity:
    url = resource.get("url")
    if not isinstance(url, Mapping):
        raise ValueError("web resource URL must be an object")
    origin = str(url.get("origin", ""))
    path = str(url.get("path", ""))
    query_sha256 = url.get("query_sha256")
    query_suffix = ""
    normalized_query_sha256 = None
    if isinstance(query_sha256, str):
        normalized_query_sha256 = query_sha256
        if query_sha256:
            query_suffix = f"?query-sha256={query_sha256}"
    resource_type = None
    if isinstance(resource.get("type"), str):
        resource_type = str(resource["type"])
    integrity = None
    if isinstance(resource.get("integrity"), str):
        integrity = str(resource["integrity"])
    kind = str(resource.get("kind", "resource"))
    return Entity(
        kind="web-resource",
        key=f"{origin}{path}{query_suffix}",
        label=f"{kind} {origin}{path}",
        properties={
            "resource_kind": kind,
            "origin": origin,
            "path": path,
            "query_present": url.get("query_present") is True,
            "query_sha256": normalized_query_sha256,
            "same_origin": resource.get("same_origin") is True,
            "fetched": False,
            "type": resource_type,
            "integrity": integrity,
        },
    )


def _bounded_header_value(value: str) -> str:
    rendered = " ".join(value.replace("\x00", "").split())
    if len(rendered) <= _MAX_EVIDENCE_TEXT:
        return rendered
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _bounded_text(value: str) -> str:
    return " ".join(value.replace("\x00", "").split())[:_MAX_EVIDENCE_TEXT]


def _bounded_certificate_names(
    values: Iterable[str],
) -> tuple[tuple[str, ...], int, int]:
    rendered: list[str] = []
    truncated = 0
    for value in values:
        if not isinstance(value, str):
            raise ValueError("TLS certificate name fields must contain text")
        normalized = " ".join(value.replace("\x00", "").split())
        if not normalized:
            raise ValueError("TLS certificate text fields cannot be empty")
        bounded = normalized[:_MAX_EVIDENCE_TEXT]
        if len(bounded) < len(normalized):
            truncated += 1
        rendered.append(bounded)
    retained = tuple(rendered[:_MAX_CERTIFICATE_NAME_ENTRIES])
    omitted = len(rendered) - len(retained)
    return retained, omitted, truncated


def _validated_counter(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"TLS {field_name} must be a non-negative integer")
    return value


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = [
    "MAX_HTTP_CONNECTION_ATTEMPTS",
    "MAX_HTTP_REQUESTS",
    "MAX_HTTP_RESPONSE_BODY_BYTES_READ_PER_RESPONSE",
    "MAX_RESOLVED_ADDRESSES",
    "MAX_TOTAL_HTTP_RESPONSE_BODY_BYTES_READ",
    "MAX_TOTAL_DIRECT_CONNECTION_ATTEMPTS",
    "MAX_TLS_CONNECTION_ATTEMPTS",
    "TLSCertificateSnapshot",
    "WEB_SURFACE_ACTION_CONTRACT_SCHEMA",
    "WEB_SURFACE_ACTION_LIMITS",
    "WEB_SURFACE_COLLECTOR_VERSION",
    "WebSurfaceCollector",
    "approved_web_surface_action_contract",
]
