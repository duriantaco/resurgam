"""Bounded passive HTTPS surface collection for a concrete public domain."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from resurgam._json import canonical_json
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import (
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
_MAX_RESOLVED_ADDRESSES = 16
_MAX_CERTIFICATE_NAME_ENTRIES = 64
_MAX_EVIDENCE_TEXT = 256
_CERTIFICATE_DIGEST = re.compile(r"^[0-9a-f]{64}$")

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


@dataclass(frozen=True)
class TLSCertificateSnapshot:
    """Selected, non-secret fields from one verified leaf certificate."""

    leaf_sha256: str
    subject: tuple[str, ...]
    issuer: tuple[str, ...]
    san_dns_names: tuple[str, ...]
    not_before: str | None
    not_after: str | None

    def __post_init__(self) -> None:
        if not _CERTIFICATE_DIGEST.fullmatch(self.leaf_sha256):
            raise ValueError("TLS leaf digest must be lowercase SHA-256")
        object.__setattr__(self, "subject", _bounded_text_tuple(self.subject))
        object.__setattr__(self, "issuer", _bounded_text_tuple(self.issuer))
        object.__setattr__(
            self,
            "san_dns_names",
            _bounded_text_tuple(self.san_dns_names),
        )
        for field_name in ("not_before", "not_after"):
            value = getattr(self, field_name)
            if value is not None and (not value or "\x00" in value):
                raise ValueError(f"TLS {field_name} must be non-empty text or null")

    def to_dict(self) -> dict[str, object]:
        return {
            "leaf_sha256": self.leaf_sha256,
            "subject": list(self.subject),
            "issuer": list(self.issuer),
            "san_dns_names": list(self.san_dns_names),
            "not_before": self.not_before,
            "not_after": self.not_after,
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


class WebSurfaceCollector:
    """Inspect only the HTTPS root exposed by a concrete public domain."""

    metadata = CollectorMetadata(
        name="web-surface",
        version="2",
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
        tls_inspector: Callable[
            [str, tuple[str, ...], float], TLSCertificateSnapshot
        ]
        | None = None,
        clock: Callable[[], datetime] | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("web-surface timeout must be positive")
        if max_response_bytes < 1:
            raise ValueError("web-surface response limit must be positive")
        self._client = client
        self._resolver = resolver
        self._tls_inspector = tls_inspector or _inspect_tls_certificate
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes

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
        client = self._client or BoundedHTTPClient(
            allowed_hosts=frozenset({domain}),
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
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
        final_reference = html["document_url"]
        if not isinstance(final_reference, Mapping):
            raise ValueError("web-surface HTML inventory returned an invalid document URL")
        safe_final_url = (
            f"{str(final_reference['origin'])}{str(final_reference['path'])}"
        )
        signals = _detect_technologies(response, html)
        evidence_document = {
            "schema_version": "resurgam.web-surface.v2",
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
            "technology_signals": [signal.to_dict() for signal in signals],
        }
        raw_payload = (canonical_json(evidence_document) + "\n").encode("utf-8")

        domain_entity = (
            seed
            if seed.key == domain
            else Entity(
                kind="domain",
                key=domain,
                label=domain,
                properties=dict(seed.properties),
            )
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
            _web_resource_entity(resource)
            for resource in html["resources"]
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
            canonical_technology_entity(signal.key)
            for signal in signals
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
                "scope": "https-root-only",
                "contact": "direct-target",
            },
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=domain_entity,
            observation=observation,
            entities=tuple(sorted(entities, key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships, key=lambda item: item.id)
            ),
            coverage=(
                Coverage(
                    subject_id=Subject(domain_entity.kind, domain_entity.key).id,
                    capability="web.https-root",
                    status="complete",
                    started_at=started_at,
                    finished_at=finished_at,
                    evidence_ids=(observation.id,),
                    scope={
                        "url": endpoint,
                        "method": "GET",
                        "maximum_response_bytes": self._max_response_bytes,
                        "crawl_depth": 0,
                    },
                    gaps=(
                        "Referenced resources and origins were inventoried but not fetched.",
                        "Redirect history, browser-rendered DOM, routes, and source maps were not collected.",
                        "No ports, origin infrastructure, private backend, or authenticated surface was inspected.",
                    ),
                    details=(
                        "One public HTTPS root response and a separate verified "
                        "TLS leaf probe completed within the declared bounds."
                    ),
                ),
            ),
            raw_payload=raw_payload,
            raw_media_type="application/json",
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
        raise ValueError(f"web-surface DNS resolution failed for {domain}: {error}") from error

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
        if len(addresses) > _MAX_RESOLVED_ADDRESSES:
            raise ValueError("web-surface domain resolved to too many addresses")
    if not addresses:
        raise ValueError(f"web-surface DNS resolution returned no addresses for {domain}")
    non_public = tuple(address for address in addresses if not address.is_global)
    if non_public:
        rendered = ", ".join(
            str(address)
            for address in sorted(non_public, key=lambda item: (item.version, item.packed))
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
    for rendered_address in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        address = ipaddress.ip_address(rendered_address)
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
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
            return TLSCertificateSnapshot(
                leaf_sha256=hashlib.sha256(encoded).hexdigest(),
                subject=_certificate_name(decoded.get("subject")),
                issuer=_certificate_name(decoded.get("issuer")),
                san_dns_names=_certificate_sans(decoded.get("subjectAltName")),
                not_before=_certificate_time(decoded.get("notBefore")),
                not_after=_certificate_time(decoded.get("notAfter")),
            )
        except (OSError, ssl.SSLError) as error:
            last_error = error
            continue
    if last_error is None:
        raise ValueError(f"verified TLS connection timed out for {domain}")
    raise ValueError(f"verified TLS connection failed for {domain}: {last_error}") from last_error


def _certificate_name(value: object) -> tuple[str, ...]:
    rendered: list[str] = []
    if isinstance(value, (tuple, list)):
        for distinguished_name in value[:_MAX_CERTIFICATE_NAME_ENTRIES]:
            if not isinstance(distinguished_name, (tuple, list)):
                continue
            for attribute in distinguished_name:
                if (
                    isinstance(attribute, (tuple, list))
                    and len(attribute) == 2
                    and all(isinstance(item, str) for item in attribute)
                ):
                    name, attribute_value = attribute
                    rendered.append(
                        f"{_bounded_text(name)}={_bounded_text(attribute_value)}"
                    )
    return tuple(rendered[:_MAX_CERTIFICATE_NAME_ENTRIES])


def _certificate_sans(value: object) -> tuple[str, ...]:
    names: set[str] = set()
    if isinstance(value, (tuple, list)):
        for item in value[:_MAX_CERTIFICATE_NAME_ENTRIES]:
            if (
                isinstance(item, (tuple, list))
                and len(item) == 2
                and item[0] == "DNS"
                and isinstance(item[1], str)
            ):
                names.add(_bounded_text(item[1].lower().rstrip(".")))
    return tuple(sorted(names))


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
    generators = tuple(
        str(value).casefold() for value in html.get("generators", ())
    )
    html_markers = {
        str(value).casefold() for value in html.get("markers", ())
    }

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
        detected.append(
            _TechnologySignal(
                key="next.js",
                label="Next.js",
                category="web-framework",
                confidence="high" if strong_next_signal else "medium",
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
    query_suffix = (
        f"?query-sha256={query_sha256}"
        if isinstance(query_sha256, str) and query_sha256
        else ""
    )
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
            "query_sha256": query_sha256 if isinstance(query_sha256, str) else None,
            "same_origin": resource.get("same_origin") is True,
            "fetched": False,
            "type": (
                str(resource["type"])
                if isinstance(resource.get("type"), str)
                else None
            ),
            "integrity": (
                str(resource["integrity"])
                if isinstance(resource.get("integrity"), str)
                else None
            ),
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


def _bounded_text_tuple(values: Iterable[str]) -> tuple[str, ...]:
    rendered = tuple(_bounded_text(value) for value in values)
    if any(not value for value in rendered):
        raise ValueError("TLS certificate text fields cannot be empty")
    return rendered[:_MAX_CERTIFICATE_NAME_ENTRIES]


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = ["TLSCertificateSnapshot", "WebSurfaceCollector"]
