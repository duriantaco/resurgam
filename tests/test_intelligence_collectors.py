from __future__ import annotations

import hashlib
import json
import socket
import unittest
import urllib.request
from datetime import datetime, timezone
from typing import Any
from unittest import mock

from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.http import (
    BoundedHTTPClient,
    HTTPResponse,
    _PinnedHTTPSConnection,
)
from resurgam.intelligence.collectors.osv import OSVVulnerabilityCollector
from resurgam.intelligence.collectors.registry import (
    collector_names,
    select_collectors,
)
from resurgam.intelligence.collectors.web_surface import (
    TLSCertificateSnapshot,
    WebSurfaceCollector,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.package_identity import canonical_package_entity
from resurgam.intelligence.technology_identity import canonical_technology_entity


FIXED_TIME = datetime(2026, 7, 31, 12, 30, tzinfo=timezone.utc)


class _FakeURLResponse:
    def __init__(
        self,
        body: bytes,
        *,
        url: str,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.body = body
        self.url = url
        self.status = status
        self.headers = headers or {}
        self.read_limits: list[int] = []

    def __enter__(self) -> "_FakeURLResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def geturl(self) -> str:
        return self.url

    def getcode(self) -> int:
        return self.status

    def read(self, limit: int) -> bytes:
        self.read_limits.append(limit)
        return self.body[:limit]


class _FakeOpener:
    def __init__(self, response: _FakeURLResponse) -> None:
        self.response = response
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(
        self,
        request: urllib.request.Request,
        *,
        timeout: float,
    ) -> _FakeURLResponse:
        self.calls.append((request, timeout))
        return self.response


class _RecordingClient:
    def __init__(self, response: HTTPResponse) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, str]]] = []

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        self.calls.append((url, dict(headers or {})))
        return self.response


class CollectionBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.metadata = CollectorMetadata(
            name="test.collector",
            version="1",
            seed_kinds=("domain",),
            mode="passive",
            network_required=False,
        )
        self.seed = Entity("domain", "example.com", "example.com")
        self.payload = b"collector payload"
        self.observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode="passive",
            source_uri="test://collector",
            retrieved_at="2026-07-31T12:30:00Z",
            raw_sha256=hashlib.sha256(self.payload).hexdigest(),
        )

    def test_batch_rejects_payload_digest_and_dangling_relationships(self) -> None:
        with self.assertRaisesRegex(ValueError, "digest"):
            CollectionBatch(
                collector=self.metadata,
                seed=self.seed,
                observation=self.observation,
                raw_payload=b"different payload",
            )

        unreported = Entity("ip", "192.0.2.10", "192.0.2.10")
        relationship = Relationship(
            source_id=self.seed.id,
            predicate="resolves-to",
            target_id=unreported.id,
        )
        with self.assertRaisesRegex(ValueError, "unknown target"):
            CollectionBatch(
                collector=self.metadata,
                seed=self.seed,
                observation=self.observation,
                relationships=(relationship,),
                raw_payload=self.payload,
            )

    def test_batch_rejects_coverage_for_an_unreported_subject(self) -> None:
        coverage = Coverage(
            subject_id=Subject("domain", "other.example").id,
            capability="test.capability",
            status="complete",
            started_at="2026-07-31T12:29:00Z",
            finished_at="2026-07-31T12:30:00Z",
            evidence_ids=(self.observation.id,),
            scope={"request": "one"},
            gaps=(),
            details="The bounded test request completed.",
        )
        with self.assertRaisesRegex(ValueError, "unknown subject"):
            CollectionBatch(
                collector=self.metadata,
                seed=self.seed,
                observation=self.observation,
                coverage=(coverage,),
                raw_payload=self.payload,
            )


class BoundedHTTPClientTests(unittest.TestCase):
    def test_pinned_connection_uses_only_supplied_addresses_and_tls_hostname(
        self,
    ) -> None:
        context = mock.Mock()
        raw_socket = mock.Mock()
        secured_socket = mock.Mock()
        context.wrap_socket.return_value = secured_socket
        with mock.patch(
            "resurgam.intelligence.collectors.http.socket.create_connection",
            side_effect=[OSError("first address unavailable"), raw_socket],
        ) as create_connection:
            connection = _PinnedHTTPSConnection(
                "example.com",
                pinned_addresses=("93.184.216.34", "2606:4700:4700::1111"),
                timeout=2.5,
                context=context,
            )
            connection.connect()

        self.assertEqual(
            create_connection.call_args_list,
            [
                mock.call(("93.184.216.34", 443), 2.5, None),
                mock.call(("2606:4700:4700::1111", 443), 2.5, None),
            ],
        )
        context.wrap_socket.assert_called_once_with(
            raw_socket,
            server_hostname="example.com",
        )
        self.assertIs(connection.sock, secured_socket)

    def test_rejects_incomplete_or_non_public_address_pins(self) -> None:
        invalid = (
            (
                {"other.example": ("93.184.216.34",)},
                "not allowlisted",
            ),
            (
                {"api.example.test": ("127.0.0.1",)},
                "globally routable",
            ),
            ({"api.example.test": ()}, "at least one"),
            ({}, "every allowed"),
        )
        for pins, message in invalid:
            with self.subTest(pins=pins), self.assertRaisesRegex(
                ValueError,
                message,
            ):
                BoundedHTTPClient(
                    allowed_hosts=frozenset({"api.example.test"}),
                    pinned_addresses=pins,
                )

    def test_rejects_non_https_non_allowlisted_and_non_default_port_urls(
        self,
    ) -> None:
        response = _FakeURLResponse(
            b"{}",
            url="https://api.example.test/record",
        )
        opener = _FakeOpener(response)
        client = BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            opener=opener,
        )

        invalid = {
            "http://api.example.test/record": "HTTPS",
            "https://other.example.test/record": "allowlisted",
            "https://api.example.test:444/record": "default HTTPS port",
            "https://user:secret@api.example.test/record": "credentials",
        }
        for url, message in invalid.items():
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, message):
                client.get(url)
        self.assertEqual(opener.calls, [])

    def test_enforces_declared_and_streamed_response_size_limits(self) -> None:
        declared = _FakeURLResponse(
            b"not read",
            url="https://api.example.test/record",
            headers={"Content-Length": "5"},
        )
        declared_opener = _FakeOpener(declared)
        declared_client = BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            max_response_bytes=4,
            opener=declared_opener,
        )
        with self.assertRaisesRegex(ValueError, "byte limit"):
            declared_client.get("https://api.example.test/record")
        self.assertEqual(declared.read_limits, [])

        streamed = _FakeURLResponse(
            b"12345",
            url="https://api.example.test/record",
        )
        streamed_opener = _FakeOpener(streamed)
        streamed_client = BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            timeout_seconds=3.5,
            max_response_bytes=4,
            opener=streamed_opener,
        )
        with self.assertRaisesRegex(ValueError, "byte limit"):
            streamed_client.get("https://api.example.test/record")
        self.assertEqual(streamed.read_limits, [5])
        request, timeout = streamed_opener.calls[0]
        self.assertEqual(timeout, 3.5)
        self.assertEqual(request.get_method(), "GET")

    def test_rejects_a_redirect_result_on_a_different_host(self) -> None:
        redirected = _FakeURLResponse(
            b'{"unexpected": true}',
            url="https://untrusted.example/redirected",
        )
        opener = _FakeOpener(redirected)
        client = BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            opener=opener,
        )

        with self.assertRaisesRegex(ValueError, "allowlisted"):
            client.get("https://api.example.test/start")
        self.assertEqual(len(opener.calls), 1)
        self.assertEqual(redirected.read_limits, [])


class WebSurfaceCollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = "https://example.com/"
        self.response = HTTPResponse(
            url=self.endpoint,
            status=200,
            headers={
                "Cache-Control": "public, max-age=0",
                "Content-Type": "text/html; charset=utf-8",
                "Date": "Fri, 31 Jul 2026 12:30:00 GMT",
                "Server": "Vercel",
                "Set-Cookie": "session=do-not-retain; Secure; HttpOnly",
                "X-Powered-By": "Next.js",
                "X-Vercel-Id": "sin1::dynamic-request-id",
            },
            body=(
                b'<!doctype html><div id="__next">'
                b'<script nonce="dynamic-nonce" src="/_next/static/app.js"></script>'
            ),
        )
        self.certificate = TLSCertificateSnapshot(
            leaf_sha256="b" * 64,
            subject=("commonName=example.com",),
            issuer=("commonName=Example Public CA",),
            san_dns_names=("example.com", "www.example.com"),
            not_before="2026-07-01T00:00:00Z",
            not_after="2026-10-01T00:00:00Z",
        )

    @staticmethod
    def resolver(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        del args, kwargs
        return [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("2606:4700:4700::1111", 443, 0, 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 443),
            ),
        ]

    def test_collects_stable_http_tls_and_technology_evidence(self) -> None:
        client = _RecordingClient(self.response)
        tls_calls: list[tuple[str, tuple[str, ...], float]] = []

        def inspect_tls(
            domain: str,
            addresses: tuple[str, ...],
            timeout: float,
        ) -> TLSCertificateSnapshot:
            tls_calls.append((domain, addresses, timeout))
            return self.certificate

        collector = WebSurfaceCollector(
            client=client,
            resolver=self.resolver,
            tls_inspector=inspect_tls,
            clock=lambda: FIXED_TIME,
            timeout_seconds=4.5,
        )
        seed = Entity("domain", "Example.COM.", "original")

        first = collector.collect(seed)
        second = collector.collect(seed)

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.raw_payload, second.raw_payload)
        self.assertEqual(first.collector.name, "web-surface")
        self.assertEqual(first.seed.key, "example.com")
        self.assertEqual(
            client.calls,
            [
                (
                    self.endpoint,
                    {
                        "Accept": (
                            "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"
                        )
                    },
                ),
                (
                    self.endpoint,
                    {
                        "Accept": (
                            "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"
                        )
                    },
                ),
            ],
        )
        expected_addresses = ("93.184.216.34", "2606:4700:4700::1111")
        self.assertEqual(
            tls_calls,
            [
                ("example.com", expected_addresses, 4.5),
                ("example.com", expected_addresses, 4.5),
            ],
        )
        self.assertEqual(
            {entity.kind for entity in first.entities},
            {
                "ip",
                "technology",
                "tls-certificate",
                "web-resource",
                "web-service",
            },
        )
        technologies = {
            entity.label: dict(entity.properties) for entity in first.entities
            if entity.kind == "technology"
        }
        self.assertEqual(set(technologies), {"Next.js", "Vercel"})
        next_entity = next(
            entity
            for entity in first.entities
            if entity.kind == "technology" and entity.label == "Next.js"
        )
        self.assertEqual(
            next_entity.id,
            canonical_technology_entity("Next.js").id,
        )
        self.assertNotIn("version", technologies["Next.js"])
        self.assertEqual(
            {relationship.predicate for relationship in first.relationships},
            {
                "exposes",
                "indicates-technology",
                "presents-certificate",
                "references-resource",
                "resolves-to",
            },
        )
        signal_relationships = [
            relationship
            for relationship in first.relationships
            if relationship.predicate == "indicates-technology"
        ]
        self.assertEqual(len(signal_relationships), 2)
        self.assertTrue(
            all(
                dict(relationship.properties)["confidence"] == "high"
                for relationship in signal_relationships
            )
        )
        self.assertEqual(first.findings, ())
        self.assertEqual(len(first.coverage), 1)
        self.assertEqual(first.coverage[0].capability, "web.https-root")
        self.assertEqual(first.coverage[0].status, "complete")
        self.assertIn("not fetched", " ".join(first.coverage[0].gaps))

        evidence = json.loads(first.raw_payload)
        self.assertEqual(
            evidence["http"]["selected_headers"],
            {
                "cache-control": "public, max-age=0",
                "content-type": "text/html; charset=utf-8",
                "server": "Vercel",
                "x-powered-by": "Next.js",
            },
        )
        self.assertEqual(
            evidence["http"]["signal_header_presence"],
            ["x-vercel-id"],
        )
        self.assertEqual(evidence["tls"]["leaf_sha256"], "b" * 64)
        self.assertEqual(evidence["schema_version"], "resurgam.web-surface.v2")
        self.assertEqual(evidence["final_url"], self.endpoint)
        self.assertEqual(
            evidence["final_url_reference"]["origin"],
            "https://example.com",
        )
        self.assertFalse(evidence["final_url_reference"]["query_present"])
        self.assertEqual(evidence["contact"], "direct-target")
        self.assertEqual(evidence["tls"]["probe_scope"], "separate-verified-probe")
        self.assertFalse(evidence["tls"]["http_connection_binding"])
        self.assertEqual(
            evidence["html"]["resources"][0]["url"]["path"],
            "/_next/static/app.js",
        )
        self.assertFalse(evidence["html"]["resources"][0]["fetched"])
        rendered = first.raw_payload.decode("utf-8")
        self.assertNotIn("do-not-retain", rendered)
        self.assertNotIn("dynamic-request-id", rendered)
        self.assertNotIn("dynamic-nonce", rendered)
        self.assertNotIn("Fri, 31 Jul", rendered)
        self.assertEqual(
            first.observation.raw_sha256,
            hashlib.sha256(first.raw_payload).hexdigest(),
        )
        first.validate()

    def test_final_redirect_url_does_not_retain_credentials(self) -> None:
        response = HTTPResponse(
            url=(
                "https://example.com/token/path-secret"
                "?token=query-secret#fragment-secret"
            ),
            status=200,
            headers={"Content-Type": "text/html"},
            body=b"<!doctype html><title>bounded</title>",
        )

        batch = WebSurfaceCollector(
            client=_RecordingClient(response),
            resolver=self.resolver,
            tls_inspector=lambda domain, addresses, timeout: self.certificate,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("domain", "example.com", "example.com"))

        evidence = json.loads(batch.raw_payload)
        self.assertEqual(
            evidence["final_url"],
            "https://example.com/token/__redacted__",
        )
        self.assertTrue(evidence["final_url_reference"]["query_present"])
        self.assertTrue(evidence["final_url_reference"]["fragment_present"])
        self.assertEqual(
            evidence["final_url_reference"]["query_sha256"],
            hashlib.sha256(b"token=query-secret").hexdigest(),
        )
        service = next(
            entity for entity in batch.entities if entity.kind == "web-service"
        )
        self.assertEqual(
            service.properties["final_url"],
            "https://example.com/token/__redacted__",
        )
        self.assertTrue(service.properties["final_url_query_present"])
        rendered = batch.raw_payload.decode("utf-8") + repr(batch.to_dict())
        self.assertNotIn("path-secret", rendered)
        self.assertNotIn("query-secret", rendered)
        self.assertNotIn("fragment-secret", rendered)

    def test_rejects_userinfo_in_final_response_url(self) -> None:
        response = HTTPResponse(
            url="https://reader:password@example.com/",
            status=200,
            headers={"Content-Type": "text/html"},
            body=b"<!doctype html>",
        )

        with self.assertRaisesRegex(ValueError, "escaped the scoped HTTPS origin"):
            WebSurfaceCollector(
                client=_RecordingClient(response),
                resolver=self.resolver,
                tls_inspector=lambda domain, addresses, timeout: self.certificate,
                clock=lambda: FIXED_TIME,
            ).collect(Entity("domain", "example.com", "example.com"))

    def test_body_only_nextjs_marker_is_a_medium_confidence_signal(self) -> None:
        response = HTTPResponse(
            url="https://example.com/",
            status=200,
            headers={"Content-Type": "text/html"},
            body=b'<script src="/_next/static/chunks/main.js"></script>',
        )
        batch = WebSurfaceCollector(
            client=_RecordingClient(response),
            resolver=self.resolver,
            tls_inspector=lambda domain, addresses, timeout: self.certificate,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("domain", "example.com", "example.com"))

        technologies = [
            entity for entity in batch.entities if entity.kind == "technology"
        ]
        self.assertEqual([entity.label for entity in technologies], ["Next.js"])
        signal = next(
            relationship
            for relationship in batch.relationships
            if relationship.predicate == "indicates-technology"
        )
        self.assertEqual(dict(signal.properties)["confidence"], "medium")
        self.assertEqual(batch.findings, ())

    def test_default_http_transport_pins_the_validated_public_addresses(
        self,
    ) -> None:
        with mock.patch(
            "resurgam.intelligence.collectors.web_surface.BoundedHTTPClient"
        ) as client_type:
            client_type.return_value.get.return_value = self.response
            WebSurfaceCollector(
                resolver=self.resolver,
                tls_inspector=lambda domain, addresses, timeout: self.certificate,
                clock=lambda: FIXED_TIME,
                timeout_seconds=4.5,
                max_response_bytes=4096,
            ).collect(Entity("domain", "example.com", "example.com"))

        client_type.assert_called_once_with(
            allowed_hosts=frozenset({"example.com"}),
            timeout_seconds=4.5,
            max_response_bytes=4096,
            pinned_addresses={
                "example.com": ("93.184.216.34", "2606:4700:4700::1111")
            },
        )
        client_type.return_value.get.assert_called_once_with(
            "https://example.com/",
            headers={
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"
            },
        )

    def test_rejects_domain_misuse_and_non_public_resolution_before_network(self) -> None:
        client = _RecordingClient(self.response)
        tls_calls: list[object] = []

        def inspect_tls(*args: object) -> TLSCertificateSnapshot:
            tls_calls.append(args)
            return self.certificate

        cases = (
            ("*.example.com", self.resolver, "concrete domain"),
            ("localhost", self.resolver, "fully qualified"),
            ("127.0.0.1", self.resolver, "not an IP address"),
            (
                "example.com",
                lambda *args, **kwargs: [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        ("127.0.0.1", 443),
                    )
                ],
                "non-public",
            ),
        )
        for domain, resolver, message in cases:
            with self.subTest(domain=domain), self.assertRaisesRegex(
                ValueError, message
            ):
                WebSurfaceCollector(
                    client=client,
                    resolver=resolver,
                    tls_inspector=inspect_tls,
                    clock=lambda: FIXED_TIME,
                ).collect(Entity("domain", domain, domain))
        self.assertEqual(client.calls, [])
        self.assertEqual(tls_calls, [])

    def test_registry_exports_web_surface_but_keeps_direct_request_opt_in(
        self,
    ) -> None:
        self.assertIn("web-surface", collector_names())
        explicit = select_collectors("domain", ("web.surface",))
        self.assertEqual(
            [collector.metadata.name for collector in explicit],
            ["web-surface"],
        )
        automatic = select_collectors("domain")
        self.assertEqual(
            [collector.metadata.name for collector in automatic],
            ["dns.system-resolver"],
        )


class DNSCollectorTests(unittest.TestCase):
    def test_a_and_aaaa_answers_produce_a_deterministic_batch(self) -> None:
        answers = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("2001:0db8::2", 0, 0, 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.10", 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.10", 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("not-an-address", 0),
            ),
            ("short",),
        ]
        resolver_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

        def resolver(*args: Any, **kwargs: Any) -> list[tuple[object, ...]]:
            resolver_calls.append((args, kwargs))
            return answers

        seed = Entity(
            kind="domain",
            key="Example.COM.",
            label="original seed",
            properties={"origin": "test"},
        )
        first = DNSCollector(
            resolver=resolver,
            clock=lambda: FIXED_TIME,
        ).collect(seed)
        second = DNSCollector(
            resolver=lambda *args, **kwargs: reversed(answers),
            clock=lambda: FIXED_TIME,
        ).collect(seed)

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.seed.key, "example.com")
        self.assertEqual(
            [entity.key for entity in first.entities],
            ["192.0.2.10", "2001:db8::2"],
        )
        self.assertEqual(
            [dict(entity.properties)["version"] for entity in first.entities],
            [4, 6],
        )
        self.assertEqual(
            [relationship.predicate for relationship in first.relationships],
            ["resolves-to", "resolves-to"],
        )
        self.assertTrue(
            all(
                relationship.source_id == first.seed.id
                for relationship in first.relationships
            )
        )
        self.assertEqual(
            first.raw_payload,
            (
                b'{"addresses":["192.0.2.10","2001:db8::2"],'
                b'"domain":"example.com"}\n'
            ),
        )
        self.assertEqual(
            first.observation.raw_sha256,
            hashlib.sha256(first.raw_payload).hexdigest(),
        )
        self.assertEqual(dict(first.observation.properties)["answer_count"], 2)
        self.assertEqual(len(first.coverage), 1)
        self.assertEqual(first.coverage[0].capability, "dns.resolve-addresses")
        self.assertEqual(first.coverage[0].status, "complete")
        self.assertEqual(first.coverage[0].evidence_ids, (first.observation.id,))
        self.assertEqual(resolver_calls[0][0], ("example.com", None))
        self.assertEqual(
            resolver_calls[0][1],
            {"family": socket.AF_UNSPEC, "type": socket.SOCK_STREAM},
        )


class OSVVulnerabilityCollectorTests(unittest.TestCase):
    def test_known_vulnerability_has_graph_finding_and_raw_provenance(self) -> None:
        record = {
            "id": "GHSA-2345-6789-cfgh",
            "summary": "Example package permits an unsafe operation",
            "details": "A bounded test advisory.",
            "published": "2026-07-01T00:00:00Z",
            "modified": "2026-07-20T00:00:00Z",
            "aliases": ["CVE-2026-12345"],
            "affected": [
                {
                    "package": {
                        "name": "demo",
                        "ecosystem": "PyPI",
                        "purl": "pkg:pypi/demo@1.0",
                    }
                }
            ],
            "references": [
                {
                    "type": "ADVISORY",
                    "url": "https://advisories.example.test/GHSA-2345-6789-cfgh",
                }
            ],
            "database_specific": {"severity": "HIGH"},
        }
        body = json.dumps(record, sort_keys=True).encode("utf-8")
        endpoint = "https://api.osv.dev/v1/vulns/CVE-2026-12345"
        client = _RecordingClient(
            HTTPResponse(
                url=endpoint,
                status=200,
                headers={"Content-Type": "application/json; charset=utf-8"},
                body=body,
            )
        )
        seed = Entity("cve", "cve-2026-12345", "CVE seed")

        batch = OSVVulnerabilityCollector(
            client=client,
            clock=lambda: FIXED_TIME,
        ).collect(seed)

        self.assertEqual(client.calls, [(endpoint, {})])
        self.assertEqual(
            {entity.kind for entity in batch.entities},
            {"vulnerability", "package", "url"},
        )
        self.assertEqual(
            {relationship.predicate for relationship in batch.relationships},
            {"affects", "aliases", "describes", "references"},
        )
        package = next(
            entity for entity in batch.entities if entity.kind == "package"
        )
        self.assertEqual(package.key, "pkg:pypi/demo")
        self.assertEqual(
            package.id,
            canonical_package_entity("PyPI", "demo").id,
        )
        vulnerability = next(
            entity
            for entity in batch.entities
            if entity.key == "GHSA-2345-6789-cfgh"
        )
        finding = batch.findings[0]
        self.assertEqual(finding.category, "known-vulnerability")
        self.assertEqual(finding.status, "confirmed")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(
            finding.entity_ids,
            tuple(sorted((seed.id, vulnerability.id))),
        )
        self.assertEqual(finding.evidence_ids, (batch.observation.id,))
        self.assertEqual(batch.observation.source_uri, endpoint)
        self.assertEqual(batch.observation.retrieved_at, "2026-07-31T12:30:00Z")
        self.assertEqual(batch.observation.raw_sha256, hashlib.sha256(body).hexdigest())
        self.assertEqual(batch.raw_payload, body)
        self.assertEqual(batch.raw_media_type, "application/json")
        self.assertEqual(len(batch.coverage), 1)
        self.assertEqual(
            batch.coverage[0].capability,
            "vulnerability.osv-record",
        )
        self.assertIn("exploitability", " ".join(batch.coverage[0].gaps))
        batch.validate()

    def test_cvss_v3_vector_is_mapped_to_finding_severity(self) -> None:
        record = {
            "id": "CVE-2026-12345",
            "summary": "Critical example",
            "details": "Synthetic CVSS test record.",
            "severity": [
                {
                    "type": "CVSS_V3",
                    "score": (
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/"
                        "C:H/I:H/A:H"
                    ),
                }
            ],
        }
        body = json.dumps(record).encode("utf-8")
        client = _RecordingClient(
            HTTPResponse(
                url="https://api.osv.dev/v1/vulns/CVE-2026-12345",
                status=200,
                headers={"Content-Type": "application/json"},
                body=body,
            )
        )

        batch = OSVVulnerabilityCollector(
            client=client,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("cve", "CVE-2026-12345", "CVE-2026-12345"))

        self.assertEqual(batch.findings[0].severity, "critical")


class GitHubReleaseCollectorTests(unittest.TestCase):
    def test_releases_assets_and_authenticated_provenance_are_retained(self) -> None:
        releases = [
            {
                "id": 101,
                "tag_name": "v1.2.3",
                "name": "Stable release",
                "html_url": "https://github.com/acme/demo/releases/tag/v1.2.3",
                "draft": False,
                "prerelease": False,
                "created_at": "2026-07-01T00:00:00Z",
                "published_at": "2026-07-02T00:00:00Z",
                "assets": [
                    {
                        "name": "demo.apk",
                        "browser_download_url": (
                            "https://github.com/acme/demo/releases/download/"
                            "v1.2.3/demo.apk"
                        ),
                        "size": 4096,
                        "content_type": "application/vnd.android.package-archive",
                        "digest": "sha256:" + ("a" * 64),
                        "download_count": 12,
                    }
                ],
            },
            {
                "id": 102,
                "tag_name": "v2.0.0-rc1",
                "name": None,
                "draft": False,
                "prerelease": True,
                "assets": [],
            },
            {"id": 103, "name": "record without a tag"},
        ]
        body = json.dumps(releases, sort_keys=True).encode("utf-8")
        endpoint = "https://api.github.com/repos/acme/demo/releases?per_page=100"
        next_link = (
            '<https://api.github.com/repos/acme/demo/releases?per_page=100&page=2>; '
            'rel="next"'
        )
        client = _RecordingClient(
            HTTPResponse(
                url=endpoint,
                status=200,
                headers={
                    "Content-Type": "application/json",
                    "Link": next_link,
                },
                body=body,
            )
        )
        token = "test-authentication-token"
        collector = GitHubReleaseCollector(
            client=client,
            token=token,
            clock=lambda: FIXED_TIME,
        )
        seed = Entity(
            "repository",
            "https://github.com/Acme/Demo.git",
            "Acme Demo",
        )

        batch = collector.collect(seed)

        self.assertEqual(len(client.calls), 1)
        requested_url, headers = client.calls[0]
        self.assertEqual(requested_url, endpoint)
        self.assertEqual(headers["Authorization"], f"Bearer {token}")
        self.assertEqual(headers["Accept"], "application/vnd.github+json")
        self.assertTrue(collector.metadata.credentials_accepted)
        self.assertEqual(collector.metadata.mode, "authenticated")
        self.assertEqual(batch.observation.mode, "authenticated")
        self.assertEqual(batch.seed.key, "acme/demo")
        self.assertEqual(
            [entity.kind for entity in batch.entities].count("release"),
            2,
        )
        asset = next(
            entity for entity in batch.entities if entity.kind == "release-asset"
        )
        self.assertEqual(asset.label, "demo.apk")
        self.assertEqual(dict(asset.properties)["size"], 4096)
        self.assertEqual(
            {relationship.predicate for relationship in batch.relationships},
            {"has-asset", "publishes"},
        )
        self.assertEqual(
            dict(batch.observation.properties),
            {
                "http_status": 200,
                "release_count": 2,
                "repository": "acme/demo",
            },
        )
        self.assertEqual(batch.continuation, next_link)
        self.assertEqual(len(batch.warnings), 1)
        self.assertEqual(len(batch.coverage), 1)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn("Additional GitHub", batch.coverage[0].gaps[0])
        self.assertNotIn(token, json.dumps(batch.to_dict(), sort_keys=True))
        self.assertEqual(batch.observation.raw_sha256, hashlib.sha256(body).hexdigest())
        batch.validate()


if __name__ == "__main__":
    unittest.main()
