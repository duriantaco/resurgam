from __future__ import annotations

import base64
import hashlib
import io
import json
import socket
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from unittest import mock

from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.certificate_transparency import (
    CertificateTransparencyCollector,
    CertificateTransparencyLimits,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.http import (
    MAX_SAME_ORIGIN_REDIRECTS,
    BoundedHTTPClient,
    HTTPResponse,
    _HTTPTransferBudget,
    _PinnedHTTPSConnection,
    _RestrictedRedirectHandler,
)
from resurgam.intelligence.collectors.osv import (
    OSV_PACKAGE_QUERY_ENDPOINT,
    OSV_PACKAGE_VERSION_QUERY_CAPABILITY,
    OSVPackageCollector,
    OSVPackageQueryLimits,
    OSVVulnerabilityCollector,
    OSVVulnerabilityLimits,
)
from resurgam.intelligence.collectors.registry import (
    collector_names,
    select_collectors,
)
from resurgam.intelligence.collectors.web_surface import (
    MAX_HTTP_CONNECTION_ATTEMPTS,
    TLSCertificateSnapshot,
    WebSurfaceCollector,
    _certificate_name,
    _certificate_sans,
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
from resurgam.intelligence.web_exposure import inventory_html_exposure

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
        self.closed = False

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

    def close(self) -> None:
        self.closed = True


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
    def test_deeply_nested_json_is_reported_as_invalid(self) -> None:
        response = HTTPResponse(
            url="https://api.example.test/deep",
            status=200,
            headers={"Content-Type": "application/json"},
            body=b"[" * 2_000 + b"]" * 2_000,
        )

        with self.assertRaisesRegex(ValueError, "returned invalid JSON"):
            response.json()

    def test_zero_redirect_budget_refuses_the_first_redirect(self) -> None:
        handler = _RestrictedRedirectHandler(
            frozenset({"api.example.test"}),
            max_same_origin_redirects=0,
        )
        handler.parent = mock.Mock()
        request = urllib.request.Request("https://api.example.test/start")
        request.timeout = 2.0
        response = _FakeURLResponse(
            b"must-not-be-read",
            url=request.full_url,
            status=302,
        )

        with self.assertRaisesRegex(ValueError, "redirect count exceeds"):
            handler.http_error_302(
                request,
                response,
                302,
                "Found",
                {"location": "https://api.example.test/next"},
            )

        budget = getattr(request, "_resurgam_transfer_budget")
        self.assertEqual(budget.http_requests, 1)
        self.assertEqual(budget.same_origin_redirects, 0)
        self.assertEqual(response.read_limits, [])
        self.assertTrue(response.closed)
        handler.parent.open.assert_not_called()

    def test_same_origin_redirect_cap_is_explicitly_enforced(self) -> None:
        handler = _RestrictedRedirectHandler(frozenset({"api.example.test"}))
        handler.parent = mock.Mock()
        request = urllib.request.Request("https://api.example.test/start")
        request.timeout = 2.0
        request.redirect_dict = {
            f"https://api.example.test/hop-{index}": 1
            for index in range(MAX_SAME_ORIGIN_REDIRECTS)
        }
        response = mock.Mock()
        headers = {"location": "https://api.example.test/next"}

        self.assertEqual(
            handler.max_redirections,
            MAX_SAME_ORIGIN_REDIRECTS,
        )
        with self.assertRaises(urllib.error.HTTPError) as raised:
            handler.http_error_302(
                request,
                response,
                302,
                "Found",
                headers,
            )
        raised.exception.close()
        handler.parent.open.assert_not_called()

    def test_every_redirect_status_drains_only_the_declared_body_bound(
        self,
    ) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                handler = _RestrictedRedirectHandler(
                    frozenset({"api.example.test"}),
                    max_same_origin_redirects=2,
                    max_response_body_bytes_read_per_response=5,
                    max_total_response_body_bytes_read=15,
                )
                handler.parent = mock.Mock()
                handler.parent.open.return_value = mock.sentinel.redirected
                request = urllib.request.Request("https://api.example.test/start")
                request.timeout = 2.0
                response = _FakeURLResponse(
                    b"1234",
                    url="https://api.example.test/start",
                    status=status,
                )

                result = getattr(handler, f"http_error_{status}")(
                    request,
                    response,
                    status,
                    "Redirect",
                    {"location": "https://api.example.test/next"},
                )

                self.assertIs(result, mock.sentinel.redirected)
                self.assertEqual(response.read_limits, [5])
                self.assertTrue(response.closed)
                redirected = handler.parent.open.call_args.args[0]
                budget = getattr(redirected, "_resurgam_transfer_budget")
                self.assertEqual(budget.same_origin_redirects, 1)
                self.assertEqual(budget.http_requests, 2)
                self.assertEqual(budget.total_response_body_bytes_read, 4)

    def test_redirect_overflow_sentinel_fails_closed_and_closes_response(
        self,
    ) -> None:
        handler = _RestrictedRedirectHandler(
            frozenset({"api.example.test"}),
            max_same_origin_redirects=1,
            max_response_body_bytes_read_per_response=5,
            max_total_response_body_bytes_read=10,
        )
        handler.parent = mock.Mock()
        request = urllib.request.Request("https://api.example.test/start")
        request.timeout = 2.0
        response = _FakeURLResponse(
            b"12345-unread-tail",
            url="https://api.example.test/start",
            status=302,
        )

        with self.assertRaisesRegex(ValueError, "redirect response exceeds"):
            handler.http_error_302(
                request,
                response,
                302,
                "Found",
                {"location": "https://api.example.test/next"},
            )

        self.assertEqual(response.read_limits, [5])
        self.assertTrue(response.closed)
        handler.parent.open.assert_not_called()

    def test_total_redirect_budget_bounds_a_cycling_chain(self) -> None:
        handler = _RestrictedRedirectHandler(
            frozenset({"api.example.test"}),
            max_same_origin_redirects=MAX_SAME_ORIGIN_REDIRECTS,
            max_response_body_bytes_read_per_response=5,
        )
        # Disable the stdlib's earlier repeat-URL guard to exercise Resurgam's
        # independent total-hop budget against a two-URL cycle.
        handler.max_repeats = MAX_SAME_ORIGIN_REDIRECTS + 2
        handler.parent = mock.Mock(return_value=mock.sentinel.redirected)
        request = urllib.request.Request("https://api.example.test/start")
        request.timeout = 2.0

        for hop in range(MAX_SAME_ORIGIN_REDIRECTS):
            response = _FakeURLResponse(
                b"",
                url=request.full_url,
                status=302,
            )
            location = "https://api.example.test/b"
            if hop % 2 == 0:
                location = "https://api.example.test/a"
            handler.http_error_302(
                request,
                response,
                302,
                "Found",
                {"location": location},
            )
            self.assertTrue(response.closed)
            request = handler.parent.open.call_args.args[0]
            request.timeout = 2.0

        refused = _FakeURLResponse(
            b"not-drained",
            url=request.full_url,
            status=302,
        )
        with self.assertRaisesRegex(ValueError, "redirect count exceeds"):
            handler.http_error_302(
                request,
                refused,
                302,
                "Found",
                {"location": "https://api.example.test/a"},
            )

        budget = getattr(request, "_resurgam_transfer_budget")
        self.assertEqual(budget.same_origin_redirects, 10)
        self.assertEqual(budget.http_requests, 11)
        self.assertEqual(handler.parent.open.call_count, 10)
        self.assertEqual(refused.read_limits, [])
        self.assertTrue(refused.closed)

    def test_invalid_redirect_is_closed_without_draining_or_opening(self) -> None:
        handler = _RestrictedRedirectHandler(
            frozenset({"api.example.test"}),
        )
        handler.parent = mock.Mock()
        request = urllib.request.Request("https://api.example.test/start")
        request.timeout = 2.0
        response = _FakeURLResponse(
            b"must-not-be-read",
            url=request.full_url,
            status=302,
        )

        with self.assertRaisesRegex(ValueError, "allowlisted"):
            handler.http_error_302(
                request,
                response,
                302,
                "Found",
                {"location": "https://other.example.test/escape"},
            )

        self.assertEqual(response.read_limits, [])
        self.assertTrue(response.closed)
        handler.parent.open.assert_not_called()

    def test_pinned_connection_attempts_stop_at_the_operation_budget(self) -> None:
        budget = _HTTPTransferBudget(
            max_http_requests=1,
            max_same_origin_redirects=0,
            max_http_connection_attempts=1,
            max_response_body_bytes_read_per_response=5,
            max_total_response_body_bytes_read=5,
        )
        connection = _PinnedHTTPSConnection(
            "example.com",
            pinned_addresses=("93.184.216.34", "2606:4700:4700::1111"),
            transfer_budget=budget,
            timeout=2.5,
        )
        with (
            mock.patch(
                "resurgam.intelligence.collectors.http.socket.socket",
                side_effect=OSError("first address unavailable"),
            ) as socket_type,
            self.assertRaisesRegex(OSError, "connection-attempt limit"),
        ):
            connection._open_pinned_socket(("ignored", 443), 2.5)

        self.assertEqual(socket_type.call_count, 1)
        self.assertEqual(budget.http_connection_attempts, 1)

    def test_pinned_connection_uses_only_supplied_addresses_and_tls_hostname(
        self,
    ) -> None:
        context = mock.Mock()
        failed_socket = mock.Mock()
        failed_socket.connect.side_effect = OSError("first address unavailable")
        raw_socket = mock.Mock()
        secured_socket = mock.Mock()
        context.wrap_socket.return_value = secured_socket
        with (
            mock.patch(
                "resurgam.intelligence.collectors.http.socket.socket",
                side_effect=[failed_socket, raw_socket],
            ) as socket_type,
            mock.patch(
                "resurgam.intelligence.collectors.http.socket.getaddrinfo",
                side_effect=AssertionError("numeric pins triggered DNS"),
            ),
        ):
            connection = _PinnedHTTPSConnection(
                "example.com",
                pinned_addresses=("93.184.216.34", "2606:4700:4700::1111"),
                timeout=2.5,
                context=context,
            )
            connection.connect()

        self.assertEqual(
            socket_type.call_args_list,
            [
                mock.call(socket.AF_INET, socket.SOCK_STREAM),
                mock.call(socket.AF_INET6, socket.SOCK_STREAM),
            ],
        )
        failed_socket.settimeout.assert_called_once_with(2.5)
        failed_socket.connect.assert_called_once_with(("93.184.216.34", 443))
        failed_socket.close.assert_called_once_with()
        raw_socket.settimeout.assert_called_once_with(2.5)
        raw_socket.connect.assert_called_once_with(("2606:4700:4700::1111", 443, 0, 0))
        context.wrap_socket.assert_called_once_with(
            raw_socket,
            server_hostname="example.com",
        )
        self.assertIs(connection.sock, secured_socket)

    def test_client_limits_are_type_strict_and_finite(self) -> None:
        for field, value, message in (
            ("timeout_seconds", True, "timeout"),
            ("timeout_seconds", "10", "timeout"),
            ("timeout_seconds", float("nan"), "timeout"),
            ("timeout_seconds", float("inf"), "timeout"),
            ("max_response_bytes", True, "response limit"),
            ("max_response_bytes", 1.5, "response limit"),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(
                    ValueError,
                    message,
                ),
            ):
                BoundedHTTPClient(
                    allowed_hosts=frozenset({"api.example.test"}),
                    **{field: value},
                )

    def test_custom_opener_is_not_an_approved_pinned_transport(self) -> None:
        response = _FakeURLResponse(
            b"{}",
            url="https://api.example.test/",
        )
        client = BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            pinned_addresses={"api.example.test": ("93.184.216.34",)},
            opener=_FakeOpener(response),
        )

        self.assertFalse(client.is_pinned_for("api.example.test"))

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
            with (
                self.subTest(pins=pins),
                self.assertRaisesRegex(
                    ValueError,
                    message,
                ),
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


class _RaisingOpener:
    def __init__(self, error: BaseException) -> None:
        self.error = error
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(
        self,
        request: urllib.request.Request,
        *,
        timeout: float,
    ) -> Any:
        self.calls.append((request, timeout))
        raise self.error


class BoundedHTTPClientPostTests(unittest.TestCase):
    """``post_json`` reuses every control ``get`` applies, and refuses redirects."""

    ENDPOINT = "https://api.example.test/v1/query"

    def client(self, opener: Any, **kwargs: Any) -> BoundedHTTPClient:
        return BoundedHTTPClient(
            allowed_hosts=frozenset({"api.example.test"}),
            opener=opener,
            **kwargs,
        )

    def test_sends_a_canonical_json_body_with_a_json_content_type(self) -> None:
        response = _FakeURLResponse(
            b'{"vulns":[]}',
            url=self.ENDPOINT,
            headers={"Content-Type": "application/json"},
        )
        opener = _FakeOpener(response)
        client = self.client(opener, timeout_seconds=3.5)

        result = client.post_json(
            self.ENDPOINT,
            {"package": {"name": "next", "ecosystem": "npm"}},
        )

        request, timeout = opener.calls[0]
        self.assertEqual(timeout, 3.5)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.data,
            b'{"package":{"ecosystem":"npm","name":"next"}}',
        )
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(request.get_header("Accept"), "application/json")
        self.assertTrue(
            str(request.get_header("User-agent")).startswith("resurgam/")
        )
        # The redirect refusal is wired on the request the opener receives.
        self.assertIs(getattr(request, "_resurgam_refuse_redirects"), True)
        budget = getattr(request, "_resurgam_transfer_budget")
        self.assertEqual(budget.max_http_requests, 1)
        self.assertEqual(budget.max_same_origin_redirects, 0)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.json(), {"vulns": []})

    def test_rejects_non_https_non_allowlisted_and_non_default_port_urls(
        self,
    ) -> None:
        opener = _FakeOpener(_FakeURLResponse(b"{}", url=self.ENDPOINT))
        client = self.client(opener)

        invalid = {
            "http://api.example.test/v1/query": "HTTPS",
            "https://other.example.test/v1/query": "allowlisted",
            "https://api.example.test:444/v1/query": "default HTTPS port",
            "https://user:secret@api.example.test/v1/query": "credentials",
        }
        for url, message in invalid.items():
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, message):
                client.post_json(url, {"package": {}})
        self.assertEqual(opener.calls, [])

    def test_an_oversize_request_body_is_rejected_before_anything_is_sent(
        self,
    ) -> None:
        opener = _FakeOpener(_FakeURLResponse(b"{}", url=self.ENDPOINT))
        client = self.client(opener, max_request_bytes=32)

        with self.assertRaisesRegex(ValueError, "request body exceeds"):
            client.post_json(self.ENDPOINT, {"package": {"name": "n" * 64}})

        self.assertEqual(opener.calls, [])

    def test_the_request_limit_is_type_strict_and_positive(self) -> None:
        for value in (True, 1.5, 0, -1):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ValueError, "request limit"),
            ):
                BoundedHTTPClient(
                    allowed_hosts=frozenset({"api.example.test"}),
                    max_request_bytes=value,  # type: ignore[arg-type]
                )

    def test_enforces_declared_and_streamed_response_size_limits(self) -> None:
        declared = _FakeURLResponse(
            b"not read",
            url=self.ENDPOINT,
            headers={"Content-Length": "5"},
        )
        declared_client = self.client(_FakeOpener(declared), max_response_bytes=4)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            declared_client.post_json(self.ENDPOINT, {"package": {}})
        self.assertEqual(declared.read_limits, [])

        streamed = _FakeURLResponse(b"12345", url=self.ENDPOINT)
        streamed_client = self.client(_FakeOpener(streamed), max_response_bytes=4)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            streamed_client.post_json(self.ENDPOINT, {"package": {}})
        self.assertEqual(streamed.read_limits, [5])

    def test_a_redirect_result_on_a_different_host_is_rejected(self) -> None:
        redirected = _FakeURLResponse(
            b'{"unexpected": true}',
            url="https://untrusted.example/redirected",
        )
        opener = _FakeOpener(redirected)
        client = self.client(opener)

        with self.assertRaisesRegex(ValueError, "allowlisted"):
            client.post_json(self.ENDPOINT, {"package": {}})

        self.assertEqual(len(opener.calls), 1)
        self.assertEqual(redirected.read_limits, [])

    def test_a_redirect_response_is_refused_and_the_body_is_never_replayed(
        self,
    ) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                handler = _RestrictedRedirectHandler(
                    frozenset({"api.example.test"}),
                )
                handler.parent = mock.Mock()
                request = urllib.request.Request(
                    self.ENDPOINT,
                    data=b'{"package":{"ecosystem":"npm","name":"next"}}',
                    method="POST",
                )
                request.timeout = 2.0
                setattr(request, "_resurgam_refuse_redirects", True)
                response = _FakeURLResponse(
                    b"must-not-be-read",
                    url=request.full_url,
                    status=status,
                )

                with self.assertRaisesRegex(ValueError, "must not be redirected"):
                    getattr(handler, f"http_error_{status}")(
                        request,
                        response,
                        status,
                        "Redirect",
                        # An allowlisted, same-origin target: the refusal is
                        # about the method and body, not about the target.
                        {"location": "https://api.example.test/v1/other"},
                    )

                handler.parent.open.assert_not_called()
                self.assertEqual(response.read_limits, [])
                self.assertTrue(response.closed)

    def test_a_redirect_status_reaching_the_caller_is_not_treated_as_success(
        self,
    ) -> None:
        response = _FakeURLResponse(
            b'{"vulns":[]}',
            url=self.ENDPOINT,
            status=302,
        )
        opener = _FakeOpener(response)
        client = self.client(opener)

        with self.assertRaisesRegex(ValueError, "returned HTTP 302"):
            client.post_json(self.ENDPOINT, {"package": {}})

        self.assertEqual(len(opener.calls), 1)
        self.assertEqual(response.read_limits, [])

    def test_http_and_transport_errors_map_to_value_error(self) -> None:
        http_error = urllib.error.HTTPError(
            self.ENDPOINT,
            429,
            "Too Many Requests",
            {},  # type: ignore[arg-type]
            io.BytesIO(b""),
        )
        client = self.client(_RaisingOpener(http_error))
        with self.assertRaisesRegex(ValueError, "returned HTTP 429"):
            client.post_json(self.ENDPOINT, {"package": {}})

        transport = self.client(
            _RaisingOpener(urllib.error.URLError("connection refused"))
        )
        with self.assertRaisesRegex(ValueError, "endpoint is unavailable"):
            transport.post_json(self.ENDPOINT, {"package": {}})

    def test_get_keeps_its_own_redirect_allowance(self) -> None:
        response = _FakeURLResponse(b"{}", url=self.ENDPOINT)
        opener = _FakeOpener(response)
        client = self.client(opener)

        client.get(self.ENDPOINT)

        request, _timeout = opener.calls[0]
        self.assertFalse(getattr(request, "_resurgam_refuse_redirects", False))
        budget = getattr(request, "_resurgam_transfer_budget")
        self.assertEqual(budget.max_http_requests, client.max_http_requests)
        self.assertEqual(
            budget.max_same_origin_redirects,
            client.max_same_origin_redirects,
        )
        self.assertEqual(
            budget.max_total_response_body_bytes_read,
            client.max_total_response_body_bytes_read,
        )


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

    def test_configuration_limits_are_type_strict_and_finite(self) -> None:
        for field, value, message in (
            ("timeout_seconds", True, "timeout"),
            ("timeout_seconds", "10", "timeout"),
            ("timeout_seconds", float("nan"), "timeout"),
            ("timeout_seconds", float("inf"), "timeout"),
            ("max_response_bytes", True, "response limit"),
            ("max_response_bytes", 1.5, "response limit"),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(
                    ValueError,
                    message,
                ),
            ):
                WebSurfaceCollector(**{field: value})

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
                    {"Accept": ("text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")},
                ),
                (
                    self.endpoint,
                    {"Accept": ("text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")},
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
            entity.label: dict(entity.properties)
            for entity in first.entities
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
        self.assertEqual(evidence["schema_version"], "resurgam.web-surface.v3")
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

    def test_html_limits_and_skipped_references_make_coverage_partial(self) -> None:
        resources = b"".join(
            f'<script src="/asset-{index}.js"></script>'.encode()
            for index in range(257)
        )
        response = HTTPResponse(
            url=self.endpoint,
            status=200,
            headers={"Content-Type": "text/html"},
            body=resources + b'<script src="javascript:unsafe"></script>',
        )

        batch = WebSurfaceCollector(
            client=_RecordingClient(response),
            resolver=self.resolver,
            tls_inspector=lambda domain, addresses, timeout: self.certificate,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("domain", "example.com", "example.com"))

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        rendered_gaps = " ".join(coverage.gaps)
        self.assertIn("resource-limit", rendered_gaps)
        self.assertIn("1 HTML references", rendered_gaps)
        completeness = dict(batch.observation.properties["completeness"])
        html_counts = dict(completeness["html"])
        self.assertEqual(html_counts["limits_hit"], ("resource-limit",))
        self.assertEqual(html_counts["limits_hit_count"], 1)
        self.assertEqual(html_counts["skipped_references"], 1)
        self.assertEqual(html_counts["parse_failures"], 0)
        self.assertEqual(dict(html_counts["omitted"])["resources"], 1)
        self.assertEqual(html_counts["resources_retained"], 256)
        self.assertEqual(len(batch.warnings), 2)
        evidence = json.loads(batch.raw_payload)
        self.assertEqual(evidence["html"]["status"], "partial")
        self.assertEqual(evidence["html"]["skipped_references"], 1)
        self.assertEqual(
            evidence["completeness"]["html"]["limits_hit"],
            ["resource-limit"],
        )
        batch.validate()

    def test_html_parser_failure_counter_makes_coverage_partial(self) -> None:
        inventory = inventory_html_exposure(
            b"<!doctype html><title>fixture</title>",
            document_url=self.endpoint,
            content_type="text/html",
        )
        inventory["status"] = "partial"
        inventory["parse_failures"] = 1

        with mock.patch(
            "resurgam.intelligence.collectors.web_surface.inventory_html_exposure",
            return_value=inventory,
        ):
            batch = WebSurfaceCollector(
                client=_RecordingClient(self.response),
                resolver=self.resolver,
                tls_inspector=lambda domain, addresses, timeout: self.certificate,
                clock=lambda: FIXED_TIME,
            ).collect(Entity("domain", "example.com", "example.com"))

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        self.assertTrue(any("HTML parsing failed 1 time" in gap for gap in coverage.gaps))
        completeness = dict(batch.observation.properties["completeness"])
        html_counts = dict(completeness["html"])
        self.assertEqual(html_counts["parse_failures"], 1)
        self.assertEqual(len(batch.warnings), 1)
        batch.validate()

    def test_tls_name_loss_is_counted_and_makes_coverage_partial(self) -> None:
        subject, subject_skipped = _certificate_name(
            tuple(
                (("organizationalUnitName", f"unit-{index}"),)
                for index in range(65)
            )
            + (("malformed",),)
        )
        san_dns_names, san_dns_skipped = _certificate_sans(
            tuple(("DNS", f"host-{index}.example.com") for index in range(66))
            + (("DNS",), ("IP Address", "203.0.113.10"))
        )
        certificate = TLSCertificateSnapshot(
            leaf_sha256="c" * 64,
            subject=subject,
            issuer=("commonName=" + "i" * 300,),
            san_dns_names=san_dns_names,
            not_before="2026-07-01T00:00:00Z",
            not_after="2026-10-01T00:00:00Z",
            subject_names_skipped=subject_skipped,
            san_dns_names_skipped=san_dns_skipped,
        )

        batch = WebSurfaceCollector(
            client=_RecordingClient(self.response),
            resolver=self.resolver,
            tls_inspector=lambda domain, addresses, timeout: certificate,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("domain", "example.com", "example.com"))

        self.assertEqual(len(certificate.subject), 64)
        self.assertEqual(len(certificate.san_dns_names), 64)
        name_counts = certificate.name_counts()
        self.assertEqual(name_counts["omitted"]["subject"], 1)
        self.assertEqual(name_counts["omitted"]["san_dns"], 2)
        self.assertEqual(name_counts["skipped"]["subject"], 1)
        self.assertEqual(name_counts["skipped"]["san_dns"], 1)
        self.assertEqual(name_counts["values_truncated"]["issuer"], 1)
        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        rendered_gaps = " ".join(coverage.gaps)
        self.assertIn("64-entry cap", rendered_gaps)
        self.assertIn("san_dns=2", rendered_gaps)
        self.assertIn("could not be parsed", rendered_gaps)
        self.assertIn("text cap", rendered_gaps)
        completeness = dict(batch.observation.properties["completeness"])
        tls_counts = dict(completeness["tls_certificate_names"])
        self.assertEqual(dict(tls_counts["omitted"])["subject"], 1)
        self.assertEqual(dict(tls_counts["skipped"])["subject"], 1)
        self.assertEqual(dict(tls_counts["skipped"])["san_dns"], 1)
        evidence = json.loads(batch.raw_payload)
        self.assertEqual(
            evidence["tls"]["name_counts"]["omitted"],
            {"issuer": 0, "san_dns": 2, "subject": 1},
        )
        batch.validate()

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
            max_same_origin_redirects=MAX_SAME_ORIGIN_REDIRECTS,
            max_http_connection_attempts=MAX_HTTP_CONNECTION_ATTEMPTS,
            pinned_addresses={"example.com": ("93.184.216.34", "2606:4700:4700::1111")},
        )
        client_type.return_value.get.assert_called_once_with(
            "https://example.com/",
            headers={"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"},
        )

    def test_rejects_domain_misuse_and_non_public_resolution_before_network(
        self,
    ) -> None:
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
            with (
                self.subTest(domain=domain),
                self.assertRaisesRegex(ValueError, message),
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
            (b'{"addresses":["192.0.2.10","2001:db8::2"],"domain":"example.com"}\n'),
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
    def test_default_client_disallows_redirects(self) -> None:
        with mock.patch(
            "resurgam.intelligence.collectors.osv.BoundedHTTPClient"
        ) as client_type:
            OSVVulnerabilityCollector()

        self.assertEqual(
            client_type.call_args.kwargs["max_same_origin_redirects"],
            0,
        )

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
        package = next(entity for entity in batch.entities if entity.kind == "package")
        self.assertEqual(package.key, "pkg:pypi/demo")
        self.assertEqual(
            package.id,
            canonical_package_entity("PyPI", "demo").id,
        )
        vulnerability = next(
            entity for entity in batch.entities if entity.key == "GHSA-2345-6789-cfgh"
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
                    "score": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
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

    def test_nested_record_limits_and_malformed_values_are_disclosed(self) -> None:
        record = _advisory(
            "CVE-2026-12345",
            aliases=["CVE-2026-12346", "CVE-2026-12347", "CVE-2026-12348"],
            affected=[
                {"package": {"name": "demo", "ecosystem": "PyPI"}},
                {"package": "not-an-object"},
            ],
            references=[
                {
                    "type": "WEB",
                    "url": "HTTPS://Example.Test:443/advisory#fragment",
                },
                {"type": "WEB"},
                {"type": "WEB", "url": "javascript:alert(1)"},
            ],
        )
        client = _RecordingClient(
            HTTPResponse(
                url="https://api.osv.dev/v1/vulns/CVE-2026-12345",
                status=200,
                headers={"Content-Type": "application/json"},
                body=json.dumps(record).encode("utf-8"),
            )
        )

        batch = OSVVulnerabilityCollector(
            client=client,
            clock=lambda: FIXED_TIME,
            limits=OSVVulnerabilityLimits(
                max_aliases=2,
                max_affected_packages=2,
                max_references=3,
            ),
        ).collect(Entity("cve", "CVE-2026-12345", "seed"))

        coverage = batch.coverage[0]
        scope = dict(coverage.scope)
        self.assertEqual(coverage.status, "partial")
        self.assertEqual(scope["aliases_omitted"], 1)
        self.assertEqual(scope["affected_packages_skipped"], 1)
        self.assertEqual(scope["references_skipped"], 2)
        self.assertEqual(
            [entity.key for entity in batch.entities if entity.kind == "url"],
            ["https://example.test/advisory"],
        )
        self.assertIn("malformed nested OSV records", " ".join(coverage.gaps))
        self.assertEqual(len(batch.warnings), 1)
        batch.validate()

    def test_malformed_withdrawn_value_never_resolves_a_finding(self) -> None:
        for withdrawn in (True, {}, ""):
            with self.subTest(withdrawn=withdrawn):
                record = _advisory("CVE-2026-12345", withdrawn=withdrawn)
                client = _RecordingClient(
                    HTTPResponse(
                        url="https://api.osv.dev/v1/vulns/CVE-2026-12345",
                        status=200,
                        headers={"Content-Type": "application/json"},
                        body=json.dumps(record).encode("utf-8"),
                    )
                )
                with self.assertRaisesRegex(ValueError, "withdrawn"):
                    OSVVulnerabilityCollector(
                        client=client,
                        clock=lambda: FIXED_TIME,
                    ).collect(Entity("cve", "CVE-2026-12345", "seed"))

    def test_vulnerability_limits_are_type_strict(self) -> None:
        for field in (
            "max_aliases",
            "max_affected_packages",
            "max_references",
            "max_response_bytes",
        ):
            for value in (0, True, 1.5):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    OSVVulnerabilityLimits(**{field: value})
        with self.assertRaises(TypeError):
            OSVVulnerabilityCollector(limits=object())  # type: ignore[arg-type]


class _PostingClient:
    """Record the posted body and return one canned response; never network."""

    def __init__(self, payload: Any, *, url: str | None = None) -> None:
        self.payload = payload
        self.url = url or OSV_PACKAGE_QUERY_ENDPOINT
        self.calls: list[tuple[str, Any, dict[str, str]]] = []

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        self.calls.append((url, payload, dict(headers or {})))
        return HTTPResponse(
            url=self.url,
            status=200,
            headers={"Content-Type": "application/json; charset=utf-8"},
            body=json.dumps(self.payload, sort_keys=True).encode("utf-8"),
        )


class _PagedPostingClient:
    """Return one canned OSV response per posted page token."""

    def __init__(self, payloads: list[Any]) -> None:
        self.payloads = tuple(payloads)
        self.calls: list[tuple[str, Any, dict[str, str]]] = []

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        index = len(self.calls)
        if index >= len(self.payloads):
            raise AssertionError("OSV collector exceeded the canned page count")
        self.calls.append((url, payload, dict(headers or {})))
        return HTTPResponse(
            url=url,
            status=200,
            headers={"Content-Type": "application/json; charset=utf-8"},
            body=json.dumps(self.payloads[index], sort_keys=True).encode("utf-8"),
        )


def _advisory(identifier: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": identifier,
        "summary": f"{identifier} affects the fixture package",
        "details": f"A bounded fixture advisory for {identifier}.",
        "published": "2026-07-01T00:00:00Z",
        "modified": "2026-07-20T00:00:00Z",
        **extra,
    }


class OSVPackageCollectorTests(unittest.TestCase):
    PURL = "pkg:npm/next"

    def test_default_client_disallows_redirects(self) -> None:
        with mock.patch(
            "resurgam.intelligence.collectors.osv.BoundedHTTPClient"
        ) as client_type:
            OSVPackageCollector()

        self.assertEqual(
            client_type.call_args.kwargs["max_same_origin_redirects"],
            0,
        )

    def seed(self, key: str | None = None) -> Entity:
        rendered = key or self.PURL
        return Entity("package", rendered, rendered, {})

    def test_advisories_become_candidate_findings_on_one_package(self) -> None:
        first = _advisory(
            "GHSA-2345-6789-cfgh",
            references=[
                {
                    "type": "ADVISORY",
                    "url": "https://advisories.example.test/GHSA-2345-6789-cfgh",
                }
            ],
            database_specific={"severity": "HIGH"},
        )
        second = _advisory("CVE-2026-12345", references=[])
        client = _PostingClient({"vulns": [first, second]})

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(self.seed())

        # The query is versionless on purpose.
        self.assertEqual(
            client.calls,
            [
                (
                    OSV_PACKAGE_QUERY_ENDPOINT,
                    {"package": {"ecosystem": "npm", "name": "next"}},
                    {},
                )
            ],
        )
        package = canonical_package_entity("npm", "next")
        self.assertEqual(batch.seed.id, package.id)
        self.assertEqual(
            {entity.kind for entity in batch.entities},
            {"package", "vulnerability", "url"},
        )
        self.assertEqual(
            sorted(
                entity.key
                for entity in batch.entities
                if entity.kind == "vulnerability"
            ),
            ["CVE-2026-12345", "GHSA-2345-6789-cfgh"],
        )
        affects = [
            relationship
            for relationship in batch.relationships
            if relationship.predicate == "potentially-affects"
        ]
        self.assertEqual(len(affects), 2)
        self.assertEqual({item.target_id for item in affects}, {package.id})
        self.assertEqual(
            {relationship.predicate for relationship in batch.relationships},
            {"potentially-affects", "references"},
        )
        for relationship in affects:
            properties = dict(relationship.properties)
            self.assertTrue(properties["candidate"])
            self.assertFalse(properties["version_evaluated"])
            self.assertEqual(properties["match"], "package-identity-only")
            self.assertEqual(
                properties["artifact_applicability"],
                "not-evaluated",
            )
        self.assertEqual(len(batch.findings), 2)
        for finding in batch.findings:
            self.assertEqual(finding.status, "candidate")
            self.assertEqual(finding.category, "known-vulnerability")
            self.assertEqual(finding.evidence_ids, (batch.observation.id,))
            self.assertIn(package.id, finding.entity_ids)
        self.assertEqual(
            {finding.severity for finding in batch.findings},
            {"high", "informational"},
        )
        coverage = batch.coverage[0]
        self.assertEqual(coverage.capability, "vulnerability.osv-package-query")
        self.assertEqual(coverage.status, "complete")
        self.assertEqual(
            coverage.subject_id,
            Subject("package", package.key).id,
        )
        self.assertEqual(dict(coverage.scope)["queried_version"], None)
        joined = " ".join(coverage.gaps)
        self.assertIn("the installed version was not supplied", joined)
        self.assertIn("Reachability and exploitability were not evaluated", joined)
        self.assertIn("indexed by OSV at retrieval time", joined)
        self.assertEqual(batch.raw_media_type, "application/json")
        self.assertEqual(
            batch.observation.raw_sha256,
            hashlib.sha256(batch.raw_payload).hexdigest(),
        )
        batch.validate()

    def test_follows_bounded_page_tokens_in_response_order(self) -> None:
        first = _advisory("CVE-2026-10001")
        second = _advisory("CVE-2026-10002")
        client = _PagedPostingClient(
            [
                {"vulns": [first], "next_page_token": "page-two"},
                {"next_page_token": "page-three"},
                {"vulns": [second]},
            ]
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(self.seed())

        base_payload = {"package": {"ecosystem": "npm", "name": "next"}}
        second_payload = dict(base_payload)
        second_payload["page_token"] = "page-two"
        third_payload = dict(base_payload)
        third_payload["page_token"] = "page-three"
        self.assertEqual(
            client.calls,
            [
                (OSV_PACKAGE_QUERY_ENDPOINT, base_payload, {}),
                (OSV_PACKAGE_QUERY_ENDPOINT, second_payload, {}),
                (OSV_PACKAGE_QUERY_ENDPOINT, third_payload, {}),
            ],
        )
        self.assertEqual(OSVPackageCollector.metadata.version, "3")
        self.assertEqual(
            sorted(finding.title for finding in batch.findings),
            [
                "CVE-2026-10001 affects the fixture package",
                "CVE-2026-10002 affects the fixture package",
            ],
        )
        self.assertEqual(batch.coverage[0].status, "complete")
        properties = dict(batch.observation.properties)
        self.assertEqual(properties["page_count"], 3)
        self.assertIs(properties["pagination_truncated"], False)
        raw_document = json.loads(batch.raw_payload)
        self.assertEqual(
            raw_document["schema_version"],
            "resurgam.osv-package-query-pages.v1",
        )
        self.assertEqual(raw_document["pages"][1]["request"], second_payload)
        empty_page_body = base64.b64decode(
            raw_document["pages"][1]["response_body_base64"],
            validate=True,
        )
        self.assertEqual(json.loads(empty_page_body).get("vulns"), None)
        self.assertEqual(
            hashlib.sha256(empty_page_body).hexdigest(),
            raw_document["pages"][1]["response_sha256"],
        )
        self.assertEqual(raw_document["pages"][2]["request"], third_payload)
        batch.validate()

    def test_duplicate_advisory_ids_are_collapsed_and_conflicts_are_partial(
        self,
    ) -> None:
        first = _advisory("cve-2026-10001")
        exact_duplicate = dict(first)
        conflicting = _advisory("CVE-2026-10001")
        client = _PostingClient(
            {"vulns": [first, exact_duplicate, conflicting]}
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_vulnerabilities=1),
        ).collect(self.seed())

        vulnerabilities = [
            entity for entity in batch.entities if entity.kind == "vulnerability"
        ]
        self.assertEqual(len(vulnerabilities), 1)
        self.assertEqual(vulnerabilities[0].key, "CVE-2026-10001")
        self.assertEqual(len(batch.findings), 1)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "conflicting duplicate records",
            " ".join(batch.coverage[0].gaps),
        )
        properties = dict(batch.observation.properties)
        self.assertEqual(properties["duplicate_advisory_record_count"], 2)
        self.assertEqual(
            properties["conflicting_advisory_ids"],
            ("CVE-2026-10001",),
        )
        self.assertIs(properties["truncated"], False)
        batch.validate()

    def test_page_cap_is_partial_and_does_not_issue_an_extra_request(self) -> None:
        client = _PagedPostingClient(
            [
                {
                    "vulns": [_advisory("CVE-2026-10001")],
                    "next_page_token": "page-two",
                },
                {
                    "vulns": [_advisory("CVE-2026-10002")],
                    "next_page_token": "page-three",
                },
            ]
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_pages=2),
        ).collect(self.seed())

        self.assertEqual(len(client.calls), 2)
        self.assertEqual(len(batch.findings), 2)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "max_pages cap of 2 requests",
            " ".join(batch.coverage[0].gaps),
        )
        properties = dict(batch.observation.properties)
        self.assertEqual(properties["page_count"], 2)
        self.assertIs(properties["page_limit_reached"], True)
        self.assertIs(properties["pagination_truncated"], True)
        self.assertIs(properties["truncated"], True)
        batch.validate()

    def test_advisory_cap_stops_pagination_and_marks_it_partial(self) -> None:
        client = _PagedPostingClient(
            [
                {
                    "vulns": [_advisory("CVE-2026-10001")],
                    "next_page_token": "page-two",
                }
            ]
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_vulnerabilities=1),
        ).collect(self.seed())

        self.assertEqual(len(client.calls), 1)
        self.assertEqual(len(batch.findings), 1)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "max_vulnerabilities cap of 1",
            " ".join(batch.coverage[0].gaps),
        )
        properties = dict(batch.observation.properties)
        self.assertIs(properties["page_limit_reached"], False)
        self.assertIs(properties["pagination_truncated"], True)
        batch.validate()

    def test_malformed_and_repeated_page_tokens_are_rejected(self) -> None:
        malformed = (
            None,
            "",
            " \t",
            " page-two",
            "page-two ",
            17,
            True,
            ["page-two"],
        )
        for token in malformed:
            with self.subTest(token=token):
                client = _PagedPostingClient(
                    [{"vulns": [], "next_page_token": token}]
                )
                collector = OSVPackageCollector(
                    client=client,  # type: ignore[arg-type]
                    clock=lambda: FIXED_TIME,
                )
                with self.assertRaisesRegex(ValueError, "page token"):
                    collector.collect(self.seed())
                self.assertEqual(len(client.calls), 1)

        oversized = _PagedPostingClient(
            [{"vulns": [], "next_page_token": "12345"}]
        )
        collector = OSVPackageCollector(
            client=oversized,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_page_token_bytes=4),
        )
        with self.assertRaisesRegex(ValueError, "max_page_token_bytes cap of 4"):
            collector.collect(self.seed())

        repeated = _PagedPostingClient(
            [
                {"vulns": [], "next_page_token": "same-token"},
                {"vulns": [], "next_page_token": "same-token"},
            ]
        )
        collector = OSVPackageCollector(
            client=repeated,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        )
        with self.assertRaisesRegex(ValueError, "repeated a page token"):
            collector.collect(self.seed())
        self.assertEqual(len(repeated.calls), 2)

    def test_supported_purl_types_use_explicit_osv_ecosystem_and_name_adapters(
        self,
    ) -> None:
        cases = (
            (
                "pkg:npm/%40scope/demo",
                {"ecosystem": "npm", "name": "@scope/demo"},
            ),
            (
                "pkg:pypi/Requests_Name",
                {"ecosystem": "PyPI", "name": "requests-name"},
            ),
            (
                "pkg:cargo/serde",
                {"ecosystem": "crates.io", "name": "serde"},
            ),
            (
                "pkg:golang/github.com/gin-gonic/gin",
                {"ecosystem": "Go", "name": "github.com/gin-gonic/gin"},
            ),
            (
                "pkg:maven/org.apache.commons/commons-lang3",
                {
                    "ecosystem": "Maven",
                    "name": "org.apache.commons:commons-lang3",
                },
            ),
            (
                "pkg:gem/rails",
                {"ecosystem": "RubyGems", "name": "rails"},
            ),
            (
                "pkg:nuget/Newtonsoft.Json",
                {"ecosystem": "NuGet", "name": "Newtonsoft.Json"},
            ),
        )
        for purl, expected_package in cases:
            with self.subTest(purl=purl):
                client = _PostingClient({"vulns": []})
                batch = OSVPackageCollector(
                    client=client,  # type: ignore[arg-type]
                    clock=lambda: FIXED_TIME,
                ).collect(self.seed(purl))

                self.assertEqual(
                    client.calls,
                    [
                        (
                            OSV_PACKAGE_QUERY_ENDPOINT,
                            {"package": expected_package},
                            {},
                        )
                    ],
                )
                scope = dict(batch.coverage[0].scope)
                self.assertEqual(
                    dict(scope["query_payload"]),
                    {"package": expected_package},
                )
                self.assertEqual(
                    dict(scope["queried_package"])["ecosystem"],
                    expected_package["ecosystem"],
                )
                advisory = _advisory(
                    "GHSA-2345-6789-cfgh",
                    affected=[
                        {
                            "package": {
                                **expected_package,
                                "purl": purl,
                            }
                        }
                    ],
                )
                record_batch = OSVVulnerabilityCollector(
                    client=_RecordingClient(
                        HTTPResponse(
                            url=(
                                "https://api.osv.dev/v1/vulns/"
                                "GHSA-2345-6789-cfgh"
                            ),
                            status=200,
                            headers={"Content-Type": "application/json"},
                            body=json.dumps(advisory, sort_keys=True).encode(
                                "utf-8"
                            ),
                        )
                    ),
                    clock=lambda: FIXED_TIME,
                ).collect(
                    Entity(
                        "vulnerability",
                        "GHSA-2345-6789-cfgh",
                        "GHSA-2345-6789-cfgh",
                    )
                )
                self.assertEqual(
                    {
                        entity.id
                        for entity in batch.entities
                        if entity.kind == "package"
                    },
                    {
                        entity.id
                        for entity in record_batch.entities
                        if entity.kind == "package"
                    },
                )
                batch.validate()

    def test_exact_package_version_uses_versioned_purl_and_distinct_coverage(
        self,
    ) -> None:
        client = _PostingClient(
            {"vulns": [_advisory("GHSA-2345-6789-cfgh")]}
        )
        seed = Entity(
            "package-version",
            "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
            "commons-lang3 3.12.0",
            {},
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(seed)

        expected_payload = {
            "package": {
                "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0"
            }
        }
        self.assertEqual(
            client.calls,
            [(OSV_PACKAGE_QUERY_ENDPOINT, expected_payload, {})],
        )
        self.assertEqual(batch.seed.kind, "package-version")
        self.assertEqual(
            batch.seed.key,
            "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
        )
        self.assertEqual(
            {entity.kind for entity in batch.entities},
            {"package", "package-version", "vulnerability"},
        )
        coverage = batch.coverage[0]
        self.assertEqual(
            coverage.capability,
            OSV_PACKAGE_VERSION_QUERY_CAPABILITY,
        )
        self.assertEqual(dict(coverage.scope)["queried_version"], "3.12.0")
        self.assertEqual(
            dict(dict(coverage.scope)["query_payload"]),
            expected_payload,
        )
        self.assertNotIn(
            "installed version was not supplied",
            " ".join(coverage.gaps),
        )
        affects = [
            relationship
            for relationship in batch.relationships
            if relationship.predicate == "affects"
        ]
        self.assertEqual(len(affects), 1)
        self.assertEqual(affects[0].target_id, batch.seed.id)
        self.assertEqual(
            dict(affects[0].properties),
            {
                "artifact_applicability": "not-evaluated",
                "basis": "osv-exact-package-version-query",
                "match": "exact-package-version",
            },
        )
        self.assertEqual(batch.findings[0].status, "candidate")
        self.assertEqual(
            set(batch.findings[0].entity_ids),
            {batch.seed.id, affects[0].source_id},
        )
        batch.validate()

    def test_unsupported_or_malformed_purl_types_never_reach_the_network(
        self,
    ) -> None:
        cases = (
            ("package", "pkg:deb/debian/curl", "do not support PURL type 'deb'"),
            (
                "package",
                "pkg:maven/commons-lang3",
                "require a group namespace",
            ),
            (
                "package",
                "pkg:npm/next@15.0.0",
                "must use the package-version seed kind",
            ),
            (
                "package-version",
                "pkg:npm/next",
                "must contain a PURL version",
            ),
        )
        for kind, purl, message in cases:
            with self.subTest(kind=kind, purl=purl):
                client = _PostingClient({"vulns": []})
                with self.assertRaisesRegex(ValueError, message):
                    OSVPackageCollector(
                        client=client,  # type: ignore[arg-type]
                        clock=lambda: FIXED_TIME,
                    ).collect(Entity(kind, purl, purl, {}))
                self.assertEqual(client.calls, [])

    def test_vulnerability_entity_ids_match_the_record_collector(self) -> None:
        advisory = _advisory(
            "GHSA-2345-6789-cfgh",
            references=[
                {
                    "type": "ADVISORY",
                    "url": "https://advisories.example.test/GHSA-2345-6789-cfgh",
                }
            ],
            affected=[{"package": {"name": "next", "ecosystem": "npm"}}],
        )
        record_client = _RecordingClient(
            HTTPResponse(
                url="https://api.osv.dev/v1/vulns/GHSA-2345-6789-cfgh",
                status=200,
                headers={"Content-Type": "application/json"},
                body=json.dumps(advisory, sort_keys=True).encode("utf-8"),
            )
        )
        query_client = _PostingClient({"vulns": [advisory]})

        by_record = OSVVulnerabilityCollector(
            client=record_client,
            clock=lambda: FIXED_TIME,
        ).collect(Entity("vulnerability", "GHSA-2345-6789-cfgh", "seed"))
        by_package = OSVPackageCollector(
            client=query_client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(self.seed())

        def identifiers(batch: CollectionBatch, kind: str) -> set[str]:
            return {
                entity.id for entity in batch.entities if entity.kind == kind
            }

        self.assertEqual(
            identifiers(by_record, "vulnerability"),
            identifiers(by_package, "vulnerability"),
        )
        self.assertEqual(
            identifiers(by_record, "package"),
            identifiers(by_package, "package"),
        )
        self.assertEqual(
            identifiers(by_record, "url"),
            identifiers(by_package, "url"),
        )
        # A full advisory record can state the package it affects.  A
        # versionless query is deliberately weaker and must not reuse that
        # edge as an artifact-applicability claim.
        self.assertEqual(
            [
                relationship.predicate
                for relationship in by_record.relationships
                if relationship.target_id in identifiers(by_record, "package")
            ],
            ["affects"],
        )
        self.assertEqual(
            [
                relationship.predicate
                for relationship in by_package.relationships
                if relationship.target_id in identifiers(by_package, "package")
            ],
            ["potentially-affects"],
        )

    def test_an_empty_result_is_evidence_and_closes_the_capability(self) -> None:
        for payload in ({"vulns": []}, {}, {"vulns": None}):
            with self.subTest(payload=payload):
                client = _PostingClient(payload)

                batch = OSVPackageCollector(
                    client=client,  # type: ignore[arg-type]
                    clock=lambda: FIXED_TIME,
                ).collect(self.seed())

                self.assertEqual(batch.findings, ())
                self.assertEqual(
                    [entity.kind for entity in batch.entities],
                    ["package"],
                )
                self.assertEqual(batch.relationships, ())
                self.assertEqual(batch.coverage[0].status, "complete")
                self.assertEqual(
                    batch.observation.raw_sha256,
                    hashlib.sha256(batch.raw_payload).hexdigest(),
                )
                self.assertEqual(
                    dict(batch.observation.properties)["advisory_count"],
                    0,
                )
                batch.validate()

    def test_the_advisory_cap_is_partial_coverage_with_a_gap(self) -> None:
        client = _PostingClient(
            {"vulns": [_advisory(f"CVE-2026-1000{index}") for index in range(3)]}
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_vulnerabilities=2),
        ).collect(self.seed())

        self.assertEqual(len(batch.findings), 2)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "truncated at the configured max_vulnerabilities cap of 2",
            " ".join(batch.coverage[0].gaps),
        )
        self.assertTrue(dict(batch.observation.properties)["truncated"])

    def test_the_reference_cap_is_partial_coverage_with_a_gap(self) -> None:
        client = _PostingClient(
            {
                "vulns": [
                    _advisory(
                        "CVE-2026-12345",
                        references=[
                            {"type": "WEB", "url": f"https://example.test/{index}"}
                            for index in range(4)
                        ],
                    )
                ]
            }
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
            limits=OSVPackageQueryLimits(max_references_per_vulnerability=2),
        ).collect(self.seed())

        self.assertEqual(
            len([entity for entity in batch.entities if entity.kind == "url"]),
            2,
        )
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "max_references_per_vulnerability cap of 2",
            " ".join(batch.coverage[0].gaps),
        )
        self.assertIs(dict(batch.observation.properties)["truncated"], True)

    def test_malformed_advisories_are_skipped_and_disclosed(self) -> None:
        client = _PostingClient(
            {
                "vulns": [
                    _advisory("CVE-2026-12345"),
                    "not-an-object",
                    {"summary": "no identifier"},
                    {"id": 17},
                ]
            }
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(self.seed())

        self.assertEqual(len(batch.findings), 1)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "3 malformed OSV advisory records were skipped",
            " ".join(batch.coverage[0].gaps),
        )
        self.assertEqual(len(batch.warnings), 1)
        batch.validate()

    def test_malformed_reference_records_are_skipped_and_disclosed(self) -> None:
        client = _PostingClient(
            {
                "vulns": [
                    _advisory(
                        "CVE-2026-12345",
                        references=[
                            {
                                "type": "WEB",
                                "url": "HTTPS://Example.Test:443/ok#fragment",
                            },
                            "not-an-object",
                            {"type": "WEB"},
                            {"type": "WEB", "url": "javascript:alert(1)"},
                            {
                                "type": "WEB",
                                "url": "https://user:secret@example.test/private",
                            },
                        ],
                    )
                ]
            }
        )

        batch = OSVPackageCollector(
            client=client,  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        ).collect(self.seed())

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        self.assertIn(
            "4 malformed OSV reference records were skipped",
            " ".join(coverage.gaps),
        )
        self.assertEqual(
            dict(coverage.scope)["malformed_reference_count"],
            4,
        )
        self.assertEqual(
            [entity.key for entity in batch.entities if entity.kind == "url"],
            ["https://example.test/ok"],
        )
        self.assertEqual(len(batch.warnings), 1)
        batch.validate()

    def test_malformed_envelopes_and_seeds_are_rejected(self) -> None:
        collector = OSVPackageCollector(
            client=_PostingClient([]),  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        )
        with self.assertRaisesRegex(ValueError, "non-object package query"):
            collector.collect(self.seed())

        collector = OSVPackageCollector(
            client=_PostingClient({"vulns": {"id": "CVE-2026-12345"}}),  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        )
        with self.assertRaisesRegex(ValueError, "non-array vulns"):
            collector.collect(self.seed())

        collector = OSVPackageCollector(
            client=_PostingClient({"vulns": []}),  # type: ignore[arg-type]
            clock=lambda: FIXED_TIME,
        )
        with self.assertRaisesRegex(ValueError, "Package URL syntax"):
            collector.collect(self.seed("next"))
        with self.assertRaisesRegex(
            ValueError,
            "requires a package or package-version seed",
        ):
            collector.collect(Entity("domain", "example.test", "example.test", {}))

    def test_configuration_limits_are_type_strict(self) -> None:
        for field in (
            "max_vulnerabilities",
            "max_references_per_vulnerability",
            "max_pages",
            "max_page_token_bytes",
            "max_response_bytes",
        ):
            for value in (0, True, 1.5):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    OSVPackageQueryLimits(**{field: value})
        with self.assertRaises(TypeError):
            OSVPackageCollector(limits=object())  # type: ignore[arg-type]

    def test_registry_exposes_the_package_query_but_keeps_it_out_of_auto(
        self,
    ) -> None:
        self.assertIn("osv-package", collector_names())
        for alias in ("osv-package", "vulnerability.osv-package"):
            with self.subTest(alias=alias):
                selected = select_collectors("package", (alias,))
                self.assertEqual(len(selected), 1)
                self.assertIsInstance(selected[0], OSVPackageCollector)
                version_selected = select_collectors("package-version", (alias,))
                self.assertEqual(len(version_selected), 1)
                self.assertIsInstance(version_selected[0], OSVPackageCollector)
        with self.assertRaisesRegex(ValueError, "no built-in passive collector"):
            select_collectors("package", ("auto",))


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
            "<https://api.github.com/repos/acme/demo/releases?per_page=100&page=2>; "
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


CT_IDENTITY_URL = "https://crt.sh/?q=example.com&output=json&exclude=expired"
CT_SUBDOMAIN_URL = "https://crt.sh/?q=%25.example.com&output=json&exclude=expired"


class _MappedClient:
    """Return one prepared response per exact request URL."""

    def __init__(self, responses: dict[str, HTTPResponse]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> HTTPResponse:
        del headers
        self.calls.append(url)
        if url not in self.responses:
            raise AssertionError(f"unexpected request: {url}")
        return self.responses[url]


def _crtsh_response(url: str, rows: Any) -> HTTPResponse:
    return HTTPResponse(
        url=url,
        status=200,
        headers={"Content-Type": "application/json"},
        body=json.dumps(rows, sort_keys=True).encode("utf-8"),
    )


def _crtsh_client(
    identity_rows: Any,
    subdomain_rows: Any = (),
) -> _MappedClient:
    return _MappedClient(
        {
            CT_IDENTITY_URL: _crtsh_response(CT_IDENTITY_URL, identity_rows),
            CT_SUBDOMAIN_URL: _crtsh_response(CT_SUBDOMAIN_URL, subdomain_rows),
        }
    )


class CertificateTransparencyCollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.identity_rows = [
            {
                "id": 100,
                "issuer_ca_id": 55,
                "issuer_name": "C=US, O=Example CA, CN=Example Root",
                "common_name": "example.com",
                "name_value": "example.com\nwww.example.com",
                "not_before": "2026-01-01T00:00:00",
                "not_after": "2026-04-01T00:00:00",
                "serial_number": "0abc",
                "entry_timestamp": "2026-01-01T00:00:01.5",
            }
        ]
        self.subdomain_rows = [
            dict(self.identity_rows[0]),
            {
                "id": 101,
                "issuer_ca_id": 55,
                "issuer_name": "C=US, O=Example CA, CN=Example Root",
                "common_name": "api.example.com",
                "name_value": "api.example.com\n*.api.example.com",
                "not_before": "2026-02-01T00:00:00",
                "not_after": "2026-05-01T00:00:00",
                "serial_number": "0abd",
                "entry_timestamp": "2026-02-01T00:00:01.5",
            },
        ]

    def test_default_client_disallows_redirects(self) -> None:
        with mock.patch(
            "resurgam.intelligence.collectors.certificate_transparency."
            "BoundedHTTPClient"
        ) as client_type:
            CertificateTransparencyCollector()

        self.assertEqual(
            client_type.call_args.kwargs["max_same_origin_redirects"],
            0,
        )

    def collect(
        self,
        identity_rows: Any,
        subdomain_rows: Any = (),
        *,
        limits: CertificateTransparencyLimits | None = None,
        seed: Entity | None = None,
    ) -> Any:
        client = _crtsh_client(identity_rows, subdomain_rows)
        collector = CertificateTransparencyCollector(
            client=client,
            clock=lambda: FIXED_TIME,
            limits=limits,
        )
        selected_seed = seed
        if selected_seed is None:
            selected_seed = Entity("domain", "Example.COM.", "seed")
        batch = collector.collect(selected_seed)
        return batch, client

    def test_certificate_names_produce_a_deterministic_batch(self) -> None:
        first, client = self.collect(self.identity_rows, self.subdomain_rows)
        second, _ = self.collect(self.identity_rows, self.subdomain_rows)

        self.assertEqual(client.calls, [CT_IDENTITY_URL, CT_SUBDOMAIN_URL])
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.raw_payload, second.raw_payload)
        self.assertEqual(first.observation.id, second.observation.id)
        self.assertEqual(
            [entity.id for entity in first.entities],
            [entity.id for entity in second.entities],
        )
        self.assertEqual(
            [item.id for item in first.relationships],
            [item.id for item in second.relationships],
        )
        self.assertEqual(first.collector.name, "certificate.transparency-crtsh")
        self.assertEqual(first.seed.key, "example.com")
        self.assertEqual(first.findings, ())
        self.assertEqual(
            first.observation.raw_sha256,
            hashlib.sha256(first.raw_payload).hexdigest(),
        )
        self.assertEqual(first.observation.source_uri, CT_SUBDOMAIN_URL)
        self.assertEqual(
            dict(first.observation.properties),
            {
                "certificate_count": 2,
                "name_count": 4,
                "queries": 2,
                "truncated": False,
            },
        )
        kinds = [entity.kind for entity in first.entities]
        self.assertEqual(kinds.count("x509-certificate"), 2)
        self.assertEqual(kinds.count("certificate-authority"), 1)
        self.assertEqual(kinds.count("domain"), 3)
        self.assertEqual(len(first.entities), 6)
        predicates = [item.predicate for item in first.relationships]
        self.assertEqual(predicates.count("certifies"), 4)
        self.assertEqual(predicates.count("issued-by"), 2)
        self.assertEqual(predicates.count("has-subdomain"), 3)
        self.assertEqual(len(first.relationships), 9)
        certificate = next(
            entity for entity in first.entities if entity.kind == "x509-certificate"
        )
        self.assertEqual(
            dict(certificate.properties)["identity_basis"],
            "crt.sh-log-entry-id",
        )
        authority = next(
            entity
            for entity in first.entities
            if entity.kind == "certificate-authority"
        )
        self.assertEqual(authority.key, "urn:resurgam:crtsh-ca:55")
        self.assertEqual(len(first.coverage), 1)
        coverage = first.coverage[0]
        self.assertEqual(
            coverage.capability,
            "certificate.transparency-enumeration",
        )
        self.assertEqual(coverage.status, "complete")
        self.assertEqual(
            coverage.subject_id,
            Subject("domain", "example.com").id,
        )
        self.assertEqual(dict(coverage.scope)["provider"], "crt.sh")
        self.assertEqual(
            dict(coverage.scope)["queries"],
            (CT_IDENTITY_URL, CT_SUBDOMAIN_URL),
        )
        self.assertEqual(dict(coverage.scope)["excluded"], "expired-certificates")
        self.assertEqual(len(coverage.gaps), 3)
        self.assertTrue(
            any("issuance, not current existence" in gap for gap in coverage.gaps)
        )
        self.assertTrue(any("indexed by crt.sh" in gap for gap in coverage.gaps))
        self.assertTrue(any("Expired certificates" in gap for gap in coverage.gaps))
        first.validate()

    def test_wildcard_and_duplicate_names_are_deduplicated(self) -> None:
        rows = [
            {
                "id": 200,
                "issuer_ca_id": 7,
                "issuer_name": "CN=Example CA",
                "common_name": "example.com",
                "name_value": (
                    "*.example.com\nexample.com\nwww.example.com\nwww.example.com"
                ),
            }
        ]
        batch, _ = self.collect(rows)

        names = {entity.key for entity in batch.entities if entity.kind == "domain"}
        names.add(batch.seed.key)
        self.assertEqual(
            names,
            {"*.example.com", "example.com", "www.example.com"},
        )
        self.assertEqual(dict(batch.observation.properties)["name_count"], 3)
        wildcard = next(
            entity for entity in batch.entities if entity.key == "*.example.com"
        )
        self.assertIs(dict(wildcard.properties)["wildcard"], True)
        concrete = next(
            entity for entity in batch.entities if entity.key == "www.example.com"
        )
        self.assertIs(dict(concrete.properties)["wildcard"], False)
        wildcard_edges = [
            item
            for item in batch.relationships
            if item.predicate == "certifies" and item.target_id == wildcard.id
        ]
        self.assertEqual(len(wildcard_edges), 1)
        self.assertIs(dict(wildcard_edges[0].properties)["wildcard"], True)
        self.assertEqual(
            {
                item.target_id
                for item in batch.relationships
                if item.predicate == "has-subdomain"
            },
            {concrete.id},
        )

    def test_unrelated_san_gets_no_subdomain_relationship(self) -> None:
        rows = [
            {
                "id": 300,
                "issuer_ca_id": 7,
                "issuer_name": "CN=Example CA",
                "common_name": "example.com",
                "name_value": "example.com\ncdn.other.test",
            }
        ]
        batch, _ = self.collect(rows)

        unrelated = next(
            entity for entity in batch.entities if entity.key == "cdn.other.test"
        )
        certifies = [
            item
            for item in batch.relationships
            if item.predicate == "certifies" and item.target_id == unrelated.id
        ]
        self.assertEqual(len(certifies), 1)
        self.assertEqual(
            dict(certifies[0].properties)["name_source"],
            "subject-alternative-name",
        )
        self.assertEqual(
            [item for item in batch.relationships if item.predicate == "has-subdomain"],
            [],
        )
        self.assertTrue(
            any(
                "names for unrelated domains" in gap
                for gap in batch.coverage[0].gaps
            )
        )

    def test_truncated_result_set_is_partial_coverage_with_a_gap(self) -> None:
        limits = CertificateTransparencyLimits(max_entries=2)
        rows = [
            {
                "id": 400 + index,
                "issuer_ca_id": 7,
                "issuer_name": "CN=Example CA",
                "common_name": f"host{index}.example.com",
                "name_value": f"host{index}.example.com",
            }
            for index in range(3)
        ]
        batch, _ = self.collect(rows, limits=limits)

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        self.assertTrue(
            any(
                "max_entries cap of 2 rows per query" in gap for gap in coverage.gaps
            )
        )
        self.assertEqual(dict(coverage.scope)["certificates_retained"], 2)
        self.assertEqual(
            dict(dict(coverage.scope)["limits"])["max_entries"],
            2,
        )

    def test_name_entity_cap_is_partial_coverage_with_a_gap(self) -> None:
        limits = CertificateTransparencyLimits(max_domain_entities=1)
        rows = [
            {
                "id": 500,
                "issuer_ca_id": 7,
                "issuer_name": "CN=Example CA",
                "common_name": "example.com",
                "name_value": "example.com\nwww.example.com\napi.example.com",
            }
        ]
        batch, _ = self.collect(rows, limits=limits)

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        self.assertEqual(dict(coverage.scope)["names_retained"], 1)
        self.assertTrue(
            any(
                "max_domain_entities cap of 1 names" in gap for gap in coverage.gaps
            )
        )

    def test_names_per_entry_cap_is_partial_coverage_with_a_gap(self) -> None:
        limits = CertificateTransparencyLimits(max_names_per_entry=2)
        rows = [
            {
                "id": 600,
                "issuer_ca_id": 7,
                "issuer_name": "CN=Example CA",
                "common_name": "example.com",
                "name_value": (
                    "example.com\napi.example.com\nweb.example.com\n"
                    "cdn.example.com"
                ),
            }
        ]
        batch, _ = self.collect(rows, rows, limits=limits)

        coverage = batch.coverage[0]
        self.assertEqual(coverage.status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        self.assertEqual(dict(coverage.scope)["names_retained"], 2)
        self.assertEqual(dict(batch.observation.properties)["name_count"], 2)
        self.assertTrue(
            any(
                "max_names_per_entry cap of 2 names per certificate" in gap
                for gap in coverage.gaps
            )
        )
        self.assertTrue(
            any(
                "more certificate names than the configured" in warning
                for warning in batch.warnings
            )
        )
        self.assertTrue(
            any(
                warning.startswith("1 certificates carried more")
                for warning in batch.warnings
            )
        )
        self.assertEqual(
            {entity.key for entity in batch.entities if entity.kind == "domain"},
            {"api.example.com"},
        )
        batch.validate()

    def test_distinct_common_name_cannot_exceed_the_per_entry_name_cap(self) -> None:
        limits = CertificateTransparencyLimits(max_names_per_entry=2)
        rows = [
            {
                "id": 609,
                "common_name": "third.example.com",
                "name_value": "first.example.com\nsecond.example.com",
            }
        ]

        batch, _ = self.collect(rows, limits=limits)

        certified = [
            relationship
            for relationship in batch.relationships
            if relationship.predicate == "certifies"
        ]
        self.assertEqual(len(certified), 2)
        self.assertEqual(dict(batch.observation.properties)["name_count"], 2)
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertTrue(
            any(
                "max_names_per_entry cap of 2 names per certificate" in gap
                for gap in batch.coverage[0].gaps
            )
        )
        batch.validate()

    def test_duplicate_row_merge_reapplies_the_per_entry_name_cap(self) -> None:
        limits = CertificateTransparencyLimits(max_names_per_entry=2)
        identity = [
            {
                "id": 611,
                "name_value": "a.example.com\nb.example.com",
            }
        ]
        subdomains = [
            {
                "id": 611,
                "name_value": "c.example.com\nd.example.com",
            }
        ]

        batch, _ = self.collect(identity, subdomains, limits=limits)

        certified_keys = {
            entity.key
            for entity in batch.entities
            if entity.kind == "domain"
            and any(
                relationship.target_id == entity.id
                and relationship.predicate == "certifies"
                for relationship in batch.relationships
            )
        }
        self.assertEqual(certified_keys, {"a.example.com", "b.example.com"})
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIn(
            "max_names_per_entry cap of 2 names per certificate",
            " ".join(batch.coverage[0].gaps),
        )
        batch.validate()

    def test_overlong_scalar_fields_are_withheld_and_disclosed(self) -> None:
        limits = CertificateTransparencyLimits(max_issuer_name_bytes=8)
        rows = [
            {
                "id": 610,
                "issuer_ca_id": 7,
                "issuer_name": "issuer-name-too-long",
                "common_name": "example.com",
                "name_value": "example.com",
                "serial_number": "serial-too-long",
            }
        ]

        batch, _ = self.collect(rows, limits=limits)

        certificate = next(
            entity for entity in batch.entities if entity.kind == "x509-certificate"
        )
        self.assertIsNone(dict(certificate.properties)["serial_number"])
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertTrue(
            any(
                "overlong scalar values withheld" in gap
                and "issuer_name" in gap
                and "serial_number" in gap
                for gap in batch.coverage[0].gaps
            )
        )
        self.assertTrue(
            any("overlong scalar fields withheld" in warning for warning in batch.warnings)
        )
        batch.validate()

    def test_non_string_name_value_is_partial_and_deduplicated_by_entry(
        self,
    ) -> None:
        row = {
            "id": 601,
            "common_name": "example.com",
            "name_value": ["www.example.com"],
        }
        batch, _ = self.collect([row], [dict(row)])

        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        loss_gap = next(
            gap for gap in batch.coverage[0].gaps if "Unique entries affected" in gap
        )
        self.assertIn("Unique entries affected: 1", loss_gap)
        self.assertIn("non-string name_value fields: 1", loss_gap)
        self.assertIn("non-string common_name fields: 0", loss_gap)
        self.assertIn("invalid or unparsable names: 0", loss_gap)
        self.assertIn("max_name_bytes cap of 253 UTF-8 bytes: 0", loss_gap)
        self.assertTrue(
            any(
                warning.startswith("1 crt.sh certificate entries had a non-string")
                for warning in batch.warnings
            )
        )
        batch.validate()

    def test_invalid_and_overlong_names_are_partial_and_deduplicated_by_entry(
        self,
    ) -> None:
        limits = CertificateTransparencyLimits(max_name_bytes=20)
        rows = [
            {
                "id": 602,
                "common_name": "good.example.com",
                "name_value": "bad_name.example.com\ngood.example.com",
            },
            {
                "id": 603,
                "common_name": "example.com",
                "name_value": "too-long-for-cap.example.com",
            },
        ]
        batch, _ = self.collect(rows, [dict(row) for row in rows], limits=limits)

        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        loss_gap = next(
            gap for gap in batch.coverage[0].gaps if "Unique entries affected" in gap
        )
        self.assertIn("Unique entries affected: 2", loss_gap)
        self.assertIn("non-string name_value fields: 0", loss_gap)
        self.assertIn("non-string common_name fields: 0", loss_gap)
        self.assertIn("invalid or unparsable names: 1", loss_gap)
        self.assertIn("max_name_bytes cap of 20 UTF-8 bytes: 1", loss_gap)
        self.assertEqual(
            {entity.key for entity in batch.entities if entity.kind == "domain"},
            {"good.example.com"},
        )
        batch.validate()

    def test_common_name_loss_is_partial_but_blank_or_absent_is_not_loss(
        self,
    ) -> None:
        limits = CertificateTransparencyLimits(max_name_bytes=20)
        rows = [
            {
                "id": 604,
                "common_name": ["www.example.com"],
                "name_value": "example.com",
            },
            {
                "id": 605,
                "common_name": "bad_name.example.com",
                "name_value": "example.com",
            },
            {
                "id": 606,
                "common_name": "too-long-for-cap.example.com",
                "name_value": "example.com",
            },
            {"id": 607, "common_name": "", "name_value": "example.com"},
            {"id": 608, "name_value": "example.com"},
        ]
        batch, _ = self.collect(rows, [dict(row) for row in rows], limits=limits)

        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        loss_gap = next(
            gap for gap in batch.coverage[0].gaps if "Unique entries affected" in gap
        )
        self.assertIn("Unique entries affected: 3", loss_gap)
        self.assertIn("non-string name_value fields: 0", loss_gap)
        self.assertIn("non-string common_name fields: 1", loss_gap)
        self.assertIn("invalid or unparsable names: 1", loss_gap)
        self.assertIn("max_name_bytes cap of 20 UTF-8 bytes: 1", loss_gap)
        self.assertTrue(
            any("non-string common_name" in warning for warning in batch.warnings)
        )
        batch.validate()

    def test_malformed_rows_are_skipped_with_warnings(self) -> None:
        rows = [
            "not an object",
            {"issuer_ca_id": 7, "name_value": "orphan.example.com"},
            {"id": 601, "name_value": ["www.example.com"]},
            {"id": 602, "name_value": "bad_name.example.com\ngood.example.com"},
            {
                "id": 603,
                "issuer_ca_id": True,
                "issuer_name": "CN=Example CA",
                "common_name": "example.com",
                "name_value": "example.com",
            },
        ]
        batch, _ = self.collect(rows)

        self.assertEqual(
            {
                int(dict(entity.properties)["entry_id"])
                for entity in batch.entities
                if entity.kind == "x509-certificate"
            },
            {601, 602, 603},
        )
        self.assertEqual(
            [entity for entity in batch.entities if entity.kind == "certificate-authority"],
            [],
        )
        self.assertEqual(len(batch.warnings), 5)
        self.assertTrue(
            any("not JSON objects" in warning for warning in batch.warnings)
        )
        self.assertTrue(
            any(
                "no integer log entry identifier" in warning
                for warning in batch.warnings
            )
        )
        self.assertTrue(
            any("non-string name_value" in warning for warning in batch.warnings)
        )
        self.assertTrue(
            any("not valid domain names" in warning for warning in batch.warnings)
        )
        self.assertTrue(
            any(
                "malformed scalar fields withheld" in warning
                for warning in batch.warnings
            )
        )
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        self.assertTrue(
            any(
                "Malformed crt.sh result rows were skipped" in gap
                and "1 non-object" in gap
                and "1 without an integer log entry identifier" in gap
                for gap in batch.coverage[0].gaps
            )
        )
        self.assertTrue(
            any(
                "malformed scalar values withheld" in gap
                and "issuer_ca_id" in gap
                for gap in batch.coverage[0].gaps
            )
        )
        batch.validate()

        with self.assertRaisesRegex(ValueError, "non-array"):
            self.collect({"error": "crt.sh failure"})

    def test_conflicting_duplicate_entries_are_merged_conservatively(self) -> None:
        identity = [
            {
                "id": 700,
                "issuer_ca_id": 7,
                "issuer_name": "CN=First CA",
                "common_name": "example.com",
                "name_value": "example.com\nwww.example.com",
                "serial_number": "aaa",
            }
        ]
        subdomains = [
            {
                "id": 700,
                "issuer_ca_id": 8,
                "issuer_name": "CN=Second CA",
                "common_name": "example.com",
                "name_value": "example.com\napi.example.com",
                "serial_number": "bbb",
            }
        ]

        batch, _ = self.collect(identity, subdomains)
        swapped, _ = self.collect(subdomains, identity)

        certificate = next(
            entity for entity in batch.entities if entity.kind == "x509-certificate"
        )
        properties = dict(certificate.properties)
        self.assertIsNone(properties["issuer_ca_id"])
        self.assertIsNone(properties["serial_number"])
        self.assertEqual(
            {
                entity.key
                for entity in batch.entities
                if entity.kind == "domain"
            },
            {"api.example.com", "www.example.com"},
        )
        self.assertEqual(
            [
                relationship
                for relationship in batch.relationships
                if relationship.predicate == "issued-by"
            ],
            [],
        )
        self.assertEqual(batch.coverage[0].status, "partial")
        self.assertIs(dict(batch.observation.properties)["truncated"], True)
        self.assertTrue(
            any(
                "duplicate crt.sh log entries disagreed" in gap
                and "issuer_ca_id" in gap
                and "issuer_name" in gap
                and "serial_number" in gap
                for gap in batch.coverage[0].gaps
            )
        )
        self.assertTrue(
            any("conflicting scalar fields" in warning for warning in batch.warnings)
        )
        self.assertEqual(batch.entities, swapped.entities)
        self.assertEqual(batch.relationships, swapped.relationships)
        self.assertEqual(batch.coverage[0].gaps, swapped.coverage[0].gaps)
        batch.validate()

    def test_configuration_limits_are_type_strict_and_finite(self) -> None:
        for field, value in (
            ("max_entries", True),
            ("max_entries", 0),
            ("max_names_per_entry", -1),
            ("max_domain_entities", "8"),
            ("max_response_bytes", 1.5),
            ("max_name_bytes", False),
            ("max_issuer_name_bytes", 0),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaisesRegex(
                    ValueError,
                    f"{field} must be a positive integer",
                ),
            ):
                CertificateTransparencyLimits(**{field: value})

    def test_wildcard_seed_is_rejected(self) -> None:
        client = _crtsh_client([])
        collector = CertificateTransparencyCollector(
            client=client,
            clock=lambda: FIXED_TIME,
        )
        with self.assertRaisesRegex(ValueError, "not a wildcard"):
            collector.collect(Entity("domain", "*.example.com", "wildcard seed"))
        with self.assertRaisesRegex(ValueError, "domain seed"):
            collector.collect(Entity("ip", "192.0.2.10", "192.0.2.10"))
        self.assertEqual(client.calls, [])

    def test_registry_exposes_ct_but_keeps_it_out_of_auto(self) -> None:
        self.assertIn("certificate-transparency", collector_names())
        explicit = select_collectors("domain", ("ct",))
        self.assertEqual(
            [collector.metadata.name for collector in explicit],
            ["certificate.transparency-crtsh"],
        )
        automatic = select_collectors("domain")
        self.assertEqual(
            [collector.metadata.name for collector in automatic],
            ["dns.system-resolver"],
        )


if __name__ == "__main__":
    unittest.main()
