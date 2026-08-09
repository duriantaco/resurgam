"""Bounded HTTPS client for collectors that use fixed upstream APIs."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message
from types import MappingProxyType
from typing import Any, Mapping
from urllib.parse import quote, urljoin, urlparse, urlsplit, urlunparse

from resurgam import __version__
from resurgam._json import canonical_json, strict_json_loads


@dataclass(frozen=True)
class HTTPResponse:
    url: str
    status: int
    headers: Mapping[str, str]
    body: bytes

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "headers",
            MappingProxyType(
                {str(name).lower(): str(value) for name, value in self.headers.items()}
            ),
        )

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    def json(self) -> Any:
        content_type = self.headers.get("content-type", "")
        if content_type and "json" not in content_type.lower():
            raise ValueError(
                f"collector endpoint returned non-JSON content type: {content_type}"
            )
        try:
            return strict_json_loads(self.body)
        except (json.JSONDecodeError, RecursionError, ValueError) as error:
            raise ValueError("collector endpoint returned invalid JSON") from error


MAX_SAME_ORIGIN_REDIRECTS = 10
MAX_REQUEST_BYTES = 256 * 1024


@dataclass
class _HTTPTransferBudget:
    max_http_requests: int
    max_same_origin_redirects: int
    max_http_connection_attempts: int
    max_response_body_bytes_read_per_response: int
    max_total_response_body_bytes_read: int
    http_requests: int = 1
    same_origin_redirects: int = 0
    http_connection_attempts: int = 0
    total_response_body_bytes_read: int = 0

    @property
    def remaining_response_body_bytes(self) -> int:
        return (
            self.max_total_response_body_bytes_read
            - self.total_response_body_bytes_read
        )

    def record_redirect(self) -> None:
        if self.same_origin_redirects >= self.max_same_origin_redirects:
            raise ValueError("collector redirect count exceeds the configured limit")
        if self.http_requests >= self.max_http_requests:
            raise ValueError("collector request count exceeds the configured limit")
        self.same_origin_redirects += 1
        self.http_requests += 1

    def record_connection_attempt(self) -> None:
        if self.http_connection_attempts >= self.max_http_connection_attempts:
            raise OSError("collector HTTP connection-attempt limit exceeded")
        self.http_connection_attempts += 1

    def record_response_body_bytes(self, count: int) -> None:
        if count < 0 or count > self.remaining_response_body_bytes:
            raise ValueError("collector total response-body byte limit exceeded")
        self.total_response_body_bytes_read += count


class _RestrictedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        allowed_hosts: frozenset[str],
        *,
        max_same_origin_redirects: int = MAX_SAME_ORIGIN_REDIRECTS,
        max_response_body_bytes_read_per_response: int = 8 * 1024 * 1024 + 1,
        max_total_response_body_bytes_read: int | None = None,
    ) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.max_redirections = max_same_origin_redirects
        self._max_response_body_bytes_read_per_response = (
            max_response_body_bytes_read_per_response
        )
        total_body_limit = max_total_response_body_bytes_read
        if total_body_limit is None:
            total_body_limit = max_response_body_bytes_read_per_response * (
                1 + max_same_origin_redirects
            )
        self._max_total_response_body_bytes_read = total_body_limit

    def redirect_request(
        self,
        request: urllib.request.Request,
        file_pointer: Any,
        code: int,
        message: str,
        headers: Message,
        new_url: str,
    ) -> urllib.request.Request | None:
        # Requests that carry a body refuse redirects outright, before the
        # target is even considered. Replaying a request body to whatever a
        # response names is a request-forgery primitive, and this handler was
        # written for idempotent GET retrieval.
        if getattr(request, "_resurgam_refuse_redirects", False):
            raise ValueError(
                "collector request with a body must not be redirected; the "
                "body was not replayed to the redirect target"
            )
        _validate_url(new_url, self.allowed_hosts)
        redirected = super().redirect_request(
            request,
            file_pointer,
            code,
            message,
            headers,
            new_url,
        )
        if redirected is not None:
            budget = self._budget(request)
            setattr(redirected, "_resurgam_transfer_budget", budget)
        return redirected

    def http_error_302(
        self,
        request: urllib.request.Request,
        file_pointer: Any,
        code: int,
        message: str,
        headers: Message | Mapping[str, str],
    ) -> Any:
        if "location" in headers:
            new_url = headers["location"]
        elif "uri" in headers:
            new_url = headers["uri"]
        else:
            file_pointer.close()
            return None

        try:
            parts = urlparse(new_url)
            if not parts.path and parts.netloc:
                mutable = list(parts)
                mutable[2] = "/"
                new_url = urlunparse(mutable)
            new_url = quote(
                new_url,
                encoding="iso-8859-1",
                safe="!#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
            )
            new_url = urljoin(request.full_url, new_url)
            redirected = self.redirect_request(
                request,
                file_pointer,
                code,
                message,
                headers,  # type: ignore[arg-type]
                new_url,
            )
        except BaseException:
            file_pointer.close()
            raise
        if redirected is None:
            file_pointer.close()
            return None

        if hasattr(request, "redirect_dict"):
            visited = redirected.redirect_dict = request.redirect_dict
            if (
                visited.get(new_url, 0) >= self.max_repeats
                or len(visited) >= self.max_redirections
            ):
                file_pointer.close()
                raise urllib.error.HTTPError(
                    request.full_url,
                    code,
                    self.inf_msg + message,
                    headers,  # type: ignore[arg-type]
                    file_pointer,
                )
        else:
            visited = redirected.redirect_dict = request.redirect_dict = {}
        visited[new_url] = visited.get(new_url, 0) + 1

        budget = self._budget(request)
        try:
            budget.record_redirect()
        except BaseException:
            file_pointer.close()
            raise
        try:
            read_limit = min(
                budget.max_response_body_bytes_read_per_response,
                budget.remaining_response_body_bytes,
            )
            if read_limit:
                body = file_pointer.read(read_limit)
                if len(body) > read_limit:
                    raise ValueError(
                        "collector response-body read exceeded its requested bound"
                    )
                budget.record_response_body_bytes(len(body))
                if len(body) >= budget.max_response_body_bytes_read_per_response:
                    raise ValueError(
                        "collector redirect response exceeds the configured byte limit"
                    )
        finally:
            file_pointer.close()
        return self.parent.open(redirected, timeout=request.timeout)

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302

    def _budget(self, request: urllib.request.Request) -> _HTTPTransferBudget:
        budget = getattr(request, "_resurgam_transfer_budget", None)
        if isinstance(budget, _HTTPTransferBudget):
            return budget
        budget = _HTTPTransferBudget(
            max_http_requests=1 + self.max_redirections,
            max_same_origin_redirects=self.max_redirections,
            max_http_connection_attempts=1 + self.max_redirections,
            max_response_body_bytes_read_per_response=(
                self._max_response_body_bytes_read_per_response
            ),
            max_total_response_body_bytes_read=(
                self._max_total_response_body_bytes_read
            ),
        )
        setattr(request, "_resurgam_transfer_budget", budget)
        return budget


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose transport uses a prevalidated address set."""

    def __init__(
        self,
        host: str,
        *,
        pinned_addresses: tuple[str, ...],
        transfer_budget: _HTTPTransferBudget | None = None,
        **kwargs: Any,
    ) -> None:
        self._pinned_addresses = pinned_addresses
        self._transfer_budget = transfer_budget
        super().__init__(host, **kwargs)
        self._create_connection = self._open_pinned_socket

    def _open_pinned_socket(
        self,
        _address: tuple[str, int],
        timeout: float | object = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        last_error: OSError | None = None
        for rendered_address in self._pinned_addresses:
            try:
                if self._transfer_budget is not None:
                    self._transfer_budget.record_connection_attempt()
                address = ipaddress.ip_address(rendered_address)
                family = socket.AF_INET6
                if address.version == 4:
                    family = socket.AF_INET
                destination: tuple[object, ...]
                if address.version == 4:
                    destination = (rendered_address, self.port)
                else:
                    destination = (rendered_address, self.port, 0, 0)
                transport = socket.socket(family, socket.SOCK_STREAM)
                try:
                    if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                        transport.settimeout(timeout)
                    if source_address is not None:
                        transport.bind(source_address)
                    transport.connect(destination)
                except OSError:
                    transport.close()
                    raise
                return transport
            except OSError as error:
                last_error = error
        if last_error is None:
            raise OSError("pinned HTTPS connection has no addresses")
        raise last_error


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        pinned_addresses: Mapping[str, tuple[str, ...]],
        *,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(context=context)
        self._pinned_addresses = dict(pinned_addresses)

    def https_open(self, request: urllib.request.Request) -> Any:
        def connection_factory(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
            hostname = _hostname_from_authority(host)
            addresses = self._pinned_addresses.get(hostname)
            if addresses is None:
                raise OSError("HTTPS host has no pinned address set")
            return _PinnedHTTPSConnection(
                host,
                pinned_addresses=addresses,
                transfer_budget=getattr(
                    request,
                    "_resurgam_transfer_budget",
                    None,
                ),
                **kwargs,
            )

        return self.do_open(
            connection_factory,
            request,
            context=self._context,
        )


class BoundedHTTPClient:
    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        timeout_seconds: float = 15.0,
        max_response_bytes: int = 8 * 1024 * 1024,
        max_request_bytes: int = MAX_REQUEST_BYTES,
        max_same_origin_redirects: int = MAX_SAME_ORIGIN_REDIRECTS,
        max_http_connection_attempts: int | None = None,
        pinned_addresses: Mapping[str, tuple[str, ...]] | None = None,
        opener: Any | None = None,
    ) -> None:
        if not allowed_hosts:
            raise ValueError("HTTP collector must declare allowed hosts")
        normalized_hosts = frozenset(host.lower() for host in allowed_hosts)
        if any(not host or "/" in host for host in normalized_hosts):
            raise ValueError("invalid allowed HTTP host")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("HTTP timeout must be positive")
        if (
            not isinstance(max_response_bytes, int)
            or isinstance(max_response_bytes, bool)
            or max_response_bytes < 1
        ):
            raise ValueError("HTTP response limit must be positive")
        if (
            not isinstance(max_request_bytes, int)
            or isinstance(max_request_bytes, bool)
            or max_request_bytes < 1
        ):
            raise ValueError("HTTP request limit must be positive")
        if (
            not isinstance(max_same_origin_redirects, int)
            or isinstance(max_same_origin_redirects, bool)
            or max_same_origin_redirects < 0
        ):
            raise ValueError("HTTP redirect limit must be a non-negative integer")
        self.allowed_hosts = normalized_hosts
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.max_request_bytes = max_request_bytes
        self.max_same_origin_redirects = max_same_origin_redirects
        self.max_http_requests = 1 + max_same_origin_redirects
        self.max_response_body_bytes_read_per_response = max_response_bytes + 1
        self.max_total_response_body_bytes_read = (
            self.max_response_body_bytes_read_per_response * self.max_http_requests
        )
        normalized_pins = _normalize_pinned_addresses(
            pinned_addresses,
            normalized_hosts,
        )
        self.pinned_addresses = None
        if normalized_pins is not None:
            self.pinned_addresses = MappingProxyType(dict(normalized_pins))
        derived_connection_attempts = self.max_http_requests * max(
            (len(addresses) for addresses in (normalized_pins or {}).values()),
            default=1,
        )
        if max_http_connection_attempts is None:
            max_http_connection_attempts = derived_connection_attempts
        if (
            not isinstance(max_http_connection_attempts, int)
            or isinstance(max_http_connection_attempts, bool)
            or max_http_connection_attempts < 1
        ):
            raise ValueError("HTTP connection-attempt limit must be positive")
        self.max_http_connection_attempts = max_http_connection_attempts
        self._uses_approved_pinned_transport = (
            opener is None and normalized_pins is not None
        )
        if opener is not None:
            self._opener = opener
        elif normalized_pins is not None:
            context = ssl.create_default_context()
            self._opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _RestrictedRedirectHandler(
                    normalized_hosts,
                    max_same_origin_redirects=max_same_origin_redirects,
                    max_response_body_bytes_read_per_response=(
                        self.max_response_body_bytes_read_per_response
                    ),
                    max_total_response_body_bytes_read=(
                        self.max_total_response_body_bytes_read
                    ),
                ),
                _PinnedHTTPSHandler(normalized_pins, context=context),
            )
        else:
            self._opener = urllib.request.build_opener(
                _RestrictedRedirectHandler(
                    normalized_hosts,
                    max_same_origin_redirects=max_same_origin_redirects,
                    max_response_body_bytes_read_per_response=(
                        self.max_response_body_bytes_read_per_response
                    ),
                    max_total_response_body_bytes_read=(
                        self.max_total_response_body_bytes_read
                    ),
                ),
                urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            )

    def action_http_limits(self) -> dict[str, object]:
        return {
            "http_per_io_timeout_seconds": self.timeout_seconds,
            "http_action_wall_clock_timeout_seconds": None,
            "max_same_origin_redirects": self.max_same_origin_redirects,
            "max_http_requests": self.max_http_requests,
            "max_http_connection_attempts": self.max_http_connection_attempts,
            "max_retained_final_response_bytes": self.max_response_bytes,
            "max_http_response_body_bytes_read_per_response": (
                self.max_response_body_bytes_read_per_response
            ),
            "max_total_http_response_body_bytes_read": (
                self.max_total_response_body_bytes_read
            ),
        }

    def is_pinned_for(self, host: str) -> bool:
        return (
            self._uses_approved_pinned_transport
            and self.pinned_addresses is not None
            and self.allowed_hosts == frozenset({host.casefold()})
            and set(self.pinned_addresses) == {host.casefold()}
        )

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPResponse:
        _validate_url(url, self.allowed_hosts)
        request = urllib.request.Request(
            url,
            headers=self._request_headers(headers),
            method="GET",
        )
        budget = self._transfer_budget(
            max_http_requests=self.max_http_requests,
            max_same_origin_redirects=self.max_same_origin_redirects,
        )
        setattr(request, "_resurgam_transfer_budget", budget)
        return self._open_bounded(request, budget)

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPResponse:
        """Send one bounded canonical-JSON body to an allowlisted endpoint.

        Every control ``get`` applies applies here too: the same URL
        validation, the same pinned transport, the same response-byte budget,
        and the same mapping of transport failure to :class:`ValueError`.
        Two things differ, both deliberately. The request body is bounded
        before anything is sent, and a redirect is refused rather than
        followed, because replaying a body to a target named by the response
        is a request-forgery primitive.
        """

        _validate_url(url, self.allowed_hosts)
        body = canonical_json(payload).encode("utf-8")
        if len(body) > self.max_request_bytes:
            raise ValueError("collector request body exceeds the configured byte limit")
        request = urllib.request.Request(
            url,
            data=body,
            headers=self._request_headers(headers, content_type="application/json"),
            method="POST",
        )
        budget = self._transfer_budget(
            max_http_requests=1,
            max_same_origin_redirects=0,
        )
        setattr(request, "_resurgam_transfer_budget", budget)
        setattr(request, "_resurgam_refuse_redirects", True)
        return self._open_bounded(request, budget)

    def _request_headers(
        self,
        headers: Mapping[str, str] | None,
        *,
        content_type: str | None = None,
    ) -> dict[str, str]:
        request_headers = {
            "Accept": "application/json",
            "User-Agent": f"resurgam/{__version__} technical-intelligence",
        }
        if content_type is not None:
            request_headers["Content-Type"] = content_type
        if headers:
            request_headers.update(headers)
        return request_headers

    def _transfer_budget(
        self,
        *,
        max_http_requests: int,
        max_same_origin_redirects: int,
    ) -> _HTTPTransferBudget:
        return _HTTPTransferBudget(
            max_http_requests=max_http_requests,
            max_same_origin_redirects=max_same_origin_redirects,
            max_http_connection_attempts=self.max_http_connection_attempts,
            max_response_body_bytes_read_per_response=(
                self.max_response_body_bytes_read_per_response
            ),
            max_total_response_body_bytes_read=(
                self.max_response_body_bytes_read_per_response * max_http_requests
            ),
        )

    def _open_bounded(
        self,
        request: urllib.request.Request,
        budget: _HTTPTransferBudget,
    ) -> HTTPResponse:
        try:
            with self._opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                final_url = response.geturl()
                _validate_url(final_url, self.allowed_hosts)
                response_status = getattr(response, "status", None)
                if response_status is None:
                    response_status = response.getcode()
                status = int(response_status)
                if status != 200:
                    raise ValueError(f"collector endpoint returned HTTP {status}")
                response_headers = {
                    str(name).lower(): str(value)
                    for name, value in response.headers.items()
                }
                content_length = response_headers.get("content-length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError as error:
                        raise ValueError(
                            "collector endpoint returned invalid Content-Length"
                        ) from error
                    if declared_length > self.max_response_bytes:
                        raise ValueError(
                            "collector response exceeds the configured byte limit"
                        )
                read_limit = min(
                    self.max_response_body_bytes_read_per_response,
                    budget.remaining_response_body_bytes,
                )
                body = response.read(read_limit)
                if len(body) > read_limit:
                    raise ValueError(
                        "collector response-body read exceeded its requested bound"
                    )
                budget.record_response_body_bytes(len(body))
        except urllib.error.HTTPError as error:
            error.close()
            raise ValueError(
                f"collector endpoint returned HTTP {error.code}"
            ) from error
        except urllib.error.URLError as error:
            raise ValueError(
                f"collector endpoint is unavailable: {error.reason}"
            ) from error
        if len(body) > self.max_response_bytes:
            raise ValueError("collector response exceeds the configured byte limit")
        return HTTPResponse(
            url=final_url,
            status=status,
            headers=response_headers,
            body=body,
        )


def _validate_url(url: str, allowed_hosts: frozenset[str]) -> None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise ValueError("collector endpoint URL is invalid") from error
    if parsed.scheme.lower() != "https":
        raise ValueError("collector endpoints must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("collector endpoint URLs cannot contain credentials")
    if parsed.hostname is None or parsed.hostname.lower() not in allowed_hosts:
        raise ValueError("collector endpoint host is not allowlisted")
    if port not in {None, 443}:
        raise ValueError("collector endpoints must use the default HTTPS port")


def _normalize_pinned_addresses(
    supplied: Mapping[str, tuple[str, ...]] | None,
    allowed_hosts: frozenset[str],
) -> dict[str, tuple[str, ...]] | None:
    if supplied is None:
        return None
    normalized: dict[str, tuple[str, ...]] = {}
    for supplied_host, supplied_addresses in supplied.items():
        host = supplied_host.lower()
        if host not in allowed_hosts:
            raise ValueError("pinned HTTP host is not allowlisted")
        addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        for supplied_address in supplied_addresses:
            try:
                address = ipaddress.ip_address(supplied_address)
            except ValueError as error:
                raise ValueError("invalid pinned HTTP address") from error
            if not address.is_global:
                raise ValueError("pinned HTTP addresses must be globally routable")
            addresses.add(address)
        if not addresses:
            raise ValueError("pinned HTTP host must have at least one address")
        normalized[host] = tuple(
            str(address)
            for address in sorted(
                addresses,
                key=lambda item: (item.version, item.packed),
            )
        )
    if set(normalized) != set(allowed_hosts):
        raise ValueError("every allowed HTTP host requires a pinned address set")
    return normalized


def _hostname_from_authority(authority: str) -> str:
    try:
        parsed = urlsplit(f"//{authority}")
        port = parsed.port
    except ValueError as error:
        raise OSError("invalid HTTPS authority") from error
    if parsed.hostname is None or port not in {None, 443}:
        raise OSError("invalid HTTPS authority")
    return parsed.hostname.lower()


__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_SAME_ORIGIN_REDIRECTS",
    "BoundedHTTPClient",
    "HTTPResponse",
]
