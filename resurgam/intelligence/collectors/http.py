"""Bounded HTTPS client for collectors that use fixed upstream APIs."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message
from types import MappingProxyType
from typing import Any, Mapping
from urllib.parse import urlsplit

from resurgam import __version__
from resurgam._json import strict_json_loads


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
        except (json.JSONDecodeError, ValueError) as error:
            raise ValueError("collector endpoint returned invalid JSON") from error


class _RestrictedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(
        self,
        request: urllib.request.Request,
        file_pointer: Any,
        code: int,
        message: str,
        headers: Message,
        new_url: str,
    ) -> urllib.request.Request | None:
        _validate_url(new_url, self.allowed_hosts)
        return super().redirect_request(
            request,
            file_pointer,
            code,
            message,
            headers,
            new_url,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose transport uses a prevalidated address set."""

    def __init__(
        self,
        host: str,
        *,
        pinned_addresses: tuple[str, ...],
        **kwargs: Any,
    ) -> None:
        self._pinned_addresses = pinned_addresses
        super().__init__(host, **kwargs)
        self._create_connection = self._open_pinned_socket

    def _open_pinned_socket(
        self,
        _address: tuple[str, int],
        timeout: float | object = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        last_error: OSError | None = None
        for address in self._pinned_addresses:
            try:
                return socket.create_connection(
                    (address, self.port),
                    timeout,
                    source_address,
                )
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
        pinned_addresses: Mapping[str, tuple[str, ...]] | None = None,
        opener: Any | None = None,
    ) -> None:
        if not allowed_hosts:
            raise ValueError("HTTP collector must declare allowed hosts")
        normalized_hosts = frozenset(host.lower() for host in allowed_hosts)
        if any(not host or "/" in host for host in normalized_hosts):
            raise ValueError("invalid allowed HTTP host")
        if timeout_seconds <= 0:
            raise ValueError("HTTP timeout must be positive")
        if max_response_bytes < 1:
            raise ValueError("HTTP response limit must be positive")
        self.allowed_hosts = normalized_hosts
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        normalized_pins = _normalize_pinned_addresses(
            pinned_addresses,
            normalized_hosts,
        )
        if opener is not None:
            self._opener = opener
        elif normalized_pins is not None:
            context = ssl.create_default_context()
            self._opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _RestrictedRedirectHandler(normalized_hosts),
                _PinnedHTTPSHandler(normalized_pins, context=context),
            )
        else:
            self._opener = urllib.request.build_opener(
                _RestrictedRedirectHandler(normalized_hosts),
                urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            )

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPResponse:
        _validate_url(url, self.allowed_hosts)
        request_headers = {
            "Accept": "application/json",
            "User-Agent": f"resurgam/{__version__} technical-intelligence",
        }
        if headers:
            request_headers.update(headers)
        request = urllib.request.Request(
            url,
            headers=request_headers,
            method="GET",
        )
        try:
            with self._opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                final_url = response.geturl()
                _validate_url(final_url, self.allowed_hosts)
                response_status = getattr(response, "status", None)
                status = int(
                    response_status
                    if response_status is not None
                    else response.getcode()
                )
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
                body = response.read(self.max_response_bytes + 1)
        except urllib.error.HTTPError as error:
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


__all__ = ["BoundedHTTPClient", "HTTPResponse"]
