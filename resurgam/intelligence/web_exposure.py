"""Bounded observations from one already-captured HTML document."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

WEB_EXPOSURE_SCHEMA = "resurgam.web-html-exposure.v2"


@dataclass(frozen=True, slots=True)
class WebExposureLimits:
    max_body_bytes: int = 512 * 1024
    max_resources: int = 256
    max_origins: int = 64
    max_inline_scripts: int = 128
    max_generator_entries: int = 16
    max_url_bytes: int = 4_096
    max_text_bytes: int = 512

    def __post_init__(self) -> None:
        for name in (
            "max_body_bytes",
            "max_resources",
            "max_origins",
            "max_inline_scripts",
            "max_generator_entries",
            "max_url_bytes",
            "max_text_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            "max_body_bytes": self.max_body_bytes,
            "max_resources": self.max_resources,
            "max_origins": self.max_origins,
            "max_inline_scripts": self.max_inline_scripts,
            "max_generator_entries": self.max_generator_entries,
            "max_url_bytes": self.max_url_bytes,
            "max_text_bytes": self.max_text_bytes,
        }


def inventory_html_exposure(
    body: bytes,
    *,
    document_url: str,
    content_type: str | None,
    limits: WebExposureLimits | None = None,
) -> dict[str, Any]:
    """Inventory references without fetching or retaining document content."""

    if limits is None:
        selected_limits = WebExposureLimits()
    elif isinstance(limits, WebExposureLimits):
        selected_limits = limits
    else:
        raise TypeError("limits must be WebExposureLimits")
    if not isinstance(body, bytes):
        raise TypeError("HTML body must be bytes")
    if len(body) > selected_limits.max_body_bytes:
        raise ValueError("HTML body exceeds the configured byte limit")
    if not isinstance(document_url, str) or not document_url:
        raise ValueError("document_url must be non-empty text")
    if content_type is not None and not isinstance(content_type, str):
        raise TypeError("content_type must be text or None")
    rendered_content_type = ""
    if content_type:
        rendered_content_type = content_type.split(";", 1)[0].strip().casefold()
    if rendered_content_type and rendered_content_type not in {
        "text/html",
        "application/xhtml+xml",
    }:
        return {
            "schema_version": WEB_EXPOSURE_SCHEMA,
            "status": "not-applicable",
            "document_url": _document_url(document_url),
            "base_url": None,
            "resources": [],
            "inline_scripts": [],
            "generators": [],
            "referenced_origins": [],
            "markers": [],
            "limits": selected_limits.to_dict(),
            "limits_hit": [],
            "skipped_references": 0,
            "parse_failures": 0,
            "omitted": {
                "resources": 0,
                "referenced_origins": 0,
                "inline_scripts": 0,
                "generators": 0,
            },
        }
    parser = _ExposureParser(document_url, selected_limits)
    try:
        charset = _html_charset(content_type)
        parser.feed(body.decode(charset, errors="strict"))
        parser.close()
    except (RecursionError, UnicodeError, ValueError):
        parser.failed = True
    return parser.result()


def _html_charset(content_type: str | None) -> str:
    """Return a small reviewed charset set or refuse an ambiguous declaration."""

    if not content_type or ";" not in content_type:
        return "utf-8"
    declarations: list[str] = []
    for parameter in content_type.split(";")[1:]:
        name, separator, raw_value = parameter.partition("=")
        if not separator or name.strip().casefold() != "charset":
            continue
        value = raw_value.strip().strip('"\'').casefold()
        if not value:
            raise ValueError("HTML content type has an empty charset")
        declarations.append(value)
    if not declarations:
        return "utf-8"
    if len(set(declarations)) != 1:
        raise ValueError("HTML content type has conflicting charsets")
    aliases = {
        "ascii": "ascii",
        "iso-8859-1": "iso-8859-1",
        "latin-1": "iso-8859-1",
        "latin1": "iso-8859-1",
        "us-ascii": "ascii",
        "utf-8": "utf-8",
        "utf-16": "utf-16",
        "utf-16be": "utf-16be",
        "utf-16le": "utf-16le",
        "utf8": "utf-8",
        "windows-1252": "windows-1252",
    }
    selected = aliases.get(declarations[0])
    if selected is None:
        raise ValueError("HTML content type declares an unsupported charset")
    return selected


class _ExposureParser(HTMLParser):
    def __init__(self, document_url: str, limits: WebExposureLimits) -> None:
        super().__init__(convert_charrefs=True)
        self.document_url = _document_url(document_url)
        self.effective_base_url = document_url
        self.base_url: dict[str, Any] | None = None
        self.limits = limits
        self.resources: dict[tuple[object, ...], dict[str, Any]] = {}
        self.inline_scripts: list[dict[str, Any]] = []
        self.generators: set[str] = set()
        self.origins: set[str] = set()
        self.markers: set[str] = set()
        self.limits_hit: set[str] = set()
        self.skipped_references = 0
        self.resources_omitted = 0
        self.origins_omitted = 0
        self.inline_scripts_omitted = 0
        self.generators_omitted = 0
        self.failed = False
        self._inline_script: dict[str, Any] | None = None
        self._inline_chunks: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        name = tag.casefold()
        attributes: dict[str, str] = {}
        for raw_name, value in attrs:
            key = raw_name.casefold()
            if key not in attributes and value is not None:
                attributes[key] = value
        identifier = attributes.get("id", "").casefold()
        if identifier == "__next":
            self.markers.add("element-id:__next")
        if name == "base" and self.base_url is None and "href" in attributes:
            reference = _safe_reference(
                attributes["href"],
                base_url=self.effective_base_url,
                max_url_bytes=self.limits.max_url_bytes,
            )
            if reference is not None:
                self.base_url = reference
                self.effective_base_url = _render_reference(reference)
            else:
                self.skipped_references += 1
            return
        if name == "script":
            source = attributes.get("src")
            script_type = _bounded_text(
                attributes.get("type", "text/javascript"),
                self.limits.max_text_bytes,
            )
            if source is not None:
                self._add_resource(
                    "script",
                    source,
                    resource_type=script_type,
                    integrity=attributes.get("integrity"),
                )
            else:
                self._inline_script = {"type": script_type}
                self._inline_chunks = []
            if identifier == "__next_data__":
                self.markers.add("script-id:__next_data__")
            return
        if name == "link" and "href" in attributes:
            rel = {
                item.casefold()
                for item in attributes.get("rel", "").split()
                if item
            }
            kind: str | None = None
            if "stylesheet" in rel:
                kind = "stylesheet"
            elif "modulepreload" in rel:
                kind = "modulepreload"
            elif "manifest" in rel:
                kind = "web-manifest"
            elif "icon" in rel or "apple-touch-icon" in rel:
                kind = "icon"
            elif "preload" in rel and attributes.get("as", "").casefold() in {
                "script",
                "style",
            }:
                kind = f"preload-{attributes['as'].casefold()}"
            if kind is not None:
                self._add_resource(
                    kind,
                    attributes["href"],
                    resource_type=attributes.get("type"),
                    integrity=attributes.get("integrity"),
                )
            return
        if name == "meta" and attributes.get("name", "").casefold() == "generator":
            content = attributes.get("content")
            if content:
                generator = _bounded_text(content, self.limits.max_text_bytes)
                if not generator or generator in self.generators:
                    return
                if len(self.generators) >= self.limits.max_generator_entries:
                    self.limits_hit.add("generator-entry-limit")
                    self.generators_omitted += 1
                else:
                    self.generators.add(generator)

    def handle_startendtag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._inline_script is not None:
            self._inline_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() != "script" or self._inline_script is None:
            return
        payload = "".join(self._inline_chunks).encode("utf-8")
        if len(self.inline_scripts) >= self.limits.max_inline_scripts:
            self.limits_hit.add("inline-script-limit")
            self.inline_scripts_omitted += 1
        else:
            self.inline_scripts.append(
                {
                    **self._inline_script,
                    "decoded_bytes": len(payload),
                    "decoded_sha256": hashlib.sha256(payload).hexdigest(),
                    "content_retained": False,
                }
            )
        self._inline_script = None
        self._inline_chunks = []

    def _add_resource(
        self,
        kind: str,
        raw_reference: str,
        *,
        resource_type: str | None,
        integrity: str | None,
    ) -> None:
        reference = _safe_reference(
            raw_reference,
            base_url=self.effective_base_url,
            max_url_bytes=self.limits.max_url_bytes,
        )
        if reference is None:
            self.skipped_references += 1
            return
        origin = str(reference["origin"])
        if origin not in self.origins and len(self.origins) >= self.limits.max_origins:
            self.limits_hit.add("referenced-origin-limit")
            self.origins_omitted += 1
        else:
            self.origins.add(origin)
        bounded_resource_type = None
        if resource_type:
            bounded_resource_type = _bounded_text(
                resource_type,
                self.limits.max_text_bytes,
            )
        bounded_integrity = None
        if integrity:
            bounded_integrity = _bounded_text(
                integrity,
                self.limits.max_text_bytes,
            )
        record = {
            "kind": kind,
            "url": reference,
            "same_origin": origin == self.document_url["origin"],
            "type": bounded_resource_type,
            "integrity": bounded_integrity,
            "fetched": False,
        }
        key = (
            kind,
            origin,
            reference["path"],
            reference["query_sha256"] or "",
            record["type"] or "",
            record["integrity"] or "",
        )
        if key in self.resources:
            return
        if len(self.resources) >= self.limits.max_resources:
            self.limits_hit.add("resource-limit")
            self.resources_omitted += 1
            return
        self.resources[key] = record

    def result(self) -> dict[str, Any]:
        if self._inline_script is not None:
            self.handle_endtag("script")
        status = "complete"
        if self.failed or self.limits_hit:
            status = "partial"
        parse_failures = 0
        if self.failed:
            parse_failures = 1
        return {
            "schema_version": WEB_EXPOSURE_SCHEMA,
            "status": status,
            "document_url": self.document_url,
            "base_url": self.base_url,
            "resources": [self.resources[key] for key in sorted(self.resources)],
            "inline_scripts": sorted(
                self.inline_scripts,
                key=lambda item: (
                    str(item["type"]),
                    int(item["decoded_bytes"]),
                    str(item["decoded_sha256"]),
                ),
            ),
            "generators": sorted(self.generators),
            "referenced_origins": sorted(self.origins),
            "markers": sorted(self.markers),
            "limits": self.limits.to_dict(),
            "limits_hit": sorted(self.limits_hit),
            "skipped_references": self.skipped_references,
            "parse_failures": parse_failures,
            "omitted": {
                "resources": self.resources_omitted,
                "referenced_origins": self.origins_omitted,
                "inline_scripts": self.inline_scripts_omitted,
                "generators": self.generators_omitted,
            },
        }


def _safe_reference(
    raw_reference: str,
    *,
    base_url: str,
    max_url_bytes: int,
) -> dict[str, Any] | None:
    if not raw_reference or "\x00" in raw_reference:
        return None
    try:
        joined = urljoin(base_url, raw_reference)
        if len(joined.encode("utf-8")) > max_url_bytes:
            return None
        parsed = urlsplit(joined)
        port = parsed.port
    except (UnicodeError, ValueError):
        return None
    if (
        parsed.scheme.casefold() not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    try:
        host = parsed.hostname.encode("idna").decode("ascii").casefold()
    except UnicodeError:
        return None
    scheme = parsed.scheme.casefold()
    default_port = 80
    if scheme == "https":
        default_port = 443
    authority = host
    if port not in {None, default_port}:
        authority = f"{host}:{port}"
    origin = f"{scheme}://{authority}"
    path = _sanitized_path(parsed.path or "/")
    query = parsed.query.encode("utf-8")
    query_sha256 = None
    if query:
        query_sha256 = hashlib.sha256(query).hexdigest()
    return {
        "origin": origin,
        "path": path,
        "query_present": bool(parsed.query),
        "query_sha256": query_sha256,
        "fragment_present": bool(parsed.fragment),
        "reference_sha256": hashlib.sha256(joined.encode("utf-8")).hexdigest(),
    }


def _sanitized_path(value: str) -> str:
    """Redact obvious credential values embedded in otherwise public paths."""

    sensitive = {
        "accesskey",
        "apikey",
        "authtoken",
        "clientsecret",
        "credential",
        "credentials",
        "password",
        "passwd",
        "passphrase",
        "privatekey",
        "secret",
        "token",
    }
    projected: list[str] = []
    redact_next = False
    for segment in value.split("/"):
        if redact_next and segment:
            projected.append("__redacted__")
            redact_next = False
            continue
        key, separator, _candidate = segment.partition("=")
        normalised_key = re.sub(
            r"[^a-z0-9]+",
            "",
            unquote(key).casefold(),
        )
        if separator and normalised_key in sensitive:
            projected.append(f"{key}=__redacted__")
            continue
        projected.append(segment)
        redact_next = normalised_key in sensitive
    return "/".join(projected)


def _document_url(value: str) -> dict[str, Any]:
    reference = _safe_reference(value, base_url=value, max_url_bytes=4_096)
    if reference is None:
        raise ValueError("document URL must be a bounded HTTP(S) URL")
    return reference


def _render_reference(value: dict[str, Any]) -> str:
    return f"{value['origin']}{value['path']}"


def _bounded_text(value: str, byte_limit: int) -> str:
    rendered = " ".join(value.replace("\x00", "").split())
    encoded = rendered.encode("utf-8")
    if len(encoded) <= byte_limit:
        return rendered
    digest = hashlib.sha256(encoded).hexdigest()
    return f"sha256:{digest}"


__all__ = [
    "WEB_EXPOSURE_SCHEMA",
    "WebExposureLimits",
    "inventory_html_exposure",
]
