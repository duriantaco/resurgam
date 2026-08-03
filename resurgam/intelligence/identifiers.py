"""Canonical identifiers for heterogeneous technical-intelligence seeds."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import SplitResult, urlsplit, urlunsplit


_KIND = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_GHSA = re.compile(r"^GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}$")
_ADVISORY = re.compile(r"^[A-Z][A-Z0-9_.]{0,31}-[A-Z0-9][A-Z0-9._-]{1,127}$")
_REPOSITORY = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,98}[A-Za-z0-9])?"
    r"/"
    r"[A-Za-z0-9_.-]{1,100}$"
)
_MOBILE_APPLICATION = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)+$"
)
_SHA256 = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
_PURL = re.compile(r"^pkg:[A-Za-z0-9.+-]+/.+")


def normalize_kind(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("entity kind must be a string")
    normalized = value.strip().lower().replace("_", "-")
    if not _KIND.fullmatch(normalized):
        raise ValueError(
            "entity kind must start with a letter and contain only "
            "lowercase letters, digits, dots, hyphens, or underscores"
        )
    return normalized


def normalize_identifier(kind: str, value: str) -> str:
    """Return the canonical key for a supported seed kind.

    Unknown, syntactically valid kinds remain extensible and retain a trimmed
    value. Collectors are responsible for any more specific canonicalization.
    """

    kind = normalize_kind(kind)
    if not isinstance(value, str):
        raise TypeError("entity identifier must be a string")
    value = value.strip()
    if not value or "\x00" in value or any(ord(character) < 0x20 for character in value):
        raise ValueError("entity identifier must be non-empty and contain no controls")
    if len(value) > 4096:
        raise ValueError("entity identifier exceeds 4096 characters")

    if kind == "domain":
        return normalize_domain(value)
    if kind == "ip":
        return ipaddress.ip_address(value).compressed
    if kind == "network":
        return ipaddress.ip_network(value, strict=False).compressed
    if kind == "asn":
        rendered = value.upper()
        if rendered.startswith("AS"):
            rendered = rendered[2:]
        if not rendered.isdecimal():
            raise ValueError(f"invalid autonomous-system number: {value!r}")
        number = int(rendered)
        if not 0 <= number <= 4_294_967_295:
            raise ValueError(f"autonomous-system number is out of range: {value!r}")
        return f"AS{number}"
    if kind == "url":
        return normalize_url(value)
    if kind == "cve":
        rendered = value.upper()
        if not (_CVE.fullmatch(rendered) or _GHSA.fullmatch(rendered)):
            raise ValueError(f"invalid CVE or GHSA identifier: {value!r}")
        return rendered
    if kind == "vulnerability":
        rendered = value.upper()
        if not (
            _CVE.fullmatch(rendered)
            or _GHSA.fullmatch(rendered)
            or _ADVISORY.fullmatch(rendered)
        ):
            raise ValueError(f"invalid vulnerability identifier: {value!r}")
        return rendered
    if kind in {"repository", "github-repository"}:
        rendered = _strip_github_repository(value)
        if not _REPOSITORY.fullmatch(rendered):
            raise ValueError(f"invalid repository identifier: {value!r}")
        return rendered.lower()
    if kind in {"android-app", "ios-app", "mobile-app"}:
        if not _MOBILE_APPLICATION.fullmatch(value):
            raise ValueError(f"invalid mobile application identifier: {value!r}")
        return value
    if kind == "artifact":
        match = _SHA256.fullmatch(value)
        if match is None:
            raise ValueError("artifact identifier must be a SHA-256 digest")
        return f"sha256:{match.group(1).lower()}"
    if kind in {"package", "purl"}:
        if not _PURL.fullmatch(value):
            raise ValueError("package identifiers must use Package URL syntax")
        return value
    return value


def normalize_domain(value: str) -> str:
    domain = value.rstrip(".").lower()
    if domain.startswith("*."):
        suffix = "*."
        domain = domain[2:]
    else:
        suffix = ""
    if not domain or len(domain) > 253:
        raise ValueError(f"invalid domain name: {value!r}")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError(f"invalid internationalized domain: {value!r}") from error
    labels = ascii_domain.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not re.fullmatch(r"[a-z0-9-]+", label)
        for label in labels
    ):
        raise ValueError(f"invalid domain name: {value!r}")
    return suffix + ascii_domain


def normalize_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing credentials are not accepted")
    if not parsed.hostname:
        raise ValueError("URL must contain a hostname")
    try:
        host_value = ipaddress.ip_address(parsed.hostname).compressed
    except ValueError:
        host_value = normalize_domain(parsed.hostname)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"invalid URL port: {value!r}") from error
    default_port = (parsed.scheme.lower(), port) in {("http", 80), ("https", 443)}
    host = f"[{host_value}]" if ":" in host_value else host_value
    netloc = host if port is None or default_port else f"{host}:{port}"
    normalized = SplitResult(
        parsed.scheme.lower(),
        netloc,
        parsed.path or "/",
        parsed.query,
        "",
    )
    return urlunsplit(normalized)


def _strip_github_repository(value: str) -> str:
    rendered = value.strip()
    if rendered.startswith("git@github.com:"):
        rendered = rendered.removeprefix("git@github.com:")
    elif "://" in rendered:
        parsed = urlsplit(rendered)
        if parsed.hostname is None or parsed.hostname.lower() != "github.com":
            raise ValueError("repository URL must use github.com")
        rendered = parsed.path.lstrip("/")
    if rendered.endswith(".git"):
        rendered = rendered[:-4]
    return rendered.rstrip("/")


__all__ = [
    "normalize_domain",
    "normalize_identifier",
    "normalize_kind",
    "normalize_url",
]
