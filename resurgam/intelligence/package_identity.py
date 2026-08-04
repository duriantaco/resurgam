"""Canonical package identities shared by artifact and advisory evidence."""

from __future__ import annotations

import re
from urllib.parse import quote

from resurgam.intelligence.model import Entity


_PYPI_SEPARATOR = re.compile(r"[-_.]+")
_PYPI_NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?\Z")
_NPM_COMPONENT = re.compile(r"[a-z0-9](?:[a-z0-9._~-]*[a-z0-9])?\Z")


def canonical_package_entity(
    ecosystem: str,
    name: str,
    *,
    supplied_purl: str | None = None,
) -> Entity:
    """Return one byte-identical package anchor for supported evidence sources.

    Versions never form part of this entity.  They belong on a version entity
    or on the relationship that made the version claim.
    """

    canonical_ecosystem, canonical_name = canonical_package_name(ecosystem, name)
    purl = package_purl(canonical_ecosystem, canonical_name)
    if purl is None:
        purl = _versionless_purl(supplied_purl)
    key = purl or f"{canonical_ecosystem}:{canonical_name}"
    return Entity(
        kind="package",
        key=key,
        label=canonical_name,
        properties={
            "ecosystem": canonical_ecosystem,
            "purl": purl,
        },
    )


def canonical_package_name(ecosystem: str, name: str) -> tuple[str, str]:
    if not isinstance(ecosystem, str) or not ecosystem.strip():
        raise ValueError("package ecosystem must be non-empty text")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("package name must be non-empty text")
    if "\x00" in ecosystem or "\x00" in name:
        raise ValueError("package identity cannot contain NUL")

    rendered_ecosystem = ecosystem.strip()
    folded = rendered_ecosystem.casefold()
    if folded == "pypi":
        rendered_name = _PYPI_SEPARATOR.sub("-", name.strip().casefold())
        if not _PYPI_NAME.fullmatch(rendered_name):
            raise ValueError("invalid PyPI package name")
        return "PyPI", rendered_name
    if folded == "npm":
        rendered_name = name.strip().casefold()
        if rendered_name.startswith("@"):
            parts = rendered_name[1:].split("/")
            if len(parts) != 2 or not all(
                _NPM_COMPONENT.fullmatch(part) for part in parts
            ):
                raise ValueError("invalid scoped npm package name")
        elif not _NPM_COMPONENT.fullmatch(rendered_name):
            raise ValueError("invalid npm package name")
        return "npm", rendered_name

    if len(rendered_ecosystem) > 128 or len(name.strip()) > 512:
        raise ValueError("package identity exceeds text limits")
    return rendered_ecosystem, name.strip()


def package_purl(ecosystem: str, canonical_name: str) -> str | None:
    if ecosystem == "PyPI":
        return f"pkg:pypi/{quote(canonical_name, safe='._~-')}"
    if ecosystem == "npm":
        if canonical_name.startswith("@"):
            namespace, package_name = canonical_name.split("/", 1)
            return (
                f"pkg:npm/{quote(namespace, safe='._~-')}/"
                f"{quote(package_name, safe='._~-')}"
            )
        return f"pkg:npm/{quote(canonical_name, safe='._~-')}"
    return None


def _versionless_purl(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    candidate = value.strip()
    if not candidate or "\x00" in candidate or len(candidate) > 2_048:
        return None
    base, separator, subpath = candidate.partition("#")
    base, query_separator, query = base.partition("?")
    slash = base.rfind("/")
    version = base.find("@", slash + 1)
    if version >= 0:
        base = base[:version]
    if query_separator:
        base = f"{base}?{query}"
    if separator:
        base = f"{base}#{subpath}"
    return base


__all__ = [
    "canonical_package_entity",
    "canonical_package_name",
    "package_purl",
]
