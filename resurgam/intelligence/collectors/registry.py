"""Small built-in collector registry with explicit authentication handling."""

from __future__ import annotations

from collections.abc import Iterable

from resurgam.intelligence.collectors.base import Collector
from resurgam.intelligence.collectors.certificate_transparency import (
    CertificateTransparencyCollector,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.osv import (
    OSVPackageCollector,
    OSVVulnerabilityCollector,
)
from resurgam.intelligence.collectors.web_surface import WebSurfaceCollector

_ALIASES = {
    "certificate-transparency": "certificate-transparency",
    "ct": "certificate-transparency",
    "certificate.transparency-crtsh": "certificate-transparency",
    "dns": "dns",
    "dns.system-resolver": "dns",
    "osv": "osv",
    "vulnerability.osv": "osv",
    "osv-package": "osv-package",
    "vulnerability.osv-package": "osv-package",
    "github-releases": "github-releases",
    "release.github": "github-releases",
    "web-surface": "web-surface",
    "web.surface": "web-surface",
}


def collector_names() -> tuple[str, ...]:
    return (
        "certificate-transparency",
        "dns",
        "github-releases",
        "osv",
        "osv-package",
        "web-surface",
    )


def select_collectors(
    seed_kind: str,
    requested: Iterable[str] | None = None,
    *,
    github_token: str | None = None,
) -> tuple[Collector, ...]:
    """Instantiate compatible collectors without silently enabling active work."""

    names = tuple(requested or ("auto",))
    if "auto" in names and len(names) != 1:
        raise ValueError("'auto' cannot be combined with explicit collectors")
    if names == ("auto",):
        # Keep direct target contact opt-in. WebSurfaceCollector is compatible
        # with domain seeds, but it sends an HTTPS request to the target.
        # Keep scope expansion opt-in too. CertificateTransparencyCollector
        # contacts no target, but one query can add thousands of candidate
        # names to the case graph, so the analyst chooses that scope. The same
        # applies to OSVPackageCollector: one artifact can carry hundreds of
        # package entities, and each is a separate upstream query.
        collectors: tuple[Collector, ...] = (
            DNSCollector(),
            GitHubReleaseCollector(token=github_token),
            OSVVulnerabilityCollector(),
        )
        selected = tuple(
            collector
            for collector in collectors
            if seed_kind in collector.metadata.seed_kinds
        )
    else:
        materialized: list[Collector] = []
        seen: set[str] = set()
        for supplied_name in names:
            name = _ALIASES.get(supplied_name)
            if name is None:
                choices = ", ".join(collector_names())
                raise ValueError(
                    f"unknown collector {supplied_name!r}; choose from: {choices}"
                )
            if name in seen:
                continue
            seen.add(name)
            if name == "certificate-transparency":
                materialized.append(CertificateTransparencyCollector())
            elif name == "dns":
                materialized.append(DNSCollector())
            elif name == "osv":
                materialized.append(OSVVulnerabilityCollector())
            elif name == "osv-package":
                materialized.append(OSVPackageCollector())
            elif name == "web-surface":
                materialized.append(WebSurfaceCollector())
            else:
                materialized.append(GitHubReleaseCollector(token=github_token))
        selected = tuple(materialized)

    if not selected:
        raise ValueError(
            f"no built-in passive collector supports seed kind {seed_kind!r}; "
            "ingest a local artifact or add a collector plugin"
        )
    incompatible = tuple(
        collector.metadata.name
        for collector in selected
        if seed_kind not in collector.metadata.seed_kinds
    )
    if incompatible:
        raise ValueError(
            "collector does not support this seed kind: " + ", ".join(incompatible)
        )
    if any(collector.metadata.mode == "active" for collector in selected):
        raise ValueError("active collectors require the scoped active-run subsystem")
    return selected


__all__ = ["collector_names", "select_collectors"]
