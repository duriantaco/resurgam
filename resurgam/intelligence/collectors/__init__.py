"""Typed, bounded collectors for technical-intelligence cases."""

from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.osv import OSVVulnerabilityCollector
from resurgam.intelligence.collectors.registry import (
    collector_names,
    select_collectors,
)
from resurgam.intelligence.collectors.web_surface import (
    TLSCertificateSnapshot,
    WebSurfaceCollector,
)

__all__ = [
    "CollectionBatch",
    "Collector",
    "CollectorMetadata",
    "DNSCollector",
    "GitHubReleaseCollector",
    "OSVVulnerabilityCollector",
    "TLSCertificateSnapshot",
    "WebSurfaceCollector",
    "collector_names",
    "select_collectors",
]
