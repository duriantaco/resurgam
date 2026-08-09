"""Typed, bounded collectors for technical-intelligence cases."""

from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    Collector,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.certificate_transparency import (
    CertificateTransparencyCollector,
    CertificateTransparencyLimits,
)
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.intelligence.collectors.github import GitHubReleaseCollector
from resurgam.intelligence.collectors.osv import (
    OSV_PACKAGE_QUERY_CAPABILITY,
    OSV_PACKAGE_VERSION_QUERY_CAPABILITY,
    OSVPackageCollector,
    OSVPackageCoordinates,
    OSVPackageQueryLimits,
    OSVVulnerabilityCollector,
    OSVVulnerabilityLimits,
    osv_package_coordinates,
)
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
    "CertificateTransparencyCollector",
    "CertificateTransparencyLimits",
    "Collector",
    "CollectorMetadata",
    "DNSCollector",
    "GitHubReleaseCollector",
    "OSV_PACKAGE_QUERY_CAPABILITY",
    "OSV_PACKAGE_VERSION_QUERY_CAPABILITY",
    "OSVPackageCollector",
    "OSVPackageCoordinates",
    "OSVPackageQueryLimits",
    "OSVVulnerabilityCollector",
    "OSVVulnerabilityLimits",
    "TLSCertificateSnapshot",
    "WebSurfaceCollector",
    "collector_names",
    "osv_package_coordinates",
    "select_collectors",
]
