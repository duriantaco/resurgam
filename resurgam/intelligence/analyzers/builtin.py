"""Reviewed built-in analyser declarations.

These declarations describe routing eligibility only.  They do not execute an
analyser or inspect the host.  Optional Ghidra availability is resolved from an
explicitly injected flag or callback while the registry is built.
"""

from __future__ import annotations

from collections.abc import Callable

from resurgam.intelligence.analyzers.base import AnalyzerMetadata
from resurgam.intelligence.analyzers.registry import (
    AnalyzerRegistry,
    RegisteredAnalyzer,
)


ARTIFACT_IDENTIFY = "artifact.identify"
ARTIFACT_DECOMPOSE = "artifact.decompose"
ARTIFACT_CONTAINER_INVENTORY = "artifact.container-inventory"
ARTIFACT_DEPENDENCY_INVENTORY = "artifact.dependency-inventory"
ARTIFACT_MANIFEST_INVENTORY = "artifact.manifest-inventory"
ARTIFACT_MOBILE_METADATA = "artifact.mobile-metadata"
ARTIFACT_STATIC_INVENTORY = "artifact.static-inventory"
ARTIFACT_STRINGS = "artifact.strings"
NATIVE_CALL_GRAPH = "native.call-graph"
NATIVE_CONTROL_FLOW = "native.control-flow"
NATIVE_DECOMPILE = "native.decompile"
NATIVE_PCODE = "native.pcode"

# The complete vocabulary currently emitted by
# ``resurgam.intelligence.artifacts.inspect_artifact``.
CURRENT_ARTIFACT_FORMATS = (
    "android_apk",
    "android_app_bundle",
    "android_dex",
    "ar_archive",
    "binary",
    "docker_image_archive",
    "elf",
    "firmware_image",
    "gzip",
    "ios_ipa",
    "java_archive",
    "javascript",
    "json",
    "macho",
    "macho_universal",
    "oci_image_archive",
    "pdf",
    "pe",
    "png",
    "python_wheel",
    "tar",
    "text",
    "wasm",
    "zip",
)

# These formats are ZIP or TAR containers under the current identifier.  Gzip
# and ar are intentionally excluded until their own bounded decomposers exist.
DECOMPOSABLE_ARCHIVE_FORMATS = (
    "android_apk",
    "android_app_bundle",
    "docker_image_archive",
    "ios_ipa",
    "java_archive",
    "oci_image_archive",
    "python_wheel",
    "tar",
    "zip",
)

ECOSYSTEM_MANIFEST_FORMATS = (
    "android_apk",
    "android_app_bundle",
    "docker_image_archive",
    "gzip",
    "ios_ipa",
    "java_archive",
    "json",
    "oci_image_archive",
    "python_wheel",
    "tar",
    "text",
    "zip",
)

CONTAINER_INVENTORY_FORMATS = (
    "docker_image_archive",
    "oci_image_archive",
)

MOBILE_METADATA_FORMATS = (
    "android_apk",
    "android_app_bundle",
    "ios_ipa",
)

NATIVE_GHIDRA_FORMATS = (
    "elf",
    "macho",
    "macho_universal",
    "pe",
)

# The first isolated native-inventory adapter intentionally has one narrow,
# real-tool gate.  Other native formats continue to receive the dependency-
# free in-process inventory until their own isolated adapters are proven.
ISOLATED_NATIVE_INVENTORY_FORMATS = ("elf",)
IN_PROCESS_STATIC_FORMATS = tuple(
    value for value in CURRENT_ARTIFACT_FORMATS if value != "elf"
)

Availability = bool | Callable[[], bool]


def build_builtin_registry(
    *,
    native_inventory_available: Availability = True,
    ghidra_available: Availability = False,
) -> AnalyzerRegistry:
    """Return the built-in registry with optional-tool state resolved once."""

    native_inventory_is_available = _resolve_availability(
        native_inventory_available,
        field_name="native_inventory_available",
    )
    ghidra_is_available = _resolve_availability(
        ghidra_available,
        field_name="ghidra_available",
    )
    return AnalyzerRegistry(
        (
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.identify",
                    version="1",
                    accepted_formats=CURRENT_ARTIFACT_FORMATS,
                    capabilities=(ARTIFACT_IDENTIFY,),
                    execution_kind="in-process",
                    network_required=False,
                    priority=10,
                    description=(
                        "Dependency-free artifact identification already performed "
                        "during content-addressed ingestion."
                    ),
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.decompose",
                    version="1",
                    accepted_formats=DECOMPOSABLE_ARCHIVE_FORMATS,
                    capabilities=(ARTIFACT_DECOMPOSE,),
                    execution_kind="in-process",
                    network_required=False,
                    priority=20,
                    description=(
                        "Bounded ZIP/TAR-family decomposition into immutable child "
                        "artifacts."
                    ),
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.ecosystem-manifest",
                    version="1",
                    accepted_formats=ECOSYSTEM_MANIFEST_FORMATS,
                    capabilities=(
                        ARTIFACT_MANIFEST_INVENTORY,
                        ARTIFACT_DEPENDENCY_INVENTORY,
                    ),
                    execution_kind="in-process",
                    network_required=False,
                    priority=22,
                    description=(
                        "Bounded npm and Python manifest, dependency, script, "
                        "entry-point, lock, and declared-technology inventory."
                    ),
                    output_schema_version="resurgam.ecosystem-inventory.v1",
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.container-metadata",
                    version="1",
                    accepted_formats=CONTAINER_INVENTORY_FORMATS,
                    capabilities=(ARTIFACT_CONTAINER_INVENTORY,),
                    execution_kind="in-process",
                    network_required=False,
                    priority=23,
                    description=(
                        "Bounded Docker-save and OCI layout, image, platform, "
                        "runtime-configuration, and layer metadata inventory."
                    ),
                    output_schema_version="resurgam.container-inventory.v1",
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.mobile-metadata",
                    version="1",
                    accepted_formats=MOBILE_METADATA_FORMATS,
                    capabilities=(ARTIFACT_MOBILE_METADATA,),
                    execution_kind="in-process",
                    network_required=False,
                    priority=24,
                    description=(
                        "Bounded IPA metadata and APK/AAB structural, native, DEX, "
                        "signing-material, and encryption-evidence inventory."
                    ),
                    output_schema_version="resurgam.mobile-metadata.v1",
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.static",
                    version="1",
                    accepted_formats=IN_PROCESS_STATIC_FORMATS,
                    capabilities=(ARTIFACT_STATIC_INVENTORY, ARTIFACT_STRINGS),
                    execution_kind="in-process",
                    network_required=False,
                    priority=30,
                    description=(
                        "Dependency-free header inventory and bounded ASCII string "
                        "collection without host utilities."
                    ),
                )
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="resurgam.native-inventory",
                    version="1",
                    accepted_formats=ISOLATED_NATIVE_INVENTORY_FORMATS,
                    capabilities=(ARTIFACT_STATIC_INVENTORY, ARTIFACT_STRINGS),
                    execution_kind="external",
                    network_required=False,
                    priority=25,
                    description=(
                        "Reviewed ELF inventory adapter executed in the isolated "
                        "tool runtime."
                    ),
                ),
                available=native_inventory_is_available,
                unavailable_reason=(
                    None
                    if native_inventory_is_available
                    else "the isolated native-inventory runtime is unavailable"
                ),
            ),
            RegisteredAnalyzer(
                AnalyzerMetadata(
                    name="ghidra.headless",
                    version="1",
                    accepted_formats=NATIVE_GHIDRA_FORMATS,
                    capabilities=(
                        NATIVE_CALL_GRAPH,
                        NATIVE_CONTROL_FLOW,
                        NATIVE_DECOMPILE,
                        NATIVE_PCODE,
                    ),
                    execution_kind="external",
                    network_required=False,
                    priority=100,
                    description=(
                        "Optional Ghidra headless native-code enrichment backend."
                    ),
                ),
                available=ghidra_is_available,
                unavailable_reason=(
                    None
                    if ghidra_is_available
                    else "Ghidra availability was not explicitly confirmed"
                ),
            ),
        )
    )


def _resolve_availability(
    value: Availability,
    *,
    field_name: str,
) -> bool:
    if type(value) is bool:
        return value
    if not callable(value):
        raise TypeError(
            f"{field_name} must be a boolean or zero-argument callback"
        )
    resolved = value()
    if type(resolved) is not bool:
        raise TypeError(f"{field_name} callback must return a boolean")
    return resolved


__all__ = [
    "ARTIFACT_DECOMPOSE",
    "ARTIFACT_CONTAINER_INVENTORY",
    "ARTIFACT_DEPENDENCY_INVENTORY",
    "ARTIFACT_IDENTIFY",
    "ARTIFACT_MANIFEST_INVENTORY",
    "ARTIFACT_MOBILE_METADATA",
    "ARTIFACT_STATIC_INVENTORY",
    "ARTIFACT_STRINGS",
    "CURRENT_ARTIFACT_FORMATS",
    "CONTAINER_INVENTORY_FORMATS",
    "DECOMPOSABLE_ARCHIVE_FORMATS",
    "ECOSYSTEM_MANIFEST_FORMATS",
    "IN_PROCESS_STATIC_FORMATS",
    "ISOLATED_NATIVE_INVENTORY_FORMATS",
    "MOBILE_METADATA_FORMATS",
    "NATIVE_CALL_GRAPH",
    "NATIVE_CONTROL_FLOW",
    "NATIVE_DECOMPILE",
    "NATIVE_GHIDRA_FORMATS",
    "NATIVE_PCODE",
    "build_builtin_registry",
]
