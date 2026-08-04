from __future__ import annotations

import dataclasses
import unittest

from resurgam._json import stable_digest
from resurgam.intelligence.analyzers import (
    ARTIFACT_DECOMPOSE,
    ARTIFACT_DEPENDENCY_INVENTORY,
    ARTIFACT_IDENTIFY,
    ARTIFACT_MANIFEST_INVENTORY,
    ARTIFACT_STATIC_INVENTORY,
    ARTIFACT_STRINGS,
    CURRENT_ARTIFACT_FORMATS,
    DECOMPOSABLE_ARCHIVE_FORMATS,
    ECOSYSTEM_MANIFEST_FORMATS,
    NATIVE_DECOMPILE,
    AnalysisLimits,
    AnalysisPlan,
    AnalysisRequest,
    AnalysisResult,
    AnalyzerMetadata,
    AnalyzerRegistry,
    RegisteredAnalyzer,
    build_builtin_registry,
)


DIGEST = "a" * 64
CONFIG_DIGEST = "b" * 64
OUTPUT_DIGEST = "c" * 64


class AnalyzerRecordTests(unittest.TestCase):
    def test_metadata_is_frozen_normalised_versioned_and_round_trips(self) -> None:
        metadata = AnalyzerMetadata(
            name="fixture.reader",
            version="2.0",
            accepted_formats=("zip", "elf"),
            capabilities=("artifact.strings", "artifact.identify"),
            execution_kind="in-process",
            network_required=False,
            priority=12,
            description="Fixture reader.",
        )

        self.assertEqual(metadata.accepted_formats, ("elf", "zip"))
        self.assertEqual(
            metadata.capabilities,
            ("artifact.identify", "artifact.strings"),
        )
        self.assertEqual(AnalyzerMetadata.from_dict(metadata.to_dict()), metadata)
        self.assertEqual(metadata.digest, stable_digest(metadata.to_dict()))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            metadata.priority = 99  # type: ignore[misc]

    def test_request_has_no_command_path_or_options_and_round_trips(self) -> None:
        limits = AnalysisLimits(
            timeout_seconds=12.5,
            max_output_bytes=4096,
            memory_bytes=1024 * 1024,
            max_processes=2,
        )
        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=("native.decompile",),
            explicit_analyzer="ghidra.headless",
            limits=limits,
        )

        record = request.to_dict()
        self.assertEqual(AnalysisRequest.from_dict(record), request)
        self.assertEqual(request.digest, stable_digest(record))
        self.assertNotIn("path", record)
        self.assertNotIn("argv", record)
        self.assertNotIn("executable", record)
        self.assertNotIn("options", record)
        self.assertEqual(record["limits_digest"], limits.digest)
        self.assertEqual(AnalysisLimits.from_dict(limits.to_dict()), limits)

    def test_limits_are_strict_versioned_and_digest_bound(self) -> None:
        limits = AnalysisLimits()
        invalid = limits.to_dict()
        invalid["max_output_bytes"] = 0
        with self.assertRaisesRegex(ValueError, "max_output_bytes"):
            AnalysisLimits.from_dict(invalid)
        for invalid_timeout in (float("nan"), float("inf")):
            with self.subTest(timeout=invalid_timeout):
                with self.assertRaisesRegex(ValueError, "finite"):
                    AnalysisLimits(timeout_seconds=invalid_timeout)

        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=(ARTIFACT_IDENTIFY,),
            limits=limits,
        )
        invalid_request = request.to_dict()
        invalid_request["limits_digest"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "does not match"):
            AnalysisRequest.from_dict(invalid_request)

    def test_strict_records_reject_unknown_schema_fields_and_duplicates(self) -> None:
        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=(ARTIFACT_IDENTIFY,),
        )
        invalid = request.to_dict()
        invalid["host_path"] = "/tmp/target"
        with self.assertRaisesRegex(ValueError, "unexpected host_path"):
            AnalysisRequest.from_dict(invalid)
        invalid = request.to_dict()
        invalid["schema_version"] = "resurgam.analysis-request.v999"
        with self.assertRaisesRegex(ValueError, "unsupported schema_version"):
            AnalysisRequest.from_dict(invalid)
        with self.assertRaisesRegex(ValueError, "duplicates"):
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="elf",
                requested_capabilities=(ARTIFACT_IDENTIFY, ARTIFACT_IDENTIFY),
            )

    def test_result_enforces_status_invariants_and_round_trips(self) -> None:
        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=(ARTIFACT_STATIC_INVENTORY, ARTIFACT_STRINGS),
        )
        result = AnalysisResult(
            request_digest=request.digest,
            artifact_sha256=DIGEST,
            artifact_format="elf",
            analyzer_name="resurgam.static",
            analyzer_version="1",
            requested_capabilities=request.requested_capabilities,
            completed_capabilities=request.requested_capabilities,
            status="complete",
            configuration_sha256=CONFIG_DIGEST,
            limits_sha256=request.limits.digest,
            output_sha256=OUTPUT_DIGEST,
        )

        self.assertEqual(AnalysisResult.from_dict(result.to_dict()), result)
        self.assertEqual(result.digest, stable_digest(result.to_dict()))
        with self.assertRaisesRegex(ValueError, "every requested"):
            AnalysisResult(
                request_digest=request.digest,
                artifact_sha256=DIGEST,
                artifact_format="elf",
                analyzer_name="resurgam.static",
                analyzer_version="1",
                requested_capabilities=request.requested_capabilities,
                completed_capabilities=(ARTIFACT_STRINGS,),
                status="complete",
                configuration_sha256=CONFIG_DIGEST,
                limits_sha256=request.limits.digest,
                output_sha256=OUTPUT_DIGEST,
            )
        unavailable = AnalysisResult(
            request_digest=request.digest,
            artifact_sha256=DIGEST,
            artifact_format="elf",
            analyzer_name="ghidra.headless",
            analyzer_version="1",
            requested_capabilities=(NATIVE_DECOMPILE,),
            completed_capabilities=(),
            status="unavailable",
            configuration_sha256=CONFIG_DIGEST,
            limits_sha256=request.limits.digest,
            reason="Ghidra was not selected.",
        )
        self.assertEqual(unavailable.status, "unavailable")


class AnalyzerRegistryTests(unittest.TestCase):
    def test_ecosystem_manifest_route_is_explicit_and_network_free(self) -> None:
        registry = build_builtin_registry()
        for artifact_format in ECOSYSTEM_MANIFEST_FORMATS:
            with self.subTest(artifact_format=artifact_format):
                plan = registry.plan(
                    AnalysisRequest(
                        artifact_sha256=DIGEST,
                        artifact_format=artifact_format,
                        requested_capabilities=(
                            ARTIFACT_MANIFEST_INVENTORY,
                            ARTIFACT_DEPENDENCY_INVENTORY,
                        ),
                    )
                )
                self.assertEqual(plan.status, "ready")
                self.assertEqual(
                    plan.selected_analyzer,
                    "resurgam.ecosystem-manifest",
                )
                selected = next(
                    item
                    for item in plan.candidates
                    if item.name == "resurgam.ecosystem-manifest"
                )
                self.assertEqual(selected.execution_kind, "in-process")
                self.assertFalse(selected.network_required)
                self.assertEqual(
                    selected.output_schema_version,
                    "resurgam.ecosystem-inventory.v1",
                )

    def test_plan_requires_one_analyzer_to_match_exact_format_and_capabilities(
        self,
    ) -> None:
        plan = build_builtin_registry().plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="android_apk",
                requested_capabilities=(ARTIFACT_DECOMPOSE,),
            )
        )

        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.selected_analyzer, "resurgam.decompose")
        statuses = {candidate.name: candidate.status for candidate in plan.candidates}
        self.assertEqual(statuses["resurgam.decompose"], "eligible")
        self.assertEqual(statuses["resurgam.identify"], "not-applicable")
        self.assertEqual(statuses["ghidra.headless"], "not-applicable")
        selected = next(
            candidate
            for candidate in plan.candidates
            if candidate.name == "resurgam.decompose"
        )
        self.assertEqual(selected.execution_kind, "in-process")
        self.assertFalse(selected.network_required)
        self.assertEqual(
            selected.metadata_sha256,
            next(
                registration.metadata.digest
                for registration in build_builtin_registry().analyzers
                if registration.metadata.name == "resurgam.decompose"
            ),
        )
        self.assertEqual(AnalysisPlan.from_dict(plan.to_dict()), plan)

        combined = build_builtin_registry().plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="android_apk",
                requested_capabilities=(
                    ARTIFACT_DECOMPOSE,
                    ARTIFACT_STATIC_INVENTORY,
                ),
            )
        )
        self.assertEqual(combined.status, "not-applicable")
        self.assertIsNone(combined.selected_analyzer)

    def test_archive_eligibility_is_exact_and_does_not_claim_gzip_or_firmware(
        self,
    ) -> None:
        registry = build_builtin_registry()
        for artifact_format in DECOMPOSABLE_ARCHIVE_FORMATS:
            with self.subTest(artifact_format=artifact_format):
                plan = registry.plan(
                    AnalysisRequest(
                        artifact_sha256=DIGEST,
                        artifact_format=artifact_format,
                        requested_capabilities=(ARTIFACT_DECOMPOSE,),
                    )
                )
                self.assertEqual(plan.selected_analyzer, "resurgam.decompose")
        for artifact_format in ("gzip", "firmware_image", "android_dex"):
            with self.subTest(artifact_format=artifact_format):
                plan = registry.plan(
                    AnalysisRequest(
                        artifact_sha256=DIGEST,
                        artifact_format=artifact_format,
                        requested_capabilities=(ARTIFACT_DECOMPOSE,),
                    )
                )
                self.assertEqual(plan.status, "not-applicable")
                self.assertIsNone(plan.selected_analyzer)

    def test_current_formats_are_covered_by_identification_and_static_inventory(
        self,
    ) -> None:
        registry = build_builtin_registry()
        for artifact_format in CURRENT_ARTIFACT_FORMATS:
            with self.subTest(artifact_format=artifact_format):
                identified = registry.plan(
                    AnalysisRequest(
                        artifact_sha256=DIGEST,
                        artifact_format=artifact_format,
                        requested_capabilities=(ARTIFACT_IDENTIFY,),
                    )
                )
                inventory = registry.plan(
                    AnalysisRequest(
                        artifact_sha256=DIGEST,
                        artifact_format=artifact_format,
                        requested_capabilities=(
                            ARTIFACT_STATIC_INVENTORY,
                            ARTIFACT_STRINGS,
                        ),
                    )
                )
                self.assertEqual(identified.selected_analyzer, "resurgam.identify")
                self.assertEqual(
                    inventory.selected_analyzer,
                    (
                        "resurgam.native-inventory"
                        if artifact_format == "elf"
                        else "resurgam.static"
                    ),
                )

    def test_elf_inventory_has_one_explicit_isolated_route(self) -> None:
        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=(
                ARTIFACT_STATIC_INVENTORY,
                ARTIFACT_STRINGS,
            ),
        )
        ready = build_builtin_registry().plan(request)
        self.assertEqual(ready.selected_analyzer, "resurgam.native-inventory")
        selected = next(
            item
            for item in ready.candidates
            if item.name == "resurgam.native-inventory"
        )
        self.assertEqual(selected.execution_kind, "external")
        self.assertFalse(selected.network_required)

        unavailable = build_builtin_registry(
            native_inventory_available=False
        ).plan(request)
        self.assertEqual(unavailable.status, "unavailable")
        self.assertIsNone(unavailable.selected_analyzer)

    def test_ghidra_availability_is_injected_once_then_planning_is_pure(self) -> None:
        calls = 0

        def available() -> bool:
            nonlocal calls
            calls += 1
            return True

        registry = build_builtin_registry(ghidra_available=available)
        self.assertEqual(calls, 1)
        request = AnalysisRequest(
            artifact_sha256=DIGEST,
            artifact_format="elf",
            requested_capabilities=(NATIVE_DECOMPILE,),
        )
        first = registry.plan(request)
        second = registry.plan(request)

        self.assertEqual(calls, 1)
        self.assertEqual(first, second)
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.selected_analyzer, "ghidra.headless")

    def test_unavailable_ghidra_is_reported_without_fallback(self) -> None:
        plan = build_builtin_registry(ghidra_available=False).plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="elf",
                requested_capabilities=(NATIVE_DECOMPILE,),
                explicit_analyzer="ghidra.headless",
            )
        )

        self.assertEqual(plan.status, "unavailable")
        self.assertIsNone(plan.selected_analyzer)
        self.assertIn("no fallback", plan.reason)
        ghidra = next(
            candidate
            for candidate in plan.candidates
            if candidate.name == "ghidra.headless"
        )
        self.assertEqual(ghidra.status, "unavailable")

    def test_explicit_mismatch_and_unknown_analyzer_never_fall_back(self) -> None:
        registry = build_builtin_registry(ghidra_available=True)
        mismatch = registry.plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="android_apk",
                requested_capabilities=(ARTIFACT_DECOMPOSE,),
                explicit_analyzer="ghidra.headless",
            )
        )
        unknown = registry.plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="android_apk",
                requested_capabilities=(ARTIFACT_DECOMPOSE,),
                explicit_analyzer="fixture.unknown",
            )
        )

        self.assertEqual(mismatch.status, "not-applicable")
        self.assertIsNone(mismatch.selected_analyzer)
        self.assertIn("no fallback", mismatch.reason)
        self.assertEqual(unknown.status, "not-applicable")
        self.assertIsNone(unknown.selected_analyzer)
        self.assertIn("not registered", unknown.reason)

    def test_deterministic_priority_uses_name_as_tie_breaker(self) -> None:
        def registration(name: str, priority: int) -> RegisteredAnalyzer:
            return RegisteredAnalyzer(
                AnalyzerMetadata(
                    name=name,
                    version="1",
                    accepted_formats=("elf",),
                    capabilities=(ARTIFACT_IDENTIFY,),
                    execution_kind="in-process",
                    network_required=False,
                    priority=priority,
                    description="Fixture.",
                )
            )

        registry = AnalyzerRegistry(
            (
                registration("fixture.zeta", 20),
                registration("fixture.beta", 10),
                registration("fixture.alpha", 10),
            )
        )
        plan = registry.plan(
            AnalysisRequest(
                artifact_sha256=DIGEST,
                artifact_format="elf",
                requested_capabilities=(ARTIFACT_IDENTIFY,),
            )
        )

        self.assertEqual(plan.selected_analyzer, "fixture.alpha")
        self.assertEqual(
            [candidate.name for candidate in plan.candidates],
            ["fixture.alpha", "fixture.beta", "fixture.zeta"],
        )

    def test_registry_rejects_duplicate_names_and_invalid_availability(self) -> None:
        metadata = AnalyzerMetadata(
            name="fixture.reader",
            version="1",
            accepted_formats=("elf",),
            capabilities=(ARTIFACT_IDENTIFY,),
            execution_kind="in-process",
            network_required=False,
            priority=1,
            description="Fixture.",
        )
        with self.assertRaisesRegex(ValueError, "unique"):
            AnalyzerRegistry(
                (RegisteredAnalyzer(metadata), RegisteredAnalyzer(metadata))
            )
        with self.assertRaisesRegex(ValueError, "unavailable_reason"):
            RegisteredAnalyzer(metadata, available=False)
        with self.assertRaisesRegex(TypeError, "return a boolean"):
            build_builtin_registry(ghidra_available=lambda: "yes")  # type: ignore[arg-type,return-value]


if __name__ == "__main__":
    unittest.main()
