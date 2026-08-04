from __future__ import annotations

import hashlib
import io
import plistlib
import stat
import struct
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

from resurgam._json import canonical_json
from resurgam.intelligence.mobile_metadata import (
    MOBILE_METADATA_SCHEMA,
    MobileMetadataLimits,
    analyse_mobile_artifact,
)


_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    output = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(output, "w") as archive:
            for name, payload in entries:
                member = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
                member.compress_type = zipfile.ZIP_STORED
                member.create_system = 3
                member.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(member, payload)
    return output.getvalue()


def encrypted_macho(*, cryptid: int) -> bytes:
    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x0100000C,
        0,
        2,
        1,
        24,
        0,
        0,
    )
    command = struct.pack("<IIIIII", 0x2C, 24, 4096, 8192, cryptid, 0)
    return header + command


class MobileMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.counter = 0

    def analyse(
        self,
        payload: bytes,
        *,
        artifact_format: str,
        limits: MobileMetadataLimits | None = None,
    ):
        self.counter += 1
        source = self.root / f"mobile-{self.counter}.zip"
        source.write_bytes(payload)
        return analyse_mobile_artifact(
            source,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            artifact_format=artifact_format,
            limits=limits,
        )

    def test_ipa_inventory_decodes_metadata_and_preserves_member_evidence(
        self,
    ) -> None:
        main_plist = plistlib.dumps(
            {
                "CFBundleIdentifier": "dev.example.mobile",
                "CFBundleName": "Example",
                "CFBundleDisplayName": "Example Mobile",
                "CFBundleShortVersionString": "3.2.1",
                "CFBundleVersion": "405",
                "MinimumOSVersion": "17.0",
                "CFBundleExecutable": "ExampleBin",
                "CFBundleURLTypes": [
                    {"CFBundleURLSchemes": ["example", "example-auth"]},
                    {"CFBundleURLSchemes": ["example"]},
                ],
                "NSCameraUsageDescription": "private prose must not be emitted",
                "NSUserTrackingUsageDescription": "also private prose",
                "NSAppTransportSecurity": {
                    "NSAllowsArbitraryLoads": False,
                    "NSAllowsArbitraryLoadsInWebContent": True,
                    "NSExceptionDomains": {"api.example.dev": {}},
                },
                "UIBackgroundModes": ["fetch", "remote-notification"],
                "UIDeviceFamily": [1, 2],
            },
            sort_keys=True,
        )
        extension_plist = plistlib.dumps(
            {
                "CFBundleIdentifier": "dev.example.mobile.share",
                "CFBundleDisplayName": "Share",
                "CFBundleShortVersionString": "3.2.1",
                "CFBundleVersion": "405",
                "CFBundleExecutable": "ShareExtension",
            },
            sort_keys=True,
        )
        executable = encrypted_macho(cryptid=1)
        framework = b"framework-binary"
        dylib = b"dylib-binary"
        payload = zip_bytes(
            [
                ("Payload/Example.app/Info.plist", main_plist),
                ("Payload/Example.app/ExampleBin", executable),
                (
                    "Payload/Example.app/Frameworks/Telemetry.framework/Telemetry",
                    framework,
                ),
                ("Payload/Example.app/Frameworks/libHelper.dylib", dylib),
                (
                    "Payload/Example.app/PlugIns/Share.appex/Info.plist",
                    extension_plist,
                ),
                (
                    "Payload/Example.app/PlugIns/Share.appex/ShareExtension",
                    b"extension-binary",
                ),
                (
                    "Payload/Example.app/_CodeSignature/CodeResources",
                    b"code-resources",
                ),
                ("Payload/Example.app/embedded.mobileprovision", b"profile"),
            ]
        )

        first = self.analyse(payload, artifact_format="ios_ipa")
        second = self.analyse(payload, artifact_format="ios_ipa")

        self.assertEqual(first.status, "complete")
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.to_dict()["schema_version"], MOBILE_METADATA_SCHEMA)
        app = first.application
        self.assertEqual(app["bundle_id"], "dev.example.mobile")
        self.assertEqual(app["display_name"], "Example Mobile")
        self.assertEqual(app["version"], "3.2.1")
        self.assertEqual(app["build_version"], "405")
        self.assertEqual(app["minimum_os"], "17.0")
        self.assertEqual(app["executable"], "ExampleBin")
        self.assertEqual(
            app["executable_path"], "Payload/Example.app/ExampleBin"
        )
        self.assertEqual(app["url_schemes"], ("example", "example-auth"))
        self.assertEqual(
            app["permissions"]["usage_description_keys"],
            ("NSCameraUsageDescription", "NSUserTrackingUsageDescription"),
        )
        self.assertNotIn("private prose", canonical_json(first.to_dict()))
        self.assertNotIn("also private prose", canonical_json(first.to_dict()))
        self.assertFalse(app["ats"]["allows_arbitrary_loads"])
        self.assertTrue(app["ats"]["allows_arbitrary_loads_in_web_content"])
        self.assertEqual(app["ats"]["exception_domains"], ("api.example.dev",))
        self.assertEqual(
            app["background_modes"], ("fetch", "remote-notification")
        )
        self.assertEqual(
            app["device_families"],
            (
                {"code": 1, "label": "iphone-ipod"},
                {"code": 2, "label": "ipad"},
            ),
        )

        self.assertEqual(len(first.extensions), 1)
        self.assertEqual(first.extensions[0]["bundle_id"], "dev.example.mobile.share")
        self.assertEqual(
            [item["path"] for item in first.frameworks],
            ["Payload/Example.app/Frameworks/Telemetry.framework"],
        )
        native_by_path = {item["path"]: item for item in first.native_libraries}
        self.assertEqual(len(native_by_path), 2)
        framework_path = (
            "Payload/Example.app/Frameworks/Telemetry.framework/Telemetry"
        )
        self.assertEqual(
            native_by_path[framework_path]["evidence"]["sha256"],
            hashlib.sha256(framework).hexdigest(),
        )
        self.assertEqual(
            native_by_path[framework_path]["evidence"]["digest_scope"],
            "full-member",
        )
        source = first.metadata_documents[0]["evidence"]
        self.assertEqual(source["path"], "Payload/Example.app/Info.plist")
        self.assertEqual(source["sha256"], hashlib.sha256(main_plist).hexdigest())
        self.assertEqual(first.security["signing"]["status"], "evidence-present")
        self.assertEqual(first.security["signing"]["validation"], "not-performed")
        self.assertEqual(
            first.security["main_executable_encryption"]["status"], "encrypted"
        )
        self.assertEqual(first.dex_files, ())

    def test_ipa_does_not_invent_signing_or_encryption_status(self) -> None:
        info = plistlib.dumps(
            {
                "CFBundleIdentifier": "dev.example.unsigned",
                "CFBundleExecutable": "App",
            }
        )
        payload = zip_bytes(
            [
                ("Payload/App.app/Info.plist", info),
                ("Payload/App.app/App", b"not-a-mach-o"),
            ]
        )

        result = self.analyse(payload, artifact_format="ios_ipa")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.security["signing"]["status"], "unknown")
        self.assertEqual(
            result.security["archive_member_encryption"]["status"], "unknown"
        )
        self.assertEqual(
            result.security["main_executable_encryption"]["status"], "unknown"
        )
        self.assertIn("signing-status-not-determined", result.gaps)
        self.assertIn("main-executable-encryption-not-determined", result.gaps)

    def test_apk_inventory_reports_only_trustworthy_archive_structure(self) -> None:
        manifest = b"\x03\x00\x08\x00binary-android-xml"
        dex_one = b"dex\n039\x00primary"
        dex_two = b"dex\n039\x00secondary"
        native = b"\x7fELFandroid-library"
        signature = b"signature-container"
        payload = zip_bytes(
            [
                ("AndroidManifest.xml", manifest),
                ("classes.dex", dex_one),
                ("classes2.dex", dex_two),
                ("lib/arm64-v8a/libexample.so", native),
                ("META-INF/EXAMPLE.RSA", signature),
                ("res/resources.arsc", b"compiled-resources"),
            ]
        )

        result = self.analyse(payload, artifact_format="android_apk")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.platform, "android")
        self.assertEqual(result.packaging, "apk")
        self.assertEqual(result.application["bundle_id"], None)
        self.assertEqual(result.application["permissions"]["status"], "unknown")
        self.assertEqual(len(result.metadata_documents), 1)
        document = result.metadata_documents[0]
        self.assertFalse(document["parsed"])
        self.assertEqual(document["evidence"]["path"], "AndroidManifest.xml")
        self.assertEqual(
            document["evidence"]["sha256"], hashlib.sha256(manifest).hexdigest()
        )
        self.assertEqual(
            [item["path"] for item in result.dex_files],
            ["classes.dex", "classes2.dex"],
        )
        self.assertTrue(
            all(item["evidence"]["sha256"] for item in result.dex_files)
        )
        self.assertEqual(result.native_libraries[0]["abi"], "arm64-v8a")
        self.assertEqual(
            result.native_libraries[0]["classification_basis"],
            "elf-magic-and-canonical-path",
        )
        self.assertEqual(result.dex_files[0]["kind"], "android-dex")
        self.assertEqual(
            result.dex_files[0]["classification_basis"],
            "dex-magic-and-canonical-path",
        )
        self.assertEqual(
            result.native_libraries[0]["evidence"]["sha256"],
            hashlib.sha256(native).hexdigest(),
        )
        self.assertEqual(result.security["signing"]["status"], "evidence-present")
        self.assertEqual(result.security["signing"]["validation"], "not-performed")
        self.assertIn(
            "android-manifest-permissions-and-components-not-decoded", result.gaps
        )
        self.assertIn("dex-bytecode-not-decompiled", result.gaps)

    def test_aab_inventory_reports_modules_dex_and_native_library_paths(self) -> None:
        payload = zip_bytes(
            [
                ("BundleConfig.pb", b"protobuf-config"),
                ("base/manifest/AndroidManifest.xml", b"base-protobuf"),
                ("feature/manifest/AndroidManifest.xml", b"feature-protobuf"),
                ("base/dex/classes.dex", b"dex\n039\x00base"),
                ("feature/dex/classes2.dex", b"dex\n039\x00feature"),
                ("feature/lib/x86_64/libfeature.so", b"\x7fELFfeature"),
            ]
        )

        result = self.analyse(payload, artifact_format="android_app_bundle")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.packaging, "aab")
        self.assertEqual(
            [item["name"] for item in result.android_modules], ["base", "feature"]
        )
        self.assertEqual(
            [(item["module"], item["path"]) for item in result.dex_files],
            [
                ("base", "base/dex/classes.dex"),
                ("feature", "feature/dex/classes2.dex"),
            ],
        )
        self.assertEqual(result.native_libraries[0]["module"], "feature")
        self.assertEqual(result.native_libraries[0]["abi"], "x86_64")
        self.assertIn("aab-protobuf-metadata-not-decoded", result.gaps)

    def test_duplicate_hostile_paths_and_document_byte_limit_fail_closed(self) -> None:
        oversized = plistlib.dumps(
            {"CFBundleIdentifier": "dev.example." + ("x" * 512)}
        )
        payload = zip_bytes(
            [
                ("Payload/App.app/Info.plist", oversized),
                ("Payload/App.app/Frameworks/libSame.dylib", b"first"),
                ("Payload/App.app/Frameworks/libSame.dylib", b"second"),
                ("../outside", b"must-not-extract"),
            ]
        )
        limits = MobileMetadataLimits(max_metadata_document_bytes=128)

        result = self.analyse(
            payload,
            artifact_format="ios_ipa",
            limits=limits,
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "metadata-document-byte-limit")
        self.assertEqual(result.metadata_documents, ())
        reasons = {item["reason"] for item in result.skipped}
        self.assertIn("metadata-document-byte-limit", reasons)
        self.assertIn("duplicate-member-path", reasons)
        self.assertIn("ambiguous-member-path", reasons)
        unsafe = next(
            item for item in result.skipped if item["reason"] == "ambiguous-member-path"
        )
        self.assertIsNone(unsafe["path"])
        self.assertRegex(unsafe["path_sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse((self.root / "outside").exists())

    def test_archive_entry_preflight_limit_is_deterministic_and_bounded(self) -> None:
        payload = zip_bytes(
            [
                ("AndroidManifest.xml", b"manifest"),
                ("classes.dex", b"dex\n039\x00"),
            ]
        )
        limits = MobileMetadataLimits(max_archive_entries=1)

        result = self.analyse(
            payload,
            artifact_format="android_apk",
            limits=limits,
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "archive-entry-limit")
        self.assertEqual(result.entries_seen, 0)
        self.assertEqual(result.bytes_read, 0)
        self.assertEqual(result.dex_files, ())

    def test_forged_eocd_entry_count_is_rejected_before_zipfile_allocation(
        self,
    ) -> None:
        forged = bytearray(
            zip_bytes(
                [
                    ("AndroidManifest.xml", b"manifest"),
                    ("classes.dex", b"dex\n039\x00"),
                ]
            )
        )
        eocd = forged.rfind(b"PK\x05\x06")
        self.assertGreaterEqual(eocd, 0)
        struct.pack_into("<H", forged, eocd + 8, 1)
        struct.pack_into("<H", forged, eocd + 10, 1)
        source = self.root / "forged-count.apk"
        source.write_bytes(forged)

        with mock.patch(
            "resurgam.intelligence.mobile_metadata.zipfile.ZipFile",
            side_effect=AssertionError("zipfile must not see forged count"),
        ):
            result = analyse_mobile_artifact(
                source,
                artifact_sha256=hashlib.sha256(forged).hexdigest(),
                artifact_format="android_apk",
            )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.stop_reason, "archive-preflight-error:ValueError")
        self.assertEqual(result.entries_seen, 0)

    def test_lzma_member_is_not_decompressed(self) -> None:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_LZMA) as archive:
            archive.writestr("classes.dex", b"dex\n039\x00payload")

        result = self.analyse(output.getvalue(), artifact_format="android_apk")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.bytes_read, 0)
        self.assertEqual(result.dex_files[0]["kind"], "android-dex-path-candidate")
        self.assertEqual(
            result.dex_files[0]["evidence"]["digest_unavailable_reason"],
            "unsupported-compression",
        )

    def test_failed_decompression_keeps_declared_size_charged(self) -> None:
        dex = b"dex\n039\x00corrupt-me"
        corrupted = bytearray(zip_bytes([("classes.dex", dex)]))
        local = corrupted.find(b"PK\x03\x04")
        name_size, extra_size = struct.unpack_from("<HH", corrupted, local + 26)
        data_offset = local + 30 + name_size + extra_size
        corrupted[data_offset + len(dex) - 1] ^= 0xFF

        result = self.analyse(bytes(corrupted), artifact_format="android_apk")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.bytes_read, len(dex))
        self.assertIsNone(result.dex_files[0]["evidence"]["sha256"])
        self.assertRegex(
            result.dex_files[0]["evidence"]["digest_unavailable_reason"],
            r"^member-read-error:",
        )

    def test_regular_and_symlink_duplicate_are_both_ambiguous(self) -> None:
        output = io.BytesIO()
        regular = zipfile.ZipInfo("AndroidManifest.xml", date_time=_ZIP_TIMESTAMP)
        regular.create_system = 3
        regular.external_attr = (stat.S_IFREG | 0o644) << 16
        link = zipfile.ZipInfo("AndroidManifest.xml", date_time=_ZIP_TIMESTAMP)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(output, "w") as archive:
                archive.writestr(regular, b"manifest")
                archive.writestr(link, b"elsewhere")
                archive.writestr("classes.dex", b"dex\n039\x00")

        result = self.analyse(output.getvalue(), artifact_format="android_apk")

        duplicate_skips = [
            item for item in result.skipped if item["reason"] == "duplicate-member-path"
        ]
        self.assertEqual(len(duplicate_skips), 2)
        self.assertEqual(result.metadata_documents, ())
        self.assertIn("android-manifest-member-unavailable", result.gaps)

    def test_nested_result_state_is_frozen_and_to_dict_returns_fresh_state(self) -> None:
        payload = zip_bytes([("AndroidManifest.xml", b"manifest")])
        result = self.analyse(payload, artifact_format="android_apk")

        with self.assertRaises(TypeError):
            result.application["bundle_id"] = "mutated"
        with self.assertRaises(TypeError):
            result.application["permissions"]["status"] = "mutated"
        with self.assertRaises(AttributeError):
            result.metadata_documents.append({})

        first = result.to_dict()
        first["application"]["bundle_id"] = "changed-copy"
        first["metadata_documents"][0]["evidence"]["path"] = "changed-copy"
        second = result.to_dict()
        self.assertIsNone(second["application"]["bundle_id"])
        self.assertEqual(
            second["metadata_documents"][0]["evidence"]["path"],
            "AndroidManifest.xml",
        )

    def test_skipped_records_are_bounded_and_omissions_are_explicit(self) -> None:
        payload = zip_bytes(
            [
                ("../one", b"one"),
                ("../two", b"two"),
                ("../three", b"three"),
                ("AndroidManifest.xml", b"manifest"),
            ]
        )

        result = self.analyse(
            payload,
            artifact_format="android_apk",
            limits=MobileMetadataLimits(max_skipped_records=1),
        )

        self.assertEqual(len(result.skipped), 1)
        self.assertEqual(result.skipped_records_omitted, 2)
        self.assertEqual(result.counts["skipped_records_omitted"], 2)
        self.assertIn("skipped-record-limit", result.limits_hit)
        self.assertEqual(tuple(sorted(result.limits_hit)), result.limits_hit)
        self.assertEqual(result.to_dict()["skipped_records_omitted"], 2)

    def test_path_candidates_are_not_claimed_as_dex_or_native_binaries(self) -> None:
        payload = zip_bytes(
            [
                ("AndroidManifest.xml", b"manifest"),
                ("classes10.dex", b"not-dex"),
                ("lib/x86/libfake.so", b"not-elf"),
            ]
        )

        result = self.analyse(payload, artifact_format="android_apk")

        self.assertEqual(result.dex_files[0]["kind"], "android-dex-path-candidate")
        self.assertEqual(
            result.dex_files[0]["classification_basis"], "canonical-archive-path"
        )
        self.assertEqual(
            result.native_libraries[0]["kind"],
            "android-native-library-path-candidate",
        )
        self.assertEqual(
            result.native_libraries[0]["classification_basis"],
            "canonical-archive-path",
        )

    def test_binary_plist_object_count_is_preflighted_before_plistlib(self) -> None:
        binary = bytearray(
            plistlib.dumps(
                {"CFBundleIdentifier": "dev.example.binary"},
                fmt=plistlib.FMT_BINARY,
                sort_keys=True,
            )
        )
        binary[-24:-16] = (100_001).to_bytes(8, "big")
        payload = zip_bytes([("Payload/App.app/Info.plist", bytes(binary))])

        with mock.patch(
            "resurgam.intelligence.mobile_metadata.plistlib.loads",
            side_effect=AssertionError("plistlib must not parse forged object count"),
        ):
            result = self.analyse(payload, artifact_format="ios_ipa")

        self.assertEqual(result.status, "partial")
        self.assertFalse(result.metadata_documents[0]["parsed"])
        self.assertEqual(
            result.metadata_documents[0]["diagnostic"],
            "binary-plist-object-count-limit",
        )

    def test_xml_plist_entity_declarations_are_rejected_before_parsing(self) -> None:
        ordinary = plistlib.dumps(
            {"CFBundleIdentifier": "dev.example.xml"}, sort_keys=True
        )
        hostile = ordinary.replace(
            b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            b'<!DOCTYPE plist [<!ENTITY injected "value">]>',
        )
        payload = zip_bytes([("Payload/App.app/Info.plist", hostile)])

        with mock.patch(
            "resurgam.intelligence.mobile_metadata.plistlib.loads",
            side_effect=AssertionError("plistlib must not parse entity declarations"),
        ):
            result = self.analyse(payload, artifact_format="ios_ipa")

        document = result.metadata_documents[0]
        self.assertFalse(document["parsed"])
        self.assertEqual(document["diagnostic"], "xml-plist-declarations-unsupported")
        self.assertEqual(document["parser"]["schema_validation"], "not-performed")

    def test_deadline_is_enforced_during_preflight(self) -> None:
        payload = zip_bytes([("AndroidManifest.xml", b"manifest")])
        source = self.root / "timeout.apk"
        source.write_bytes(payload)
        calls = 0

        def clock() -> float:
            nonlocal calls
            calls += 1
            return 0.0 if calls == 1 else 100.0

        result = analyse_mobile_artifact(
            source,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            artifact_format="android_apk",
            limits=MobileMetadataLimits(timeout_seconds=1.0),
            monotonic=clock,
        )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.stop_reason, "timeout")
        self.assertEqual(result.bytes_read, 0)

    def test_limits_and_input_contract_reject_unsafe_values(self) -> None:
        with self.assertRaisesRegex(ValueError, "max_path_bytes"):
            MobileMetadataLimits(max_path_bytes=4097)
        with self.assertRaisesRegex(ValueError, "max_metadata_document_bytes"):
            MobileMetadataLimits(
                max_member_bytes=64,
                max_metadata_document_bytes=65,
                max_macho_command_bytes=64,
            )

        source = self.root / "fixture.apk"
        payload = zip_bytes([("AndroidManifest.xml", b"manifest")])
        source.write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "artifact_sha256"):
            analyse_mobile_artifact(
                source,
                artifact_sha256="not-a-digest",
                artifact_format="android_apk",
            )
        with self.assertRaisesRegex(ValueError, "artifact_format"):
            analyse_mobile_artifact(
                source,
                artifact_sha256=hashlib.sha256(payload).hexdigest(),
                artifact_format="zip",
            )


if __name__ == "__main__":
    unittest.main()
