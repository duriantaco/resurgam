from __future__ import annotations

import hashlib
import os
import plistlib
import stat
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from resurgam.intelligence.artifacts import ArtifactStore, inspect_artifact


class IntelligenceArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = ArtifactStore(self.root / "artifacts")

    def test_content_addressing_is_idempotent_and_read_only(self) -> None:
        source = self.root / "sample.bin"
        source.write_bytes(b"\x7fELF" + bytes([2, 1]) + bytes(12) + b"\x3e\x00")

        first = self.store.ingest(source)
        second = self.store.ingest(source)

        self.assertEqual(first.sha256, hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(first.stored_path, second.stored_path)
        self.assertEqual(first.format, "elf")
        self.assertEqual(first.architecture, "x86-64")
        self.assertEqual(first.stored_path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.store.resolve(first.sha256), first.stored_path)

    def test_artifact_size_is_enforced_while_streaming(self) -> None:
        source = self.root / "large.bin"
        source.write_bytes(b"x" * 17)
        store = ArtifactStore(self.root / "small-store", max_artifact_bytes=16)

        with self.assertRaisesRegex(ValueError, "byte limit"):
            store.ingest(source)

    def test_store_rejects_a_symlink_root(self) -> None:
        destination = self.root / "elsewhere"
        destination.mkdir()
        link = self.root / "linked-store"
        link.symlink_to(destination, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "not a real directory"):
            ArtifactStore(link)

    def test_mobile_and_container_archives_are_identified_without_extraction(
        self,
    ) -> None:
        apk = self.root / "application.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex\n039\x00")
            archive.writestr("classes2.dex", b"dex\n039\x00")
            archive.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF")
            archive.writestr("META-INF/DEMO.RSA", b"signature")
        ipa = self.root / "application.ipa"
        with zipfile.ZipFile(ipa, "w") as archive:
            archive.writestr(
                "Payload/Demo.app/Info.plist",
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "dev.example.demo",
                        "CFBundleShortVersionString": "1.2.3",
                        "MinimumOSVersion": "16.0",
                    }
                ),
            )
            archive.writestr(
                "Payload/Demo.app/Frameworks/Demo.framework/Demo",
                b"native",
            )
        oci = self.root / "image.zip"
        with zipfile.ZipFile(oci, "w") as archive:
            archive.writestr("index.json", b"{}")
            archive.writestr("blobs/sha256/" + ("a" * 64), b"blob")

        apk_result = inspect_artifact(apk)
        ipa_result = inspect_artifact(ipa)
        self.assertEqual(apk_result.format, "android_apk")
        self.assertEqual(apk_result.properties["dex_file_count"], 2)
        self.assertEqual(apk_result.properties["native_abis"], ["arm64-v8a"])
        self.assertEqual(apk_result.properties["native_library_count"], 1)
        self.assertEqual(apk_result.properties["v1_signature_file_count"], 1)
        self.assertEqual(ipa_result.format, "ios_ipa")
        self.assertEqual(ipa_result.properties["framework_count"], 1)
        self.assertEqual(
            ipa_result.properties["bundle_metadata"]["CFBundleIdentifier"],
            "dev.example.demo",
        )
        self.assertEqual(inspect_artifact(oci).format, "oci_image_archive")

    def test_wheel_core_metadata_and_dependencies_are_identified(self) -> None:
        wheel = self.root / "demo-1.2.3-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr(
                "demo-1.2.3.dist-info/METADATA",
                (
                    "Metadata-Version: 2.4\n"
                    "Name: demo\n"
                    "Version: 1.2.3\n"
                    "Requires-Python: >=3.11\n"
                    "Requires-Dist: dependency>=2\n"
                    "\n"
                ),
            )
            archive.writestr(
                "demo-1.2.3.dist-info/WHEEL",
                "Wheel-Version: 1.0\nTag: py3-none-any\n\n",
            )

        result = inspect_artifact(wheel)

        self.assertEqual(result.format, "python_wheel")
        self.assertEqual(result.properties["name"], "demo")
        self.assertEqual(result.properties["version"], "1.2.3")
        self.assertEqual(result.properties["requires_python"], ">=3.11")
        self.assertEqual(result.properties["requires_dist"], ["dependency>=2"])
        self.assertEqual(result.properties["tags"], ["py3-none-any"])

    def test_wasm_dex_javascript_and_firmware_are_distinguished(self) -> None:
        samples = {
            "module.wasm": (b"\x00asm\x01\x00\x00\x00", "wasm"),
            "classes.dex": (b"dex\n039\x00", "android_dex"),
            "bundle.js": (b"console.log('ok');\n", "javascript"),
            "router.img": (b"\x00\x01firmware", "firmware_image"),
        }
        for name, (content, expected) in samples.items():
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(content)
                self.assertEqual(inspect_artifact(path).format, expected)

    def test_real_oci_and_docker_tar_archives_are_identified(self) -> None:
        oci = self.root / "oci-image.tar"
        with tarfile.open(oci, "w") as archive:
            for name, content in {
                "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                "index.json": b"{}",
                "blobs/sha256/" + ("a" * 64): b"blob",
            }.items():
                source = self.root / ("source-" + str(len(name)))
                source.write_bytes(content)
                archive.add(source, arcname=name)
        docker = self.root / "docker-image.tar"
        with tarfile.open(docker, "w") as archive:
            for name, content in {
                "manifest.json": b"[]",
                "abc/layer.tar": b"layer",
            }.items():
                source = self.root / ("source-" + str(len(name)))
                source.write_bytes(content)
                archive.add(source, arcname=name)

        self.assertEqual(inspect_artifact(oci).format, "oci_image_archive")
        self.assertEqual(inspect_artifact(docker).format, "docker_image_archive")

    def test_corrupt_existing_object_is_detected(self) -> None:
        source = self.root / "sample.txt"
        source.write_text("trusted", encoding="utf-8")
        artifact = self.store.ingest(source)
        artifact.stored_path.chmod(0o600)
        artifact.stored_path.write_text("corrupt", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "integrity"):
            self.store.resolve(artifact.sha256)

    def test_non_regular_source_is_rejected(self) -> None:
        directory = self.root / "directory"
        directory.mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.store.ingest(directory)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFOs")
    def test_fifo_source_is_rejected_without_reading(self) -> None:
        fifo = self.root / "input.fifo"
        os.mkfifo(fifo)
        self.addCleanup(
            lambda: fifo.unlink() if fifo.exists() else None,
        )
        status = fifo.lstat()
        self.assertTrue(stat.S_ISFIFO(status.st_mode))
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.store.ingest(fifo)


if __name__ == "__main__":
    unittest.main()
