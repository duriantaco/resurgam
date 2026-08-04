from __future__ import annotations

import hashlib
import io
import json
import stat
import tarfile
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from resurgam.intelligence.container_images import (
    CONTAINER_INVENTORY_SCHEMA,
    ContainerInventoryLimits,
    ContainerInventoryResult,
    analyse_container_archive,
)


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.mode = stat.S_IFREG | 0o644
            member.mtime = 0
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return output.getvalue()


def _descriptor(payload: bytes, media_type: str) -> dict[str, object]:
    return {
        "mediaType": media_type,
        "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
    }


def _extended_metadata_tar(kind: str) -> bytes:
    output = io.BytesIO()
    if kind == "g":
        with tarfile.open(
            fileobj=output,
            mode="w",
            format=tarfile.PAX_FORMAT,
            pax_headers={"comment": "g" * 256},
        ) as archive:
            member = tarfile.TarInfo("payload")
            member.size = 1
            archive.addfile(member, io.BytesIO(b"x"))
    elif kind == "x":
        with tarfile.open(
            fileobj=output, mode="w", format=tarfile.PAX_FORMAT
        ) as archive:
            member = tarfile.TarInfo("payload")
            member.pax_headers = {"comment": "x" * 256}
            member.size = 1
            archive.addfile(member, io.BytesIO(b"x"))
    elif kind == "L":
        with tarfile.open(
            fileobj=output, mode="w", format=tarfile.GNU_FORMAT
        ) as archive:
            member = tarfile.TarInfo("n" * 256)
            member.size = 1
            archive.addfile(member, io.BytesIO(b"x"))
    elif kind == "K":
        with tarfile.open(
            fileobj=output, mode="w", format=tarfile.GNU_FORMAT
        ) as archive:
            member = tarfile.TarInfo("link")
            member.type = tarfile.SYMTYPE
            member.linkname = "target/" + ("k" * 256)
            archive.addfile(member)
    else:  # pragma: no cover - test helper contract
        raise AssertionError(kind)
    return output.getvalue()


def _oci_failure_tar(role: str, failure: str) -> bytes:
    normal_config = _json_bytes(
        {"architecture": "amd64", "os": "linux", "config": {}}
    )
    config_payload = b"{" if role == "config" and failure == "malformed" else normal_config
    config_digest = "sha256:" + hashlib.sha256(config_payload).hexdigest()
    if role == "config" and failure == "wrong-digest":
        config_digest = "sha256:" + ("0" * 64)
    config_descriptor: dict[str, object] = {
        "mediaType": "application/vnd.oci.image.config.v1+json",
        "digest": config_digest,
        "size": len(config_payload)
        + (1 if role == "config" and failure == "wrong-size" else 0),
    }
    normal_manifest = _json_bytes(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": config_descriptor,
            "layers": [],
        }
    )
    manifest_payload = (
        b"{" if role == "manifest" and failure == "malformed" else normal_manifest
    )
    manifest_digest = "sha256:" + hashlib.sha256(manifest_payload).hexdigest()
    if role == "manifest" and failure == "wrong-digest":
        manifest_digest = "sha256:" + ("1" * 64)
    manifest_descriptor: dict[str, object] = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": manifest_digest,
        "size": len(manifest_payload)
        + (1 if role == "manifest" and failure == "wrong-size" else 0),
    }
    entries = [
        ("oci-layout", _json_bytes({"imageLayoutVersion": "1.0.0"})),
        (
            "index.json",
            _json_bytes({"schemaVersion": 2, "manifests": [manifest_descriptor]}),
        ),
    ]
    if not (role == "manifest" and failure == "missing"):
        entries.append(("blobs/sha256/" + manifest_digest.split(":", 1)[1], manifest_payload))
    if not (role == "config" and failure == "missing"):
        entries.append(("blobs/sha256/" + config_digest.split(":", 1)[1], config_payload))
    return _tar_bytes(entries)


class ContainerImageMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.number = 0

    def analyse(
        self,
        payload: bytes,
        artifact_format: str,
        *,
        limits: ContainerInventoryLimits | None = None,
    ) -> ContainerInventoryResult:
        self.number += 1
        source = self.root / f"image-{self.number}.tar"
        source.write_bytes(payload)
        return analyse_container_archive(
            source,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            artifact_format=artifact_format,  # type: ignore[arg-type]
            limits=limits,
        )

    def test_docker_save_reports_runtime_and_layer_metadata_without_env_values(
        self,
    ) -> None:
        layer = b"bounded-layer-fixture"
        diff_id = "sha256:" + hashlib.sha256(layer).hexdigest()
        config = _json_bytes(
            {
                "architecture": "amd64",
                "os": "linux",
                "created": "2026-08-03T00:00:00Z",
                "config": {
                    "Entrypoint": ["/usr/bin/demo"],
                    "Cmd": ["serve", "--port", "8080"],
                    "Env": ["PATH=/usr/bin", "API_TOKEN=do-not-expose"],
                    "WorkingDir": "/srv/demo",
                    "User": "65532:65532",
                    "ExposedPorts": {"8080/tcp": {}},
                    "Volumes": {"/data": {}},
                },
                "rootfs": {"type": "layers", "diff_ids": [diff_id]},
            }
        )
        config_hash = hashlib.sha256(config).hexdigest()
        manifest = _json_bytes(
            [
                {
                    "Config": f"{config_hash}.json",
                    "RepoTags": ["example/demo:1.0"],
                    "Layers": ["layer-one/layer.tar"],
                }
            ]
        )
        payload = _tar_bytes(
            [
                ("layer-one/layer.tar", layer),
                ("manifest.json", manifest),
                (f"{config_hash}.json", config),
            ]
        )

        result = self.analyse(payload, "docker_image_archive")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.to_dict()["schema_version"], CONTAINER_INVENTORY_SCHEMA)
        self.assertEqual(result.counts["images"], 1)
        image = result.images[0]
        self.assertEqual(image.references, ("example/demo:1.0",))
        self.assertEqual(image.image_digest, f"sha256:{config_hash}")
        self.assertEqual(image.architecture, "amd64")
        self.assertEqual(image.os, "linux")
        self.assertEqual(image.entrypoint, ("/usr/bin/demo",))
        self.assertEqual(image.cmd, ("serve", "--port", "8080"))
        self.assertEqual(image.env_keys, ("API_TOKEN", "PATH"))
        self.assertEqual(image.working_dir, "/srv/demo")
        self.assertEqual(image.user, "65532:65532")
        self.assertEqual(image.ports, ("8080/tcp",))
        self.assertEqual(image.volumes, ("/data",))
        self.assertEqual(image.layers[0].digest, diff_id)
        self.assertEqual(image.layers[0].digest_basis, "rootfs-diff-id")
        self.assertEqual(image.layers[0].archive_member_size, len(layer))
        rendered = json.dumps(result.to_dict(), sort_keys=True)
        self.assertNotIn("do-not-expose", rendered)
        self.assertIn("rootfs-filesystem-not-projected", rendered)
        self.assertIn("installed-package-inventory-not-derived", rendered)
        self.assertIn("layer-content-digest-not-verified", rendered)
        self.assertNotIn(
            "command-secret-redacted",
            {item.code for item in result.diagnostics},
        )

    def test_command_credentials_are_redacted_before_result_and_digest(self) -> None:
        secrets = (
            "entrypoint-secret",
            "inline-secret",
            "following-secret",
            "cmd-secret",
        )
        config = _json_bytes(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "Entrypoint": [
                        "/usr/bin/demo",
                        f"API_TOKEN={secrets[0]}",
                        f"--password={secrets[1]}",
                        "--client-secret",
                        secrets[2],
                    ],
                    "Cmd": [
                        "serve",
                        "--token",
                        secrets[3],
                        "--port=8080",
                        "MODE=production",
                    ],
                },
            }
        )
        config_hash = hashlib.sha256(config).hexdigest()
        manifest = _json_bytes(
            [
                {
                    "Config": f"{config_hash}.json",
                    "RepoTags": ["example/redaction:1"],
                    "Layers": [],
                }
            ]
        )
        payload = _tar_bytes(
            [("manifest.json", manifest), (f"{config_hash}.json", config)]
        )

        result = self.analyse(payload, "docker_image_archive")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "sensitive-command-redaction")
        self.assertEqual(result.counts["redacted_command_values"], 4)
        self.assertEqual(
            result.images[0].entrypoint,
            (
                "/usr/bin/demo",
                "API_TOKEN=<redacted>",
                "--password=<redacted>",
                "--client-secret",
                "<redacted>",
            ),
        )
        self.assertEqual(
            result.images[0].cmd,
            (
                "serve",
                "--token",
                "<redacted>",
                "--port=8080",
                "MODE=production",
            ),
        )
        diagnostics = [
            item
            for item in result.diagnostics
            if item.code == "command-secret-redacted"
        ]
        self.assertEqual(len(diagnostics), 4)
        rendered = json.dumps(
            {"result": result.to_dict(), "result_digest": result.digest},
            sort_keys=True,
        )
        for secret in secrets:
            self.assertNotIn(secret, rendered)

    def test_benign_command_assignments_and_flags_remain_unchanged(self) -> None:
        config = _json_bytes(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "Entrypoint": ["python3", "-m", "demo"],
                    "Cmd": ["serve", "--port=8080", "MODE=production"],
                },
            }
        )
        config_hash = hashlib.sha256(config).hexdigest()
        manifest = _json_bytes(
            [
                {
                    "Config": f"{config_hash}.json",
                    "RepoTags": [],
                    "Layers": [],
                }
            ]
        )
        result = self.analyse(
            _tar_bytes(
                [("manifest.json", manifest), (f"{config_hash}.json", config)]
            ),
            "docker_image_archive",
        )

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.images[0].entrypoint, ("python3", "-m", "demo"))
        self.assertEqual(
            result.images[0].cmd,
            ("serve", "--port=8080", "MODE=production"),
        )
        self.assertNotIn(
            "command-secret-redacted",
            {item.code for item in result.diagnostics},
        )

    def test_oci_layout_follows_descriptors_and_preserves_layer_order(self) -> None:
        config = _json_bytes(
            {
                "architecture": "arm64",
                "os": "linux",
                "variant": "v8",
                "created": "2026-08-03T01:02:03Z",
                "config": {
                    "Entrypoint": ["python3", "-m", "demo"],
                    "Cmd": ["--listen", "0.0.0.0:8000"],
                    "Env": ["PYTHONUNBUFFERED=1"],
                    "ExposedPorts": {"8000/tcp": {}},
                },
            }
        )
        layer_one = b"first-layer"
        layer_two = b"second-layer"
        config_descriptor = _descriptor(
            config, "application/vnd.oci.image.config.v1+json"
        )
        layer_descriptors = [
            _descriptor(layer_one, "application/vnd.oci.image.layer.v1.tar"),
            _descriptor(layer_two, "application/vnd.oci.image.layer.v1.tar+gzip"),
        ]
        manifest = _json_bytes(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": config_descriptor,
                "layers": layer_descriptors,
            }
        )
        manifest_descriptor = _descriptor(
            manifest, "application/vnd.oci.image.manifest.v1+json"
        )
        manifest_descriptor["annotations"] = {
            "org.opencontainers.image.ref.name": "demo:latest"
        }
        index = _json_bytes({"schemaVersion": 2, "manifests": [manifest_descriptor]})
        layout = _json_bytes({"imageLayoutVersion": "1.0.0"})
        entries = [("oci-layout", layout), ("index.json", index)]
        for blob in (config, manifest, layer_one, layer_two):
            entries.append(("blobs/sha256/" + hashlib.sha256(blob).hexdigest(), blob))

        result = self.analyse(_tar_bytes(entries), "oci_image_archive")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.layout_version, "1.0.0")
        image = result.images[0]
        self.assertEqual(image.layout, "oci-image-layout")
        self.assertEqual(image.references, ("demo:latest",))
        self.assertEqual(image.image_digest, manifest_descriptor["digest"])
        self.assertEqual(image.config_digest, config_descriptor["digest"])
        self.assertEqual((image.architecture, image.os, image.variant), ("arm64", "linux", "v8"))
        self.assertEqual(
            tuple(layer.digest for layer in image.layers),
            tuple(item["digest"] for item in layer_descriptors),
        )
        self.assertEqual(
            tuple(layer.ordinal for layer in image.layers),
            (0, 1),
        )
        self.assertEqual(image.layers[0].declared_size, len(layer_one))
        self.assertEqual(image.layers[1].archive_member_size, len(layer_two))

    def test_layer_output_limit_is_explicit_and_deterministic(self) -> None:
        config = _json_bytes({"architecture": "amd64", "os": "linux", "config": {}})
        config_hash = hashlib.sha256(config).hexdigest()
        manifest = _json_bytes(
            [
                {
                    "Config": f"{config_hash}.json",
                    "RepoTags": [],
                    "Layers": ["one/layer.tar", "two/layer.tar"],
                }
            ]
        )
        payload = _tar_bytes(
            [
                ("manifest.json", manifest),
                (f"{config_hash}.json", config),
                ("one/layer.tar", b"one"),
                ("two/layer.tar", b"two"),
            ]
        )
        limits = ContainerInventoryLimits(max_layers_per_image=1)

        first = self.analyse(payload, "docker_image_archive", limits=limits)
        second = self.analyse(payload, "docker_image_archive", limits=limits)

        self.assertEqual(first.status, "partial")
        self.assertEqual(first.limits_hit, ("max_layers_per_image",))
        self.assertEqual(len(first.images[0].layers), 1)
        self.assertEqual(first.digest, second.digest)

    def test_invalid_or_ambiguous_required_metadata_fails_closed(self) -> None:
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            directory = tarfile.TarInfo("manifest.json")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            regular = tarfile.TarInfo("./manifest.json")
            regular.size = 2
            archive.addfile(regular, io.BytesIO(b"[]"))
        duplicate_manifest = output.getvalue()
        result = self.analyse(duplicate_manifest, "docker_image_archive")

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.stop_reason, "invalid-container-metadata")
        self.assertEqual(result.images, ())
        self.assertIn("duplicate-member-path", {item.code for item in result.diagnostics})

    def test_raw_tar_preflight_caps_all_extended_metadata_records(self) -> None:
        for type_flag in ("x", "g", "L", "K"):
            with self.subTest(type_flag=type_flag):
                payload = _extended_metadata_tar(type_flag)
                result = self.analyse(
                    payload,
                    "docker_image_archive",
                    limits=ContainerInventoryLimits(max_archive_metadata_bytes=32),
                )

                self.assertEqual(result.status, "failed")
                self.assertEqual(result.stop_reason, "archive-metadata-byte-limit")
                self.assertIn("max_archive_metadata_bytes", result.limits_hit)
                self.assertGreater(result.archive_metadata_bytes, 32)
                self.assertEqual(result.json_documents_read, 0)

    def test_raw_tar_preflight_applies_entry_and_declared_byte_limits(self) -> None:
        cases = (
            (
                _tar_bytes([("one", b"1"), ("two", b"2")]),
                ContainerInventoryLimits(max_archive_entries=1),
                "max_archive_entries",
                "archive-entry-limit",
            ),
            (
                _tar_bytes([("manifest.json", b"[]")]),
                ContainerInventoryLimits(max_archive_declared_bytes=1),
                "max_archive_declared_bytes",
                "archive-declared-byte-limit",
            ),
        )
        for payload, limits, limit_name, stop_reason in cases:
            with self.subTest(limit_name=limit_name):
                result = self.analyse(
                    payload, "docker_image_archive", limits=limits
                )

                self.assertEqual(result.status, "failed")
                self.assertEqual(result.stop_reason, stop_reason)
                self.assertIn(limit_name, result.limits_hit)
                self.assertEqual(result.json_documents_read, 0)

    def test_symlink_input_is_rejected_before_archive_parsing(self) -> None:
        payload = _tar_bytes([("manifest.json", b"[]")])
        target = self.root / "target.tar"
        target.write_bytes(payload)
        source = self.root / "linked.tar"
        source.symlink_to(target)

        result = analyse_container_archive(
            source,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            artifact_format="docker_image_archive",
        )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.stop_reason, "input-not-regular")
        self.assertEqual(result.archive_entries_seen, 0)
        self.assertEqual(result.json_documents_read, 0)
        self.assertIn("input-not-regular", {item.code for item in result.diagnostics})

    def test_oci_manifest_and_config_failures_are_diagnostic_and_fail_closed(
        self,
    ) -> None:
        for role in ("manifest", "config"):
            for failure, code_suffix in (
                ("missing", f"missing-{role}-blob"),
                ("malformed", f"malformed-{role}-blob"),
                ("wrong-digest", f"{role}-digest-mismatch"),
                ("wrong-size", f"{role}-size-mismatch"),
            ):
                with self.subTest(role=role, failure=failure):
                    result = self.analyse(
                        _oci_failure_tar(role, failure), "oci_image_archive"
                    )

                    self.assertEqual(result.status, "failed")
                    self.assertEqual(result.stop_reason, "no-valid-container-images")
                    self.assertEqual(result.images, ())
                    codes = {item.code for item in result.diagnostics}
                    self.assertIn(code_suffix, codes)
                    self.assertIn("no-valid-images", codes)

    def test_json_byte_limit_and_result_immutability(self) -> None:
        config = _json_bytes({"architecture": "amd64", "os": "linux", "config": {}})
        config_hash = hashlib.sha256(config).hexdigest()
        manifest = _json_bytes(
            [{"Config": f"{config_hash}.json", "RepoTags": [], "Layers": []}]
        )
        payload = _tar_bytes(
            [("manifest.json", manifest), (f"{config_hash}.json", config)]
        )
        limited = self.analyse(
            payload,
            "docker_image_archive",
            limits=ContainerInventoryLimits(
                max_json_bytes=16,
                max_total_json_bytes=32,
            ),
        )
        self.assertEqual(limited.status, "failed")
        self.assertIn("max_json_bytes", limited.limits_hit)

        result = self.analyse(payload, "docker_image_archive")
        with self.assertRaises(FrozenInstanceError):
            result.images[0].os = "windows"  # type: ignore[misc]
        detached = result.to_dict()
        detached["images"][0]["runtime"]["env_keys"].append("MUTATED")
        self.assertEqual(result.images[0].env_keys, ())


if __name__ == "__main__":
    unittest.main()
