from __future__ import annotations

import hashlib
import io
import json
import stat
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from resurgam.intelligence.ecosystem_graph import normalise_ecosystem_graph
from resurgam.intelligence.ecosystem_manifests import (
    EcosystemInventoryLimits,
    EcosystemInventoryResult,
    analyse_ecosystem_artifact,
)
from resurgam.intelligence.model import Entity
from resurgam.intelligence.package_identity import canonical_package_entity
from resurgam.intelligence.technology_identity import canonical_technology_entity


_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    """Build deterministic regular-file ZIP entries, including duplicates."""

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


class EcosystemManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self._artifact_number = 0

    def analyse(
        self,
        payload: bytes,
        *,
        artifact_format: str,
        limits: EcosystemInventoryLimits | None = None,
        direct_manifest_kind: str | None = None,
    ) -> EcosystemInventoryResult:
        self._artifact_number += 1
        source = self.root / f"artifact-{self._artifact_number}"
        source.write_bytes(payload)
        return analyse_ecosystem_artifact(
            source,
            artifact_sha256=hashlib.sha256(payload).hexdigest(),
            artifact_format=artifact_format,
            limits=limits,
            direct_manifest_kind=direct_manifest_kind,
        )

    def test_npm_package_json_inventory_is_typed_and_does_not_run_scripts(
        self,
    ) -> None:
        payload = json.dumps(
            {
                "name": "@Acme/Workbench",
                "version": "2.4.0",
                "private": True,
                "packageManager": "pnpm@9.12.0",
                "engines": {"node": ">=20", "npm": ">=10"},
                "workspaces": ["packages/*"],
                "dependencies": {"React": "^18.3.1", "express": "^5.0.0"},
                "devDependencies": {"TypeScript": "~5.7.0"},
                "peerDependencies": {"Vue": ">=3"},
                "optionalDependencies": {"sharp": "^0.33.0"},
                "scripts": {
                    "build": "vite build",
                    "postinstall": "node never-run-by-resurgam.js",
                },
                "bin": {"workbench": "./bin/workbench.js"},
                "main": "./dist/index.cjs",
                "module": "./dist/index.js",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

        result = self.analyse(payload, artifact_format="json")

        self.assertEqual(result.status, "complete")
        self.assertTrue(result.applicable)
        self.assertEqual(result.counts["valid_manifests"], 1)
        self.assertEqual(result.counts["dependency_declarations"], 5)
        self.assertEqual(result.counts["scripts"], 2)
        self.assertEqual(result.counts["entry_points"], 3)
        manifest = result.manifests[0]
        self.assertEqual(manifest["kind"], "npm-package-json")
        self.assertEqual(manifest["path"], "$artifact")
        self.assertEqual(manifest["package"]["canonical_name"], "@acme/workbench")
        self.assertEqual(manifest["package"]["purl"], "pkg:npm/%40acme/workbench")
        self.assertEqual(manifest["package"]["requires_runtime"], ">=20")
        self.assertIs(manifest["package"]["private"], True)
        dependencies = {
            item["canonical_name"]: item for item in manifest["dependencies"]
        }
        self.assertEqual(dependencies["react"]["scope"], "runtime")
        self.assertEqual(dependencies["typescript"]["scope"], "development")
        self.assertEqual(dependencies["vue"]["scope"], "peer")
        self.assertIs(dependencies["sharp"]["optional"], True)
        self.assertIsNone(dependencies["react"]["resolved_version"])
        scripts = {item["name"]: item for item in manifest["scripts"]}
        self.assertEqual(
            scripts["postinstall"]["target"], "node never-run-by-resurgam.js"
        )
        self.assertEqual(
            scripts["postinstall"]["target_sha256"],
            hashlib.sha256(b"node never-run-by-resurgam.js").hexdigest(),
        )
        entry_points = {
            (item["group"], item["name"]): item for item in manifest["entry_points"]
        }
        self.assertEqual(
            entry_points[("bin", "workbench")]["target"], "./bin/workbench.js"
        )
        self.assertEqual(entry_points[("module", "main")]["target"], "./dist/index.cjs")
        technologies = {item["technology"]: item for item in result.technologies}
        self.assertEqual(technologies["React"]["basis"], "declared-dependency")
        self.assertEqual(technologies["TypeScript"]["scope"], "development")
        self.assertEqual(technologies["pnpm"]["basis"], "declared-package-manager")

    def test_semantic_inventory_redacts_credentials_before_graph_projection(
        self,
    ) -> None:
        secrets = (
            "dependency-password",
            "dependency-query-token",
            "dependency-fragment-token",
            "script-environment-token",
            "script-flag-token",
            "entry-password",
            "entry-query-token",
        )
        payload = json.dumps(
            {
                "name": "credential-fixture",
                "dependencies": {
                    "private-dependency": (
                        "git+https://reader:dependency-password@packages.example.invalid/"
                        "token/path-secret?auth=dependency-query-token"
                        "#dependency-fragment-token"
                    )
                },
                "scripts": {
                    "publish": (
                        "NPM_TOKEN=script-environment-token npm publish "
                        "--token script-flag-token"
                    )
                },
                "bin": {
                    "credential-fixture": (
                        "https://reader:entry-password@example.invalid/bin"
                        "?token=entry-query-token"
                    )
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

        inventory = self.analyse(payload, artifact_format="json")
        artifact = Entity(
            kind="artifact",
            key=f"sha256:{inventory.root_artifact_sha256}",
            label="credential fixture",
            properties={"sha256": inventory.root_artifact_sha256},
        )
        graph = normalise_ecosystem_graph(
            inventory,
            artifact_entity_id=artifact.id,
        )

        self.assertEqual(inventory.status, "partial")
        manifest = inventory.manifests[0]
        self.assertTrue(
            all(
                item["sensitive_values_redacted"]
                for item in (
                    *manifest["dependencies"],
                    *manifest["scripts"],
                    *manifest["entry_points"],
                )
            )
        )
        self.assertIn(
            "sensitive-value-redacted",
            {item["code"] for item in manifest["diagnostics"]},
        )
        rendered = json.dumps(
            {
                "inventory": inventory.to_dict(),
                "graph": graph.to_dict(),
            },
            sort_keys=True,
        )
        for secret in secrets:
            self.assertNotIn(secret, rendered)
        self.assertIn("<redacted>", rendered)
        self.assertIn("query-sha256=", rendered)
        self.assertIn("/token/__redacted__", rendered)

    def test_pep508_direct_reference_credentials_are_not_retained(self) -> None:
        secrets = (
            "pep-password",
            "pep-path-token",
            "pep-query-token",
            "pep-fragment-token",
        )
        payload = (
            b'[project]\nname="pep-fixture"\nversion="1.0.0"\n'
            b'dependencies=["PrivateLib @ '
            b'https://reader:pep-password@packages.example.invalid/'
            b'token/pep-path-token?token=pep-query-token#pep-fragment-token"]\n'
        )

        inventory = self.analyse(payload, artifact_format="text")

        self.assertEqual(inventory.status, "partial")
        dependency = inventory.manifests[0]["dependencies"][0]
        self.assertTrue(dependency["sensitive_values_redacted"])
        self.assertIn("/__redacted__", dependency["declaration"])
        self.assertIn("query-sha256=", dependency["declaration"])
        rendered = json.dumps(inventory.to_dict(), sort_keys=True)
        for secret in secrets:
            self.assertNotIn(secret, rendered)

    def test_npm_tgz_is_scanned_without_extracting_member_paths(self) -> None:
        document = b'{"name":"tgz-fixture","dependencies":{"fastify":"^5"}}'
        output = io.BytesIO()
        member = tarfile.TarInfo("package/package.json")
        member.size = len(document)
        member.mtime = 0
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            archive.addfile(member, io.BytesIO(document))

        result = self.analyse(output.getvalue(), artifact_format="gzip")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.archive_kind, "tar")
        self.assertEqual(result.manifests[0]["path"], "package/package.json")
        self.assertEqual(
            result.manifests[0]["dependencies"][0]["canonical_name"],
            "fastify",
        )
        self.assertEqual(result.technologies[0]["technology"], "Fastify")

    def test_npm_lock_inventory_records_versions_without_resolving_declarations(
        self,
    ) -> None:
        payload = json.dumps(
            {
                "name": "lock-fixture",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "name": "lock-fixture",
                        "version": "1.0.0",
                        "dependencies": {"react": "^18.0.0"},
                    },
                    "node_modules/@scope/helper": {
                        "version": "4.5.6",
                        "dev": True,
                    },
                    "node_modules/react": {
                        "version": "18.3.1",
                        "integrity": "sha512-fixture",
                        "optional": True,
                    },
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()

        result = self.analyse(payload, artifact_format="json")

        manifest = result.manifests[0]
        self.assertEqual(manifest["kind"], "npm-package-lock")
        self.assertEqual(manifest["attributes"]["lockfile_version"], 3)
        self.assertEqual(manifest["dependencies"][0]["declaration"], "^18.0.0")
        self.assertIsNone(manifest["dependencies"][0]["resolved_version"])
        locked = {item["canonical_name"]: item for item in manifest["locked_packages"]}
        self.assertEqual(locked["react"]["version"], "18.3.1")
        self.assertEqual(locked["react"]["integrity"], "sha512-fixture")
        self.assertIs(locked["react"]["optional"], True)
        self.assertEqual(locked["@scope/helper"]["version"], "4.5.6")
        self.assertIs(locked["@scope/helper"]["development"], True)

    def test_pyproject_inventory_covers_dependencies_build_and_entry_points(
        self,
    ) -> None:
        payload = b"""
[project]
name = "Demo_Pkg"
version = "1.2.3"
requires-python = ">=3.11"
dependencies = ["FastAPI>=0.110", "SQLAlchemy[asyncio]>=2"]

[project.optional-dependencies]
test = ["pytest>=8"]

[project.scripts]
demo = "demo.cli:main"

[project.gui-scripts]
demo-gui = "demo.gui:main"

[project.entry-points."demo.plugins"]
builtin = "demo.plugins:Builtin"

[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"
"""

        result = self.analyse(payload, artifact_format="text")

        self.assertEqual(result.status, "complete")
        manifest = result.manifests[0]
        self.assertEqual(manifest["kind"], "python-pyproject")
        self.assertEqual(manifest["package"]["canonical_name"], "demo-pkg")
        self.assertEqual(manifest["package"]["purl"], "pkg:pypi/demo-pkg")
        self.assertEqual(manifest["attributes"]["requires_python"], ">=3.11")
        self.assertEqual(
            manifest["attributes"]["build_backend"], "setuptools.build_meta"
        )
        dependencies = {
            item["canonical_name"]: item for item in manifest["dependencies"]
        }
        self.assertEqual(dependencies["fastapi"]["scope"], "runtime")
        self.assertEqual(dependencies["sqlalchemy"]["raw_name"], "SQLAlchemy")
        self.assertEqual(dependencies["pytest"]["scope"], "optional:test")
        self.assertIs(dependencies["pytest"]["optional"], True)
        self.assertEqual(dependencies["setuptools"]["scope"], "build")
        entry_points = {
            (item["group"], item["name"], item["kind"])
            for item in manifest["entry_points"]
        }
        self.assertIn(
            ("console_scripts", "demo", "python-console-script"), entry_points
        )
        self.assertIn(("gui_scripts", "demo-gui", "python-gui-script"), entry_points)
        self.assertIn(("demo.plugins", "builtin", "python-entry-point"), entry_points)
        technology_names = {item["technology"] for item in result.technologies}
        self.assertGreaterEqual(
            technology_names,
            {"FastAPI", "SQLAlchemy", "setuptools", "setuptools.build_meta"},
        )

    def test_wheel_metadata_wheel_record_and_entry_points_are_inventory_facts(
        self,
    ) -> None:
        payload = zip_bytes(
            [
                (
                    "demo_pkg-1.2.3.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: Demo_Pkg\n"
                    b"Version: 1.2.3\n"
                    b"Requires-Python: >=3.11\n"
                    b"Provides-Extra: api\n"
                    b"Requires-Dist: Requests>=2\n"
                    b"Requires-Dist: FastAPI; extra == 'api'\n\n",
                ),
                (
                    "demo_pkg-1.2.3.dist-info/WHEEL",
                    b"Wheel-Version: 1.0\n"
                    b"Generator: hatchling 1.26\n"
                    b"Root-Is-Purelib: true\n"
                    b"Tag: py3-none-any\n\n",
                ),
                (
                    "demo_pkg-1.2.3.dist-info/entry_points.txt",
                    b"[console_scripts]\n"
                    b"demo = demo.cli:main\n\n"
                    b"[demo.plugins]\n"
                    b"builtin = demo.plugins:Builtin\n",
                ),
                ("demo_pkg/__init__.py", b"raise AssertionError('must not import')\n"),
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        self.assertEqual(result.status, "complete")
        self.assertEqual(result.counts["manifests_emitted"], 3)
        manifests = {item["kind"]: item for item in result.manifests}
        metadata = manifests["python-wheel-metadata"]
        self.assertEqual(metadata["package"]["canonical_name"], "demo-pkg")
        self.assertEqual(metadata["package"]["version"], "1.2.3")
        self.assertEqual(metadata["attributes"]["provides_extra"], ["api"])
        self.assertEqual(
            {item["canonical_name"] for item in metadata["dependencies"]},
            {"fastapi", "requests"},
        )
        wheel_dependencies = {
            item["canonical_name"]: item for item in metadata["dependencies"]
        }
        self.assertFalse(wheel_dependencies["requests"]["conditional"])
        self.assertEqual(
            wheel_dependencies["fastapi"]["scope"],
            "optional:extra-marker",
        )
        self.assertTrue(wheel_dependencies["fastapi"]["optional"])
        self.assertTrue(wheel_dependencies["fastapi"]["conditional"])
        self.assertEqual(
            wheel_dependencies["fastapi"]["marker"],
            "extra == 'api'",
        )
        fastapi_signal = next(
            item for item in result.technologies if item["technology"] == "FastAPI"
        )
        self.assertEqual(fastapi_signal["scope"], "optional:extra-marker")
        wheel = manifests["python-wheel-file"]
        self.assertEqual(wheel["attributes"]["wheel_version"], "1.0")
        self.assertEqual(wheel["attributes"]["root_is_purelib"], "true")
        self.assertEqual(wheel["attributes"]["tags"], ["py3-none-any"])
        entry_points = manifests["python-entry-points"]["entry_points"]
        self.assertEqual(len(entry_points), 2)
        self.assertEqual(entry_points[0]["target"], "demo.cli:main")
        self.assertNotIn(
            "demo_pkg/__init__.py", {item["path"] for item in result.manifests}
        )

    def test_invalid_pep508_suffix_does_not_create_a_package_fact(self) -> None:
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: FastAPI totally invalid\n\n",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.manifests[0]["dependencies"], [])
        self.assertEqual(result.technologies, ())
        self.assertEqual(
            result.manifests[0]["diagnostics"][0]["code"],
            "unparsed-requirement",
        )

    def test_mixed_extra_marker_stays_runtime_conditional(self) -> None:
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: Starlette; extra == 'api' or "
                    b"python_version < '3.10'\n\n",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        dependency = result.manifests[0]["dependencies"][0]
        self.assertEqual(dependency["scope"], "runtime:conditional")
        self.assertFalse(dependency["optional"])
        self.assertTrue(dependency["conditional"])
        self.assertTrue(dependency["mentions_extra"])
        signal = next(
            item for item in result.technologies if item["technology"] == "Starlette"
        )
        self.assertEqual(signal["scope"], "runtime:conditional")

    def test_equivalent_extra_only_marker_forms_are_optional(self) -> None:
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: FastAPI; 'api' == extra or "
                    b"extra == 'server'\n\n",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        dependency = result.manifests[0]["dependencies"][0]
        self.assertEqual(dependency["scope"], "optional:extra-marker")
        self.assertTrue(dependency["optional"])

    def test_negative_extra_marker_is_not_misstated_as_optional_only(self) -> None:
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: FastAPI; extra != 'minimal'\n\n",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        dependency = result.manifests[0]["dependencies"][0]
        self.assertEqual(dependency["scope"], "runtime:conditional")
        self.assertFalse(dependency["optional"])

    def test_deep_pep508_marker_is_rejected_without_recursion_escape(self) -> None:
        marker = b"(" * 1_000 + b"extra == 'api'" + b")" * 1_000
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: FastAPI; " + marker + b"\n\n",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="python_wheel")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.manifests[0]["dependencies"], [])
        self.assertEqual(
            result.manifests[0]["diagnostics"][0]["code"],
            "unparsed-requirement",
        )

    def test_wheel_identity_fields_obey_the_semantic_text_limit(self) -> None:
        payload = zip_bytes(
            [
                (
                    "demo-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo\n"
                    b"Version: this-version-is-too-long\n"
                    b"Requires-Python: this-runtime-is-too-long\n\n",
                )
            ]
        )

        result = self.analyse(
            payload,
            artifact_format="python_wheel",
            limits=EcosystemInventoryLimits(max_text_bytes=8),
        )

        manifest = result.manifests[0]
        self.assertEqual(manifest["package"]["canonical_name"], "demo")
        self.assertIsNone(manifest["package"]["version"])
        self.assertIsNone(manifest["package"]["requires_runtime"])
        self.assertEqual(
            {item["field"] for item in manifest["diagnostics"]},
            {"Version", "Requires-Python"},
        )

    def test_inventory_is_byte_for_byte_deterministic_for_the_same_artifact(
        self,
    ) -> None:
        payload = zip_bytes(
            [
                ("z/package.json", b'{"name":"z","dependencies":{"react":"18"}}'),
                (
                    "a/pyproject.toml",
                    b'[project]\nname="A_Pkg"\ndependencies=["Requests>=2"]\n',
                ),
            ]
        )

        first = self.analyse(payload, artifact_format="zip")
        second = self.analyse(payload, artifact_format="zip")

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(
            [item["path"] for item in first.manifests],
            ["a/pyproject.toml", "z/package.json"],
        )

    def test_generic_json_name_and_version_are_not_package_evidence(self) -> None:
        for payload in (
            b'{"name":"Alice","version":"2026-08-01"}',
            b'{"name":"prod","dependencies":[]}',
            b'{"name":"prod","scripts":[]}',
        ):
            with self.subTest(payload=payload):
                result = self.analyse(payload, artifact_format="json")

                self.assertEqual(result.status, "complete")
                self.assertFalse(result.applicable)
                self.assertEqual(result.candidates_seen, 0)
                self.assertEqual(result.manifests, ())

    def test_evidence_bound_direct_kind_recovers_a_minimal_package_json(self) -> None:
        payload = b'{"name":"minimal-package","version":"1.0.0"}'

        result = self.analyse(
            payload,
            artifact_format="json",
            direct_manifest_kind="npm-package-json",
        )

        self.assertTrue(result.applicable)
        self.assertEqual(result.direct_manifest_kind, "npm-package-json")
        self.assertEqual(
            result.manifests[0]["package"]["canonical_name"],
            "minimal-package",
        )

    def test_deeply_nested_json_is_reported_instead_of_escaping(self) -> None:
        nested = b"[" * 2_000 + b"0" + b"]" * 2_000
        payload = zip_bytes(
            [
                (
                    "package.json",
                    b'{"name":"nested","dependencies":{"fixture":' + nested + b"}}",
                )
            ]
        )

        result = self.analyse(payload, artifact_format="zip")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.manifests[0]["status"], "invalid")
        self.assertEqual(
            result.manifests[0]["diagnostics"][0]["code"],
            "invalid-json",
        )

    def test_semantic_truncation_is_partial_even_if_diagnostics_are_full(
        self,
    ) -> None:
        payload = b"""{
            "name": "bounded",
            "private": "not-a-boolean",
            "dependencies": {"first": "1", "second": "2"}
        }"""

        result = self.analyse(
            payload,
            artifact_format="json",
            limits=EcosystemInventoryLimits(
                max_dependencies=1,
                max_diagnostics=1,
            ),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.stop_reason, "semantic-record-limit")
        self.assertEqual(result.counts["dependency_declarations"], 1)

    def test_malformed_duplicate_traversal_and_oversize_manifests_are_bounded(
        self,
    ) -> None:
        malformed = self.analyse(
            zip_bytes([("package.json", b'{"name":')]),
            artifact_format="zip",
        )
        self.assertEqual(malformed.status, "partial")
        self.assertEqual(malformed.manifests[0]["status"], "invalid")
        self.assertEqual(
            malformed.manifests[0]["diagnostics"][0]["code"], "invalid-json"
        )

        duplicate = self.analyse(
            zip_bytes(
                [
                    ("package.json", b'{"name":"first"}'),
                    ("package.json", b'{"name":"second"}'),
                ]
            ),
            artifact_format="zip",
        )
        self.assertEqual(duplicate.status, "partial")
        self.assertEqual(duplicate.candidates_seen, 2)
        self.assertEqual(duplicate.manifests, ())
        self.assertEqual(
            [item["reason"] for item in duplicate.skipped],
            ["duplicate-member-path", "duplicate-member-path"],
        )
        self.assertIn("ambiguous duplicate manifest member path", duplicate.warnings[0])

        traversal = self.analyse(
            zip_bytes([("../package.json", b'{"name":"escape"}')]),
            artifact_format="zip",
        )
        self.assertEqual(traversal.status, "partial")
        self.assertEqual(traversal.manifests, ())
        self.assertEqual(traversal.skipped[0]["reason"], "ambiguous-member-path")

        oversized_payload = b'{"name":"' + (b"x" * 128) + b'"}'
        oversized = self.analyse(
            oversized_payload,
            artifact_format="json",
            limits=EcosystemInventoryLimits(max_manifest_bytes=32),
        )
        self.assertEqual(oversized.status, "partial")
        self.assertFalse(oversized.applicable)
        self.assertEqual(oversized.stop_reason, "manifest-byte-limit")
        self.assertEqual(oversized.bytes_read, 0)
        self.assertEqual(oversized.skipped[0]["reason"], "manifest-byte-limit")

    def test_zip_decoder_and_ambiguity_guards_apply_before_manifest_reads(
        self,
    ) -> None:
        output = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(output, "w") as archive:
                link = zipfile.ZipInfo("package.json", date_time=_ZIP_TIMESTAMP)
                link.create_system = 3
                link.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(link, b"elsewhere")
                regular = zipfile.ZipInfo("package.json", date_time=_ZIP_TIMESTAMP)
                regular.create_system = 3
                regular.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(regular, b'{"name":"must-not-win"}')

        ambiguous = self.analyse(output.getvalue(), artifact_format="zip")

        self.assertEqual(ambiguous.status, "partial")
        self.assertEqual(ambiguous.manifests, ())
        self.assertEqual(
            [item["reason"] for item in ambiguous.skipped],
            ["duplicate-member-path", "duplicate-member-path"],
        )

        lzma_output = io.BytesIO()
        with zipfile.ZipFile(lzma_output, "w") as archive:
            member = zipfile.ZipInfo("package.json", date_time=_ZIP_TIMESTAMP)
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            member.compress_type = zipfile.ZIP_LZMA
            archive.writestr(member, b'{"name":"decoder-bomb-guard"}')

        lzma_result = self.analyse(lzma_output.getvalue(), artifact_format="zip")

        self.assertEqual(lzma_result.status, "partial")
        self.assertEqual(lzma_result.manifests, ())
        self.assertEqual(lzma_result.bytes_read, 0)
        self.assertEqual(lzma_result.skipped[0]["reason"], "unsupported-compression")

    def test_failed_zip_read_still_consumes_the_declared_read_budget(self) -> None:
        first = b'{"name":"first-value"}'
        second = b'{"name":"second-value"}'
        payload = bytearray(
            zip_bytes(
                [
                    ("a/package.json", first),
                    ("b/package.json", second),
                ]
            )
        )
        first_name = payload.rfind(b"a/package.json")
        central = payload.rfind(b"PK\x01\x02", 0, first_name)
        self.assertGreaterEqual(central, 0)
        payload[central + 16 : central + 20] = b"\x00\x00\x00\x00"

        result = self.analyse(
            bytes(payload),
            artifact_format="zip",
            limits=EcosystemInventoryLimits(
                max_total_manifest_bytes=len(first) + len(second) - 1,
            ),
        )

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.manifests, ())
        self.assertEqual(result.bytes_read, len(first))
        reasons = {item["path"]: item["reason"] for item in result.skipped}
        self.assertRegex(reasons["a/package.json"], r"member-read-error:")
        self.assertEqual(
            reasons["b/package.json"],
            "total-manifest-byte-limit",
        )

    def test_archive_metadata_and_traversal_preflights_fail_closed(self) -> None:
        too_many = self.analyse(
            zip_bytes(
                [
                    ("first/package.json", b'{"name":"first"}'),
                    ("second/package.json", b'{"name":"second"}'),
                ]
            ),
            artifact_format="zip",
            limits=EcosystemInventoryLimits(max_archive_entries=1),
        )
        self.assertEqual(too_many.status, "partial")
        self.assertEqual(too_many.stop_reason, "archive-entry-limit")
        self.assertEqual(too_many.entries_seen, 0)
        self.assertEqual(too_many.manifests, ())

        output = io.BytesIO()
        oversized = tarfile.TarInfo("ordinary-payload.bin")
        oversized.size = 1_024
        manifest = tarfile.TarInfo("package.json")
        manifest_payload = b'{"name":"must-not-be-reached"}'
        manifest.size = len(manifest_payload)
        with tarfile.open(fileobj=output, mode="w") as archive:
            archive.addfile(oversized, io.BytesIO(b"x" * oversized.size))
            archive.addfile(manifest, io.BytesIO(manifest_payload))
        bounded_tar = self.analyse(
            output.getvalue(),
            artifact_format="tar",
            limits=EcosystemInventoryLimits(max_archive_traversal_bytes=512),
        )
        self.assertEqual(bounded_tar.status, "partial")
        self.assertEqual(
            bounded_tar.stop_reason,
            "archive-traversal-byte-limit",
        )
        self.assertEqual(bounded_tar.manifests, ())

        pax_output = io.BytesIO()
        pax_member = tarfile.TarInfo("package.json")
        pax_member.pax_headers = {"comment": "x" * 8_192}
        pax_payload = b'{"name":"metadata-bomb"}'
        pax_member.size = len(pax_payload)
        with tarfile.open(
            fileobj=pax_output, mode="w:gz", format=tarfile.PAX_FORMAT
        ) as archive:
            archive.addfile(pax_member, io.BytesIO(pax_payload))
        bounded_pax = self.analyse(
            pax_output.getvalue(),
            artifact_format="gzip",
            limits=EcosystemInventoryLimits(max_archive_metadata_bytes=2_048),
        )
        self.assertEqual(bounded_pax.status, "partial")
        self.assertEqual(
            bounded_pax.stop_reason,
            "archive-metadata-byte-limit",
        )
        self.assertEqual(bounded_pax.manifests, ())

    def test_zip_preflight_rejects_forged_eocd_entry_count(self) -> None:
        payload = bytearray(
            zip_bytes(
                [
                    (f"packages/{index}/package.json", b'{"name":"fixture"}')
                    for index in range(128)
                ]
            )
        )
        eocd = payload.rfind(b"PK\x05\x06")
        self.assertGreaterEqual(eocd, 0)
        payload[eocd + 8 : eocd + 12] = b"\x01\x00\x01\x00"

        result = self.analyse(
            bytes(payload),
            artifact_format="zip",
            limits=EcosystemInventoryLimits(max_archive_entries=1),
        )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.entries_seen, 0)
        self.assertEqual(result.manifests, ())
        self.assertEqual(
            result.stop_reason,
            "archive-preflight-error:ValueError",
        )

    def test_invalid_unicode_archive_path_is_serialization_safe(self) -> None:
        output = io.BytesIO()
        document = b'{"name":"unsafe"}'
        member = tarfile.TarInfo("\udcff/package.json")
        member.size = len(document)
        with tarfile.open(
            fileobj=output,
            mode="w",
            encoding="utf-8",
            errors="surrogateescape",
        ) as archive:
            archive.addfile(member, io.BytesIO(document))

        result = self.analyse(output.getvalue(), artifact_format="tar")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.skipped[0]["reason"], "invalid-unicode-member-path")
        self.assertIn("\\udcff", result.skipped[0]["path"])
        self.assertRegex(result.skipped[0]["path_sha256"], r"[0-9a-f]{64}\Z")
        self.assertRegex(result.digest, r"[0-9a-f]{64}\Z")

    def test_graph_projects_package_dependency_script_and_technology_facts(
        self,
    ) -> None:
        payload = json.dumps(
            {
                "name": "graph-fixture",
                "version": "1.0.0",
                "dependencies": {"Next": "^15.4.0"},
                "scripts": {"build": "vite build"},
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        inventory = self.analyse(payload, artifact_format="json")
        artifact = Entity(
            kind="artifact",
            key=f"sha256:{inventory.root_artifact_sha256}",
            label="graph fixture",
            properties={"sha256": inventory.root_artifact_sha256},
        )

        graph = normalise_ecosystem_graph(
            inventory,
            artifact_entity_id=artifact.id,
        )

        entities = {item.id: item for item in graph.entities}
        relationships = list(graph.relationships)
        self.assertEqual(
            {item.predicate for item in relationships},
            {
                "has-manifest",
                "declares-package",
                "declares-dependency",
                "depends-on",
                "declares-script",
                "indicates-technology",
            },
        )
        manifest = next(
            item for item in entities.values() if item.kind == "package-manifest"
        )
        owner = next(
            item
            for item in entities.values()
            if item.kind == "package"
            and item.properties["purl"] == "pkg:npm/graph-fixture"
        )
        next_package = next(
            item
            for item in entities.values()
            if item.kind == "package" and item.properties["purl"] == "pkg:npm/next"
        )
        script = next(
            item for item in entities.values() if item.kind == "package-script"
        )
        technology = next(
            item for item in entities.values() if item.kind == "technology"
        )
        self.assertEqual(script.label, "scripts:build")
        self.assertEqual(technology.label, "Next.js")
        self.assertEqual(
            technology.id,
            canonical_technology_entity("Next.js").id,
        )
        self.assertTrue(
            any(
                item.source_id == artifact.id
                and item.predicate == "has-manifest"
                and item.target_id == manifest.id
                for item in relationships
            )
        )
        self.assertTrue(
            any(
                item.source_id == owner.id
                and item.predicate == "depends-on"
                and item.target_id == next_package.id
                and item.properties["declaration"] == "^15.4.0"
                for item in relationships
            )
        )
        self.assertTrue(
            any(
                item.predicate == "declares-script"
                and item.target_id == script.id
                and item.properties["execution"] == "not-run"
                for item in relationships
            )
        )
        self.assertTrue(
            any(
                item.predicate == "indicates-technology"
                and item.target_id == technology.id
                and item.properties["runtime_proven"] is False
                for item in relationships
            )
        )

    def test_graph_preserves_canonical_mixed_case_technology_label(self) -> None:
        payload = (
            b'[project]\nname="api-fixture"\nversion="1.0.0"\n'
            b'dependencies=["FastAPI>=0.100"]\n'
        )
        inventory = self.analyse(payload, artifact_format="text")
        artifact = Entity(
            kind="artifact",
            key=f"sha256:{inventory.root_artifact_sha256}",
            label="pyproject fixture",
            properties={"sha256": inventory.root_artifact_sha256},
        )

        graph = normalise_ecosystem_graph(
            inventory,
            artifact_entity_id=artifact.id,
        )

        technology = next(item for item in graph.entities if item.kind == "technology")
        self.assertEqual(technology.label, "FastAPI")
        self.assertEqual(technology.id, canonical_technology_entity("fastapi").id)

    def test_canonical_package_identity_coalesces_names_across_manifests(
        self,
    ) -> None:
        payload = zip_bytes(
            [
                (
                    "pyproject.toml",
                    b'[project]\nname="Demo_Pkg"\ndependencies=["Requests>=2"]\n',
                ),
                (
                    "demo_pkg-1.0.dist-info/METADATA",
                    b"Metadata-Version: 2.4\n"
                    b"Name: demo-pkg\n"
                    b"Version: 1.0\n"
                    b"Requires-Dist: requests<3\n\n",
                ),
            ]
        )
        inventory = self.analyse(payload, artifact_format="python_wheel")
        artifact = Entity(
            kind="artifact",
            key=f"sha256:{inventory.root_artifact_sha256}",
            label="identity fixture",
        )

        graph = normalise_ecosystem_graph(
            inventory,
            artifact_entity_id=artifact.id,
        )

        package_entities = [item for item in graph.entities if item.kind == "package"]
        self.assertEqual(
            sorted(str(item.properties["purl"]) for item in package_entities),
            ["pkg:pypi/demo-pkg", "pkg:pypi/requests"],
        )
        request_targets = {
            item.target_id
            for item in graph.relationships
            if item.predicate == "declares-dependency"
            and item.properties["raw_name"].casefold() == "requests"
        }
        self.assertEqual(len(request_targets), 1)
        self.assertEqual(
            canonical_package_entity("PyPI", "Requests").id,
            canonical_package_entity("pypi", "requests").id,
        )
        self.assertEqual(
            canonical_package_entity("PyPI", "Demo_Pkg").id,
            canonical_package_entity("PyPI", "demo-pkg").id,
        )


if __name__ == "__main__":
    unittest.main()
