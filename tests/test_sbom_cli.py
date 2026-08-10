from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

from resurgam.cli.app import main
from resurgam.intelligence import CaseStore
from resurgam.intelligence.model import Coverage, Subject
from resurgam.intelligence.sbom_operations import _read_bounded_document

PACKAGE_MANIFEST = {
    "name": "cli-owned-ui",
    "version": "1.0.0",
    "dependencies": {"next": "^15", "react": "^19"},
    "scripts": {"build": "next build"},
}
RESOLUTION_GAP = "No lockfile was present, so no concrete version was resolved."


class SbomCLITests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "workspace"

    def invoke(self, arguments: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(arguments)
        return status, stdout.getvalue(), stderr.getvalue()

    def invoke_json(self, arguments: list[str]) -> dict[str, Any]:
        status, stdout, stderr = self.invoke([*arguments, "--json"])
        self.assertEqual((status, stderr), (0, ""))
        value = json.loads(stdout)
        self.assertIsInstance(value, dict)
        return value

    def create_case(self, name: str) -> str:
        created = self.invoke_json(
            ["case", "create", name, "--workspace", str(self.workspace)]
        )
        return str(created["case_slug"])

    def analysed_case(self, name: str = "SBOM Source") -> tuple[str, str]:
        slug = self.create_case(name)
        source = self.root / "package.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "package/package.json",
                json.dumps(PACKAGE_MANIFEST, sort_keys=True),
            )
        analysed = self.invoke_json(
            [
                "artifact",
                "analyse",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        return slug, str(analysed["artifact"]["properties"]["sha256"])

    def add_package_coverage(self, slug: str) -> None:
        with CaseStore.open(self.workspace, slug) as case:
            evidence_id = str(case.export_graph()["observations"][0]["id"])
            case.add_coverage(
                Coverage(
                    subject_id=Subject("package", "pkg:npm/next").id,
                    capability="package.version-resolution",
                    status="partial",
                    started_at="2026-07-31T12:29:00Z",
                    finished_at="2026-07-31T12:30:00Z",
                    evidence_ids=(evidence_id,),
                    scope={"manifest": "package/package.json"},
                    gaps=(RESOLUTION_GAP,),
                    details="Declared ranges were recorded without resolution.",
                )
            )

    def graph_counts(self, slug: str) -> tuple[int, int]:
        with CaseStore.open(self.workspace, slug) as case:
            counts = case.summary()["counts"]
        return int(counts["entities"]), int(counts["relationships"])

    def test_export_emits_a_structural_cyclonedx_document(self) -> None:
        slug, digest = self.analysed_case()

        result = self.invoke_json(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--root",
                digest,
                "--workspace",
                str(self.workspace),
            ]
        )

        document = result["document"]
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.6")
        self.assertEqual(document["version"], 1)
        self.assertRegex(document["serialNumber"], r"\Aurn:uuid:[0-9a-f-]{36}\Z")
        self.assertNotIn("timestamp", document["metadata"])
        self.assertEqual(document["metadata"]["component"]["type"], "application")
        self.assertEqual(
            document["metadata"]["component"]["hashes"],
            [{"alg": "SHA-256", "content": digest}],
        )
        self.assertEqual(result["counts"]["components"], 3)
        self.assertEqual(
            {component["purl"] for component in document["components"]},
            {"pkg:npm/cli-owned-ui", "pkg:npm/next", "pkg:npm/react"},
        )
        for component in document["components"]:
            self.assertEqual(component["type"], "library")
            self.assertIn("bom-ref", component)
            self.assertIn("name", component)
        self.assertEqual(result["serial_number"], document["serialNumber"])
        self.assertEqual(result["output"], None)

    def test_two_exports_of_an_unchanged_case_are_byte_identical(self) -> None:
        slug, digest = self.analysed_case()
        arguments = [
            "sbom",
            "export",
            "--case",
            slug,
            "--root",
            digest,
            "--workspace",
            str(self.workspace),
        ]

        first_status, first_stdout, first_stderr = self.invoke(arguments)
        second_status, second_stdout, second_stderr = self.invoke(arguments)

        self.assertEqual(first_status, 0)
        self.assertEqual(second_status, 0)
        self.assertEqual(first_stdout, second_stdout)
        # The summary is on stderr by default and is itself reproducible.
        self.assertEqual(first_stderr, second_stderr)
        self.assertEqual(json.loads(first_stdout)["bomFormat"], "CycloneDX")

    def test_default_export_puts_the_document_on_stdout_and_gaps_on_stderr(
        self,
    ) -> None:
        slug, digest = self.analysed_case()
        self.add_package_coverage(slug)

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--root",
                digest,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 0)
        document = json.loads(stdout)
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertNotIn("bomFormat", stderr)
        self.assertIn("Components:    3", stderr)
        self.assertIn(f"  Gap: {RESOLUTION_GAP}", stderr)
        # The document is the whole of stdout, so a pipe still receives it.
        self.assertNotIn("Components:", stdout)
        # Without --output there is no file to name.
        self.assertNotIn("Output:", stderr)

    def test_json_export_is_unaffected_by_the_stdout_stderr_split(self) -> None:
        slug, digest = self.analysed_case()
        self.add_package_coverage(slug)

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--root",
                digest,
                "--workspace",
                str(self.workspace),
                "--json",
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        summary = json.loads(stdout)
        self.assertEqual(summary["document"]["bomFormat"], "CycloneDX")
        self.assertIn(RESOLUTION_GAP, summary["coverage_gaps"])

    def test_output_writes_the_document_and_keeps_stdout_free_of_it(self) -> None:
        slug, digest = self.analysed_case()
        self.add_package_coverage(slug)
        destination = self.root / "case.cdx.json"

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--root",
                digest,
                "--output",
                str(destination),
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        document = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(document["bomFormat"], "CycloneDX")
        printed_digest = next(
            line.removeprefix("Digest:        sha256:")
            for line in stdout.splitlines()
            if line.startswith("Digest:        sha256:")
        )
        self.assertEqual(
            hashlib.sha256(destination.read_bytes()).hexdigest(),
            printed_digest,
        )
        self.assertNotIn("bomFormat", stdout)
        self.assertIn(f"Output:        {destination}", stdout)
        self.assertIn("Components:    3", stdout)
        self.assertIn("Annotations:   3", stdout)
        self.assertIn(f"  Gap: {RESOLUTION_GAP}", stdout)

    def test_explicit_timestamp_is_recorded_verbatim(self) -> None:
        slug, _ = self.analysed_case()

        result = self.invoke_json(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--timestamp",
                "2026-08-06T00:00:00Z",
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(
            result["document"]["metadata"]["timestamp"],
            "2026-08-06T00:00:00Z",
        )

    def test_unknown_export_format_exits_two(self) -> None:
        slug, _ = self.analysed_case()

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "export",
                "--case",
                slug,
                "--format",
                "spdx-2.3",
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("unsupported SBOM export format 'spdx-2.3'", stderr)
        self.assertIn("supported: cyclonedx-1.6", stderr)

    def test_unknown_import_format_exits_two(self) -> None:
        slug, _ = self.analysed_case()
        document = self.root / "supplied.cdx.json"
        document.write_text(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}),
            encoding="utf-8",
        )

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                slug,
                "--format",
                "spdx",
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("unsupported SBOM import format 'spdx'", stderr)

    def test_import_rejects_a_non_cyclonedx_document(self) -> None:
        slug, _ = self.analysed_case()
        document = self.root / "spdx.json"
        document.write_text(json.dumps({"bomFormat": "SPDX"}), encoding="utf-8")

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("unsupported SBOM bomFormat", stderr)

    def test_import_of_a_deeply_nested_document_exits_two(self) -> None:
        slug, _ = self.analysed_case()
        document = self.root / "nested.cdx.json"
        document.write_bytes(
            b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":['
            + b"[" * 60_000
            + b"]" * 60_000
            + b"]}"
        )

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("max_nesting_depth", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_round_trip_preserves_package_entity_identifiers(self) -> None:
        source_slug, digest = self.analysed_case()
        document = self.root / "case.cdx.json"
        self.invoke_json(
            [
                "sbom",
                "export",
                "--case",
                source_slug,
                "--root",
                digest,
                "--output",
                str(document),
                "--workspace",
                str(self.workspace),
            ]
        )
        target_slug = self.create_case("SBOM Target")

        imported = self.invoke_json(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                target_slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(imported["document"]["spec_version"], "1.6")
        self.assertEqual(imported["counts"]["components"], 3)
        self.assertEqual(imported["collection"]["mode"], "supplied")
        # The root artifact is the document's metadata component, not a
        # library component, so its dependency reference is deliberately
        # unresolvable on import rather than silently invented.
        self.assertEqual(imported["counts"]["skipped"], 1)
        self.assertEqual(
            imported["skipped"][0]["reason"],
            "dependency reference did not resolve to a component",
        )
        imported_coverage = imported["collection"]["coverage_records"][0]
        self.assertEqual(imported_coverage["status"], "partial")
        self.assertTrue(
            any(
                "dependency-edge records were not imported" in gap
                for gap in imported_coverage["gaps"]
            )
        )
        source_ids = self.package_entity_ids(source_slug)
        target_ids = self.package_entity_ids(target_slug)
        self.assertTrue(target_ids)
        self.assertTrue(target_ids <= source_ids)
        self.assertEqual(len(target_ids), 3)

        with CaseStore.open(self.workspace, target_slug) as case:
            summary = case.summary()
            predicates = summary["relationship_predicates"]
            bases = summary["claim_bases"]
        self.assertEqual(predicates["declares-component"], 3)
        self.assertEqual(predicates["depends-on"], 2)
        # A supplied document is an assertion, never an observation.
        self.assertEqual(set(bases), {"asserted"})

    def test_second_import_of_the_same_document_is_idempotent(self) -> None:
        source_slug, digest = self.analysed_case()
        document = self.root / "case.cdx.json"
        self.invoke_json(
            [
                "sbom",
                "export",
                "--case",
                source_slug,
                "--root",
                digest,
                "--output",
                str(document),
                "--workspace",
                str(self.workspace),
            ]
        )
        target_slug = self.create_case("SBOM Target")
        arguments = [
            "sbom",
            "import",
            str(document),
            "--case",
            target_slug,
            "--workspace",
            str(self.workspace),
        ]

        status, stdout, stderr = self.invoke(arguments)
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Components:    3", stdout)
        self.assertIn(
            "  Gap: Components were accepted as supplied assertions; "
            "no artifact was inspected to confirm their presence.",
            stdout,
        )
        before = self.graph_counts(target_slug)

        repeated_status, _, repeated_stderr = self.invoke(arguments)

        self.assertEqual((repeated_status, repeated_stderr), (0, ""))
        self.assertEqual(self.graph_counts(target_slug), before)

    def test_import_records_components_without_a_purl_as_skipped(self) -> None:
        slug = self.create_case("Supplied SBOM")
        document = self.root / "partial.cdx.json"
        document.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "version": 1,
                    "components": [
                        {"type": "library", "name": "mystery"},
                        {
                            "type": "library",
                            "name": "urllib3",
                            "purl": "pkg:pypi/urllib3@2.0.7",
                        },
                    ],
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        result = self.invoke_json(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                slug,
                "--source-uri",
                "https://example.invalid/supplied.cdx.json",
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(result["counts"]["components"], 1)
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(
            result["skipped"][0]["reason"],
            "component has no package URL",
        )
        self.assertIn(
            "1 components without a package URL were not imported.",
            result["warnings"],
        )
        gaps = result["collection"]["coverage_records"][0]["gaps"]
        self.assertEqual(
            result["collection"]["coverage_records"][0]["status"],
            "partial",
        )
        self.assertIn(
            "1 components without a package URL were not imported.",
            gaps,
        )
        with CaseStore.open(self.workspace, slug) as case:
            kinds = case.summary()["entity_kinds"]
        self.assertEqual(kinds["package"], 1)
        self.assertEqual(kinds["package-version"], 1)
        self.assertEqual(kinds["sbom-document"], 1)

    def test_import_covers_and_skips_an_unusable_long_version(self) -> None:
        slug = self.create_case("Long Version SBOM")
        document = self.root / "long-version.cdx.json"
        document.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "type": "library",
                            "bom-ref": "too-long",
                            "name": "broken",
                            "purl": f"pkg:cargo/broken@{'v' * 513}",
                        },
                        {
                            "type": "library",
                            "bom-ref": "valid",
                            "name": "serde",
                            "purl": "pkg:cargo/serde@1.0.0",
                        },
                    ],
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

        result = self.invoke_json(
            [
                "sbom",
                "import",
                str(document),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(result["counts"]["components"], 1)
        self.assertEqual(result["counts"]["skipped"], 1)
        coverage = result["collection"]["coverage_records"][0]
        self.assertEqual(coverage["status"], "partial")
        self.assertTrue(
            any("unusable package identity" in gap for gap in coverage["gaps"])
        )

    def test_import_refuses_a_symlinked_document(self) -> None:
        slug = self.create_case("Supplied SBOM")
        target = self.root / "target.cdx.json"
        target.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "components": [],
                }
            ),
            encoding="utf-8",
        )
        link = self.root / "linked.cdx.json"
        link.symlink_to(target)

        status, stdout, stderr = self.invoke(
            [
                "sbom",
                "import",
                str(link),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("cannot be a symlink", stderr)

    def test_import_refuses_a_fifo_without_a_blocking_open(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("named pipes are not supported on this platform")
        fifo = self.root / "supplied.cdx.pipe"
        os.mkfifo(fifo)
        real_open = os.open

        def guarded_open(path: Path, flags: int) -> int:
            self.assertNotEqual(flags & os.O_NONBLOCK, 0)
            return real_open(path, flags)

        with (
            mock.patch(
                "resurgam.intelligence.sbom_operations.os.open",
                side_effect=guarded_open,
            ),
            self.assertRaisesRegex(ValueError, "must be a regular file"),
        ):
            _read_bounded_document(fifo, 1_024)

    def package_entity_ids(self, slug: str) -> set[str]:
        with CaseStore.open(self.workspace, slug) as case:
            return {
                str(record["id"])
                for record in case.export_graph()["entities"]
                if record["kind"] in {"package", "package-version"}
            }


if __name__ == "__main__":
    unittest.main()
