from __future__ import annotations

import contextlib
import hashlib
import io
import json
import socket
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from resurgam.cli.app import main
from resurgam.intelligence.collectors.dns import DNSCollector
from resurgam.sandbox.config import DEFAULT_GHIDRA_IMAGE
from resurgam.tooling import ToolUnavailableError
from tests.test_intelligence_reconstruction import _eligible_elf


FIXED_TIME = datetime(2026, 7, 31, 12, 45, tzinfo=timezone.utc)


def nested_archive_bytes() -> bytes:
    leaf = b"recursive CLI fixture\n"
    inner_buffer = io.BytesIO()
    with zipfile.ZipFile(inner_buffer, "w") as archive:
        archive.writestr("payload.txt", leaf)

    tar_buffer = io.BytesIO()
    member = tarfile.TarInfo("deep/inner.zip")
    member.size = len(inner_buffer.getvalue())
    member.mtime = 0
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        archive.addfile(member, io.BytesIO(inner_buffer.getvalue()))

    root_buffer = io.BytesIO()
    with zipfile.ZipFile(root_buffer, "w") as archive:
        archive.writestr("middle.tar", tar_buffer.getvalue())
    return root_buffer.getvalue()


class OSINTCLITests(unittest.TestCase):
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

    def invoke_json(self, arguments: list[str]) -> dict[str, object]:
        status, stdout, stderr = self.invoke([*arguments, "--json"])
        self.assertEqual((status, stderr), (0, ""))
        value = json.loads(stdout)
        self.assertIsInstance(value, dict)
        return value

    def create_case(self, name: str = "CLI Case") -> str:
        created = self.invoke_json(
            [
                "case",
                "create",
                name,
                "--workspace",
                str(self.workspace),
            ]
        )
        slug = created["case_slug"]
        self.assertIsInstance(slug, str)
        return slug

    def test_case_create_list_show_export_and_missing_case_error(self) -> None:
        empty = self.invoke_json(
            [
                "case",
                "list",
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(empty, {"cases": []})

        slug = self.create_case()
        case_root = self.workspace / "cases" / slug
        self.assertTrue((case_root / "case.sqlite3").is_file())

        listed = self.invoke_json(
            [
                "case",
                "list",
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(len(listed["cases"]), 1)
        self.assertEqual(listed["cases"][0]["case_slug"], slug)

        shown = self.invoke_json(
            [
                "case",
                "show",
                "CLI Case",
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(shown["case_slug"], slug)
        self.assertEqual(
            shown["counts"],
            {
                "entities": 0,
                "relationships": 0,
                "observations": 0,
                "findings": 0,
                "entity_evidence_links": 0,
                "relationship_evidence_links": 0,
                "finding_entity_links": 0,
                "finding_evidence_links": 0,
                "subjects": 0,
                "subject_entity_links": 0,
                "claims": 0,
                "claim_evidence_links": 0,
                "coverage": 0,
                "coverage_evidence_links": 0,
            },
        )

        export_path = self.root / "case-export.json"
        exported = self.invoke_json(
            [
                "case",
                "export",
                slug,
                "--output",
                str(export_path),
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(exported["case_slug"], slug)
        self.assertEqual(exported["output"], str(export_path))
        exported_graph = json.loads(export_path.read_text(encoding="utf-8"))
        self.assertEqual(exported_graph["case"], {"slug": slug})
        self.assertEqual(exported_graph["entities"], [])
        self.assertEqual(exported_graph["observations"], [])

        status, stdout, stderr = self.invoke(
            [
                "case",
                "show",
                "missing case",
                "--workspace",
                str(self.workspace),
                "--json",
            ]
        )
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("resurgam: error:", stderr)
        self.assertIn("case root", stderr)

    def test_artifact_commands_bridge_static_analysis_into_graph(self) -> None:
        slug = self.create_case("Artifact CLI")
        source = self.root / "tiny-safe.sh"
        payload = b"#!/bin/sh\nprintf '%s\\n' safe\n"
        source.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()

        empty = self.invoke_json(
            [
                "artifact",
                "list",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(empty, {"case_slug": slug, "artifacts": []})

        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--source-uri",
                "file:///fixtures/tiny-safe.sh",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(added["artifact"]["sha256"], digest)
        self.assertEqual(added["entity"]["key"], f"sha256:{digest}")
        artifact_id = added["entity"]["id"]
        stored = self.workspace / "cases" / slug / added["artifact"]["stored_path"]
        self.assertEqual(stored.read_bytes(), payload)

        listed = self.invoke_json(
            [
                "artifact",
                "list",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(len(listed["artifacts"]), 1)
        self.assertEqual(
            listed["artifacts"][0]["properties"]["sha256"],
            digest,
        )

        shown = self.invoke_json(
            [
                "artifact",
                "show",
                digest,
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(shown, added["entity"])

        plan = self.invoke_json(
            [
                "artifact",
                "plan",
                digest,
                "--capability",
                "artifact.static-inventory",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(plan["plan"]["status"], "ready")
        self.assertEqual(plan["plan"]["selected_analyzer"], "resurgam.static")
        self.assertEqual(len(plan["plan_sha256"]), 64)

        analysed = self.invoke_json(
            [
                "artifact",
                "analyse",
                digest,
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(
            analysed["ghidra"],
            {"available": False, "selected": False},
        )
        self.assertEqual(analysed["analysis"]["kind"], "analysis")
        self.assertGreaterEqual(len(analysed["coverage"]), 1)
        self.assertEqual(
            {record["status"] for record in analysed["coverage"]},
            {"complete"},
        )
        inventory = analysed["analysis"]["properties"]["inventory"]
        self.assertEqual(inventory["format"], "script")
        self.assertEqual(inventory["sha256"], digest)
        analysis_output = (
            self.workspace
            / "cases"
            / slug
            / analysed["analysis"]["properties"]["output_path"]
        )
        self.assertTrue((analysis_output / "static" / "binary.json").is_file())
        self.assertTrue((analysis_output / "static" / "strings.json").is_file())

        self.assertTrue((analysis_output / "receipts" / "static.json").is_file())

        graph = self.invoke_json(
            [
                "graph",
                "show",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(len(graph["entities"]), 2)
        self.assertEqual(
            [relationship["predicate"] for relationship in graph["relationships"]],
            ["analysed-by"],
        )

        neighborhood = self.invoke_json(
            [
                "graph",
                "show",
                "--entity",
                artifact_id,
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(neighborhood["entities"], graph["entities"])
        self.assertEqual(neighborhood["relationships"], graph["relationships"])

        graph_path = self.root / "graph-export.json"
        graph_export = self.invoke_json(
            [
                "graph",
                "export",
                "--output",
                str(graph_path),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(graph_export["case_slug"], slug)
        self.assertEqual(
            json.loads(graph_path.read_text(encoding="utf-8")),
            graph,
        )

        knowledge_path = self.root / "graph-with-knowledge.json"
        knowledge_export = self.invoke_json(
            [
                "graph",
                "export",
                "--with-knowledge",
                "--output",
                str(knowledge_path),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertTrue(knowledge_export["includes_knowledge"])
        knowledge_document = json.loads(knowledge_path.read_text(encoding="utf-8"))
        self.assertEqual(knowledge_document["entities"], graph["entities"])
        self.assertGreaterEqual(len(knowledge_document["knowledge"]["subjects"]), 1)
        self.assertGreaterEqual(len(knowledge_document["knowledge"]["claims"]), 1)
        self.assertEqual(
            len(knowledge_document["knowledge"]["coverage"]),
            len(analysed["coverage"]),
        )

        findings = self.invoke_json(
            [
                "finding",
                "list",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(findings, {"case_slug": slug, "findings": []})

        details_file = self.root / "candidate-details.txt"
        details_file.write_text(
            "Requires authorised reproduction and analyst review.",
            encoding="utf-8",
        )
        candidate = self.invoke_json(
            [
                "finding",
                "add",
                "--title",
                "Candidate parser issue",
                "--category",
                "novel-vulnerability",
                "--entity",
                artifact_id,
                "--evidence",
                added["observation_id"],
                "--details-file",
                str(details_file),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(candidate["status"], "candidate")
        self.assertEqual(candidate["severity"], "informational")
        self.assertEqual(candidate["entity_ids"], [artifact_id])
        shown_finding = self.invoke_json(
            [
                "finding",
                "show",
                candidate["id"],
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(shown_finding, candidate)
        listed_findings = self.invoke_json(
            [
                "finding",
                "list",
                "--status",
                "candidate",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(listed_findings["findings"], [candidate])

        status, stdout, stderr = self.invoke(
            [
                "artifact",
                "show",
                "0" * 64,
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
                "--json",
            ]
        )
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("not attached", stderr)

    def test_artifact_compare_publishes_a_release_decision(self) -> None:
        slug = self.create_case("Release comparison CLI")
        baseline_directory = self.root / "baseline"
        candidate_directory = self.root / "candidate"
        baseline_directory.mkdir()
        candidate_directory.mkdir()
        baseline = baseline_directory / "package.json"
        candidate = candidate_directory / "package.json"
        baseline.write_text(
            '{"name":"owned-cli","version":"1.0.0","dependencies":{"react":"^18"}}',
            encoding="utf-8",
        )
        candidate.write_text(
            '{"name":"owned-cli","version":"1.1.0","dependencies":{"react":"^19"}}',
            encoding="utf-8",
        )
        baseline_result = self.invoke_json(
            [
                "artifact",
                "analyse",
                str(baseline),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        candidate_result = self.invoke_json(
            [
                "artifact",
                "analyse",
                str(candidate),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        compare_arguments = [
            "artifact",
            "compare",
            baseline_result["artifact"]["properties"]["sha256"],
            candidate_result["artifact"]["properties"]["sha256"],
            "--question",
            "Did the declared dependency change?",
            "--case",
            slug,
            "--workspace",
            str(self.workspace),
        ]
        compared = self.invoke_json(compare_arguments)

        report = compared["comparison"]["properties"]
        self.assertEqual(report["question"], "Did the declared dependency change?")
        self.assertEqual(
            report["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertIsNone(report["verification"])
        self.assertTrue(compared["coverage"])

        status, stdout, stderr = self.invoke(compare_arguments)
        self.assertEqual(status, 0)
        self.assertEqual(stderr, "")
        self.assertIn("Question:    context-only review context", stdout)
        self.assertIn("Caveat:", stdout)
        self.assertIn("Evidence rows:", stdout)
        self.assertIn("method comparable", stdout)
        self.assertIn("Verification: not run", stdout)

    def test_artifact_compare_forwards_explicit_decomposition_selectors(self) -> None:
        slug = self.create_case("Comparison decomposition selectors")
        with mock.patch(
            "resurgam.cli.artifact.compare_case_artifacts",
            return_value={"selected": True},
        ) as compare:
            result = self.invoke_json(
                [
                    "artifact",
                    "compare",
                    "baseline-reference",
                    "candidate-reference",
                    "--baseline-decomposition",
                    "baseline-receipt",
                    "--candidate-decomposition",
                    "candidate-receipt",
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        self.assertEqual(result, {"selected": True})
        self.assertEqual(
            compare.call_args.kwargs["baseline_decomposition"],
            "baseline-receipt",
        )
        self.assertEqual(
            compare.call_args.kwargs["candidate_decomposition"],
            "candidate-receipt",
        )

    def test_case_reconstruction_plan_is_ready_bounded_and_execution_free(
        self,
    ) -> None:
        slug = self.create_case("Reconstruction Plan")
        target = self.root / "owned.elf"
        target.write_bytes(_eligible_elf())
        schema = self.root / "schema.json"
        schema.write_text(
            '{"type":"object","properties":{"x":{"type":"integer"}},'
            '"required":["x"],"additionalProperties":false}\n',
            encoding="utf-8",
        )
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(target),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        digest = str(added["artifact"]["sha256"])
        arguments = [
            "reconstruct",
            "--plan",
            "--case",
            slug,
            "--artifact",
            digest,
            "--schema",
            str(schema),
            "--workspace",
            str(self.workspace),
        ]

        with (
            mock.patch("resurgam.cli.reconstruct.Project.for_target") as project,
            mock.patch("resurgam.cli.reconstruct.runner_from_args") as runner,
            mock.patch("resurgam.cli.reconstruct.Reconstructor") as reconstructor,
        ):
            result = self.invoke_json(arguments)
        project.assert_not_called()
        runner.assert_not_called()
        reconstructor.assert_not_called()
        self.assertEqual(result["case_slug"], slug)
        self.assertEqual(result["artifact_sha256"], digest)
        self.assertEqual(result["plan"]["status"], "ready")
        self.assertFalse(result["plan"]["execution_started"])
        self.assertEqual(len(result["plan_sha256"]), 64)

        status, stdout, stderr = self.invoke(arguments)
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Status:     ready", stdout)
        self.assertIn("Execution:  not started", stdout)
        self.assertIn(f"sha256:{digest}", stdout)

    def test_case_reconstruction_plan_rejects_ambiguous_or_active_inputs(self) -> None:
        schema = self.root / "schema.json"
        schema.write_text('{"type":"integer"}\n', encoding="utf-8")
        target = self.root / "target"
        target.write_text("target\n", encoding="utf-8")
        cases = (
            ["reconstruct", "--schema", str(schema)],
            [
                "reconstruct",
                str(target),
                "--plan",
                "--schema",
                str(schema),
            ],
            [
                "reconstruct",
                "--plan",
                "--case",
                "missing",
                "--schema",
                str(schema),
            ],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                status, stdout, stderr = self.invoke(list(arguments))
                self.assertEqual(status, 2)
                self.assertEqual(stdout, "")
                self.assertIn("resurgam: error:", stderr)

        slug = self.create_case("Plan Rejections")
        target.write_bytes(_eligible_elf())
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(target),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        digest = str(added["artifact"]["sha256"])
        base = [
            "reconstruct",
            "--plan",
            "--case",
            slug,
            "--artifact",
            digest,
            "--schema",
            str(schema),
            "--workspace",
            str(self.workspace),
        ]
        rejected_options = (
            ["--backend", "local", "--allow-local"],
            ["--output", str(self.root / "output")],
            ["--known-good", "1"],
            ["--target-arg=--unsafe"],
            ["--env", "SECRET=value"],
            ["--input-transport", "argv_json"],
            ["--runs", "0"],
        )
        for option in rejected_options:
            with self.subTest(option=option):
                status, stdout, stderr = self.invoke([*base, *option])
                self.assertEqual(status, 2)
                self.assertEqual(stdout, "")
                self.assertIn("resurgam: error:", stderr)

    def test_case_reconstruction_plan_reports_ineligible_without_execution(
        self,
    ) -> None:
        slug = self.create_case("Plan Ineligible")
        source = self.root / "package.whl"
        source.write_bytes(b"PK\x03\x04not-a-native-target")
        schema = self.root / "schema.json"
        schema.write_text('{"type":"integer"}\n', encoding="utf-8")
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        result = self.invoke_json(
            [
                "reconstruct",
                "--plan",
                "--case",
                slug,
                "--artifact",
                str(added["artifact"]["sha256"]),
                "--schema",
                str(schema),
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(result["plan"]["status"], "not-applicable")
        self.assertIn("only ELF", result["plan"]["reason"])
        self.assertFalse(result["plan"]["execution_started"])

    def test_elf_analysis_reports_unavailable_isolation_as_a_clean_error(self) -> None:
        slug = self.create_case("Unavailable ELF Tool")
        source = self.root / "owned-elf"
        source.write_bytes(
            b"\x7fELF"
            + bytes((2, 1, 1, 0))
            + bytes(8)
            + b"\x02\x00\x3e\x00"
            + bytes(44)
        )
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        with mock.patch(
            "resurgam.intelligence.operations.ToolExecutor",
            side_effect=ToolUnavailableError("Docker isolation is unavailable"),
        ):
            status, stdout, stderr = self.invoke(
                [
                    "artifact",
                    "analyse",
                    added["artifact"]["sha256"],
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                    "--json",
                ]
            )

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("resurgam: error: Docker isolation is unavailable", stderr)

    def test_artifact_analyse_reports_real_npm_manifest_capabilities(self) -> None:
        slug = self.create_case("npm package CLI")
        source = self.root / "package.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "package/package.json",
                json.dumps(
                    {
                        "name": "cli-owned-ui",
                        "version": "1.0.0",
                        "dependencies": {"next": "^15", "react": "^19"},
                        "scripts": {"build": "next build"},
                    },
                    sort_keys=True,
                ),
            )

        result = self.invoke_json(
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

        self.assertTrue(result["ecosystem"]["selected"])
        self.assertTrue(result["ecosystem"]["applicable"])
        self.assertEqual(result["ecosystem"]["counts"]["manifests_emitted"], 1)
        self.assertEqual(
            result["ecosystem"]["counts"]["dependency_declarations"],
            2,
        )
        self.assertEqual(
            {item["technology"] for item in result["ecosystem"]["technologies"]},
            {"Next.js", "React"},
        )
        self.assertTrue(result["ecosystem_normalization"]["selected"])

        status, stdout, stderr = self.invoke(
            [
                "artifact",
                "analyse",
                result["artifact"]["properties"]["sha256"],
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Manifests:   1", stdout)
        self.assertIn("Dependencies: 2", stdout)
        self.assertIn("Packages:    cli-owned-ui@1.0.0", stdout)
        self.assertIn("Technologies: Next.js, React", stdout)

    def test_artifact_analyse_forwards_only_isolated_ghidra_image_selection(
        self,
    ) -> None:
        slug = self.create_case("Isolated Ghidra CLI")
        digest = "a" * 64
        explicit_image = "registry.example/ghidra@sha256:" + ("b" * 64)
        expected = {"routed": True}

        with mock.patch(
            "resurgam.cli.artifact.analyse_case_artifact",
            return_value=expected,
        ) as analyse:
            result = self.invoke_json(
                [
                    "artifact",
                    "analyse",
                    digest,
                    "--ghidra",
                    "--ghidra-image",
                    explicit_image,
                    "--tool-image",
                    "registry.example/native@sha256:" + ("c" * 64),
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        self.assertEqual(result, expected)
        analyse.assert_called_once_with(
            mock.ANY,
            digest,
            ghidra=True,
            ghidra_timeout=900,
            tool_image="registry.example/native@sha256:" + ("c" * 64),
            ghidra_image=explicit_image,
        )

    def test_artifact_analyse_uses_the_pinned_default_ghidra_image(self) -> None:
        slug = self.create_case("Default Ghidra CLI")
        digest = "d" * 64

        with mock.patch(
            "resurgam.cli.artifact.analyse_case_artifact",
            return_value={"routed": True},
        ) as analyse:
            self.invoke_json(
                [
                    "artifact",
                    "analyse",
                    digest,
                    "--ghidra",
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        self.assertEqual(
            analyse.call_args.kwargs["ghidra_image"],
            DEFAULT_GHIDRA_IMAGE,
        )

    def test_artifact_analyse_human_output_does_not_overclaim_partial_ghidra(
        self,
    ) -> None:
        slug = self.create_case("Partial Ghidra CLI")
        result = {
            "analysis": {
                "id": "analysis_fixture",
                "properties": {"output_path": "analysis/sha256/fixture"},
            },
            "ghidra": {
                "selected": True,
                "available": True,
                "status": "partial",
            },
            "tool_runs": [],
        }

        with mock.patch(
            "resurgam.cli.artifact.analyse_case_artifact",
            return_value=result,
        ):
            status, stdout, stderr = self.invoke(
                [
                    "artifact",
                    "analyse",
                    "e" * 64,
                    "--ghidra",
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Ghidra:      partial\n", stdout)
        self.assertNotIn("Ghidra:      complete", stdout)

    def test_artifact_analyse_human_output_surfaces_container_and_mobile_routes(
        self,
    ) -> None:
        slug = self.create_case("Specialized Artifact CLI")
        result = {
            "analysis": {
                "id": "analysis_fixture",
                "properties": {"output_path": "analysis/sha256/fixture"},
            },
            "container": {
                "selected": True,
                "status": "complete",
                "counts": {"images": 1, "layers": 3},
                "images": [
                    {
                        "references": ["example/demo:1.0"],
                        "image_digest": None,
                        "platform": {
                            "os": "linux",
                            "architecture": "amd64",
                            "variant": None,
                        },
                    }
                ],
            },
            "mobile": {
                "selected": True,
                "status": "partial",
                "platform": "android",
                "packaging": "apk",
                "counts": {
                    "frameworks": 0,
                    "native_libraries": 2,
                    "dex_files": 4,
                },
                "application": {"bundle_id": "dev.example.demo"},
            },
            "ghidra": {"selected": False, "available": False},
            "tool_runs": [],
        }

        with mock.patch(
            "resurgam.cli.artifact.analyse_case_artifact",
            return_value=result,
        ):
            status, stdout, stderr = self.invoke(
                [
                    "artifact",
                    "analyse",
                    "f" * 64,
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Container:   complete", stdout)
        self.assertIn("Image:       example/demo:1.0", stdout)
        self.assertIn("Platform:    linux/amd64", stdout)
        self.assertIn("Mobile:      android/apk (partial)", stdout)
        self.assertIn("Application: dev.example.demo", stdout)
        self.assertIn("2 native libraries, 4 DEX files", stdout)

    def test_artifact_decompose_cli_commits_safe_children(self) -> None:
        slug = self.create_case("Decompose CLI")
        source = self.root / "bundle.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("nested/data.json", b'{"safe":true}')
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        result = self.invoke_json(
            [
                "artifact",
                "decompose",
                added["artifact"]["sha256"],
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(result["receipt"]["status"], "complete")
        self.assertEqual(result["receipt"]["counts"]["children_emitted"], 1)
        self.assertEqual(
            result["children"][0]["relationship"]["properties"]["member_path"],
            "nested/data.json",
        )

    def test_artifact_decompose_cli_recursive_json_and_human_output(self) -> None:
        slug = self.create_case("Recursive CLI")
        source = self.root / "nested.zip"
        source.write_bytes(nested_archive_bytes())
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        arguments = [
            "artifact",
            "decompose",
            added["artifact"]["sha256"],
            "--max-depth",
            "3",
            "--case",
            slug,
            "--workspace",
            str(self.workspace),
        ]

        result = self.invoke_json(arguments)
        self.assertEqual(
            result["receipt"]["schema_version"],
            "resurgam.recursive-decomposition.v1",
        )
        self.assertEqual(result["receipt"]["status"], "complete")
        self.assertEqual(result["receipt"]["counts"]["layers_executed"], 3)
        self.assertEqual(result["receipt"]["counts"]["nodes_discovered"], 4)
        self.assertEqual(result["receipt"]["counts"]["children_emitted"], 3)

        status, stdout, stderr = self.invoke(arguments)
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(
            stdout,
            "Status:      complete\nLayers:      3\nArtifacts:   4\nChildren:    3\n",
        )

    def test_artifact_decompose_default_depth_is_compatible_and_zero_rejected(
        self,
    ) -> None:
        slug = self.create_case("Depth CLI")
        source = self.root / "bundle.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("payload.txt", b"one layer\n")
        added = self.invoke_json(
            [
                "artifact",
                "add",
                str(source),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        common = [
            "artifact",
            "decompose",
            added["artifact"]["sha256"],
            "--case",
            slug,
            "--workspace",
            str(self.workspace),
        ]

        result = self.invoke_json(common)
        self.assertEqual(
            result["receipt"]["schema_version"],
            "resurgam.decomposition.v1",
        )
        self.assertEqual(result["receipt"]["limits"]["max_depth"], 1)
        self.assertNotIn("budget", result["receipt"])
        self.assertNotIn("nodes", result["receipt"])

        status, stdout, stderr = self.invoke([*common, "--max-depth", "0", "--json"])
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("max_depth must be a positive integer", stderr)

    def test_collect_commits_mocked_dns_without_network_access(self) -> None:
        slug = self.create_case("DNS CLI")
        resolver_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

        def resolver(
            *args: object,
            **kwargs: object,
        ) -> list[tuple[object, ...]]:
            resolver_calls.append((args, kwargs))
            return [
                (
                    socket.AF_INET6,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("2001:db8::20", 0, 0, 0),
                ),
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("192.0.2.20", 0),
                ),
            ]

        collector = DNSCollector(
            resolver=resolver,
            clock=lambda: FIXED_TIME,
        )
        with mock.patch(
            "resurgam.cli.collect.select_collectors",
            return_value=(collector,),
        ) as select:
            result = self.invoke_json(
                [
                    "collect",
                    "domain",
                    "Example.COM.",
                    "--collector",
                    "dns",
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )

        select.assert_called_once_with("domain", ["dns"], github_token=None)
        self.assertEqual(result["case_slug"], slug)
        self.assertEqual(result["seed"]["key"], "example.com")
        self.assertEqual(len(result["collections"]), 1)
        receipt = result["collections"][0]
        self.assertEqual(receipt["collector"], "dns.system-resolver")
        self.assertEqual(
            receipt["counts"],
            {
                "entities": 3,
                "relationships": 2,
                "findings": 0,
                "coverage": 1,
            },
        )
        self.assertEqual(len(receipt["coverage_records"]), 1)
        self.assertEqual(
            receipt["coverage_records"][0]["capability"],
            "dns.resolve-addresses",
        )
        self.assertEqual(
            result["summary"]["counts"]["entities"],
            3,
        )
        raw_path = self.workspace / "cases" / slug / receipt["raw_path"]
        self.assertTrue(raw_path.is_file())
        self.assertEqual(
            json.loads(raw_path.read_text(encoding="utf-8")),
            {
                "addresses": ["192.0.2.20", "2001:db8::20"],
                "domain": "example.com",
            },
        )
        self.assertEqual(resolver_calls[0][0], ("example.com", None))

        with mock.patch(
            "resurgam.cli.collect.select_collectors",
            return_value=(collector,),
        ):
            status, stdout, stderr = self.invoke(
                [
                    "collect",
                    "domain",
                    "example.com",
                    "--collector",
                    "dns",
                    "--case",
                    slug,
                    "--workspace",
                    str(self.workspace),
                ]
            )
        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Coverage: dns.resolve-addresses (complete)", stdout)
        self.assertIn("Gap: CNAME chains and DNS TTLs were not collected.", stdout)

        graph = self.invoke_json(
            [
                "graph",
                "show",
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
            ]
        )
        self.assertEqual(
            {(entity["kind"], entity["key"]) for entity in graph["entities"]},
            {
                ("domain", "example.com"),
                ("ip", "192.0.2.20"),
                ("ip", "2001:db8::20"),
            },
        )
        self.assertEqual(len(graph["evidence_links"]["relationships"]), 2)

        status, stdout, stderr = self.invoke(
            [
                "graph",
                "show",
                "--entity",
                "entity_" + ("0" * 64),
                "--case",
                slug,
                "--workspace",
                str(self.workspace),
                "--json",
            ]
        )
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("entity is not present", stderr)


if __name__ == "__main__":
    unittest.main()
