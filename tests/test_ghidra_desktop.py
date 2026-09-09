from __future__ import annotations

import contextlib
import hashlib
import io
import json
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from resurgam._json import stable_digest
from resurgam.cli.app import main
from resurgam.ghidra_desktop import RESULTS_SCHEMA, open_case_ghidra
from resurgam.ghidra_extension.builder import build_ghidra_extension
from resurgam.intelligence import (
    CaseStore,
    Claim,
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
)
from resurgam.intelligence.analysis_store import AnalysisStore
from resurgam.tooling import ghidra_v1


_PROGRAM_ARCHIVE = b"GZF native desktop fixture\n"
_RESULT_SHA256 = "a" * 64


class GhidraDesktopTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "workspace"
        self.home = self._ghidra_home()

    def _case(self, name: str = "Native Ghidra") -> tuple[CaseStore, dict[str, object]]:
        case = CaseStore.create(self.workspace, name)
        store = AnalysisStore(case.root / "analysis")
        with store.stage() as stage:
            ghidra = stage / "ghidra"
            ghidra.mkdir()
            archive = ghidra / ghidra_v1.PROGRAM_ARCHIVE_NAME
            archive.write_bytes(_PROGRAM_ARCHIVE)
            (stage / "static").mkdir()
            (stage / "static" / "binary.json").write_text("{}\n", encoding="utf-8")
            manifest = store.manifest(stage)
            with store.publication_lock():
                publication = store.publish(
                    stage,
                    _RESULT_SHA256,
                    expected_manifest=manifest,
                )
        archive_sha256 = hashlib.sha256(_PROGRAM_ARCHIVE).hexdigest()
        entity = Entity(
            kind="analysis",
            key=f"urn:resurgam:analysis:{_RESULT_SHA256}",
            label="native Ghidra analysis",
            properties={
                "artifact_sha256": "c" * 64,
                "result_sha256": _RESULT_SHA256,
                "output_sha256": manifest.digest,
                "output_path": publication.path.relative_to(case.root).as_posix(),
                "ghidra": {
                    "selected": True,
                    "available": True,
                    "status": "complete",
                    "analyzer": {
                        "name": "ghidra.headless",
                        "version": "1",
                        "ghidra_version": "12.1.2",
                    },
                    "program_archive": {
                        "format": ghidra_v1.PROGRAM_ARCHIVE_FORMAT,
                        "path": f"ghidra/{ghidra_v1.PROGRAM_ARCHIVE_NAME}",
                        "size": len(_PROGRAM_ARCHIVE),
                        "sha256": archive_sha256,
                    },
                },
            },
        )
        with case.transaction():
            case.add_entity(entity)
        return case, entity.to_dict()

    def _ghidra_home(self, *, version: str = "12.1.2") -> Path:
        home = self.root / f"ghidra-{version}"
        support = home / "support"
        properties = home / "Ghidra" / "application.properties"
        support.mkdir(parents=True)
        properties.parent.mkdir(parents=True)
        (support / "buildExtension.gradle").write_text(
            "// fixture\n",
            encoding="utf-8",
        )
        counter = home / "import-count"
        arguments = home / "import-argv.json"
        analyze = support / "analyzeHeadless"
        analyze.write_text(
            "\n".join(
                (
                    f"#!{sys.executable}",
                    "import json",
                    "import pathlib",
                    "import sys",
                    f"counter = pathlib.Path({str(counter)!r})",
                    "count = int(counter.read_text()) if counter.exists() else 0",
                    "counter.write_text(str(count + 1))",
                    f"pathlib.Path({str(arguments)!r}).write_text(json.dumps(sys.argv[1:]))",
                    "root = pathlib.Path(sys.argv[1])",
                    "name = sys.argv[2]",
                    '(root / f"{name}.gpr").write_text("project\\n")',
                    '(root / f"{name}.rep").mkdir()',
                    "",
                )
            ),
            encoding="utf-8",
        )
        analyze.chmod(analyze.stat().st_mode | stat.S_IXUSR)
        ghidra_run = home / "ghidraRun"
        ghidra_run.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ghidra_run.chmod(ghidra_run.stat().st_mode | stat.S_IXUSR)
        properties.write_text(
            f"application.name=Ghidra\napplication.version={version}\n",
            encoding="utf-8",
        )
        return home

    def _add_complete_results(
        self,
        case: CaseStore,
        analysis: dict[str, object],
    ) -> dict[str, str]:
        native = Entity(
            kind="native-function",
            key="urn:resurgam:native:function:main",
            label="main",
            properties={
                "coordinate": "virtual-address:0x401000",
                "records": (
                    {
                        "source": "ghidra",
                        "entry": "0x401000",
                    },
                ),
            },
        )
        observation = Observation(
            collector="resurgam.fixture",
            version="1",
            mode="derived",
            source_uri="file:///fixture/native-analysis.json",
            retrieved_at="2026-08-12T00:00:00Z",
            raw_sha256="b" * 64,
        )
        relationship = Relationship(
            source_id=native.id,
            predicate="reported-by",
            target_id=str(analysis["id"]),
        )
        with case.transaction():
            case.add_entity(native)
            case.add_observation(observation)
            case.add_relationship(relationship)
            case.link_entity_evidence(native.id, observation.id)
            case.link_relationship_evidence(relationship.id, observation.id)
            subject = case.subject_for_entity(native.id)
            assert subject is not None
            claim = Claim(
                subject_id=subject.id,
                predicate="native.control-flow-risk",
                value={"branch_count": 3},
                observed_at="2026-08-12T00:00:00Z",
                evidence_ids=(observation.id,),
                basis="derived",
                source_entity_id=native.id,
            )
            coverage = Coverage(
                subject_id=subject.id,
                capability="native.static-analysis",
                status="complete",
                started_at="2026-08-12T00:00:00Z",
                finished_at="2026-08-12T00:00:01Z",
                evidence_ids=(observation.id,),
                scope={"program": "fixture"},
                gaps=(),
                details="The complete declared fixture scope was examined.",
            )
            finding = Finding(
                title="Address-linked native finding",
                category="native-analysis",
                status="confirmed",
                severity="medium",
                entity_ids=(native.id,),
                evidence_ids=(observation.id,),
                details="Fixture finding for the native Ghidra provider.",
            )
            case.add_claim(claim)
            case.add_coverage(coverage)
            case.add_finding(finding)
        return {
            "native": native.id,
            "observation": observation.id,
            "relationship": relationship.id,
            "subject": subject.id,
            "claim": claim.id,
            "coverage": coverage.id,
            "finding": finding.id,
        }

    def _fake_gradle(self, path: Path | None = None) -> Path:
        executable = self.root / "fake-gradle" if path is None else path
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text(
            "\n".join(
                (
                    f"#!{sys.executable}",
                    "import pathlib",
                    "import sys",
                    "import zipfile",
                    "root = pathlib.Path.cwd()",
                    "assert (root / 'src/main/java/resurgam/ghidra/ResultsPayload.java').is_file()",
                    "assert sys.argv[-1] == 'buildExtension'",
                    "output = root / 'dist'",
                    "output.mkdir()",
                    "archive = output / 'ghidra_12.1.2_PUBLIC_Resurgam.zip'",
                    "with zipfile.ZipFile(archive, 'w') as bundle:",
                    "    bundle.writestr('Resurgam/extension.properties', 'name=Resurgam\\n')",
                    "    bundle.writestr('Resurgam/Module.manifest', '')",
                    "    bundle.writestr('Resurgam/lib/Resurgam.jar', b'fixture jar')",
                    "",
                )
            ),
            encoding="utf-8",
        )
        executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
        return executable

    def test_prepares_verified_native_project_idempotently(self) -> None:
        case, entity = self._case()
        self.addCleanup(case.close)
        project = self.root / "projects" / "owned"

        first = open_case_ghidra(
            case,
            analysis_reference=str(entity["id"]),
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )
        second = open_case_ghidra(
            case,
            analysis_reference=str(entity["id"]),
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )

        self.assertEqual(first["status"], "prepared")
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual((self.home / "import-count").read_text(), "1")
        self.assertTrue((project / "resurgam.gpr").is_file())
        self.assertTrue((project / "resurgam.rep").is_dir())
        handoff = json.loads(
            (project / ".resurgam-ghidra-handoff.json").read_text(encoding="utf-8")
        )
        import_arguments = json.loads((self.home / "import-argv.json").read_text())
        self.assertEqual(
            import_arguments[1:],
            [
                "resurgam",
                "-import",
                handoff["program_archive"]["path"],
                "-noanalysis",
            ],
        )
        self.assertEqual(handoff["analysis_id"], entity["id"])
        self.assertEqual(
            handoff["program_archive"]["sha256"],
            hashlib.sha256(_PROGRAM_ARCHIVE).hexdigest(),
        )
        results_path = project / ".resurgam-results.json"
        results_bytes = results_path.read_bytes()
        results = json.loads(results_bytes)
        self.assertEqual(first["results_file"], str(results_path.resolve()))
        self.assertEqual(results["schema_version"], RESULTS_SCHEMA)
        self.assertEqual(results["case_slug"], case.slug)
        self.assertEqual(results["selected_analysis_id"], entity["id"])
        self.assertEqual(results["artifact_sha256"], "c" * 64)
        self.assertEqual(results["graph_sha256"], stable_digest(results["graph"]))
        self.assertEqual(
            results["knowledge_sha256"],
            stable_digest(results["knowledge"]),
        )
        self.assertEqual(
            handoff["results"]["sha256"],
            hashlib.sha256(results_bytes).hexdigest(),
        )
        self.assertEqual(
            (project / ".resurgam-results.sha256").read_text().strip(),
            handoff["results"]["sha256"],
        )

    def test_snapshot_contains_all_resurgam_result_families(self) -> None:
        case, analysis = self._case("Complete Native Results")
        self.addCleanup(case.close)
        identifiers = self._add_complete_results(case, analysis)
        project = self.root / "complete-results"

        result = open_case_ghidra(
            case,
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )

        payload = json.loads(
            (project / ".resurgam-results.json").read_text(encoding="utf-8")
        )
        graph = payload["graph"]
        knowledge = payload["knowledge"]
        self.assertIn(identifiers["native"], {item["id"] for item in graph["entities"]})
        self.assertIn(
            identifiers["relationship"],
            {item["id"] for item in graph["relationships"]},
        )
        self.assertIn(
            identifiers["observation"],
            {item["id"] for item in graph["observations"]},
        )
        self.assertIn(
            identifiers["finding"],
            {item["id"] for item in graph["findings"]},
        )
        self.assertIn(
            identifiers["subject"],
            {item["id"] for item in knowledge["subjects"]},
        )
        self.assertIn(
            identifiers["claim"],
            {item["id"] for item in knowledge["claims"]},
        )
        self.assertIn(
            identifiers["coverage"],
            {item["id"] for item in knowledge["coverage"]},
        )
        for name in (
            "entities",
            "relationships",
            "observations",
            "findings",
            "subjects",
            "claims",
            "coverage",
        ):
            self.assertGreater(result["results_counts"][name], 0)

    def test_refreshes_changed_case_results_without_reimporting_program(self) -> None:
        case, _ = self._case("Refreshing Native Results")
        self.addCleanup(case.close)
        project = self.root / "refreshing-results"
        first = open_case_ghidra(
            case,
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )
        with case.transaction():
            case.add_entity(
                Entity(
                    kind="service",
                    key="urn:fixture:service:one",
                    label="new case result",
                )
            )

        second = open_case_ghidra(
            case,
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )

        self.assertFalse(second["created"])
        self.assertNotEqual(first["results_sha256"], second["results_sha256"])
        self.assertEqual((self.home / "import-count").read_text(), "1")
        payload = json.loads(
            (project / ".resurgam-results.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(payload["graph"]["entities"]), 2)

    def test_rejects_tampered_existing_results_snapshot(self) -> None:
        case, _ = self._case("Tampered Native Results")
        self.addCleanup(case.close)
        project = self.root / "tampered-results"
        open_case_ghidra(
            case,
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )
        (project / ".resurgam-results.json").write_text(
            "{}\n",
            encoding="utf-8",
        )

        with self.assertRaisesRegex(ValueError, "snapshot (size|digest) changed"):
            open_case_ghidra(
                case,
                ghidra_home=self.home,
                project_directory=project,
                prepare_only=True,
            )

    def test_rejects_version_mismatch_and_tampered_publication(self) -> None:
        case, entity = self._case("Rejected Native Ghidra")
        self.addCleanup(case.close)
        wrong_home = self._ghidra_home(version="12.1.1")
        with self.assertRaisesRegex(ValueError, "requires Ghidra 12.1.2"):
            open_case_ghidra(
                case,
                ghidra_home=wrong_home,
                project_directory=self.root / "wrong-version",
                prepare_only=True,
            )

        properties = entity["properties"]
        assert isinstance(properties, dict)
        archive = (
            case.root
            / str(properties["output_path"])
            / "ghidra"
            / ghidra_v1.PROGRAM_ARCHIVE_NAME
        )
        archive.chmod(0o600)
        archive.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "manifest|record"):
            open_case_ghidra(
                case,
                ghidra_home=self.home,
                project_directory=self.root / "tampered",
                prepare_only=True,
            )

    def test_rejects_project_paths_inside_evidence_before_creating_them(self) -> None:
        case, _ = self._case("Protected Native Ghidra")
        self.addCleanup(case.close)
        for protected_name in ("analysis", "artifacts", "raw"):
            with self.subTest(protected_name=protected_name):
                contamination = case.root / protected_name / "not-an-object"
                with self.assertRaisesRegex(
                    ValueError,
                    "cannot live inside case evidence",
                ):
                    open_case_ghidra(
                        case,
                        ghidra_home=self.home,
                        project_directory=contamination / "project",
                        prepare_only=True,
                    )
                self.assertFalse(contamination.exists())

        alias = self.root / "analysis-alias"
        alias.symlink_to(case.root / "analysis", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "cannot live inside case evidence"):
            open_case_ghidra(
                case,
                ghidra_home=self.home,
                project_directory=alias / "through-symlink" / "project",
                prepare_only=True,
            )
        self.assertFalse((case.root / "analysis" / "through-symlink").exists())

    def test_launches_official_ghidra_run_with_the_project(self) -> None:
        case, _ = self._case("Launch Native Ghidra")
        self.addCleanup(case.close)
        project = self.root / "launch-project"
        open_case_ghidra(
            case,
            ghidra_home=self.home,
            project_directory=project,
            prepare_only=True,
        )
        with mock.patch(
            "resurgam.ghidra_desktop.subprocess.Popen",
            return_value=SimpleNamespace(pid=4242),
        ) as popen:
            result = open_case_ghidra(
                case,
                ghidra_home=self.home,
                project_directory=project,
            )

        self.assertEqual(result["status"], "launched")
        self.assertEqual(result["pid"], 4242)
        self.assertEqual(
            popen.call_args.args[0],
            [
                str(self.home.resolve() / "ghidraRun"),
                str(project.resolve() / "resurgam.gpr"),
            ],
        )
        environment = popen.call_args.kwargs["env"]
        self.assertEqual(
            environment["RESURGAM_GHIDRA_RESULTS"],
            str(project.resolve() / ".resurgam-results.json"),
        )
        self.assertEqual(
            environment["RESURGAM_GHIDRA_RESULTS_SHA256"],
            result["results_sha256"],
        )
        self.assertEqual(
            environment["RESURGAM_ASSISTANT_ARTIFACT_SHA256"],
            "c" * 64,
        )

    def test_cli_prepare_only_returns_native_project(self) -> None:
        case, entity = self._case("CLI Native Ghidra")
        slug = case.slug
        case.close()
        project = self.root / "cli-project"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(
                [
                    "ghidra",
                    "open",
                    "--case",
                    slug,
                    "--analysis",
                    str(entity["id"]),
                    "--workspace",
                    str(self.workspace),
                    "--ghidra-home",
                    str(self.home),
                    "--project-directory",
                    str(project),
                    "--prepare-only",
                    "--json",
                ]
            )
        self.assertEqual((status, stderr.getvalue()), (0, ""))
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "prepared")
        self.assertEqual(
            result["project_file"],
            str(project.resolve() / "resurgam.gpr"),
        )

    def test_builds_and_validates_installable_native_extension(self) -> None:
        output = self.root / "extension-output"
        result = build_ghidra_extension(
            self.home,
            output,
            gradle_executable=self._fake_gradle(),
        )

        archive = Path(result["archive"])
        self.assertTrue(archive.is_file())
        self.assertEqual(result["ghidra_version"], "12.1.2")
        self.assertEqual(result["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        with zipfile.ZipFile(archive) as bundle:
            self.assertIn("Resurgam/lib/Resurgam.jar", bundle.namelist())

    def test_cli_builds_native_extension_zip(self) -> None:
        output = self.root / "cli-extension-output"
        self._fake_gradle(self.home / "support" / "gradle" / "gradlew")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(
                [
                    "ghidra",
                    "extension",
                    "--ghidra-home",
                    str(self.home),
                    "--output",
                    str(output),
                    "--json",
                ]
            )

        self.assertEqual((status, stderr.getvalue()), (0, ""))
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["extension"], "Resurgam")
        self.assertTrue(Path(result["archive"]).is_file())


if __name__ == "__main__":
    unittest.main()
