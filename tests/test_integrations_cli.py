from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from resurgam.cli.app import main
from resurgam.dashboard.workflow import DashboardWorkflow
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import ingest_case_artifact


@pytest.fixture
def review_case(tmp_path):
    workspace = tmp_path / "workspace"
    source = tmp_path / "release.txt"
    source.write_text("A local build artifact", encoding="utf-8")
    with CaseStore.create(workspace, "release") as case:
        result = ingest_case_artifact(case, source)
    report = tmp_path / "components.json"
    report.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "widget",
                        "version": "1.2.3",
                        "purl": "pkg:npm/widget@1.2.3",
                        "bom-ref": "widget",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return workspace, result["entity"]["id"], result["artifact"]["sha256"], report


def args_for(workspace, artifact):
    return ["--workspace", str(workspace), "--case", "release", "--artifact", artifact]


def test_cli_imports_report_and_exports_readable_scoped_review(
    review_case, tmp_path, capsys
):
    workspace, artifact, digest, report = review_case
    assert (
        main(
            [
                "integrations",
                "import",
                str(report),
                "--format",
                "cyclonedx",
                *args_for(workspace, digest),
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["artifact_id"] == artifact
    assert receipt["counts"]["components"] == 1
    workflow = DashboardWorkflow(workspace, "release")
    workflow.review(
        {
            "artifact_id": artifact,
            "outcome": "follow-up",
            "note": "Check runtime usage.",
        }
    )
    workflow.close()
    with CaseStore.open(workspace, "release") as case:
        before = case.export_json()
    state = workspace / "cases" / "release" / "dashboard-workflow" / "state.json"
    state_before = state.read_bytes()
    for format_name, filename in (
        ("markdown", "review.md"),
        ("cyclonedx", "components.json"),
        ("json", "data.json"),
    ):
        target = tmp_path / filename
        assert (
            main(
                [
                    "integrations",
                    "export",
                    "--format",
                    format_name,
                    "--output",
                    str(target),
                    *args_for(workspace, artifact),
                ]
            )
            == 0
        )
    rendered = (tmp_path / "review.md").read_text()
    assert "widget" in rendered and r"1\.2\.3" in rendered
    assert r"Check runtime usage\." in rendered
    inventory = json.loads((tmp_path / "components.json").read_text())
    assert inventory["bomFormat"] == "CycloneDX"
    data = json.loads((tmp_path / "data.json").read_text())
    assert data["artifact"]["id"] == artifact
    with CaseStore.open(workspace, "release") as case:
        assert case.export_json() == before
    assert state.read_bytes() == state_before


def test_existing_sbom_cli_can_attach_to_artifact(review_case, capsys):
    workspace, artifact, _, report = review_case
    assert (
        main(["sbom", "import", str(report), "--json", *args_for(workspace, artifact)])
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["counts"]["components"] == 1
    with CaseStore.open(workspace, "release") as case:
        assert any(
            item["source_id"] == artifact and item["predicate"] == "has-supplied-sbom"
            for item in case.export_graph()["relationships"]
        )


def test_pipeline_example_consumes_reports_and_exports_files(review_case, tmp_path):
    workspace, artifact, _, report = review_case
    root = Path(__file__).resolve().parents[1]
    output = tmp_path / "pipeline-output"
    result = subprocess.run(
        [
            sys.executable,
            str(root / "examples/integrations/import_build_reports.py"),
            *args_for(workspace, artifact),
            "--cyclonedx",
            str(report),
            "--output-dir",
            str(output),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert {path.name for path in output.iterdir()} == {
        "review.md",
        "components.cdx.json",
        "evidence.json",
    }
    assert "widget" in (output / "review.md").read_text()


def test_invalid_import_returns_failure_without_graph_changes(
    review_case, tmp_path, capsys
):
    workspace, artifact, _, _ = review_case
    invalid = tmp_path / "invalid.json"
    invalid.write_text('{"bomFormat":"CycloneDX","bomFormat":"other"}')
    with CaseStore.open(workspace, "release") as case:
        before = case.export_json()
    assert (
        main(
            [
                "integrations",
                "import",
                str(invalid),
                "--format",
                "cyclonedx",
                *args_for(workspace, artifact),
            ]
        )
        != 0
    )
    assert capsys.readouterr().err
    with CaseStore.open(workspace, "release") as case:
        assert case.export_json() == before
