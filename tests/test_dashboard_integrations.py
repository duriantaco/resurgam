from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone

import pytest

from resurgam._json import canonical_json
from resurgam.dashboard import integrations
from resurgam.dashboard.integrations import (
    export_artifact_cyclonedx,
    get_artifact_integrations,
    render_artifact_review,
)
from resurgam.dashboard.repository import DashboardQueryError
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.capability_reports import import_case_capabilities
from resurgam.intelligence.operations import analyse_case_artifact, ingest_case_artifact
from resurgam.intelligence.sbom_operations import import_case_sbom


@pytest.fixture
def case(tmp_path):
    with CaseStore.create(tmp_path / "workspace", "components") as case:
        yield case


def artifact(case, tmp_path, name="sample.bin", payload=b"example software"):
    source = tmp_path / name
    source.write_bytes(payload)
    return ingest_case_artifact(case, source)["entity"]


def document(purls=("pkg:npm/example@1.0.0",), *, root_sha256=None):
    value = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"name": "syft", "version": "1.2.3", "type": "application"}
                ]
            }
        },
        "components": [
            {
                "bom-ref": f"component-{index}",
                "type": "library",
                "name": "Display label is not package identity",
                "purl": purl,
            }
            for index, purl in enumerate(purls)
        ],
    }
    if root_sha256 is not None:
        value["metadata"]["component"] = {
            "name": "sample",
            "type": "application",
            "hashes": [{"alg": "SHA-256", "content": root_sha256}],
        }
    return value


def import_document(case, tmp_path, selected, value, name="inventory.cdx.json"):
    source = tmp_path / name
    source.write_text(json.dumps(value), encoding="utf-8")
    return import_case_sbom(
        case,
        source,
        artifact_reference=selected["id"] if selected is not None else None,
        clock=lambda: datetime(2026, 9, 8, tzinfo=timezone.utc),
    )


def test_supplied_inventory_is_bound_to_exact_artifact_with_provenance(case, tmp_path):
    selected = artifact(case, tmp_path)
    receipt = import_document(case, tmp_path, selected, document())
    data = get_artifact_integrations(case, selected["id"])

    assert data["artifact"] == {
        "id": selected["id"],
        "label": "sample.bin",
        "sha256": selected["properties"]["sha256"],
    }
    assert data["counts"] == {"components": 1, "capabilities": 0, "reports": 1}
    assert data["components"][0]["name"] == "example"
    assert data["components"][0]["version"] == "1.0.0"
    assert data["components"][0]["purl"] == "pkg:npm/example@1.0.0"
    assert data["components"][0]["basis"] == "supplied"
    assert data["components"][0]["evidence_ids"] == [
        receipt["collection"]["observation_id"]
    ]
    report = data["reports"][0]
    assert (
        report["binding"] == receipt["artifact_binding"]["binding"] == "user-associated"
    )
    assert (report["tool_name"], report["tool_version"]) == ("syft", "1.2.3")
    assert report["sha256"] == receipt["document"]["sha256"]
    assert report["imported_at"] == "2026-09-08T00:00:00Z"
    assert any("no declared root SHA-256" in gap for gap in report["gaps"])
    raw = case.root / receipt["collection"]["raw_path"]
    assert hashlib.sha256(raw.read_bytes()).hexdigest() == report["sha256"]


def test_matching_root_sha256_is_bound_but_components_remain_assertions(case, tmp_path):
    selected = artifact(case, tmp_path)
    import_document(
        case,
        tmp_path,
        selected,
        document(root_sha256=selected["properties"]["sha256"].upper()),
    )
    data = get_artifact_integrations(case, selected["id"])
    assert data["reports"][0]["binding"] == "matched-digest"
    assert data["components"][0]["basis"] == "supplied"
    assert any("assertions" in gap for gap in data["reports"][0]["gaps"])


@pytest.mark.parametrize("root_digest", ["f" * 64, "bad-hash", "", 42])
def test_mismatched_or_invalid_root_digest_import_does_not_change_case(
    case, tmp_path, root_digest
):
    selected = artifact(case, tmp_path)
    before = case.export_graph()
    with pytest.raises(ValueError, match="SHA-256"):
        import_document(case, tmp_path, selected, document(root_sha256=root_digest))
    assert case.export_graph() == before


def test_conflicting_root_digests_are_rejected(case, tmp_path):
    selected = artifact(case, tmp_path)
    value = document(root_sha256=selected["properties"]["sha256"])
    value["metadata"]["component"]["hashes"].append(
        {"alg": "SHA-256", "content": "f" * 64}
    )
    with pytest.raises(ValueError, match="does not match"):
        import_document(case, tmp_path, selected, value)


def test_import_binding_to_another_case_is_rejected(case, tmp_path):
    with CaseStore.create(tmp_path / "workspace", "other") as other:
        selected = artifact(other, tmp_path)
    with pytest.raises(ValueError, match="not attached"):
        import_document(case, tmp_path, selected, document())
    assert case.summary()["counts"]["entities"] == 0


def test_components_versions_and_provenance_do_not_cross_artifact_boundaries(
    case, tmp_path
):
    selected = artifact(case, tmp_path, "first.bin", b"first")
    other = artifact(case, tmp_path, "second.bin", b"second")
    first = import_document(
        case, tmp_path, selected, document(("pkg:npm/shared@1",)), "first.cdx.json"
    )
    second = import_document(
        case,
        tmp_path,
        other,
        document(("pkg:npm/shared@2", "pkg:npm/unrelated@9")),
        "second.cdx.json",
    )
    unbound = import_document(
        case, tmp_path, None, document(("pkg:npm/shared@3",)), "unbound.cdx.json"
    )

    data = get_artifact_integrations(case, selected["id"])
    assert [row["purl"] for row in data["components"]] == ["pkg:npm/shared@1"]
    assert [report["name"] for report in data["reports"]] == ["first.cdx.json"]
    exported = export_artifact_cyclonedx(case, selected["id"])
    assert {row["purl"] for row in exported["components"]} == {"pkg:npm/shared@1"}
    rendered = canonical_json(exported)
    assert first["collection"]["observation_id"] in rendered
    assert second["collection"]["observation_id"] not in rendered
    assert unbound["collection"]["observation_id"] not in rendered
    assert "unrelated" not in rendered
    assert "second.cdx.json" not in rendered
    assert any(
        "assertions" in record["value"]
        for record in exported["properties"]
        if record["name"] == "resurgam:coverage-gap"
    )
    assert exported == export_artifact_cyclonedx(case, selected["id"])


def test_same_package_in_two_sources_keeps_source_rows_and_scoped_evidence(
    case, tmp_path
):
    selected = artifact(case, tmp_path)
    first = import_document(case, tmp_path, selected, document(), "first.cdx.json")
    second_value = document()
    second_value["metadata"]["tools"]["components"][0]["version"] = "2.0.0"
    second = import_document(case, tmp_path, selected, second_value, "second.cdx.json")
    data = get_artifact_integrations(case, selected["id"])
    assert data["counts"]["components"] == 2
    assert len({row["id"] for row in data["components"]}) == 2
    by_source = {row["source_name"]: row for row in data["components"]}
    assert by_source["first.cdx.json"]["evidence_ids"] == [
        first["collection"]["observation_id"]
    ]
    assert by_source["second.cdx.json"]["evidence_ids"] == [
        second["collection"]["observation_id"]
    ]


@pytest.mark.parametrize(
    "supplied_purl,canonical_purl,name,group,version",
    [
        (
            "pkg:npm/widget-lib@2.0.0",
            "pkg:npm/widget-lib@2.0.0",
            "widget-lib",
            None,
            "2.0.0",
        ),
        (
            "pkg:npm/%40example/widget-lib@2.0.0",
            "pkg:npm/%40example/widget-lib@2.0.0",
            "widget-lib",
            "@example",
            "2.0.0",
        ),
        (
            "pkg:pypi/Example_Package@2.0.0",
            "pkg:pypi/example-package@2.0.0",
            "example-package",
            None,
            "2.0.0",
        ),
        (
            "pkg:npm/%40example/widget-lib",
            "pkg:npm/%40example/widget-lib",
            "widget-lib",
            "@example",
            None,
        ),
    ],
)
def test_selected_cyclonedx_export_separates_package_name_namespace_and_version(
    case, tmp_path, supplied_purl, canonical_purl, name, group, version
):
    selected = artifact(case, tmp_path)
    import_document(case, tmp_path, selected, document((supplied_purl,)))

    exported = export_artifact_cyclonedx(case, selected["id"])

    assert len(exported["components"]) == 1
    component = exported["components"][0]
    assert component["name"] == name
    assert component.get("group") == group
    assert component.get("version") == version
    assert component["purl"] == canonical_purl
    assert exported == export_artifact_cyclonedx(case, selected["id"])


def test_skipped_inventory_records_and_missing_identity_are_visible(case, tmp_path):
    selected = artifact(case, tmp_path)
    value = document()
    value["components"].append({"name": "no-package-url", "type": "library"})
    import_document(case, tmp_path, selected, value)
    data = get_artifact_integrations(case, selected["id"])
    assert data["reports"][0]["status"] == "partial"
    assert any("without a package URL" in gap for gap in data["gaps"])


def test_attached_empty_capa_report_is_distinct_from_no_report(case, tmp_path):
    selected = artifact(case, tmp_path)
    before = get_artifact_integrations(case, selected["id"])
    assert "No supported capability report is attached." in render_artifact_review(
        before
    )
    source = tmp_path / "empty-capa.json"
    source.write_text(
        json.dumps(
            {
                "meta": {
                    "flavor": "static",
                    "version": "9.0.0",
                    "sample": {"sha256": selected["properties"]["sha256"]},
                    "analysis": {"format": "pe"},
                },
                "rules": {},
            }
        )
    )
    import_case_capabilities(case, source, artifact_reference=selected["id"])

    data = get_artifact_integrations(case, selected["id"])
    rendered = render_artifact_review(data)

    assert data["counts"]["reports"] == 1
    assert data["counts"]["capabilities"] == 0
    assert data["reports"][0]["format"] == "capa"
    assert (
        "The attached capa reports contain no supported capability matches."
        in data["gaps"]
    )
    assert (
        "The attached capa reports contain no supported capability matches." in rendered
    )
    assert "No supported capability report is attached" not in canonical_json(data)
    assert "No supported capability report is attached" not in rendered


def test_manifest_and_lockfile_versions_are_bound_to_the_selected_archive(
    case, tmp_path
):
    selections = []
    for version in ("1.0.0", "2.0.0"):
        source = tmp_path / f"release-{version}.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "package.json",
                json.dumps(
                    {
                        "name": "example-app",
                        "version": version,
                        "dependencies": {"shared": "^" + version},
                    }
                ),
            )
            archive.writestr(
                "package-lock.json",
                json.dumps(
                    {
                        "name": "example-app",
                        "version": version,
                        "lockfileVersion": 3,
                        "packages": {
                            "": {
                                "name": "example-app",
                                "version": version,
                                "dependencies": {"shared": "^" + version},
                            },
                            "node_modules/shared": {"version": version},
                        },
                    }
                ),
            )
        record = ingest_case_artifact(case, source)["entity"]
        analyse_case_artifact(case, record["id"], ghidra=False)
        selections.append(record)

    data = get_artifact_integrations(case, selections[0]["id"])
    locked = [row for row in data["components"] if row["basis"] == "lockfile"]
    assert locked
    assert {row["version"] for row in locked} == {"1.0.0"}
    declarations = [
        row
        for row in data["components"]
        if row["name"] == "shared" and row["basis"] == "manifest"
    ]
    assert declarations
    assert all(row["declaration"] == "^1.0.0" for row in declarations)
    assert all(row["version"] is None for row in declarations)
    assert "2.0.0" not in canonical_json(data)
    exported = export_artifact_cyclonedx(case, selections[0]["id"])
    assert "2.0.0" not in canonical_json(exported)
    declared_package = next(
        component
        for component in exported["components"]
        if component.get("purl") == "pkg:npm/example-app"
    )
    assert "version" not in declared_package
    sources = [
        json.loads(record["value"])
        for record in declared_package["properties"]
        if record["name"] == "resurgam:component-source"
    ]
    assert any(
        source["basis"] == "manifest" and source["version"] == "1.0.0"
        for source in sources
    )


def test_preview_limit_is_honest_and_full_scoped_download_keeps_components(
    case, tmp_path, monkeypatch
):
    selected = artifact(case, tmp_path)
    import_document(
        case, tmp_path, selected, document(("pkg:npm/first@1", "pkg:npm/second@2"))
    )
    monkeypatch.setattr(integrations, "MAX_COMPONENTS", 1)
    data = get_artifact_integrations(case, selected["id"])
    assert len(data["components"]) == 1
    assert data["counts"]["components"] == 2
    assert data["truncated"]["components"] is True
    assert "Showing 1 of 2 components" in " ".join(data["gaps"])
    assert len(export_artifact_cyclonedx(case, selected["id"])["components"]) == 2


def test_preview_has_serialized_byte_budget_for_long_unicode_sources(
    case, tmp_path, monkeypatch
):
    selected = artifact(case, tmp_path)
    snapshot = integrations._artifact_inventory(case, selected["id"])
    snapshot.components = [
        {
            "id": str(index),
            "name": "界" * 512,
            "purl": "界" * 2048,
            "version": "界" * 256,
            "ecosystem": "界" * 64,
            "source_name": "界" * 512,
            "basis": "supplied",
            "evidence_ids": ["observation_" + "f" * 64] * 16,
        }
        for index in range(500)
    ]
    snapshot.gaps = ["界" * 2048 + str(index) for index in range(128)]
    monkeypatch.setattr(integrations, "_artifact_inventory", lambda *_: snapshot)
    data = get_artifact_integrations(case, selected["id"])
    assert len(canonical_json(data).encode("utf-8")) <= integrations.MAX_RESPONSE_BYTES
    assert data["counts"]["components"] == 500
    assert data["truncated"]["components"] is True
    assert 0 < len(data["components"]) < 500
    assert any("Additional coverage gaps" in gap for gap in data["gaps"])


def test_large_source_snapshot_is_rejected_before_graph_is_loaded(
    case, tmp_path, monkeypatch
):
    selected = artifact(case, tmp_path)
    monkeypatch.setattr("resurgam.dashboard.repository.MAX_SNAPSHOT_RECORDS", 1)
    monkeypatch.setattr(
        case, "export_graph", lambda: pytest.fail("oversized graph should not load")
    )
    with pytest.raises(DashboardQueryError, match="snapshot limit") as caught:
        get_artifact_integrations(case, selected["id"])
    assert caught.value.status == 413


def test_markdown_escapes_supplied_text_and_only_includes_selected_notes(
    case, tmp_path
):
    selected = artifact(case, tmp_path)
    data = get_artifact_integrations(case, selected["id"])
    payload = "<img src=x onerror=alert(1)> [open](javascript:alert(1)) https://example.test/path | # heading"
    data["artifact"]["label"] = payload
    data["gaps"] = [payload]
    notes = [
        {
            "artifact_id": selected["id"],
            "outcome": "follow-up",
            "created_at": "2026-09-08",
            "note": payload,
        },
        {
            "artifact_id": "other-artifact",
            "outcome": "reviewed",
            "note": "unrelated private note",
        },
    ]
    rendered = render_artifact_review(data, notes)
    assert "unrelated private note" not in rendered
    assert payload not in rendered
    assert r"\<img" in rendered
    assert r"\[open\]\(javascript\:" in rendered
    assert r"https\:\/\/example\.test\/path" in rendered
    assert r"\| \# heading" in rendered
    assert "# Software review" in rendered
    assert "## Analyst notes" in rendered
