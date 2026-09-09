from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import re
import threading
from unittest import mock
from urllib.parse import quote

import pytest

from resurgam.dashboard.repository import DashboardQueryError
from resurgam.dashboard.server import create_dashboard_server
from resurgam.dashboard.workflow import DashboardWorkflow, MAX_REPORT_BYTES
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import ingest_case_artifact
from tests.test_capability_reports import capa_document


def cyclonedx_document(sha256, *, name="selected-dependency"):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "reviewed-software",
                "hashes": [{"alg": "SHA-256", "content": sha256}],
            },
            "tools": {
                "components": [
                    {"type": "application", "name": "syft", "version": "1.0"}
                ]
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "library-1",
                "name": name,
                "version": "1.2.3",
                "purl": f"pkg:npm/{name}@1.2.3",
            }
        ],
    }


@pytest.fixture
def workspace(tmp_path):
    workspace = tmp_path / "workspace"
    records = []
    with CaseStore.create(workspace, "review") as case:
        for name in ("selected.bin", "unrelated.bin"):
            source = tmp_path / name
            source.write_bytes(name.encode())
            receipt = ingest_case_artifact(case, source)
            records.append(
                {"id": receipt["entity"]["id"], "sha256": receipt["artifact"]["sha256"]}
            )
    return workspace, records


@contextlib.contextmanager
def running_server(workspace, *, workflow_enabled=True):
    server = create_dashboard_server(
        workspace, "review", token="A" * 43, workflow_enabled=workflow_enabled
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


@pytest.fixture
def server(workspace):
    with running_server(workspace[0]) as result:
        yield result


def request(server, path, *, method="GET", body=None, headers=None, authorize=True):
    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
    try:
        connection.putrequest(method, path, skip_host=True)
        supplied = (
            list((headers or {}).items())
            if isinstance(headers, dict)
            else list(headers or [])
        )
        names = {name.lower() for name, _ in supplied}
        if "host" not in names:
            connection.putheader("Host", f"127.0.0.1:{server.server_address[1]}")
        if authorize:
            connection.putheader("Authorization", f"Bearer {server.token}")
        if body is not None and "content-length" not in names:
            connection.putheader("Content-Length", str(len(body)))
        for name, value in supplied:
            connection.putheader(name, value)
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def import_report(server, artifact, report_format, document, *, extra_headers=None):
    body = json.dumps(document).encode() if isinstance(document, dict) else document
    return request(
        server,
        "/api/v1/cases/review/workflow/reports",
        method="POST",
        body=body,
        headers={
            "Content-Type": "application/octet-stream",
            "X-File-Name": quote(f"software.{report_format}.json"),
            "X-Artifact-Id": artifact["id"],
            "X-Report-Format": report_format,
            **(extra_headers or {}),
        },
    )


def snapshot(workspace):
    with CaseStore.open(workspace, "review") as case:
        return case.export_graph(), case.export_intelligence()


@pytest.mark.parametrize("report_format", ["cyclonedx", "capa"])
def test_import_returns_a_small_receipt_and_attaches_supplied_evidence(
    server, workspace, report_format
):
    artifact = workspace[1][0]
    document = (
        cyclonedx_document(artifact["sha256"])
        if report_format == "cyclonedx"
        else capa_document(sha256=artifact["sha256"])
    )
    status, headers, body = import_report(server, artifact, report_format, document)
    assert status == 200, body
    assert headers["Content-Type"].startswith("application/json")
    receipt = json.loads(body)
    assert receipt["schema_version"] == "resurgam.dashboard.report-import.v1"
    assert receipt["artifact_id"] == artifact["id"]
    assert (
        receipt["document"]["sha256"]
        == hashlib.sha256(json.dumps(document).encode()).hexdigest()
    )
    assert "seed" not in receipt
    assert "rules" not in receipt
    graph, intelligence = snapshot(workspace[0])
    predicate = (
        "has-supplied-sbom" if report_format == "cyclonedx" else "has-capability-report"
    )
    assert any(
        edge["source_id"] == artifact["id"] and edge["predicate"] == predicate
        for edge in graph["relationships"]
    )
    collector = "sbom.supplied" if report_format == "cyclonedx" else "capa.supplied"
    observation = next(
        item for item in graph["observations"] if item["collector"] == collector
    )
    assert observation["mode"] == "supplied"
    assert any(claim["basis"] == "asserted" for claim in intelligence["claims"])


@pytest.mark.parametrize("report_format", ["cyclonedx", "capa"])
def test_mismatched_report_digest_does_not_change_graph_or_claims(
    server, workspace, report_format
):
    before = snapshot(workspace[0])
    document = (
        cyclonedx_document("b" * 64)
        if report_format == "cyclonedx"
        else capa_document(sha256="b" * 64)
    )
    status, _, body = import_report(server, workspace[1][0], report_format, document)
    assert status == 400, body
    assert json.loads(body)["error"]["code"] == "invalid_report"
    assert snapshot(workspace[0]) == before


@pytest.mark.parametrize(
    "headers,authorize,case,status",
    [
        ({}, False, "review", 401),
        ({"Origin": "https://unrelated.invalid"}, True, "review", 403),
        ({"Host": "unrelated.invalid"}, True, "review", 421),
        ({}, True, "another-case", 404),
    ],
)
def test_auth_case_origin_host_reject_before_report_body(
    server, workspace, headers, authorize, case, status
):
    before = snapshot(workspace[0])
    result, _, _ = request(
        server,
        f"/api/v1/cases/{case}/workflow/reports",
        method="POST",
        body=b"",
        authorize=authorize,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Length": str(MAX_REPORT_BYTES),
            "X-File-Name": "report.json",
            "X-Artifact-Id": workspace[1][0]["id"],
            "X-Report-Format": "capa",
            **headers,
        },
    )
    assert result == status
    assert snapshot(workspace[0]) == before
    assert not (workspace[0] / "cases/review/dashboard-workflow").exists()


@pytest.mark.parametrize(
    "changes,status",
    [
        ({"Content-Length": str(MAX_REPORT_BYTES + 1)}, 413),
        ({"Content-Length": "0"}, 400),
        ({"X-Artifact-Id": "entity_" + "b" * 64}, 404),
        ({"X-Report-Format": "arbitrary-tool"}, 400),
        ({"Content-Type": "application/json"}, 400),
        ({"Transfer-Encoding": "chunked"}, 400),
        ({"Expect": "100-continue"}, 400),
        ({"X-File-Name": "%2e%2e%2freport.json"}, 400),
    ],
)
def test_report_headers_are_validated_before_reading_payload(
    server, workspace, changes, status
):
    result, _, body = import_report(
        server,
        workspace[1][0],
        "capa",
        b"",
        extra_headers={"Content-Length": str(MAX_REPORT_BYTES), **changes},
    )
    assert result == status, body


@pytest.mark.parametrize(
    "duplicate", ["Content-Length", "X-File-Name", "X-Artifact-Id", "X-Report-Format"]
)
def test_ambiguous_upload_headers_are_rejected(server, workspace, duplicate):
    headers = [
        ("Content-Type", "application/octet-stream"),
        ("Content-Length", "123"),
        ("X-File-Name", "report.json"),
        ("X-Artifact-Id", workspace[1][0]["id"]),
        ("X-Report-Format", "capa"),
    ]
    headers.append(next(item for item in headers if item[0] == duplicate))
    status, _, _ = request(
        server,
        "/api/v1/cases/review/workflow/reports",
        method="POST",
        body=b"",
        headers=headers,
    )
    assert status == 400


def test_exact_report_size_limit_accepts_complete_valid_json(server, workspace):
    document = json.dumps(capa_document(sha256=workspace[1][0]["sha256"])).encode()
    body = document + b" " * (MAX_REPORT_BYTES - len(document))
    status, _, receipt = import_report(server, workspace[1][0], "capa", body)
    assert status == 200, receipt
    assert json.loads(receipt)["document"]["bytes"] == MAX_REPORT_BYTES


@pytest.mark.parametrize("report_format", ["cyclonedx", "capa"])
def test_late_snapshot_limit_rejection_rolls_back_database_and_claims(
    server, workspace, report_format
):
    before = snapshot(workspace[0])
    artifact = workspace[1][0]
    document = (
        cyclonedx_document(artifact["sha256"])
        if report_format == "cyclonedx"
        else capa_document(sha256=artifact["sha256"])
    )
    with mock.patch(
        "resurgam.dashboard.workflow._ensure_snapshot_within_limit",
        side_effect=DashboardQueryError(
            "snapshot_too_large", "Review limit reached.", status=413
        ),
    ) as bounded:
        status, _, body = import_report(server, artifact, report_format, document)
    assert status == 413, body
    bounded.assert_called_once()
    assert snapshot(workspace[0]) == before
    assert (
        list((workspace[0] / "cases/review/dashboard-workflow").glob("report-*")) == []
    )


def populate_reports(server, artifacts):
    for index, artifact in enumerate(artifacts):
        name = "selected-dependency" if index == 0 else "private-unrelated-dependency"
        status, _, body = import_report(
            server,
            artifact,
            "cyclonedx",
            cyclonedx_document(artifact["sha256"], name=name),
        )
        assert status == 200, body
        document = capa_document(sha256=artifact["sha256"])
        rule = next(iter(document["rules"].values()))
        name = "selected capability" if index == 0 else "private unrelated capability"
        rule["meta"]["name"] = name
        document["rules"] = {name: rule}
        status, _, body = import_report(server, artifact, "capa", document)
        assert status == 200, body
        server.workflow.review(
            {
                "artifact_id": artifact["id"],
                "outcome": "reviewed",
                "note": "Selected review note."
                if index == 0
                else "Private unrelated review note.",
            }
        )


def test_integration_api_and_downloads_contain_only_selected_software(
    server, workspace
):
    populate_reports(server, workspace[1])
    selected = workspace[1][0]
    prefix = f"/api/v1/cases/review/artifacts/{selected['id']}"
    status, _, body = request(server, f"{prefix}/integrations")
    assert status == 200, body
    assert b"selected-dependency" in body
    assert b"selected capability" in body
    assert b"private-unrelated-dependency" not in body
    assert b"private unrelated capability" not in body

    for export_format, content_type, extension in (
        ("markdown", "text/markdown; charset=utf-8", ".md"),
        ("cyclonedx", "application/vnd.cyclonedx+json", ".cdx.json"),
    ):
        url = f"{prefix}/export?format={export_format}"
        status, headers, body = request(server, url)
        assert status == 200, body
        assert headers["Content-Type"] == content_type
        assert headers["Content-Disposition"].startswith(
            'attachment; filename="review-'
        )
        assert headers["Content-Disposition"].endswith(extension + '"')
        assert headers["X-Content-Type-Options"] == "nosniff"
        rendered = body.decode()
        if export_format == "markdown":
            # CommonMark punctuation escapes preserve the displayed evidence text.
            rendered = re.sub(r"\\([^\w\s])", r"\1", rendered)
        assert "selected-dependency" in rendered
        assert "private-unrelated-dependency" not in rendered
        assert "private unrelated capability" not in rendered
        assert "Private unrelated review note." not in rendered
        assert "producer/private" not in rendered
        assert "unprojected rule definition" not in rendered
        if export_format == "markdown":
            assert "selected capability" in rendered
            assert "Selected review note." in rendered
        else:
            assert json.loads(body)["bomFormat"] == "CycloneDX"
        head_status, head_headers, head_body = request(server, url, method="HEAD")
        assert head_status == 200
        assert head_headers["Content-Length"] == headers["Content-Length"]
        assert head_body == b""


def test_read_only_helper_can_download_saved_notes_but_cannot_import(workspace):
    with running_server(workspace[0]) as writer:
        populate_reports(writer, workspace[1])
    before = snapshot(workspace[0])
    state = workspace[0] / "cases/review/dashboard-workflow/state.json"
    state_before = state.read_bytes()
    with running_server(workspace[0], workflow_enabled=False) as reader:
        status, _, body = import_report(
            reader,
            workspace[1][0],
            "capa",
            b"",
            extra_headers={"Content-Length": str(MAX_REPORT_BYTES)},
        )
        assert status == 409
        assert json.loads(body)["error"]["code"] == "workflow_disabled"
        path = f"/api/v1/cases/review/artifacts/{workspace[1][0]['id']}/export?format=markdown"
        status, _, body = request(reader, path)
        assert status == 200, body
        rendered = re.sub(r"\\([^\w\s])", r"\1", body.decode())
        assert "Selected review note." in rendered
        assert "Private unrelated review note." not in rendered
    assert snapshot(workspace[0]) == before
    assert state.read_bytes() == state_before


def test_read_only_review_reader_never_claims_mutation_lock(workspace):
    root = workspace[0] / "cases/review/dashboard-workflow"
    reader = DashboardWorkflow(workspace[0], "review", read_only=True)
    try:
        assert reader.reviews_for(workspace[1][0]["id"]) == []
        assert not root.exists()
        with pytest.raises(DashboardQueryError) as error:
            reader.import_report(
                "capa.json",
                json.dumps(capa_document(sha256=workspace[1][0]["sha256"])).encode(),
                workspace[1][0]["id"],
                "capa",
            )
        assert error.value.code == "workflow_disabled"
        assert not root.exists()
    finally:
        reader.close()


@pytest.mark.parametrize(
    "suffix,authorize,case,headers,status",
    [
        ("/export", False, "review", {}, 401),
        ("/integrations", True, "another-case", {}, 404),
        ("/export", True, "review", {"Origin": "https://unrelated.invalid"}, 403),
        ("/export?format=unsupported", True, "review", {}, 400),
        ("/export?format=markdown&format=cyclonedx", True, "review", {}, 400),
        ("/integrations?format=markdown", True, "review", {}, 400),
        ("/export/unexpected", True, "review", {}, 404),
    ],
)
def test_download_access_and_parameters_are_checked(
    server, workspace, suffix, authorize, case, headers, status
):
    path = f"/api/v1/cases/{case}/artifacts/{workspace[1][0]['id']}{suffix}"
    before = snapshot(workspace[0])
    actual, _, _ = request(server, path, authorize=authorize, headers=headers)
    assert actual == status
    assert snapshot(workspace[0]) == before
    assert not (workspace[0] / "cases/review/dashboard-workflow").exists()


def test_unknown_artifact_download_returns_not_found(server):
    status, _, body = request(
        server, f"/api/v1/cases/review/artifacts/entity_{'b' * 64}/export"
    )
    assert status == 404
    assert json.loads(body)["error"]["code"] == "artifact_not_found"
