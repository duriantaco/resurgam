from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import threading
import time
from unittest import mock
from urllib.parse import quote

import pytest

from resurgam._json import canonical_json
from resurgam.cli.app import build_parser
from resurgam.dashboard.repository import (
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)
from resurgam.dashboard.server import create_dashboard_server
from resurgam.dashboard.workflow import DashboardWorkflow, MAX_UPLOAD_BYTES
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.model import Observation


@pytest.fixture
def workspace(tmp_path):
    workspace = tmp_path / "workspace"
    with CaseStore.create(workspace, "demo"):
        pass
    return workspace


@pytest.fixture
def workflow(workspace):
    manager = DashboardWorkflow(workspace, "demo", analyzer=lambda *_: {})
    yield manager
    manager.close()


@pytest.fixture
def server(workspace):
    server = create_dashboard_server(workspace, "demo", token="A" * 43)
    server.workflow._analyzer = lambda *_: {}
    worker = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    worker.start()
    yield server
    server.shutdown()
    worker.join(timeout=3)
    server.server_close()


def request(
    server,
    endpoint="",
    *,
    method="GET",
    body=None,
    headers=None,
    authorize=True,
    case="demo",
):
    rendered_headers = {"Authorization": f"Bearer {server.token}"} if authorize else {}
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        rendered_headers["Content-Type"] = "application/json"
    rendered_headers.update(headers or {})
    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
    try:
        connection.request(
            method, f"/api/v1/cases/{case}/workflow{endpoint}", body, rendered_headers
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def upload(server, name="sample.txt", payload=b"hello world"):
    status, result = request(
        server,
        "/upload",
        method="POST",
        body=payload,
        headers={
            "Content-Type": "application/octet-stream",
            "X-File-Name": quote(name),
        },
    )
    assert status == 200, result
    return result


def wait_for(workflow, job_id, status):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        job = next(job for job in workflow.snapshot()["jobs"] if job["id"] == job_id)
        if job["status"] == status:
            return job
        time.sleep(0.01)
    raise AssertionError(f"Job did not become {status}: {job}")


def test_get_is_nonmutating_and_upload_is_a_case_snapshot(server, workspace):
    root = workspace / "cases" / "demo" / "dashboard-workflow"
    status, snapshot = request(server)
    assert status == 200
    assert snapshot["enabled"] is True
    assert snapshot["max_upload_bytes"] == 33554432
    assert snapshot["jobs"] == snapshot["reviews"] == []
    assert not root.exists()
    payload = b'{"name":"example-package","version":"1.2.3"}'
    result = upload(server, "package.json", payload)
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["name"] == "package.json"
    with CaseStore.open(workspace, "demo") as case:
        artifact = case.get_entity(result["artifact_id"])
        assert artifact.kind == "artifact"
        stored = case.root / artifact.properties["stored_path"]
        assert stored.read_bytes() == payload
        observations = case.export_graph()["observations"]
        assert any(
            item["properties"].get("source_name") == "package.json"
            for item in observations
        )
    assert os.stat(root).st_mode & 0o777 == 0o700
    assert os.stat(root / "state.json").st_mode & 0o777 == 0o600
    assert list(root.glob("upload-*")) == []
    assert request(server)[1]["jobs"] == []


@pytest.mark.parametrize(
    "headers,authorize,case,expected",
    [
        ({}, False, "demo", 401),
        ({"Origin": "https://elsewhere.invalid"}, True, "demo", 403),
        ({}, True, "other", 404),
        ({"Host": "elsewhere.invalid"}, True, "demo", 421),
    ],
)
def test_auth_origin_host_and_case_are_checked_before_upload_body(
    server, headers, authorize, case, expected
):
    status, _ = request(
        server,
        "/upload",
        method="POST",
        body=b"",
        headers={
            "Content-Length": str(MAX_UPLOAD_BYTES + 1),
            "Content-Type": "application/octet-stream",
            "X-File-Name": "sample.txt",
            **headers,
        },
        authorize=authorize,
        case=case,
    )
    assert status == expected
    assert not server.workflow.root.exists()


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({"Content-Length": str(MAX_UPLOAD_BYTES + 1)}, 413),
        ({"Content-Type": "text/plain"}, 400),
        ({"X-File-Name": "../sample.txt"}, 400),
        ({"X-File-Name": "%2Ftmp%2Fsample.txt"}, 400),
        ({"Transfer-Encoding": "chunked"}, 400),
        ({"Content-Length": "-1"}, 400),
    ],
)
def test_upload_rejects_malformed_and_oversize_requests_before_ingest(
    server, headers, expected
):
    status, _ = request(
        server,
        "/upload",
        method="POST",
        body=b"",
        headers={
            "Content-Type": "application/octet-stream",
            "X-File-Name": "sample.txt",
            **headers,
        },
    )
    assert status == expected
    assert not server.workflow.root.exists()


def test_upload_allows_unicode_name_and_empty_file(server):
    result = upload(server, "考察 notes.txt", b"")
    assert result["name"] == "考察 notes.txt"
    assert result["sha256"] == hashlib.sha256(b"").hexdigest()


def test_review_is_separate_from_findings_and_persists(server, workspace):
    artifact = upload(server)
    status, review = request(
        server,
        "/reviews",
        method="POST",
        body={
            "artifact_id": artifact["artifact_id"],
            "outcome": "follow-up",
            "note": "  Ask the owner about this version.  ",
        },
    )
    assert status == 200
    assert review["note"] == "Ask the owner about this version."
    assert request(server)[1]["reviews"] == [review]
    with CaseStore.open(workspace, "demo") as case:
        assert case.export_graph()["findings"] == []
    server.workflow.close()
    reopened = DashboardWorkflow(workspace, "demo")
    try:
        assert reopened.snapshot()["reviews"] == [review]
    finally:
        reopened.close()


def test_job_and_review_require_exact_artifacts_from_selected_case(server, workspace):
    with CaseStore.create(workspace, "other"):
        pass
    other = DashboardWorkflow(workspace, "other")
    try:
        foreign = other.upload("elsewhere.txt", b"different")
    finally:
        other.close()
    for endpoint, body in [
        ("/jobs", {"artifact_id": foreign["artifact_id"], "action": "analyse"}),
        (
            "/reviews",
            {"artifact_id": foreign["artifact_id"], "outcome": "reviewed", "note": ""},
        ),
    ]:
        assert request(server, endpoint, method="POST", body=body)[0] == 404
    artifact = upload(server)
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body={
                "artifact_id": artifact["sha256"],
                "action": "analyse",
            },
        )[0]
        == 404
    )
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body={
                "artifact_id": artifact["artifact_id"],
                "action": "analyse",
                "ghidra": True,
            },
        )[0]
        == 400
    )
    assert (
        request(
            server,
            "/reviews",
            method="POST",
            body={
                "artifact_id": artifact["artifact_id"],
                "outcome": "reviewed",
                "note": "n" * 2001,
            },
        )[0]
        == 400
    )


def test_queued_cancellation_serial_execution_and_running_conflict(server):
    started, release = threading.Event(), threading.Event()
    calls = []

    def analyze(case, artifact_id, action):
        calls.append((case.slug, artifact_id, action))
        started.set()
        assert release.wait(3)
        return {}

    server.workflow._analyzer = analyze
    artifact = upload(server)
    status, first = request(
        server,
        "/jobs",
        method="POST",
        body={"artifact_id": artifact["artifact_id"], "action": "analyse"},
    )
    assert status == 200
    assert started.wait(3)
    try:
        assert (
            request(
                server,
                "/jobs",
                method="POST",
                body={"artifact_id": artifact["artifact_id"], "action": "analyse"},
            )[0]
            == 409
        )
        assert (
            request(server, f"/jobs/{first['id']}/cancel", method="POST", body={})[0]
            == 409
        )
        status, second = request(
            server,
            "/jobs",
            method="POST",
            body={"artifact_id": artifact["artifact_id"], "action": "decompose"},
        )
        assert status == 200
        assert second["status"] == "queued"
        status, cancelled = request(
            server, f"/jobs/{second['id']}/cancel", method="POST", body={}
        )
        assert status == 200
        assert cancelled["status"] == "cancelled"
    finally:
        release.set()
    wait_for(server.workflow, first["id"], "complete")
    assert calls == [("demo", artifact["artifact_id"], "analyse")]


def test_failed_analysis_is_not_reported_as_success_and_can_retry(workflow):
    artifact = workflow.upload("sample.txt", b"sample")

    def failed(*_):
        raise RuntimeError("private path and parser error must not reach the browser")

    workflow._analyzer = failed
    job = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "analyse"}
    )
    failed_job = wait_for(workflow, job["id"], "failed")
    assert "private path" not in failed_job["message"]
    assert "Docker" in failed_job["message"]
    workflow._analyzer = lambda *_: {}
    retry = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "analyse"}
    )
    assert retry["id"] != job["id"]
    wait_for(workflow, retry["id"], "complete")


def test_unsupported_and_partial_archive_outcomes_are_explicit(workflow):
    artifact = workflow.upload("sample.txt", b"sample")
    workflow._analyzer = lambda *_: {"receipt": {"status": "unavailable"}}
    job = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "decompose"}
    )
    assert (
        "not a supported archive" in wait_for(workflow, job["id"], "failed")["message"]
    )
    workflow._analyzer = lambda *_: {"receipt": {"status": "partial"}}
    job = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "decompose"}
    )
    assert (
        "Some members were skipped"
        in wait_for(workflow, job["id"], "complete")["message"]
    )


def test_interrupted_work_is_persisted_and_never_resumed(workspace):
    workflow = DashboardWorkflow(workspace, "demo", analyzer=lambda *_: {})
    artifact = workflow.upload("sample.txt", b"sample")
    job = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "analyse"}
    )
    wait_for(workflow, job["id"], "complete")
    workflow.close()
    path = workflow.root / "state.json"
    state = json.loads(path.read_text())
    state["jobs"][0]["status"] = "running"
    path.write_text(canonical_json(state))
    analyzer = mock.Mock()
    recovered = DashboardWorkflow(workspace, "demo", analyzer=analyzer)
    try:
        assert recovered.snapshot()["jobs"][0]["status"] == "interrupted"
        assert json.loads(path.read_text())["jobs"][0]["status"] == "interrupted"
        analyzer.assert_not_called()
    finally:
        recovered.close()


def test_another_dashboard_cannot_mutate_an_owned_workflow(workflow, workspace):
    artifact = workflow.upload("sample.txt", b"sample")
    second = DashboardWorkflow(workspace, "demo")
    try:
        assert second.snapshot()["enabled"] is True
        with pytest.raises(DashboardQueryError, match="Another dashboard") as error:
            second.review(
                {
                    "artifact_id": artifact["artifact_id"],
                    "outcome": "reviewed",
                    "note": "",
                }
            )
        assert error.value.status == 409
        workflow.close()
        assert (
            second.review(
                {
                    "artifact_id": artifact["artifact_id"],
                    "outcome": "reviewed",
                    "note": "",
                }
            )["outcome"]
            == "reviewed"
        )
    finally:
        second.close()


def test_storage_and_queue_limits_are_enforced(workflow):
    artifact = workflow.upload("sample.txt", b"sample")
    with mock.patch("resurgam.dashboard.workflow.MAX_UPLOADS", 1):
        with pytest.raises(DashboardQueryError) as error:
            workflow.upload("sample2.txt", b"more")
        assert error.value.status == 429
    with mock.patch("resurgam.dashboard.workflow.MAX_REVIEWS", 0):
        with pytest.raises(DashboardQueryError) as error:
            workflow.review(
                {
                    "artifact_id": artifact["artifact_id"],
                    "outcome": "reviewed",
                    "note": "",
                }
            )
        assert error.value.status == 429
    with mock.patch("resurgam.dashboard.workflow.MAX_QUEUED_JOBS", 0):
        with pytest.raises(DashboardQueryError) as error:
            workflow.enqueue(
                {"artifact_id": artifact["artifact_id"], "action": "analyse"}
            )
        assert error.value.status == 429


def test_symlink_workflow_storage_is_rejected(workspace, tmp_path):
    root = workspace / "cases" / "demo" / "dashboard-workflow"
    root.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="private directory"):
        DashboardWorkflow(workspace, "demo")


def test_disabled_helper_has_no_workflow_mutations(server):
    server.workflow.close()
    server.workflow = None
    assert request(server)[1]["enabled"] is False
    assert (
        request(
            server,
            "/upload",
            method="POST",
            body=b"",
            headers={
                "Content-Type": "application/octet-stream",
                "X-File-Name": "sample.txt",
            },
        )[0]
        == 409
    )


def test_new_case_cli_creates_and_selects_case(tmp_path):
    workspace = tmp_path / "workspace"
    args = build_parser().parse_args(
        [
            "dashboard",
            "--new-case",
            "My first software",
            "--workspace",
            str(workspace),
            "--no-open",
        ]
    )
    server = mock.Mock(
        launch_url="http://127.0.0.1:1234/?case=my-first-software#token=private-token"
    )
    output = io.StringIO()
    with (
        mock.patch(
            "resurgam.cli.dashboard.create_dashboard_server", return_value=server
        ) as factory,
        contextlib.redirect_stdout(output),
    ):
        assert args.handler(args) == 0
    factory.assert_called_once_with(workspace, "my-first-software", port=0)
    assert (
        "http://127.0.0.1:1234/?case=my-first-software&view=start#token=private-token"
        in output.getvalue()
    )
    with CaseStore.open(workspace, "my-first-software"):
        pass
    server.server_close.assert_called_once_with()
    with pytest.raises(FileExistsError):
        args.handler(args)


def test_comparison_runs_fixed_existing_operation_and_persists_pair(
    workflow, workspace
):
    baseline = workflow.upload("old.txt", b"old")
    candidate = workflow.upload("new.txt", b"new")
    with mock.patch(
        "resurgam.dashboard.workflow.compare_case_artifacts", return_value={}
    ) as compare:
        job = workflow.enqueue(
            {
                "artifact_id": baseline["artifact_id"],
                "action": "compare",
                "candidate_artifact_id": candidate["artifact_id"],
            }
        )
        completed = wait_for(workflow, job["id"], "complete")
    assert completed["candidate_artifact_id"] == candidate["artifact_id"]
    args, kwargs = compare.call_args
    assert args[0].slug == "demo"
    assert args[1:] == (baseline["artifact_id"], candidate["artifact_id"])
    assert kwargs == {"question": "What changed between these software versions?"}
    workflow.close()
    reopened = DashboardWorkflow(workspace, "demo")
    try:
        assert reopened.snapshot()["jobs"][0] == completed
    finally:
        reopened.close()


def test_comparison_validates_pair_and_reports_missing_analysis(server, workspace):
    baseline, candidate = upload(server, payload=b"old"), upload(server, payload=b"new")
    base_request = {"artifact_id": baseline["artifact_id"], "action": "compare"}
    assert request(server, "/jobs", method="POST", body=base_request)[0] == 400
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body={
                **base_request,
                "candidate_artifact_id": baseline["artifact_id"],
            },
        )[0]
        == 400
    )
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body={
                **base_request,
                "candidate_artifact_id": "entity_" + "0" * 64,
            },
        )[0]
        == 404
    )
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body={
                **base_request,
                "candidate_artifact_id": candidate["artifact_id"],
                "question": "unrecognized option",
            },
        )[0]
        == 400
    )
    with mock.patch(
        "resurgam.dashboard.workflow.compare_case_artifacts",
        side_effect=ValueError("missing analyses"),
    ):
        status, job = request(
            server,
            "/jobs",
            method="POST",
            body={
                **base_request,
                "candidate_artifact_id": candidate["artifact_id"],
            },
        )
        assert status == 200
        failed = wait_for(server.workflow, job["id"], "failed")
        assert "Inspect both software versions first" in failed["message"]


def test_malformed_duplicate_json_fields_do_not_create_jobs(server):
    artifact = upload(server)
    body = (
        '{"artifact_id":"'
        + artifact["artifact_id"]
        + '","action":"analyse","action":"decompose"}'
    ).encode()
    assert (
        request(
            server,
            "/jobs",
            method="POST",
            body=body,
            headers={"Content-Type": "application/json"},
        )[0]
        == 400
    )
    assert request(server)[1]["jobs"] == []


def test_shutdown_cancels_queue_and_allows_active_result_to_finish(workflow):
    started, release = threading.Event(), threading.Event()

    def analyze(*_):
        started.set()
        assert release.wait(3)
        return {}

    workflow._analyzer = analyze
    artifact = workflow.upload("sample.txt", b"sample")
    first = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "analyse"}
    )
    assert started.wait(3)
    try:
        second = workflow.enqueue(
            {"artifact_id": artifact["artifact_id"], "action": "decompose"}
        )
        workflow.close()
        assert wait_for(workflow, second["id"], "cancelled")
        assert wait_for(workflow, first["id"], "running")
    finally:
        release.set()
    wait_for(workflow, first["id"], "complete")


def test_default_actions_publish_real_offline_analysis_and_comparison(workspace):
    manager = DashboardWorkflow(workspace, "demo")
    try:
        baseline = manager.upload("before.txt", b"Version one sample text")
        candidate = manager.upload("after.txt", b"Version two sample text")
        with mock.patch(
            "resurgam.intelligence.operations.ToolExecutor",
            side_effect=AssertionError("Text inspection needs no external tool"),
        ):
            for artifact in (baseline, candidate):
                job = manager.enqueue(
                    {"artifact_id": artifact["artifact_id"], "action": "analyse"}
                )
                wait_for(manager, job["id"], "complete")
            comparison = manager.enqueue(
                {
                    "artifact_id": baseline["artifact_id"],
                    "action": "compare",
                    "candidate_artifact_id": candidate["artifact_id"],
                }
            )
            wait_for(manager, comparison["id"], "complete")
        with CaseStore.open(workspace, "demo") as case:
            kinds = [entity["kind"] for entity in case.export_graph()["entities"]]
            assert kinds.count("analysis") == 2
            assert kinds.count("artifact-comparison") == 1
    finally:
        manager.close()


def test_ai_bridge_explicitly_disables_workflow(monkeypatch, workspace):
    args = build_parser().parse_args(
        [
            "ai",
            "serve",
            "--case",
            "demo",
            "--workspace",
            str(workspace),
            "--analysis",
            "analysis-fixture",
            "--parent-pid",
            "123",
        ]
    )
    server = mock.Mock(origin="http://127.0.0.1:1234", token="A" * 43)
    with (
        mock.patch("resurgam.cli.ai.GhidraDocuments.for_analysis"),
        mock.patch(
            "resurgam.cli.ai.create_dashboard_server", return_value=server
        ) as factory,
        mock.patch("resurgam.cli.ai.threading.Thread"),
        contextlib.redirect_stdout(io.StringIO()),
    ):
        assert args.handler(args) == 0
    factory.assert_called_once_with(workspace, "demo", workflow_enabled=False)


@pytest.mark.parametrize("new_case", [True, False])
def test_cli_browser_opens_start_only_for_new_case(tmp_path, new_case):
    workspace = tmp_path / "workspace"
    if not new_case:
        with CaseStore.create(workspace, "demo"):
            pass
    args = build_parser().parse_args(
        [
            "dashboard",
            "--new-case" if new_case else "--case",
            "demo",
            "--workspace",
            str(workspace),
        ]
    )
    original_url = "http://127.0.0.1:1234/?case=demo#token=private-token"
    server = mock.Mock(launch_url=original_url)
    output = io.StringIO()
    with (
        mock.patch(
            "resurgam.cli.dashboard.create_dashboard_server", return_value=server
        ),
        mock.patch(
            "resurgam.cli.dashboard.webbrowser.open", return_value=True
        ) as browser,
        contextlib.redirect_stdout(output),
    ):
        assert args.handler(args) == 0
    expected = (
        "http://127.0.0.1:1234/?case=demo&view=start#token=private-token"
        if new_case
        else original_url
    )
    browser.assert_called_once_with(expected, new=2)
    assert expected in output.getvalue()
    assert server.launch_url == original_url


def test_supplied_filename_survives_reload_without_exposing_paths(workflow, workspace):
    artifact = workflow.upload("Shipping calculator.txt", b"sample text")
    repository = DashboardRepository(workspace, "demo", cursor_secret=b"x" * 32)
    record = repository.artifacts(PageRequest())["items"][0]
    assert record["label"] == record["source_name"] == "Shipping calculator.txt"
    assert record["id"] == artifact["artifact_id"]
    with CaseStore.open(workspace, "demo") as case:
        assert case.get_entity(artifact["artifact_id"]).label.startswith("artifact ")
        for index, (name, digest, linked) in enumerate(
            [
                ("/private/secret/report.txt", artifact["sha256"], True),
                ("wrong-digest.txt", "0" * 64, True),
                ("unlinked.txt", artifact["sha256"], False),
            ]
        ):
            observation = Observation(
                collector="artifact.supplied",
                version="1",
                mode="supplied",
                source_uri="urn:resurgam:filename-test",
                retrieved_at=f"2030-01-0{index + 1}T00:00:00Z",
                raw_sha256=digest,
                properties={"source_name": name},
            )
            case.add_observation(observation)
            if linked:
                case.link_entity_evidence(artifact["artifact_id"], observation.id)
    workflow.close()
    reopened = DashboardRepository(workspace, "demo", cursor_secret=b"y" * 32)
    record = reopened.artifacts(PageRequest())["items"][0]
    assert record["label"] == "Shipping calculator.txt"
    assert "/private/secret" not in canonical_json(record)


def test_active_job_remains_visible_after_many_newer_cancellations(workflow):
    started, release = threading.Event(), threading.Event()

    def analyze(*_):
        started.set()
        assert release.wait(10)
        return {}

    workflow._analyzer = analyze
    artifact = workflow.upload("sample.txt", b"sample")
    first = workflow.enqueue(
        {"artifact_id": artifact["artifact_id"], "action": "analyse"}
    )
    assert started.wait(3)
    try:
        for _ in range(51):
            later = workflow.enqueue(
                {"artifact_id": artifact["artifact_id"], "action": "decompose"}
            )
            workflow.cancel(later["id"], {})
        snapshot = workflow.snapshot()
        assert len(snapshot["jobs"]) == 50
        assert snapshot["jobs_truncated"] is True
        assert snapshot["jobs"][0]["id"] == later["id"]
        assert any(
            job["id"] == first["id"] and job["status"] == "running"
            for job in snapshot["jobs"]
        )
    finally:
        release.set()
    wait_for(workflow, first["id"], "complete")
