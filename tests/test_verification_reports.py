from __future__ import annotations

import copy
import hashlib
import json
from unittest import mock

import pytest

from resurgam.dashboard.repository import (
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import (
    analyse_case_artifact,
    compare_case_artifacts,
    ingest_case_artifact,
)
from resurgam.intelligence.verification_reports import (
    comparison_verification_index,
    import_case_verification,
    parse_verification_report,
)
from resurgam.verify.differential import _report_dict
from resurgam.verify.equivalence import ComparisonPolicy, compare_observations
from resurgam.verify.report import VerificationCase, VerificationReport
from tests.test_dashboard_integrations_http import request, running_server


def report_document(
    baseline="a" * 64, candidate="b" * 64, *, outcomes=(True, False), policy=None
):
    policy = policy or ComparisonPolicy()
    cases = []
    for index, matched in enumerate(outcomes):
        before = {"stdout": '{"timeout":30}', "exit_code": 0}
        after = (
            before
            if matched
            else {"stdout": '{"error":"timeout required"}', "exit_code": 2}
        )
        comparison = compare_observations(before, after, policy)
        cases.append(
            VerificationCase(
                case_id=f"config-{index}",
                input_value={"profile": index},
                matched=comparison.equivalent,
                comparison=comparison,
                original_observation_digest="c" * 64,
                clone_observation_digest="d" * 64,
            )
        )
    return _report_dict(
        VerificationReport(1, baseline, candidate, tuple(cases), policy)
    )


def parse(document):
    return parse_verification_report(
        json.dumps(document).encode(),
        baseline_sha256="a" * 64,
        candidate_sha256="b" * 64,
    )


def test_real_report_serialization_yields_scoped_examples():
    result = parse(report_document())
    assert (result["cases"], result["matched"], result["mismatched"]) == (2, 1, 1)
    assert result["examples"] == [
        {
            "case_id": "config-1",
            "input": {"profile": 1},
            "differences": [
                {
                    "dimension": "structured_output",
                    "before": {"timeout": 30},
                    "after": {"error": "timeout required"},
                },
                {
                    "dimension": "termination",
                    "before": {
                        "exit_code": 0,
                        "signal": None,
                        "timed_out": False,
                        "oom_killed": False,
                    },
                    "after": {
                        "exit_code": 2,
                        "signal": None,
                        "timed_out": False,
                        "oom_killed": False,
                    },
                },
            ],
        }
    ]


@pytest.mark.parametrize(
    "path,value",
    [
        (("schema_version",), True),
        (("original_sha256",), "b" * 64),
        (("clone_sha256",), "a" * 64),
        (("summary", "matched"), 2),
        (("summary", "observed_agreement"), 1.0),
        (("summary", "behavioural_confidence"), 1.0),
        (("summary", "observed_agreement"), 10**400),
        (("summary", "generated_probes"), 1),
        (("summary", "cases"), True),
        (("policy", "compare_stdout"), "true"),
        (("cases", 1, "matched"), True),
        (("cases", 1, "comparison", "equivalent"), True),
        (("cases", 1, "comparison", "mismatches"), []),
        (("cases", 1, "comparison", "structured_output_match"), True),
        (("cases", 1, "comparison", "termination_match"), True),
        (("cases", 1, "case_id"), "config-0"),
        (("cases", 1, "original_observation_digest"), "bad"),
    ],
)
def test_contradictory_or_misbound_reports_rejected(path, value):
    document = report_document()
    target = document
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValueError):
        parse(document)


def test_disabled_checks_and_empty_corpus_remain_explicit():
    disabled = ComparisonPolicy(False, False, False, False)
    result = parse(report_document(policy=disabled))
    assert result["cases"] == result["matched"] == 2
    assert result["policy"]["compare_stdout"] is False
    assert parse(report_document(outcomes=()))["cases"] == 0


def test_examples_bounded_without_changing_totals():
    document = report_document(outcomes=(False,) * 5)
    document["cases"][0]["input_value"] = {"large": "a" * 2048}
    result = parse(document)
    assert result["mismatched"] == 5
    assert len(result["examples"]) == 3 and result["examples_truncated"]
    assert result["examples"][0]["input"]["omitted"] is True


@pytest.mark.parametrize(
    "payload",
    [
        b'{"schema_version":1,"schema_version":1}',
        b'{"value":NaN}',
        b"[" * 33 + b"0" + b"]" * 33,
        b"x" * (4 * 1024 * 1024 + 1),
    ],
)
def test_document_limits_and_strict_json(payload):
    with pytest.raises(ValueError):
        parse_verification_report(
            payload, baseline_sha256="a" * 64, candidate_sha256="b" * 64
        )


@pytest.fixture
def comparison_case(tmp_path):
    workspace = tmp_path / "workspace"
    with CaseStore.create(workspace, "review") as case:
        artifacts = []
        for name in ("before.txt", "after.txt"):
            source = tmp_path / name
            source.write_text(name)
            artifact = ingest_case_artifact(case, source)["entity"]
            analyse_case_artifact(case, artifact["id"])
            artifacts.append(artifact)
        result = compare_case_artifacts(case, artifacts[0]["id"], artifacts[1]["id"])
    return workspace, result["comparison"]


def paired_document(comparison, **kwargs):
    return report_document(
        comparison["properties"]["baseline"]["sha256"],
        comparison["properties"]["candidate"]["sha256"],
        **kwargs,
    )


def test_import_preserves_supplied_document_and_comparison_publication(comparison_case):
    workspace, comparison = comparison_case
    payload = json.dumps(paired_document(comparison)).encode()
    with CaseStore.open(workspace, "review") as case:
        before = case.get_entity(comparison["id"]).to_dict()
        original_links = [
            link
            for link in case.export_graph()["evidence_links"]["entities"]
            if link["entity_id"] == comparison["id"]
        ]
        original_claims = [
            claim
            for claim in case.export_intelligence()["claims"]
            if claim.get("source_entity_id") == comparison["id"]
        ]
        with mock.patch(
            "subprocess.Popen",
            side_effect=AssertionError("report import must not execute"),
        ):
            receipt = import_case_verification(
                case, payload, comparison_id=comparison["id"]
            )
        assert case.get_entity(comparison["id"]).to_dict() == before
        assert (case.root / receipt["collection"]["raw_path"]).read_bytes() == payload
        assert any(
            record["basis"] == "asserted"
            for record in case.export_intelligence()["claims"]
        )
        graph = case.export_graph()
        assert [
            link
            for link in graph["evidence_links"]["entities"]
            if link["entity_id"] == comparison["id"]
        ] == original_links
        assert [
            claim
            for claim in case.export_intelligence()["claims"]
            if claim.get("source_entity_id") == comparison["id"]
            and claim["predicate"] != "relationship.has-verification-report"
        ] == original_claims
        evidence = next(
            item
            for item in graph["observations"]
            if item["collector"] == "verification.supplied"
        )
        assert evidence["mode"] == "supplied"
    published = DashboardRepository(
        workspace, "review", cursor_secret=b"v" * 32
    ).comparisons(PageRequest())["items"][0]
    report = published["verification"]["reports"][0]
    assert published["verification"]["status"] == "differences-reported"
    assert report["sha256"] == hashlib.sha256(payload).hexdigest()
    assert report["mismatched"] == 1 and report["evidence_ids"] == [evidence["id"]]
    assert published["report_sha256"] == comparison["properties"]["report_sha256"]
    no_links = copy.deepcopy(graph)
    no_links["evidence_links"]["relationships"] = []
    assert comparison_verification_index(no_links) == {}
    foreign = copy.deepcopy(graph)
    next(item for item in foreign["observations"] if item["id"] == evidence["id"])[
        "properties"
    ]["candidate_sha256"] = "f" * 64
    assert comparison_verification_index(foreign) == {}


def test_failed_import_is_atomic(comparison_case):
    workspace, comparison = comparison_case
    with CaseStore.open(workspace, "review") as case:
        before = case.export_graph(), case.export_intelligence()
        with pytest.raises(ValueError, match="SHA-256"):
            import_case_verification(
                case,
                json.dumps(report_document()).encode(),
                comparison_id=comparison["id"],
            )
        assert (case.export_graph(), case.export_intelligence()) == before


def test_identical_documents_do_not_count_as_independent_reports(comparison_case):
    workspace, comparison = comparison_case
    payload = json.dumps(paired_document(comparison, outcomes=(True,))).encode()
    with CaseStore.open(workspace, "review") as case:
        for name in ("report.json", "renamed.json"):
            import_case_verification(
                case, payload, comparison_id=comparison["id"], source_name=name
            )
        summary = comparison_verification_index(case.export_graph())[comparison["id"]]
    assert summary["status"] == "matches-reported"
    assert summary["total_reports"] == 1


def test_conflicting_reports_preserved_beyond_preview_cap(comparison_case):
    workspace, comparison = comparison_case
    with CaseStore.open(workspace, "review") as case:
        for index in range(7):
            doc = paired_document(
                comparison, outcomes=(False,) if index == 0 else (True,)
            )
            doc["cases"][0]["input_value"] = {"index": index}
            import_case_verification(
                case, json.dumps(doc).encode(), comparison_id=comparison["id"]
            )
        summary = comparison_verification_index(case.export_graph())[comparison["id"]]
    assert summary["status"] == "differences-reported"
    assert summary["total_reports"] == 7 and summary["truncated"]
    assert len(summary["reports"]) == 5
    assert summary["reports"][0]["mismatched"] == 1


@pytest.mark.parametrize(
    "outcomes,policy",
    [((), None), ((True,), ComparisonPolicy(False, False, False, False))],
)
def test_empty_or_unchecked_report_never_becomes_matching_status(
    comparison_case, outcomes, policy
):
    workspace, comparison = comparison_case
    with CaseStore.open(workspace, "review") as case:
        doc = paired_document(comparison, outcomes=outcomes, policy=policy)
        import_case_verification(
            case, json.dumps(doc).encode(), comparison_id=comparison["id"]
        )
        assert (
            comparison_verification_index(case.export_graph())[comparison["id"]][
                "status"
            ]
            == "not-tested"
        )


def upload_report(server, comparison, *, authorize=True, headers=None, payload=None):
    return request(
        server,
        "/api/v1/cases/review/workflow/verification-reports",
        method="POST",
        body=payload or json.dumps(paired_document(comparison)).encode(),
        authorize=authorize,
        headers={
            "Content-Type": "application/octet-stream",
            "X-File-Name": "verification.json",
            "X-Comparison-Id": comparison["id"],
            **(headers or {}),
        },
    )


def test_http_import_and_readback(comparison_case):
    workspace, comparison = comparison_case
    with running_server(workspace) as server:
        status, _, body = upload_report(server, comparison)
        assert status == 200, body
        assert json.loads(body)["counts"]["mismatched"] == 1
        status, _, body = request(server, "/api/v1/cases/review/comparisons")
        assert status == 200
        assert (
            json.loads(body)["items"][0]["verification"]["status"]
            == "differences-reported"
        )


@pytest.mark.parametrize("preexisting", [False, True])
def test_post_import_limit_rejection_cleans_only_new_raw_payload(
    comparison_case, preexisting
):
    workspace, comparison = comparison_case
    with running_server(workspace) as server:
        if preexisting:
            assert upload_report(server, comparison)[0] == 200
        with CaseStore.open(workspace, "review") as case:
            before = case.export_graph(), case.export_intelligence()
            directory = case.root / "raw" / "verification.supplied"
            raw_before = {path.name: path.read_bytes() for path in directory.glob("*")}
        with mock.patch(
            "resurgam.dashboard.workflow._ensure_snapshot_within_limit",
            side_effect=DashboardQueryError(
                "snapshot_too_large", "Case limit reached", status=413
            ),
        ):
            status, _, _ = upload_report(server, comparison)
            assert status == 413
        with CaseStore.open(workspace, "review") as case:
            assert (case.export_graph(), case.export_intelligence()) == before
            assert {
                path.name: path.read_bytes() for path in directory.glob("*")
            } == raw_before


@pytest.mark.parametrize(
    "enabled,authorize,headers,expected",
    [
        (False, True, {}, 409),
        (True, False, {}, 401),
        (True, True, {"Origin": "https://unrelated.invalid"}, 403),
        (True, True, {"X-Comparison-Id": "invalid"}, 400),
        (True, True, {"X-Comparison-Id": "entity_" + "f" * 64}, 400),
    ],
)
def test_http_import_boundaries(comparison_case, enabled, authorize, headers, expected):
    workspace, comparison = comparison_case
    with CaseStore.open(workspace, "review") as case:
        before = case.export_graph()
    with running_server(workspace, workflow_enabled=enabled) as server:
        status, _, _ = upload_report(
            server, comparison, authorize=authorize, headers=headers
        )
        assert status == expected
    with CaseStore.open(workspace, "review") as case:
        assert case.export_graph() == before
