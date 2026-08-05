from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from resurgam._json import strict_json_loads
from resurgam.cli.app import build_parser
from resurgam.cli.dashboard import run as run_dashboard
from resurgam.dashboard.repository import (
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)
from resurgam.dashboard.server import create_dashboard_server
from resurgam.intelligence import (
    CaseStore,
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)


TOKEN = "A" * 43


class DashboardRepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.workspace = Path(self.temporary.name) / "workspace"
        self.records = _create_case(self.workspace)
        self.repository = DashboardRepository(
            self.workspace,
            "demo",
            cursor_secret=b"c" * 32,
        )

    def test_case_and_pages_are_versioned_and_project_sensitive_fields(self) -> None:
        summary = self.repository.case()
        self.assertEqual(summary["schema_version"], "resurgam.dashboard.case.v1")
        self.assertEqual(summary["case"]["case_slug"], "demo")

        artifacts = self.repository.artifacts(PageRequest())
        self.assertEqual(
            artifacts["schema_version"],
            "resurgam.dashboard.artifacts-page.v1",
        )
        artifact = artifacts["items"][0]
        self.assertEqual(artifact["sha256"], "1" * 64)
        self.assertNotIn("stored_path", artifact)
        self.assertNotIn("properties", artifact)

        observations = self.repository.observations(PageRequest())
        observation = observations["items"][0]
        self.assertEqual(observation["source_uri"], "https://example.test/path")
        self.assertNotIn("token=secret", canonical(observations))

    def test_cursor_is_bound_to_case_endpoint_and_filters(self) -> None:
        first = self.repository.entities(PageRequest(limit=1))
        cursor = first["page"]["next_cursor"]
        self.assertIsInstance(cursor, str)
        second = self.repository.entities(PageRequest(limit=1, cursor=cursor))
        self.assertNotEqual(first["items"], second["items"])

        with self.assertRaisesRegex(DashboardQueryError, "does not match"):
            self.repository.artifacts(PageRequest(limit=1, cursor=cursor))
        with self.assertRaisesRegex(DashboardQueryError, "does not match"):
            self.repository.entities(
                PageRequest(limit=1, cursor=cursor),
                kind="artifact",
            )

    def test_graph_is_bounded_to_overview_or_one_hop(self) -> None:
        overview = self.repository.graph(PageRequest(limit=2))
        self.assertEqual(overview["depth"], 0)
        self.assertLessEqual(len(overview["nodes"]), 2)

        focused = self.repository.graph(
            PageRequest(limit=10),
            focus=self.records["artifact"].id,
            depth=1,
        )
        self.assertEqual(focused["focus"], self.records["artifact"].id)
        self.assertTrue(focused["edges"])
        self.assertIn(
            self.records["artifact"].id,
            {node["id"] for node in focused["nodes"]},
        )
        with self.assertRaisesRegex(DashboardQueryError, "zero or one"):
            self.repository.graph(PageRequest(), depth=2)

    def test_subject_dossier_groups_snapshots_changes_coverage_and_evidence(
        self,
    ) -> None:
        earlier = Entity(
            "domain",
            "example.test",
            "Earlier label",
            {"provider": "system-resolver", "secret": "must-not-project"},
        )
        later = Entity(
            "domain",
            "example.test",
            "Latest label",
            {"provider": "registry", "secret": "still-private"},
        )
        first_evidence = Observation(
            "fixture.first",
            "1",
            "passive",
            "https://example.test/first",
            "2026-08-04T10:00:00+08:00",
            "7" * 64,
        )
        second_evidence = Observation(
            "fixture.second",
            "1",
            "passive",
            "https://example.test/second",
            "2026-08-04T03:00:00Z",
            "8" * 64,
        )
        subject = Subject("domain", "example.test")
        coverage = Coverage(
            subject_id=subject.id,
            capability="web.https-root",
            status="partial",
            started_at="2026-08-04T02:59:59Z",
            finished_at="2026-08-04T03:00:00Z",
            evidence_ids=(second_evidence.id,),
            scope={"url": "https://example.test/", "crawl_depth": 0},
            gaps=("Referenced resources were not fetched.",),
            details="One bounded root request completed.",
        )
        with CaseStore.open(self.workspace, "demo") as case:
            for entity, evidence in (
                (earlier, first_evidence),
                (later, second_evidence),
            ):
                case.add_entity(entity)
                case.add_observation(evidence)
                case.link_entity_evidence(entity.id, evidence.id)
            case.add_coverage(coverage)

        dossier = self.repository.subject_dossier(earlier.id)

        self.assertEqual(
            dossier["schema_version"],
            "resurgam.dashboard.subject-dossier.v1",
        )
        self.assertEqual(dossier["subject"]["id"], subject.id)
        self.assertEqual(dossier["subject"]["snapshot_count"], 3)
        self.assertEqual(dossier["latest_observed_at"], "2026-08-04T03:00:00Z")
        provider = next(
            claim
            for claim in dossier["claims"]
            if claim["predicate"] == "property · provider"
        )
        self.assertEqual(provider["value"], "registry")
        self.assertTrue(provider["changed"])
        self.assertEqual(dossier["counts"]["changed_claims"], 2)
        self.assertGreaterEqual(dossier["counts"]["redacted_claims"], 2)
        self.assertEqual(dossier["coverage"][0]["status"], "partial")
        self.assertEqual(
            dossier["coverage"][0]["scope"],
            {"url": "https://example.test/", "crawl_depth": 0},
        )
        self.assertEqual(
            dossier["coverage"][0]["evidence_ids"],
            [second_evidence.id],
        )
        rendered = canonical(dossier)
        self.assertNotIn("must-not-project", rendered)
        self.assertNotIn("still-private", rendered)

    def test_subject_dossier_rejects_unknown_or_malformed_entities(self) -> None:
        for entity_id in ("bad", "entity_" + "f" * 64):
            with (
                self.subTest(entity_id=entity_id),
                self.assertRaises(DashboardQueryError) as raised,
            ):
                self.repository.subject_dossier(entity_id)
            self.assertEqual(raised.exception.status, 404)

    def test_subject_dossier_enforces_selected_subject_source_bounds(self) -> None:
        with (
            mock.patch(
                "resurgam.dashboard.repository.MAX_DOSSIER_SOURCE_CLAIMS",
                0,
            ),
            self.assertRaises(DashboardQueryError) as raised,
        ):
            self.repository.subject_dossier(self.records["artifact"].id)

        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(raised.exception.code, "subject_too_large")

    def test_analysis_and_tool_run_are_whitelisted_summaries(self) -> None:
        analyses = self.repository.analyses(PageRequest())
        analysis = analyses["items"][0]
        self.assertEqual(analysis["status"], "complete")
        self.assertEqual(analysis["artifact_id"], self.records["artifact"].id)
        ecosystem = analysis["ecosystem"]
        self.assertTrue(ecosystem["applicable"])
        self.assertEqual(ecosystem["packages"][0]["name"], "owned-ui")
        self.assertEqual(ecosystem["dependencies"][0]["scope"], "runtime")
        self.assertEqual(
            ecosystem["technologies"][0]["basis"],
            "declared-dependency",
        )
        container = analysis["container"]
        self.assertEqual(container["images"][0]["layout"], "docker-save")
        self.assertEqual(container["images"][0]["volumes"], ["/data"])
        self.assertEqual(container["images"][0]["platform_basis"], "configuration")
        self.assertEqual(
            container["diagnostics"][0]["code"],
            "command-secret-redacted",
        )
        mobile = analysis["mobile"]
        self.assertEqual(mobile["application"]["bundle_id"], "dev.example.demo")
        self.assertEqual(mobile["limits_hit"], ["reported-path-limit"])
        self.assertEqual(mobile["skipped_records_omitted"], 2)
        self.assertNotIn("output_path", canonical(analysis))
        self.assertNotIn("private-image", canonical(analysis))
        self.assertNotIn("must-not-leak", canonical(analysis))

        tool_runs = self.repository.tool_runs(PageRequest())
        tool = tool_runs["items"][0]
        self.assertEqual(tool["tool"], "resurgam.static")
        self.assertEqual(tool["status"], "complete")
        self.assertTrue(tool["receipt_available"])
        self.assertNotIn("prefix", canonical(tool))
        self.assertNotIn("private-image", canonical(tool))

    def test_comparisons_project_a_bounded_decision_record(self) -> None:
        comparison = _comparison_entity(self.records)
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(comparison)

        response = self.repository.comparisons(PageRequest())

        self.assertEqual(
            response["schema_version"],
            "resurgam.dashboard.comparisons-page.v1",
        )
        item = response["items"][0]
        self.assertEqual(item["id"], comparison.id)
        self.assertEqual(item["report_sha256"], "0" * 64)
        self.assertEqual(
            item["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertEqual(item["question_status"], "context-only")
        self.assertEqual(item["dimensions"][1]["change_status"], "not-compared")
        methodology = item["dimensions"][0]["methodology"]
        self.assertEqual(methodology["status"], "comparable")
        self.assertEqual(
            methodology["baseline"]["analyzers"][0],
            {
                "name": "resurgam.ecosystem-manifest",
                "version": "2",
                "tool_sha256": "5" * 64,
                "limits_sha256": "6" * 64,
            },
        )
        self.assertFalse(methodology["baseline"]["truncated"])
        self.assertEqual(item["changes"][0]["before"], {"version": "1.0.0"})
        self.assertEqual(
            item["change_counts"],
            {
                "observed": 3,
                "retained": 1,
                "retained_serialized_bytes": 512,
            },
        )
        self.assertTrue(item["truncated"]["changes"])
        self.assertIsNone(item["verification"])
        self.assertNotIn("must-not-project", canonical(response))

    def test_comparisons_normalize_legacy_v1_outcomes(self) -> None:
        comparison = _comparison_entity(self.records)
        for suffix, legacy_status in (
            ("changed", "material-change-observed"),
            ("matched", "no-material-change-observed"),
        ):
            properties = dict(comparison.properties)
            properties["schema_version"] = "resurgam.artifact-comparison.v1"
            properties.pop("question_status", None)
            properties.pop("change_counts", None)
            properties["dimensions"] = [
                {key: value for key, value in dimension.items() if key != "methodology"}
                for dimension in properties["dimensions"]
            ]
            properties["disposition"] = {
                **properties["disposition"],
                "status": legacy_status,
            }
            with CaseStore.open(self.workspace, "demo") as case:
                case.add_entity(
                    Entity(
                        kind="artifact-comparison",
                        key=f"urn:resurgam:artifact-comparison:legacy:{suffix}",
                        label=f"legacy comparison {suffix}",
                        properties=properties,
                    )
                )

        response = self.repository.comparisons(PageRequest())
        projected = {item["label"]: item for item in response["items"]}

        self.assertEqual(
            projected["legacy comparison changed"]["disposition"]["status"],
            "observed-field-delta",
        )
        self.assertEqual(
            projected["legacy comparison matched"]["disposition"]["status"],
            "no-observed-field-delta",
        )
        self.assertEqual(
            projected["legacy comparison changed"]["question_status"],
            "context-only",
        )
        self.assertEqual(
            projected["legacy comparison matched"]["question_status"],
            "context-only",
        )
        self.assertEqual(
            projected["legacy comparison changed"]["change_counts"],
            {
                "observed": 1,
                "retained": 1,
                "retained_serialized_bytes": None,
            },
        )
        self.assertEqual(
            projected["legacy comparison changed"]["dimensions"][0]["methodology"][
                "status"
            ],
            "unavailable",
        )

    def test_comparison_methodology_analyzers_are_bounded(self) -> None:
        comparison = _comparison_entity(self.records)
        properties = dict(comparison.properties)
        dimensions = [dict(dimension) for dimension in properties["dimensions"]]
        methodology = dict(dimensions[0]["methodology"])
        baseline = dict(methodology["baseline"])
        baseline["analyzers"] = [
            {
                "name": f"owned-analyzer-{index}",
                "version": "1",
                "tool_sha256": f"{index:064x}",
                "limits_sha256": "8" * 64,
                "private": "must-not-project",
            }
            for index in range(20)
        ]
        methodology["baseline"] = baseline
        dimensions[0]["methodology"] = methodology
        properties["dimensions"] = dimensions
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(
                Entity(
                    kind="artifact-comparison",
                    key="urn:resurgam:artifact-comparison:bounded-methodology",
                    label="bounded methodology comparison",
                    properties=properties,
                )
            )

        response = self.repository.comparisons(PageRequest())
        item = response["items"][0]
        analyzers = item["dimensions"][0]["methodology"]["baseline"]["analyzers"]

        self.assertEqual(len(analyzers), 8)
        self.assertEqual(analyzers[-1]["name"], "owned-analyzer-7")
        self.assertTrue(item["dimensions"][0]["methodology"]["baseline"]["truncated"])
        self.assertNotIn("must-not-project", canonical(response))

    def test_comparison_change_projection_balances_dimensions(self) -> None:
        comparison = _comparison_entity(self.records)
        properties = dict(comparison.properties)
        changes = []
        for dimension, count in (
            ("artifact", 2),
            ("shipped-files", 18),
            ("composition", 1),
        ):
            for index in range(count):
                changes.append(
                    {
                        "id": f"change-{dimension}-{index}",
                        "dimension": dimension,
                        "kind": "modified",
                        "subject": {
                            "kind": "artifact-member",
                            "key": f"{dimension}:{index}",
                            "label": f"{dimension} {index}",
                        },
                        "before": {"sha256": "1" * 64},
                        "after": {"sha256": "2" * 64},
                        "evidence_ids": [],
                    }
                )
        properties["changes"] = changes
        properties["change_counts"] = {
            "observed": 21,
            "retained": 21,
            "retained_serialized_bytes": 8_192,
        }
        properties["truncated"] = {"changes": False}
        with CaseStore.open(self.workspace, "demo") as case:
            case.add_entity(
                Entity(
                    kind="artifact-comparison",
                    key="urn:resurgam:artifact-comparison:balanced",
                    label="balanced comparison",
                    properties=properties,
                )
            )

        response = self.repository.comparisons(PageRequest())
        projected = response["items"][0]
        projected_dimensions = [
            change["dimension"] for change in projected["changes"]
        ]

        self.assertEqual(len(projected_dimensions), 12)
        self.assertEqual(
            projected_dimensions[:5],
            ["artifact", "shipped-files", "composition", "artifact", "shipped-files"],
        )
        self.assertEqual(projected_dimensions.count("composition"), 1)
        self.assertEqual(projected_dimensions.count("artifact"), 2)
        self.assertEqual(projected_dimensions.count("shipped-files"), 9)
        self.assertTrue(projected["truncated"]["changes"])

    def test_comparison_pages_stay_below_the_api_response_ceiling(self) -> None:
        comparison = _comparison_entity(self.records)
        escape_heavy_gap = "\0" * 512
        oversized_dimensions = [
            {
                "id": f"dimension-{index}",
                "label": "bounded dimension",
                "change_status": "not-compared",
                "coverage_status": "unavailable",
                "counts": {"added": 0, "removed": 0, "modified": 0},
                "evidence_ids": [f"observation-{item}" for item in range(8)],
                "gaps": [escape_heavy_gap for _ in range(8)],
            }
            for index in range(16)
        ]
        with CaseStore.open(self.workspace, "demo") as case:
            for index in range(11):
                properties = dict(comparison.properties)
                properties["dimensions"] = oversized_dimensions
                case.add_entity(
                    Entity(
                        kind="artifact-comparison",
                        key=f"urn:resurgam:artifact-comparison:bounded:{index}",
                        label=f"bounded comparison {index}",
                        properties=properties,
                    )
                )

        response = self.repository.comparisons(PageRequest(limit=500))

        self.assertEqual(response["page"]["limit"], 10)
        self.assertEqual(response["page"]["returned"], 10)
        self.assertIsNotNone(response["page"]["next_cursor"])
        self.assertLess(
            len((canonical(response) + "\n").encode("utf-8")), 2 * 1024 * 1024
        )
        for item in response["items"]:
            self.assertEqual(item["dimensions"], [])
            self.assertTrue(item["truncated"]["dimensions"])

    def test_page_limits_fail_closed(self) -> None:
        for limit in (0, 501, True):
            with self.subTest(limit=limit):
                with self.assertRaises(DashboardQueryError):
                    PageRequest(limit=limit)


class DashboardServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.workspace = root / "workspace"
        self.records = _create_case(self.workspace)
        self.assets = root / "assets"
        (self.assets / "assets").mkdir(parents=True)
        (self.assets / "index.html").write_text(
            '<!doctype html><div id="root"></div><script src="./assets/app.js"></script>',
            encoding="utf-8",
        )
        (self.assets / "assets" / "app.js").write_text(
            "document.body.dataset.ready = 'yes';",
            encoding="utf-8",
        )
        self.server = create_dashboard_server(
            self.workspace,
            "demo",
            token=TOKEN,
            assets_root=self.assets,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_static_assets_are_local_hardened_and_do_not_contain_token(self) -> None:
        status, headers, payload = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(TOKEN.encode("ascii"), payload)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["server"], "ResurgamDashboard/1")
        self.assertNotIn("access-control-allow-origin", headers)

        status, _, javascript = self._request("GET", "/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn(b"dataset.ready", javascript)

    def test_api_requires_token_exact_host_and_same_origin(self) -> None:
        path = "/api/v1/cases/demo"
        status, _, body = self._request("GET", path)
        self.assertEqual(status, 401)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "unauthorized")

        status, _, _ = self._request(
            "GET",
            path,
            headers={"Authorization": f"Bearer {TOKEN}", "Origin": "https://evil.test"},
        )
        self.assertEqual(status, 403)

        status, _, _ = self._request_with_host(
            "GET",
            path,
            host="evil.test",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        self.assertEqual(status, 421)

        status, _, body = self._request(
            "GET",
            path,
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Origin": self.server.origin,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(strict_json_loads(body)["case"]["case_slug"], "demo")

    def test_api_rejects_other_cases_mutation_and_invalid_queries(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        status, _, body = self._request("GET", "/api/v1/cases/sibling", headers=headers)
        self.assertEqual(status, 404)
        self.assertEqual(strict_json_loads(body)["error"]["code"], "case_not_found")

        status, response_headers, _ = self._request(
            "POST", "/api/v1/cases/demo", headers=headers
        )
        self.assertEqual(status, 405)
        self.assertEqual(response_headers["allow"], "GET, HEAD")

        for query in ("limit=0", "limit=501", "unknown=x", "limit=2&limit=3"):
            with self.subTest(query=query):
                status, _, _ = self._request(
                    "GET",
                    f"/api/v1/cases/demo/entities?{query}",
                    headers=headers,
                )
                self.assertEqual(status, 400)

    def test_api_exposes_only_semantic_case_bound_ghidra_routes(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        analysis_id = self.records["analysis"].id
        reader = mock.Mock()
        reader.function_summaries.return_value = {
            "schema_version": "resurgam.dashboard.ghidra-functions.v1",
            "analysis_id": analysis_id,
            "result_sha256": "2" * 64,
            "items": [],
            "page": {
                "offset": 4,
                "limit": 2,
                "returned": 0,
                "total": 4,
                "next_offset": None,
            },
        }
        with mock.patch(
            "resurgam.dashboard.server.GhidraDocuments.for_analysis",
            return_value=reader,
        ):
            status, _, body = self._request(
                "GET",
                (
                    f"/api/v1/cases/demo/analyses/{analysis_id}"
                    "/ghidra/functions?offset=4&limit=2"
                ),
                headers=headers,
            )
        self.assertEqual(status, 200)
        self.assertEqual(
            strict_json_loads(body)["schema_version"],
            "resurgam.dashboard.ghidra-functions.v1",
        )
        reader.function_summaries.assert_called_once_with(offset=4, limit=2)
        self.server.ghidra_readers.clear()

        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/analyses/{analysis_id}/ghidra/functions",
            headers=headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "ghidra_document_unavailable",
        )

        status, _, _ = self._request(
            "GET",
            f"/api/v1/cases/demo/analyses/{analysis_id}/ghidra/files/private",
            headers=headers,
        )
        self.assertEqual(status, 404)

    def test_api_exposes_a_bounded_subject_dossier(self) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}"}
        entity_id = self.records["artifact"].id
        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/entities/{entity_id}/dossier",
            headers=headers,
        )
        self.assertEqual(status, 200)
        dossier = strict_json_loads(body)
        self.assertEqual(
            dossier["schema_version"],
            "resurgam.dashboard.subject-dossier.v1",
        )
        self.assertEqual(dossier["subject"]["kind"], "artifact")
        rendered = canonical(dossier)
        self.assertNotIn("/private/secret/artifact", rendered)

        status, _, body = self._request(
            "GET",
            f"/api/v1/cases/demo/entities/{entity_id}/dossier?unexpected=1",
            headers=headers,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            strict_json_loads(body)["error"]["code"],
            "unexpected_query",
        )

    def test_api_requests_do_not_modify_case_database(self) -> None:
        database = self.workspace / "cases" / "demo" / "case.sqlite3"
        before = _sha256(database)
        headers = {"Authorization": f"Bearer {TOKEN}"}
        for endpoint in (
            "",
            "/entities?limit=1",
            "/graph?limit=10",
            "/artifacts",
            "/analyses",
            "/comparisons",
            "/findings",
            "/observations",
            "/tool-runs",
            f"/entities/{self.records['artifact'].id}/dossier",
        ):
            status, _, _ = self._request(
                "GET", f"/api/v1/cases/demo{endpoint}", headers=headers
            )
            self.assertEqual(status, 200, endpoint)
        self.assertEqual(_sha256(database), before)

    def test_head_and_asset_path_attacks_are_bounded(self) -> None:
        status, headers, body = self._request("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["content-length"]), 0)

        status, _, _ = self._request("GET", "/assets/%2e%2e/index.html")
        self.assertEqual(status, 404)

        outside = Path(self.temporary.name) / "outside"
        outside.write_text("secret", encoding="utf-8")
        link = self.assets / "assets" / "link.js"
        link.symlink_to(outside)
        status, _, body = self._request("GET", "/assets/link.js")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        hardlink = self.assets / "assets" / "hard.js"
        os.link(outside, hardlink)
        status, _, body = self._request("GET", "/assets/hard.js")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        nested = self.assets / "assets" / "nested"
        nested.symlink_to(Path(self.temporary.name))
        status, _, body = self._request("GET", "/assets/nested/outside")
        self.assertEqual(status, 404)
        self.assertNotIn(b"secret", body)

        status, _, _ = self._request("GET", "/assets/missing.js")
        self.assertEqual(status, 404)

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            return (
                response.status,
                {name.lower(): value for name, value in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()

    def _request_with_host(
        self,
        method: str,
        path: str,
        *,
        host: str,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        try:
            connection.putrequest(method, path, skip_host=True)
            connection.putheader("Host", host)
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            return (
                response.status,
                {name.lower(): value for name, value in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()


class DashboardCliTests(unittest.TestCase):
    def test_parser_exposes_read_only_dashboard_command(self) -> None:
        arguments = build_parser().parse_args(
            ["dashboard", "--case", "demo", "--no-open"]
        )
        self.assertEqual(arguments.case, "demo")
        self.assertTrue(arguments.no_open)

    def test_cli_prints_launch_url_and_closes_server(self) -> None:
        fake = mock.Mock()
        fake.launch_url = f"http://127.0.0.1:1234/?case=demo#token={TOKEN}"
        arguments = build_parser().parse_args(
            ["dashboard", "--case", "demo", "--no-open"]
        )
        output = io.StringIO()
        with (
            mock.patch(
                "resurgam.cli.dashboard.create_dashboard_server",
                return_value=fake,
            ),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(run_dashboard(arguments), 0)
        fake.serve_forever.assert_called_once_with(poll_interval=0.25)
        fake.server_close.assert_called_once_with()
        self.assertIn("read-only local session", output.getvalue())


def _create_case(workspace: Path) -> dict[str, Entity]:
    artifact = Entity(
        kind="artifact",
        key="urn:sha256:" + "1" * 64,
        label="owned fixture",
        properties={
            "sha256": "1" * 64,
            "format": "elf",
            "architecture": "x86-64",
            "size": 123,
            "stored_path": "/private/secret/artifact",
        },
    )
    analysis = Entity(
        kind="analysis",
        key="urn:resurgam:analysis:" + "2" * 64,
        label="owned analysis",
        properties={
            "artifact_sha256": "1" * 64,
            "result_sha256": "2" * 64,
            "output_sha256": "3" * 64,
            "output_path": "/private/secret/output",
            "analyzer_results": [
                {
                    "analyzer_name": "resurgam.static",
                    "analyzer_version": "1",
                    "status": "complete",
                    "requested_capabilities": ["artifact.static-inventory"],
                    "completed_capabilities": ["artifact.static-inventory"],
                    "warnings": [],
                }
            ],
            "ghidra": {"selected": False, "available": False},
            "ecosystem": {
                "selected": True,
                "applicable": True,
                "status": "complete",
                "counts": {
                    "manifests_emitted": 1,
                    "valid_manifests": 1,
                    "invalid_manifests": 0,
                    "packages": 1,
                    "dependency_declarations": 1,
                    "locked_packages": 0,
                    "scripts": 1,
                    "entry_points": 0,
                    "technology_signals": 1,
                    "members_skipped": 0,
                },
                "manifests": [
                    {
                        "id": "6" * 64,
                        "path": "package/package.json",
                        "kind": "npm-package-json",
                        "status": "valid",
                        "sha256": "7" * 64,
                        "diagnostics": [],
                        "unreviewed": "must-not-leak",
                    }
                ],
                "packages": [
                    {
                        "manifest_id": "6" * 64,
                        "ecosystem": "npm",
                        "canonical_name": "owned-ui",
                        "purl": "pkg:npm/owned-ui",
                        "version": "1.0.0",
                        "requires_runtime": ">=22",
                        "private": True,
                    }
                ],
                "dependencies": [
                    {
                        "manifest_id": "6" * 64,
                        "ecosystem": "npm",
                        "canonical_name": "next",
                        "purl": "pkg:npm/next",
                        "scope": "runtime",
                        "declaration": "^15",
                        "optional": False,
                    }
                ],
                "locked_packages": [],
                "scripts": [
                    {
                        "manifest_id": "6" * 64,
                        "name": "build",
                        "target": "next build",
                    }
                ],
                "entry_points": [],
                "technologies": [
                    {
                        "technology": "Next.js",
                        "category": "frontend-framework",
                        "basis": "declared-dependency",
                        "scope": "runtime",
                        "declaration": "^15",
                    }
                ],
                "truncated": {},
                "warnings": [],
                "stop_reason": None,
                "private_field": "must-not-leak",
            },
            "container": {
                "selected": True,
                "status": "complete",
                "counts": {
                    "images": 1,
                    "references": 1,
                    "layers": 1,
                    "environment_keys": 1,
                },
                "images": [
                    {
                        "id": "container-image-1",
                        "layout": "docker-save",
                        "references": ["example/demo:1.0"],
                        "image_digest": None,
                        "digest_basis": "configuration-diff-ids",
                        "config_digest": "sha256:" + "8" * 64,
                        "created": "2026-08-03T00:00:00Z",
                        "platform": {
                            "architecture": "amd64",
                            "os": "linux",
                            "variant": None,
                            "basis": "configuration",
                        },
                        "runtime": {
                            "entrypoint": ["python3"],
                            "cmd": ["-m", "demo"],
                            "env_keys": ["API_TOKEN"],
                            "working_dir": "/app",
                            "user": "65532",
                            "ports": ["8000/tcp"],
                            "volumes": ["/data"],
                            "secret": "must-not-leak",
                        },
                        "layers": [],
                    }
                ],
                "gaps": ["rootfs-filesystem-not-projected"],
                "diagnostics": [
                    {
                        "code": "command-secret-redacted",
                        "location": "config.Cmd[1]",
                        "message": "recognised command value was redacted",
                    }
                ],
                "limits_hit": [],
                "warnings": [],
                "stop_reason": None,
            },
            "mobile": {
                "selected": True,
                "status": "partial",
                "platform": "ios",
                "packaging": "ipa",
                "counts": {
                    "metadata_documents": 1,
                    "extensions": 0,
                    "frameworks": 1,
                    "native_libraries": 0,
                    "dex_files": 0,
                    "android_modules": 0,
                    "members_skipped": 1,
                },
                "application": {
                    "bundle_id": "dev.example.demo",
                    "display_name": "Demo",
                    "version": "2.1.0",
                    "build_version": "42",
                    "minimum_os": "17.0",
                    "executable": "DemoBin",
                    "url_schemes": ["demo"],
                    "permissions": {
                        "usage_description_keys": ["NSCameraUsageDescription"],
                        "values": "must-not-leak",
                    },
                    "ats": {"status": "declared"},
                    "background_modes": [],
                },
                "security": {
                    "signing": {
                        "status": "evidence-present",
                        "validation": "not-performed",
                    },
                    "main_executable_encryption": {"status": "unknown"},
                },
                "frameworks": [{"path": "Payload/Demo.app/Frameworks/Demo.framework"}],
                "native_libraries": [],
                "dex_files": [],
                "extensions": [],
                "gaps": ["signature-validity-not-verified"],
                "limits_hit": ["reported-path-limit"],
                "skipped_records_omitted": 2,
                "warnings": [],
                "stop_reason": "reported-path-limit",
            },
            "tool_runs": [
                {
                    "analyzer": "resurgam.static",
                    "execution_kind": "in-process",
                    "receipt_sha256": "4" * 64,
                    "analyzer_metadata": {"version": "1"},
                    "receipt": {
                        "status": "complete",
                        "image": "private-image:latest",
                        "isolation": {
                            "backend": "in-process",
                            "isolated": False,
                            "network_disabled": False,
                            "read_only_root": False,
                        },
                        "stdout": {
                            "sha256": "5" * 64,
                            "total_bytes": 9,
                            "captured_bytes": 9,
                            "prefix": "sensitive output",
                            "truncated": False,
                        },
                    },
                }
            ],
        },
    )
    domain = Entity(
        kind="domain",
        key="example.test",
        label="example.test",
        properties={},
    )
    observation = Observation(
        collector="fixture",
        version="1",
        mode="supplied",
        source_uri="https://example.test/path?token=secret",
        retrieved_at="2026-08-02T00:00:00Z",
        raw_sha256="6" * 64,
        properties={"secret": "do not project"},
    )
    relation = Relationship(
        source_id=artifact.id,
        predicate="analysed-by",
        target_id=analysis.id,
        properties={"output_path": "/secret"},
    )
    finding = Finding(
        title="Owned test finding",
        category="test",
        status="candidate",
        severity="informational",
        entity_ids=(artifact.id,),
        evidence_ids=(observation.id,),
        details="Evidence-backed fixture only.",
    )
    with CaseStore.create(workspace, "demo") as case:
        case.add_entity(artifact)
        case.add_entity(analysis)
        case.add_entity(domain)
        case.add_observation(observation)
        case.add_relationship(relation)
        case.link_entity_evidence(artifact.id, observation.id)
        case.link_relationship_evidence(relation.id, observation.id)
        case.add_finding(finding)
    return {"artifact": artifact, "analysis": analysis, "domain": domain}


def _comparison_entity(records: dict[str, Entity]) -> Entity:
    artifact = records["artifact"]
    analysis = records["analysis"]
    return Entity(
        kind="artifact-comparison",
        key="urn:resurgam:artifact-comparison:" + "9" * 64,
        label="owned release comparison",
        properties={
            "schema_version": "resurgam.artifact-comparison.v2",
            "report_sha256": "0" * 64,
            "question": "What changed in the owned release?",
            "question_status": "context-only",
            "created_at": "2026-08-04T08:00:00Z",
            "status": "partial",
            "baseline": {
                "artifact_id": artifact.id,
                "analysis_id": analysis.id,
                "label": "owned 1.0.0",
                "sha256": "1" * 64,
                "result_sha256": "2" * 64,
                "evidence_ids": [],
                "observed_at": "2026-08-02T00:00:00Z",
            },
            "candidate": {
                "artifact_id": artifact.id,
                "analysis_id": analysis.id,
                "label": "owned 1.1.0",
                "sha256": "3" * 64,
                "result_sha256": "4" * 64,
                "evidence_ids": [],
                "observed_at": "2026-08-03T00:00:00Z",
            },
            "disposition": {
                "status": "observed-field-delta",
                "summary": "One declared package version changed.",
                "caveat": "Runtime behavior was not compared.",
            },
            "dimensions": [
                {
                    "id": "composition",
                    "label": "Declared composition",
                    "change_status": "changed",
                    "coverage_status": "complete",
                    "counts": {"added": 0, "removed": 0, "modified": 1},
                    "evidence_ids": [],
                    "methodology": {
                        "status": "comparable",
                        "baseline": {
                            "sha256": "7" * 64,
                            "analyzers": [
                                {
                                    "name": "resurgam.ecosystem-manifest",
                                    "version": "2",
                                    "tool_sha256": "5" * 64,
                                    "limits_sha256": "6" * 64,
                                    "private": "must-not-project",
                                }
                            ],
                            "private": "must-not-project",
                        },
                        "candidate": {
                            "sha256": "7" * 64,
                            "analyzers": [
                                {
                                    "name": "resurgam.ecosystem-manifest",
                                    "version": "2",
                                    "tool_sha256": "5" * 64,
                                    "limits_sha256": "6" * 64,
                                }
                            ],
                        },
                    },
                    "gaps": [],
                },
                {
                    "id": "behavior",
                    "label": "Runtime behavior",
                    "change_status": "not-compared",
                    "coverage_status": "unavailable",
                    "counts": {"added": 0, "removed": 0, "modified": 0},
                    "evidence_ids": [],
                    "methodology": {
                        "status": "not-run",
                        "baseline": None,
                        "candidate": None,
                    },
                    "gaps": ["No execution corpus was run."],
                },
            ],
            "changes": [
                {
                    "id": "change_" + "a" * 64,
                    "dimension": "package",
                    "kind": "modified",
                    "subject": {
                        "kind": "package",
                        "key": "pkg:pypi/owned",
                        "label": "owned",
                    },
                    "before": {"version": "1.0.0"},
                    "after": {"version": "1.1.0"},
                    "evidence_ids": [],
                    "private": "must-not-project",
                }
            ],
            "change_counts": {
                "observed": 3,
                "retained": 1,
                "retained_serialized_bytes": 512,
            },
            "verification": None,
            "next_steps": [
                {
                    "capability": "behavior.differential",
                    "reason": "Run an owned corpus.",
                    "command": (
                        "resurgam verify BASELINE CANDIDATE --cases CASES.json"
                    ),
                }
            ],
            "truncated": {"changes": False},
            "private": "must-not-project",
        },
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(64 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value: object) -> str:
    from resurgam._json import canonical_json

    return canonical_json(value)


if __name__ == "__main__":
    unittest.main()
