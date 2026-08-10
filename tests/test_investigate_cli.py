from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from resurgam._json import strict_json_loads
from resurgam.cli.app import build_parser, main
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.investigation import UNROUTED_KIND_NOTE
from resurgam.intelligence.investigation_operations import (
    INVESTIGATION_CAPABILITY,
    plan_case_investigation,
)
from resurgam.intelligence.model import Entity
from resurgam.intelligence.operations import commit_collection_batches
from tests.test_intelligence_investigation_operations import (
    _CertificateTransparencyFixture,
)

DOMAIN = "example.test"
ARTIFACT_SHA256 = "sha256:" + ("c" * 64)
PLAN_SHA256 = "b" * 64


def _run_result() -> dict[str, Any]:
    step = {
        "capability": "dns.resolve-addresses",
        "subject_kind": "domain",
        "subject_key": DOMAIN,
        "command": f"resurgam collect domain {DOMAIN} --case demo --collector dns",
    }
    return {
        "case_slug": "demo",
        "plan_digest": PLAN_SHA256,
        "executed": [
            {
                **step,
                "collector": "dns.system-resolver",
                "collector_version": "1",
            }
        ],
        "failed": [],
        "deferred": [
            {
                "capability": "analysis.resurgam.static",
                "subject_kind": "artifact",
                "subject_key": ARTIFACT_SHA256,
                "command": f"resurgam artifact analyse {ARTIFACT_SHA256} --case demo",
                "detail": "Analyser steps are not executed by the harness.",
            }
        ],
        "refused": [
            {
                "capability": "certificate.transparency-enumeration",
                "subject_kind": "domain",
                "subject_key": DOMAIN,
                "command": (
                    f"resurgam collect domain {DOMAIN} --case demo "
                    "--collector certificate-transparency"
                ),
                "detail": "The step requires network access.",
            }
        ],
        "skipped": [],
        "receipts": [
            {
                "collector": "dns.system-resolver",
                "counts": {"entities": 2, "relationships": 1, "coverage": 1},
            }
        ],
        "coverage": [
            {
                "capability": INVESTIGATION_CAPABILITY,
                "status": "partial",
                "gaps": ["Refused: certificate.transparency-enumeration."],
            }
        ],
        "ledger_digest_after": "a" * 64,
    }


class InvestigateCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name)
        case = CaseStore.create(self.workspace, "investigate cli fixture")
        self.slug = case.slug
        with case.transaction():
            case.add_entity(Entity("domain", DOMAIN, DOMAIN, {}))
        case.close()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def parse(self, arguments: list[str]) -> Any:
        return build_parser().parse_args(arguments)

    def invoke(self, arguments: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(arguments)
        return status, stdout.getvalue(), stderr.getvalue()

    def case_arguments(self) -> list[str]:
        return ["--case", self.slug, "--workspace", str(self.workspace)]

    def test_every_subcommand_renders_help(self) -> None:
        expected = {
            "plan": ("usage: resurgam investigate plan", "--max-steps"),
            "run": ("usage: resurgam investigate run", "--plan-digest SHA256"),
            "report": ("usage: resurgam investigate report", "--output OUTPUT"),
        }
        for command, fragments in expected.items():
            with self.subTest(command=command):
                stdout = io.StringIO()
                with (
                    contextlib.redirect_stdout(stdout),
                    self.assertRaises(SystemExit) as error,
                ):
                    self.parse(["investigate", command, "--help"])

                self.assertEqual(error.exception.code, 0)
                for fragment in fragments:
                    self.assertIn(fragment, stdout.getvalue())

    def test_plan_foregrounds_unknowns_and_prints_the_digest(self) -> None:
        status, stdout, stderr = self.invoke(
            ["investigate", "plan", *self.case_arguments()]
        )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn(
            "Unknown:     2 unresolved (2 actionable, 0 blocked, "
            "0 unsupported, 0 unavailable)",
            stdout,
        )
        self.assertIn(
            "[absent] certificate.transparency-enumeration for domain example.test",
            stdout,
        )
        self.assertIn("[absent] dns.resolve-addresses for domain example.test", stdout)
        self.assertIn(
            "Run:  resurgam collect domain example.test "
            f"--case {self.slug} --collector dns",
            stdout,
        )
        self.assertIn("Plan:        sha256:", stdout)
        self.assertIn("Tool: dns.system-resolver 1", stdout)
        self.assertIn("risk=resolver-query", stdout)
        self.assertIn("Call: sha256:", stdout)
        self.assertIn("Limits:", stdout)
        self.assertIn(
            "Next:        repeat these request options and pass this exact "
            "digest to investigate run --plan-digest",
            stdout,
        )

    def test_plan_and_report_name_entity_kinds_that_have_no_route(self) -> None:
        with CaseStore.open(self.workspace, self.slug) as case:
            with case.transaction():
                case.add_entity(
                    Entity(
                        "technology",
                        "urn:resurgam:technology:next",
                        "Next.js",
                        {},
                    )
                )

        _plan_status, plan_stdout, _plan_stderr = self.invoke(
            ["investigate", "plan", *self.case_arguments()]
        )
        _status, report_stdout, _stderr = self.invoke(
            ["investigate", "report", *self.case_arguments()]
        )

        for stdout in (plan_stdout, report_stdout):
            self.assertIn(
                "Unrouted:    1 entity kinds have no built-in capability",
                stdout,
            )
            self.assertIn(
                "[unrouted] technology: 1 entities, 1 subjects",
                stdout,
            )
            self.assertIn(UNROUTED_KIND_NOTE, stdout)

    def test_plan_json_matches_the_operation_result(self) -> None:
        with CaseStore.open(self.workspace, self.slug) as case:
            expected = plan_case_investigation(case, max_steps=1)

        status, stdout, stderr = self.invoke(
            [
                "investigate",
                "plan",
                *self.case_arguments(),
                "--max-steps",
                "1",
                "--json",
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), json.loads(json.dumps(expected)))
        self.assertTrue(json.loads(stdout)["plan"]["truncated"])

    def test_report_prints_gaps_and_writes_a_deterministic_document(self) -> None:
        with CaseStore.open(self.workspace, self.slug) as case:
            commit_collection_batches(
                case,
                (
                    _CertificateTransparencyFixture().collect(
                        Entity("domain", DOMAIN, DOMAIN, {})
                    ),
                ),
            )
        output = self.workspace / "report.json"

        status, stdout, stderr = self.invoke(
            [
                "investigate",
                "report",
                *self.case_arguments(),
                "--output",
                str(output),
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("[absent] dns.resolve-addresses for domain example.test", stdout)
        self.assertIn(
            "certificate.transparency-enumeration (complete): "
            "Certificate issuance is not current existence.",
            stdout,
        )
        self.assertIn("Evidence: coverage_", stdout)
        self.assertIn(f"Report:      {output}", stdout)
        document = strict_json_loads(output.read_text(encoding="utf-8"))
        self.assertEqual(
            document["schema_version"],
            "resurgam.investigation-report.v1",
        )
        self.assertEqual(document["unknown"]["counts"]["open_capabilities"], 1)

    def test_run_requires_an_approved_plan_digest(self) -> None:
        stderr = io.StringIO()
        with (
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as error,
        ):
            self.parse(["investigate", "run", "--case", self.slug])

        self.assertEqual(error.exception.code, 2)
        self.assertIn(
            "the following arguments are required: --plan-digest",
            stderr.getvalue(),
        )

    def test_request_flags_bind_goal_target_and_allowlists(self) -> None:
        status, stdout, stderr = self.invoke(
            [
                "investigate",
                "plan",
                *self.case_arguments(),
                "--goal",
                "Resolve only the reviewed name.",
                "--target-kind",
                "domain",
                "--target-key",
                DOMAIN,
                "--allow-capability",
                "dns.resolve-addresses",
                "--allow-provider",
                "dns",
                "--allow-provider-kind",
                "collector",
                "--allow-risk-class",
                "resolver-query",
                "--max-network-steps",
                "1",
                "--json",
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        document = json.loads(stdout)
        request = document["request"]
        self.assertEqual(request["goal"], "Resolve only the reviewed name.")
        self.assertEqual(request["target_kind"], "domain")
        self.assertEqual(request["target_key"], DOMAIN)
        self.assertEqual(request["allowed_capabilities"], ["dns.resolve-addresses"])
        self.assertEqual(request["allowed_provider_kinds"], ["collector"])
        self.assertEqual(
            [step["capability"] for step in document["plan"]["steps"]],
            ["dns.resolve-addresses"],
        )

    def test_contradictory_network_policy_and_unplanned_auth_are_rejected(
        self,
    ) -> None:
        for extra, fragment in (
            (("--deny-network", "--allow-network"), "contradictory"),
            (("--github-token-env", "TOKEN"), "not registered"),
        ):
            with self.subTest(extra=extra):
                status, _stdout, stderr = self.invoke(
                    [
                        "investigate",
                        "run",
                        "--plan-digest",
                        PLAN_SHA256,
                        *extra,
                        *self.case_arguments(),
                    ]
                )
                self.assertEqual(status, 2)
                self.assertIn(fragment, stderr)

    def test_run_passes_every_flag_and_renders_refusals(self) -> None:
        case = mock.sentinel.case
        with (
            mock.patch("resurgam.cli.investigate.CaseStore.open") as open_case,
            mock.patch(
                "resurgam.cli.investigate.run_case_investigation",
                return_value=_run_result(),
            ) as execute,
        ):
            open_case.return_value.__enter__.return_value = case
            status, stdout, stderr = self.invoke(
                [
                    "investigate",
                    "run",
                    "--plan-digest",
                    PLAN_SHA256,
                    "--max-steps",
                    "3",
                    "--plan-max-steps",
                    "16",
                    "--allow-network",
                    *self.case_arguments(),
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        execute.assert_called_once_with(
            case,
            plan_digest=PLAN_SHA256,
            max_steps=3,
            plan_max_steps=16,
            plan_max_network_steps=16,
            allow_network=True,
            github_token=None,
            request=mock.ANY,
        )
        self.assertIn(f"Plan:        sha256:{PLAN_SHA256}", stdout)
        self.assertIn(
            "dns.resolve-addresses for domain example.test via "
            "dns.system-resolver 1",
            stdout,
        )
        self.assertIn("Refused:     1", stdout)
        self.assertIn("Why:  The step requires network access.", stdout)
        self.assertIn("Deferred:    1", stdout)
        self.assertIn(
            f"Run:  resurgam artifact analyse {ARTIFACT_SHA256} --case demo",
            stdout,
        )
        self.assertIn(
            "dns.system-resolver: 2 entities, 1 relationships, 1 coverage records",
            stdout,
        )
        self.assertIn(
            f"Coverage:    {INVESTIGATION_CAPABILITY} (partial)",
            stdout,
        )
        self.assertIn("Gap:       Refused: certificate.transparency-enumeration.", stdout)

    def test_plan_digest_round_trips_into_run_and_stale_digests_are_rejected(
        self,
    ) -> None:
        with CaseStore.open(self.workspace, self.slug) as case:
            with case.transaction():
                case.add_entity(
                    Entity("artifact", ARTIFACT_SHA256, "fixture.bin", {})
                )
            digest = str(plan_case_investigation(case)["plan_digest"])

        _status, stdout, _stderr = self.invoke(
            ["investigate", "plan", *self.case_arguments()]
        )
        self.assertIn(f"Plan:        sha256:{digest}", stdout)

        status, stdout, stderr = self.invoke(
            [
                "investigate",
                "run",
                "--plan-digest",
                digest,
                *self.case_arguments(),
            ]
        )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn("Executed:    0", stdout)
        self.assertIn("Deferred:    1", stdout)
        self.assertIn("Refused:     2", stdout)

        stale_status, _stale_stdout, stale_stderr = self.invoke(
            [
                "investigate",
                "run",
                "--plan-digest",
                digest,
                *self.case_arguments(),
            ]
        )

        self.assertEqual(stale_status, 2)
        self.assertIn(
            "case changed since the approved plan was produced",
            stale_stderr,
        )
        with CaseStore.open(self.workspace, self.slug) as case:
            recorded = {record.capability for record in case.list_coverage()}
        self.assertEqual(recorded, {INVESTIGATION_CAPABILITY})

    def test_an_unknown_case_exits_with_the_shared_error_code(self) -> None:
        status, _stdout, stderr = self.invoke(
            [
                "investigate",
                "plan",
                "--case",
                "missing-case",
                "--workspace",
                str(self.workspace),
            ]
        )

        self.assertEqual(status, 2)
        self.assertIn("resurgam: error:", stderr)


if __name__ == "__main__":
    unittest.main()
