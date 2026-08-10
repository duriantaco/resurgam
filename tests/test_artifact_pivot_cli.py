from __future__ import annotations

import contextlib
import io
import json
import unittest
from unittest import mock

from resurgam.cli.app import build_parser
from resurgam.intelligence.collectors.web_surface import WEB_SURFACE_ACTION_LIMITS

ARTIFACT_SHA256 = "a" * 64
PLAN_SHA256 = "b" * 64


def _plan_result(*, include_web_surface: bool = False) -> dict[str, object]:
    actions: list[dict[str, object]] = [
        {
            "action": {
                "ordinal": 1,
                "collector": "dns",
                "target_key": "example.test",
                "risk_class": "resolver-query",
                "approval_required": True,
                "limits": {
                    "lookups": 1,
                    "record_types": ["A", "AAAA"],
                },
                "scope": {
                    "source_basis": "native-string-static",
                    "source_location": "file-offset:128",
                    "contact": "system-resolver",
                },
            }
        }
    ]
    if include_web_surface:
        actions.append(
            {
                "action": {
                    "ordinal": 2,
                    "collector": "web-surface",
                    "target_key": "example.test",
                    "risk_class": "direct-target",
                    "approval_required": True,
                    "limits": dict(WEB_SURFACE_ACTION_LIMITS),
                    "scope": {
                        "source_basis": "native-string-static",
                        "source_location": "file-offset:128",
                        "contact": "direct-target",
                    },
                }
            }
        )
    return {
        "schema_version": "resurgam.artifact-pivot-plan.v1",
        "artifact": {"properties": {"sha256": ARTIFACT_SHA256}},
        "indicators": {
            "candidates": [
                {
                    "kind": "domain",
                    "key": "example.test",
                }
            ],
            "counts": {
                "linked_sources": 1,
                "sources_examined": 1,
                "sources_omitted": 0,
                "sources_rejected": 0,
                "values_omitted": 0,
                "values_rejected": 2,
                "candidates_omitted": 0,
            },
            "truncated": False,
        },
        "plan": {"actions": actions},
        "plan_sha256": PLAN_SHA256,
    }


def _run_result() -> dict[str, object]:
    return {
        "schema_version": "resurgam.artifact-pivot-run.v1",
        "plan_sha256": PLAN_SHA256,
        "actions_executed": 2,
        "collections": [
            {
                "collector": "dns.system-resolver",
                "counts": {
                    "entities": 3,
                    "relationships": 2,
                    "coverage": 1,
                },
            },
            {
                "collector": "web-surface",
                "counts": {
                    "entities": 4,
                    "relationships": 3,
                    "coverage": 1,
                },
            },
        ],
    }


class ArtifactPivotCLITests(unittest.TestCase):
    def parse(self, arguments: list[str]):  # noqa: ANN201
        return build_parser().parse_args(arguments)

    def invoke_parsed(self, arguments: list[str]) -> tuple[int, str, str]:
        args = self.parse(arguments)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = args.handler(args)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_pivot_commands_are_available_in_parser_help(self) -> None:
        commands = {
            "pivot-plan": (
                "usage: resurgam artifact pivot-plan",
                "--collector {dns,web-surface}",
            ),
            "pivot-run": (
                "usage: resurgam artifact pivot-run",
                "--approve-plan SHA256",
            ),
        }
        for command, expected_fragments in commands.items():
            with self.subTest(command=command):
                stdout = io.StringIO()
                with (
                    contextlib.redirect_stdout(stdout),
                    self.assertRaises(SystemExit) as error,
                ):
                    self.parse(["artifact", command, "--help"])

                self.assertEqual(error.exception.code, 0)
                for fragment in expected_fragments:
                    self.assertIn(fragment, stdout.getvalue())

    def test_pivot_plan_defaults_to_dns_and_supports_json(self) -> None:
        expected = _plan_result()
        case = mock.sentinel.case
        with (
            mock.patch("resurgam.cli.artifact.CaseStore.open") as open_case,
            mock.patch(
                "resurgam.cli.artifact.plan_case_artifact_pivots",
                return_value=expected,
            ) as plan_pivots,
        ):
            open_case.return_value.__enter__.return_value = case
            status, stdout, stderr = self.invoke_parsed(
                [
                    "artifact",
                    "pivot-plan",
                    "artifact-ref",
                    "--case",
                    "case-slug",
                    "--workspace",
                    "/tmp/resurgam-test-workspace",
                    "--json",
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), expected)
        plan_pivots.assert_called_once_with(
            case,
            "artifact-ref",
            collectors=("dns",),
        )

    def test_pivot_plan_repeats_collectors_and_renders_risk_and_approval(self) -> None:
        case = mock.sentinel.case
        with (
            mock.patch("resurgam.cli.artifact.CaseStore.open") as open_case,
            mock.patch(
                "resurgam.cli.artifact.plan_case_artifact_pivots",
                return_value=_plan_result(include_web_surface=True),
            ) as plan_pivots,
        ):
            open_case.return_value.__enter__.return_value = case
            status, stdout, stderr = self.invoke_parsed(
                [
                    "artifact",
                    "pivot-plan",
                    "artifact-ref",
                    "--collector",
                    "dns",
                    "--collector",
                    "web-surface",
                    "--case",
                    "case-slug",
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        plan_pivots.assert_called_once_with(
            case,
            "artifact-ref",
            collectors=("dns", "web-surface"),
        )
        self.assertIn(
            "[1] dns example.test (resolver-query; approval required)",
            stdout,
        )
        self.assertIn(
            "[2] web-surface example.test (direct-target; approval required)",
            stdout,
        )
        self.assertEqual(
            stdout.count("Source:  native-string-static @ file-offset:128"),
            2,
        )
        self.assertIn(
            "Contact: system-resolver (reviewed name disclosed to configured resolver)",
            stdout,
        )
        self.assertIn(
            "Contact: direct-target (DNS + separate TLS probe + HTTPS-root "
            "retrieval; up to 10 same-origin redirects)",
            stdout,
        )
        self.assertIn(
            "Limits:\n        lookups=1\n        record_types=A,AAAA",
            stdout,
        )
        self.assertIn("Extraction:  bounded — no truncation recorded", stdout)
        self.assertIn("Sources:     1/1 examined; 0 omitted; 0 rejected", stdout)
        self.assertIn("Values:      0 omitted; 2 rejected", stdout)
        self.assertIn("Candidates:  1 retained; 0 omitted", stdout)
        for key, value in WEB_SURFACE_ACTION_LIMITS.items():
            display = str(value)
            if isinstance(value, bool):
                display = display.lower()
            self.assertIn(f"        {key}={display}", stdout)
        self.assertIn(f"Plan:        sha256:{PLAN_SHA256}", stdout)

    def test_pivot_plan_warns_before_approval_when_projection_is_truncated(
        self,
    ) -> None:
        result = _plan_result()
        result["indicators"]["truncated"] = True
        result["indicators"]["counts"].update(
            {
                "linked_sources": 5,
                "sources_examined": 4,
                "sources_omitted": 1,
                "values_omitted": 3,
                "candidates_omitted": 2,
            }
        )
        case = mock.sentinel.case
        with (
            mock.patch("resurgam.cli.artifact.CaseStore.open") as open_case,
            mock.patch(
                "resurgam.cli.artifact.plan_case_artifact_pivots",
                return_value=result,
            ),
        ):
            open_case.return_value.__enter__.return_value = case
            status, stdout, stderr = self.invoke_parsed(
                ["artifact", "pivot-plan", "artifact-ref", "--case", "case-slug"]
            )

        self.assertEqual((status, stderr), (0, ""))
        self.assertIn(
            "Extraction:  partial — configured bounds omitted input",
            stdout,
        )
        self.assertIn("Sources:     4/5 examined; 1 omitted; 0 rejected", stdout)
        self.assertIn("Values:      3 omitted; 2 rejected", stdout)
        self.assertIn("Candidates:  1 retained; 2 omitted", stdout)
        self.assertIn(
            "Warning:     the action plan covers only the retained candidate projection",
            stdout,
        )
        self.assertLess(stdout.index("Warning:"), stdout.index("Plan:"))

    def test_pivot_run_requires_approved_plan_digest(self) -> None:
        stderr = io.StringIO()
        with (
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as error,
        ):
            self.parse(
                [
                    "artifact",
                    "pivot-run",
                    "artifact-ref",
                    "--case",
                    "case-slug",
                ]
            )

        self.assertEqual(error.exception.code, 2)
        self.assertIn(
            "the following arguments are required: --approve-plan",
            stderr.getvalue(),
        )

    def test_pivot_run_passes_exact_approval_and_renders_collection_receipts(
        self,
    ) -> None:
        case = mock.sentinel.case
        with (
            mock.patch("resurgam.cli.artifact.CaseStore.open") as open_case,
            mock.patch(
                "resurgam.cli.artifact.execute_case_artifact_pivots",
                return_value=_run_result(),
            ) as execute_pivots,
        ):
            open_case.return_value.__enter__.return_value = case
            status, stdout, stderr = self.invoke_parsed(
                [
                    "artifact",
                    "pivot-run",
                    "artifact-ref",
                    "--approve-plan",
                    PLAN_SHA256,
                    "--collector",
                    "web-surface",
                    "--collector",
                    "dns",
                    "--case",
                    "case-slug",
                ]
            )

        self.assertEqual((status, stderr), (0, ""))
        execute_pivots.assert_called_once_with(
            case,
            "artifact-ref",
            approved_plan_sha256=PLAN_SHA256,
            collectors=("web-surface", "dns"),
        )
        self.assertIn(f"Plan:        sha256:{PLAN_SHA256}", stdout)
        self.assertIn("Succeeded:   2", stdout)
        self.assertIn("Failed:      0", stdout)
        self.assertIn(
            "dns.system-resolver: 3 entities, 2 relationships, 1 coverage records",
            stdout,
        )
        self.assertIn(
            "web-surface: 4 entities, 3 relationships, 1 coverage records",
            stdout,
        )


if __name__ == "__main__":
    unittest.main()
