"""Run original and clone under one policy and retain every counterexample."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from resurgam._json import (
    stable_digest,
    to_jsonable,
    write_json,
    write_json_lines,
)
from resurgam.targets import TargetSpec
from resurgam.verify.equivalence import ComparisonPolicy, compare_observations
from resurgam.verify.report import VerificationCase, VerificationReport


class DifferentialVerifier:
    def __init__(self, runner: Any, policy: ComparisonPolicy | None = None):
        self.runner = runner
        self.policy = policy or ComparisonPolicy()

    def verify(
        self,
        original: TargetSpec,
        clone: TargetSpec,
        cases: Iterable[Any],
        *,
        generated_probes: int = 0,
    ) -> VerificationReport:
        results: list[VerificationCase] = []
        for index, input_value in enumerate(cases):
            case_id = f"case-{index:06d}-{stable_digest(input_value)[:12]}"
            original_observation = self.runner.run_target(original, input_value)
            clone_observation = self.runner.run_target(clone, input_value)
            comparison = compare_observations(
                original_observation,
                clone_observation,
                self.policy,
            )
            results.append(
                VerificationCase(
                    case_id=case_id,
                    input_value=input_value,
                    matched=comparison.equivalent,
                    comparison=comparison,
                    original_observation_digest=_observation_digest(
                        original_observation
                    ),
                    clone_observation_digest=_observation_digest(clone_observation),
                    origin="generated" if index < generated_probes else "provided",
                )
            )

        return VerificationReport(
            schema_version=1,
            original_sha256=original.sha256(),
            clone_sha256=clone.sha256(),
            cases=tuple(results),
            policy=self.policy,
            generated_probes=generated_probes,
        )

    @staticmethod
    def write_report(report: VerificationReport, path: Path) -> None:
        write_json(path, _report_dict(report))

    @staticmethod
    def write_regressions(report: VerificationReport, path: Path) -> None:
        write_json_lines(
            path,
            (
                {
                    "schema_version": 1,
                    "case_id": case.case_id,
                    "input": case.input_value,
                    "mismatches": to_jsonable(case.comparison.mismatches),
                }
                for case in report.cases
                if not case.matched
            ),
        )


def _observation_digest(observation: Any) -> str:
    digest = getattr(observation, "stable_digest", None)
    if callable(digest):
        return str(digest())
    if isinstance(digest, str):
        return digest
    data = observation.to_dict() if hasattr(observation, "to_dict") else observation
    return stable_digest(data.get("behavior", data) if isinstance(data, dict) else data)


def _report_dict(report: VerificationReport) -> dict[str, Any]:
    return {
        "schema_version": report.schema_version,
        "original_sha256": report.original_sha256,
        "clone_sha256": report.clone_sha256,
        "policy": to_jsonable(report.policy),
        "summary": {
            "cases": len(report.cases),
            "matched": report.matched,
            "known_mismatches": report.mismatched,
            "generated_probes": report.generated_probes,
            "observed_agreement": report.agreement_rate,
            "behavioural_confidence": report.behavioural_confidence,
            "confidence_scope": "observed probes only",
            "unexplored_regions": len(report.unexplored_regions),
        },
        "coverage": report.coverage,
        "unexplored_regions": report.unexplored_regions,
        "cases": to_jsonable(report.cases),
    }
