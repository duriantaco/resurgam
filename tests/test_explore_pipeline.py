from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from resurgam.pipeline.explore import (
    EXPLORATION_REPORT_SCHEMA_VERSION,
    PROBE_RECORD_SCHEMA_VERSION,
    ExplorationPipeline,
)
from resurgam.targets import TargetSpec


NESTED_THRESHOLD_SCHEMA = {
    "type": "object",
    "properties": {
        "order": {
            "type": "object",
            "properties": {
                "total": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 200,
                }
            },
            "required": ["total"],
            "additionalProperties": False,
        }
    },
    "required": ["order"],
    "additionalProperties": False,
}


class FakeObservation:
    def __init__(
        self,
        *,
        request_marker: str,
        output: Any,
        call_number: int,
        kind: str = "exit",
        timed_out: bool = False,
    ) -> None:
        self.request_marker = request_marker
        self.output = output
        self.call_number = call_number
        self.kind = kind
        self.timed_out = timed_out

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "fake-observation.v1",
            "stdout": json.dumps(self.output, sort_keys=True),
            "timed_out": self.timed_out,
            # Volatile telemetry is retained, but not used for signatures.
            "execution_time_seconds": self.call_number / 1000,
            "behavior": {
                "request": {"input_marker": self.request_marker},
                "isolation": {
                    "backend": f"fake-{self.call_number}",
                    "isolated": True,
                },
                "termination": {
                    "kind": self.kind,
                    "timed_out": self.timed_out,
                },
                "stdout": self.output,
                "stderr": "",
                "filesystem": [],
            },
        }


class ThresholdRunner:
    def __init__(self) -> None:
        self.values: list[Any] = []

    def run_target(self, target: TargetSpec, value: object) -> FakeObservation:
        self.values.append(value)
        total = value["order"]["total"]
        output = {"shipping": 0 if total >= 100 else 5}
        return FakeObservation(
            request_marker=repr(value),
            output=output,
            call_number=len(self.values),
        )


class ExceptionalRunner:
    def __init__(self) -> None:
        self.values: list[Any] = []

    def run_target(self, target: TargetSpec, value: object) -> FakeObservation:
        self.values.append(value)
        if value == "crash":
            return FakeObservation(
                request_marker=repr(value),
                output={"state": "crash"},
                call_number=len(self.values),
                kind="signal",
            )
        if value == "timeout":
            return FakeObservation(
                request_marker=repr(value),
                output={"state": "timeout"},
                call_number=len(self.values),
                kind="timeout",
                timed_out=True,
            )
        return FakeObservation(
            request_marker=repr(value),
            output={"state": "ok"},
            call_number=len(self.values),
        )


class ExplorationPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = TargetSpec(Path("/not-executed/fake-target"))

    def test_nested_integer_boundary_is_refined_exactly(self) -> None:
        runner = ThresholdRunner()
        report = ExplorationPipeline(runner).run(
            self.target,
            NESTED_THRESHOLD_SCHEMA,
            runs=12,
            seed=17,
        )

        exact = [boundary for boundary in report.inferred_boundaries if boundary.exact]
        self.assertEqual(len(report.records), 12)
        self.assertEqual(len(runner.values), 12)
        self.assertEqual(report.unique_behavior_count, 2)
        self.assertEqual(report.unique_output_count, 2)
        self.assertEqual(len(exact), 1)
        self.assertEqual(exact[0].field_path, "$.order.total")
        self.assertEqual(
            (exact[0].lower_value, exact[0].upper_value),
            (99, 100),
        )
        self.assertEqual(exact[0].boundary, 100)
        self.assertEqual(
            {record.provenance.strategy for record in report.records},
            {"baseline", "boundary-anchor", "boundary-bisection"},
        )
        self.assertTrue(report.budget_exhausted)
        self.assertEqual(
            report.observations[0]["schema_version"], "fake-observation.v1"
        )

    def test_small_budget_records_an_honest_unresolved_bracket(self) -> None:
        report = ExplorationPipeline(ThresholdRunner()).run(
            self.target,
            NESTED_THRESHOLD_SCHEMA,
            runs=2,
            seed=0,
        )
        self.assertEqual(report.executions, 2)
        self.assertEqual(len(report.inferred_boundaries), 1)
        boundary = report.inferred_boundaries[0]
        self.assertFalse(boundary.exact)
        self.assertIsNone(boundary.boundary)
        self.assertEqual(
            (boundary.lower_value, boundary.upper_value),
            (0, 200),
        )

    def test_crashes_timeouts_versions_and_absent_coverage(self) -> None:
        schema = {"enum": ["ok", "crash", "timeout"]}
        report = ExplorationPipeline(ExceptionalRunner()).run(
            self.target,
            schema,
            runs=10,
            seed=4,
        )
        rendered = report.to_dict()

        self.assertEqual(report.crash_count, 1)
        self.assertEqual(report.timeout_count, 1)
        self.assertFalse(report.coverage_available)
        self.assertFalse(rendered["coverage"]["available"])
        self.assertNotIn("blocks", rendered["coverage"])
        self.assertEqual(
            rendered["schema_version"],
            EXPLORATION_REPORT_SCHEMA_VERSION,
        )
        self.assertTrue(
            all(
                record.schema_version == PROBE_RECORD_SCHEMA_VERSION
                for record in report.records
            )
        )

    def test_jsonl_retains_each_observation_and_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            first_path = Path(temporary) / "first" / "observations.jsonl"
            second_path = Path(temporary) / "second.jsonl"
            first = ExplorationPipeline(ThresholdRunner()).run(
                self.target,
                NESTED_THRESHOLD_SCHEMA,
                runs=12,
                seed=9,
                artifact_path=first_path,
            )
            second = ExplorationPipeline(ThresholdRunner()).run(
                self.target,
                NESTED_THRESHOLD_SCHEMA,
                runs=12,
                seed=9,
                artifact_path=second_path,
            )

            lines = first_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), first.executions)
            decoded = [json.loads(line) for line in lines]
            self.assertTrue(all(item["record_type"] == "probe" for item in decoded))
            self.assertTrue(all("observation" in item for item in decoded))
            self.assertEqual(
                [record.value for record in first.records],
                [record.value for record in second.records],
            )
            self.assertEqual(
                [record.provenance for record in first.records],
                [record.provenance for record in second.records],
            )
            self.assertEqual(
                first_path.read_text(encoding="utf-8"),
                second_path.read_text(encoding="utf-8"),
            )

    def test_zero_run_cap_writes_an_empty_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "empty.jsonl"
            report = ExplorationPipeline(ThresholdRunner()).run(
                self.target,
                NESTED_THRESHOLD_SCHEMA,
                runs=0,
                artifact_path=path,
            )
            self.assertEqual(report.executions, 0)
            self.assertEqual(path.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
