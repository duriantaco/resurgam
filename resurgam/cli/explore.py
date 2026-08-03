from __future__ import annotations

import argparse

from resurgam._json import write_json
from resurgam.cli.common import (
    load_schema,
    print_json,
    runner_from_args,
    target_from_args,
)
from resurgam.pipeline import ExplorationPipeline
from resurgam.project import Project


def run(args: argparse.Namespace) -> int:
    target = target_from_args(args)
    project = Project.for_target(args.workspace, target)
    with project.lock():
        project.initialise(target)
        schema = load_schema(args.schema)
        write_json(project.schema, schema)
        artifact = args.artifact or project.observations
        runner = runner_from_args(args)
        report = ExplorationPipeline(runner).run(
            target,
            schema,
            runs=args.runs,
            seed=args.seed,
            artifact_path=artifact,
        )
        report_path = args.report or (project.root / "exploration.json")
        write_json(report_path, report.to_dict())
        if args.json:
            print_json(report.to_dict())
        else:
            print(f"Executions:            {report.executions}")
            print(f"Unique behaviours:     {report.unique_behavior_count}")
            print(f"Unique outputs:        {report.unique_output_count}")
            print(f"Potential thresholds:  {len(report.inferred_boundaries)}")
            print(f"Crashes discovered:    {report.crash_count}")
            print(f"Timeouts:              {report.timeout_count}")
            print(
                "Coverage:              "
                + ("available" if report.coverage_available else "unavailable")
            )
            print(f"Probe corpus:           {artifact}")
            print(f"Report:                 {report_path}")
    return 0
