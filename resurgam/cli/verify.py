from __future__ import annotations

import argparse

from resurgam.cli.common import (
    load_schema,
    print_json,
    runner_from_args,
    target_from_args,
)
from resurgam.explore import generate_inputs
from resurgam.project import Project
from resurgam.targets import TargetSpec
from resurgam.verify import ComparisonPolicy, DifferentialVerifier
from resurgam.verify.regression import load_cases


def run(args: argparse.Namespace) -> int:
    original = target_from_args(args, args.original)
    clone = TargetSpec(
        args.clone,
        interface=original.interface,
        arguments=tuple(args.clone_arg),
        environment=original.environment,
    ).pinned()
    if args.cases is not None:
        cases = load_cases(args.cases)
        generated = 0
    elif args.schema is not None:
        cases = list(
            generate_inputs(
                load_schema(args.schema),
                seed=args.seed,
                max_runs=args.runs,
                include_invalid=args.include_invalid,
            )
        )
        generated = len(cases)
    else:
        raise ValueError("verify requires either --cases or --schema")
    if not cases:
        raise ValueError("verification corpus is empty")

    project = Project.for_target(args.workspace, original)
    with project.lock():
        project.initialise(original)
        policy = ComparisonPolicy(
            compare_stdout=True,
            compare_stderr=not args.ignore_stderr,
            compare_exit=not args.ignore_exit,
            compare_filesystem=not args.ignore_filesystem,
            structured_json=not args.raw_stdout,
            require_raw_stdout_when_json=args.strict_stdout,
        )
        verifier = DifferentialVerifier(runner_from_args(args), policy)
        report = verifier.verify(
            original,
            clone,
            cases,
            generated_probes=generated,
        )
        report_path = args.report or project.verification
        regressions = args.regressions or (project.root / "counterexamples.jsonl")
        verifier.write_report(report, report_path)
        verifier.write_regressions(report, regressions)
        if args.json:
            from resurgam.verify.differential import _report_dict

            print_json(_report_dict(report))
        else:
            print(report.summary())
            print(f"Report:                   {report_path}")
            if report.mismatched:
                print(f"Counterexamples:          {regressions}")
    return 0 if report.mismatched == 0 else 1
