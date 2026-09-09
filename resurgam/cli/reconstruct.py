from __future__ import annotations

import argparse
import math

from resurgam._json import write_json
from resurgam.cli.common import (
    load_schema,
    print_json,
    read_json_value,
    runner_from_args,
    target_from_args,
)
from resurgam.intelligence import (
    CaseStore,
    ReconstructionBudgets,
    ReconstructionInterface,
    ReconstructionProbeLimits,
    ReconstructionRunnerPolicy,
    read_reconstruction_schema,
)
from resurgam.intelligence.operations import plan_case_reconstruction
from resurgam.pipeline import Reconstructor
from resurgam.project import Project


def run(args: argparse.Namespace) -> int:
    mode = _reconstruction_mode(args)
    if args.language != "python":
        raise ValueError("the first release emits Python only")
    if mode == "case-plan":
        return _run_case_plan(args)
    return _run_standalone(args)


def _run_standalone(args: argparse.Namespace) -> int:
    if args.target is None:
        raise AssertionError("standalone mode requires a target")
    target = target_from_args(args)
    project = Project.for_target(args.workspace, target)
    with project.lock():
        project.initialise(target)
        schema = load_schema(args.schema)
        write_json(project.schema, schema)
        output = args.output or project.generated
        known_good = [
            read_json_value(item, description="--known-good")
            for item in args.known_good
        ]
        if args.known_good_file is not None:
            loaded = read_json_value(
                args.known_good_file.read_text(encoding="utf-8"),
                description=str(args.known_good_file),
            )
            known_good.extend(loaded if isinstance(loaded, list) else [loaded])

        result = Reconstructor(runner_from_args(args)).reconstruct(
            target,
            schema,
            runs=args.runs,
            seed=args.seed,
            known_good=known_good,
            max_counterexamples=args.max_counterexamples,
        )
        Reconstructor.write(result, output)
        write_json(output / "input-schema.json", schema)
        if args.json:
            rendered = result.to_dict()
            rendered["output"] = str(output)
            print_json(rendered)
        else:
            summary = result.to_dict()["summary"]
            print("Compilation:             passed")
            print(f"Probes executed:         {summary['probes_executed']}")
            print(
                f"Training fit:            {summary['training_matches']}/"
                f"{summary['training_examples']} matched"
            )
            print(
                f"Adaptive validation:     "
                f"{summary['adaptive_validation_matches']}/"
                f"{summary['adaptive_validation_inputs']} matched"
            )
            print(
                f"Independent evaluation:  "
                f"{summary['held_out_validation_matches']}/"
                f"{summary['held_out_validation_inputs']} matched"
                if summary["independent_evaluation_inputs"]
                else "Independent evaluation:  unavailable (no successful JSON cases)"
            )
            print(f"Refinement iterations:   {summary['counterexample_iterations']}")
            print(f"Known counterexamples:   {summary['known_counterexamples']}")
            print(f"Unsupported observations:{summary['unsupported_observations']:>5}")
            print(f"Observed agreement:      {summary['observed_agreement']:.2%}")
            print(f"Agreement scope:         {summary['confidence_scope']}")
            print("Generated CLI behavior:  not differentially verified")
            print(f"Generated clone:         {output / 'main.py'}")
            print(f"Evidence report:         {output / 'evidence.json'}")
    return 0


def _run_case_plan(args: argparse.Namespace) -> int:
    if args.output is not None:
        raise ValueError("--output is not accepted by case planning")
    if args.known_good or args.known_good_file is not None:
        raise ValueError("known-good inputs are not accepted by case planning")
    if args.backend != "docker" or args.allow_local:
        raise ValueError("case-bound reconstruction planning requires Docker policy")
    if args.target_arg or args.env:
        raise ValueError(
            "case-bound planning does not accept target arguments or environment"
        )
    if args.input_file_name != "input.json":
        raise ValueError("--input-file-name is unavailable for stdin_json planning")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError("--timeout must be finite and positive")

    schema = read_reconstruction_schema(args.schema)
    interface = ReconstructionInterface(input_transport=args.input_transport)
    probe_limits = ReconstructionProbeLimits(
        timeout_seconds=args.timeout,
        cpu_seconds=max(1, math.ceil(args.timeout)),
        memory_bytes=args.memory_mib * 1024 * 1024,
        pids=args.pids,
        max_output_bytes=args.output_kib * 1024,
        cpus=args.cpus,
    )
    budgets = ReconstructionBudgets(
        runs=args.runs,
        seed=args.seed,
        max_counterexamples=args.max_counterexamples,
        probe_limits=probe_limits,
    )
    policy = ReconstructionRunnerPolicy(image=args.image)
    with CaseStore.open(args.workspace, args.case) as case:
        plan = plan_case_reconstruction(
            case,
            args.artifact,
            input_schema=schema,
            interface=interface,
            budgets=budgets,
            runner_policy=policy,
        )

    if args.json:
        print_json(
            {
                "case_slug": plan.request.case.case_slug,
                "artifact_sha256": plan.request.artifact.sha256,
                "plan": plan.to_dict(),
                "plan_sha256": plan.digest,
            }
        )
    else:
        print(f"Status:     {plan.status}")
        print(f"Reason:     {plan.reason}")
        print(f"Case:       {plan.request.case.case_slug}")
        print(f"Artifact:   sha256:{plan.request.artifact.sha256}")
        print(
            "Target:     "
            f"{plan.request.artifact.format}/"
            f"{plan.request.artifact.architecture or 'unknown'}"
        )
        print(
            "Interface:  "
            f"{plan.request.interface.input_transport} -> "
            f"{plan.request.interface.output_transport}"
        )
        print(f"Plan:       sha256:{plan.digest}")
        print("Execution:  not started")
    return 0


def _reconstruction_mode(args: argparse.Namespace) -> str:
    target_present = args.target is not None
    any_case_value = args.case is not None or args.artifact is not None or args.plan
    all_case_values = (
        args.case is not None and args.artifact is not None and args.plan is True
    )
    if target_present:
        if any_case_value:
            raise ValueError(
                "TARGET cannot be combined with --case, --artifact, or --plan"
            )
        return "standalone"
    if all_case_values:
        return "case-plan"
    if any_case_value:
        raise ValueError("--case, --artifact, and --plan must be provided together")
    raise ValueError("provide TARGET, or --case CASE --artifact REF --plan")
