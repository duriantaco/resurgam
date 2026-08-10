"""Plan, approve, and run gap-driven investigation from the coverage ledger."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any

from resurgam._json import atomic_write_text, canonical_json
from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.capabilities import RISK_CLASSES
from resurgam.intelligence.investigation import (
    DEFAULT_INVESTIGATION_GOAL,
    DEFAULT_MAX_INVESTIGATION_STEPS,
    DEFAULT_MAX_NETWORK_STEPS,
    UNAVAILABLE_CAPABILITY_NOTE,
    UNROUTED_KIND_NOTE,
    InvestigationRequest,
)
from resurgam.intelligence.investigation_operations import (
    DEFAULT_MAX_EXECUTED_STEPS,
    plan_case_investigation,
    report_case_investigation,
    run_case_investigation,
)

_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "investigate",
        help="Read the coverage ledger back and act on what is not known.",
    )
    commands = parser.add_subparsers(dest="investigate_command", required=True)

    plan = commands.add_parser(
        "plan",
        help="Compute the coverage ledger and a digest-gated investigation plan.",
    )
    _add_planning_arguments(plan)
    _add_request_arguments(plan)
    _add_case_arguments(plan)
    plan.set_defaults(handler=run)

    run_parser = commands.add_parser(
        "run",
        help="Execute an exact approved plan; stale plans are rejected.",
    )
    run_parser.add_argument(
        "--plan-digest",
        required=True,
        metavar="SHA256",
        help="Exact digest printed by investigate plan.",
    )
    run_parser.add_argument(
        "--max-steps",
        type=int,
        default=DEFAULT_MAX_EXECUTED_STEPS,
        help=(
            "Collector steps this run may execute "
            f"(default: {DEFAULT_MAX_EXECUTED_STEPS})."
        ),
    )
    _add_planning_arguments(
        run_parser,
        flag="--plan-max-steps",
        help_text=(
            "Step bound the approved plan was produced with; it must match "
            "the value used by investigate plan."
        ),
    )
    run_parser.add_argument(
        "--plan-max-network-steps",
        type=int,
        default=DEFAULT_MAX_NETWORK_STEPS,
        help="Network-step bound used by the approved plan.",
    )
    _add_request_arguments(run_parser)
    run_parser.add_argument(
        "--allow-network",
        action="store_true",
        help="Permit steps whose collector contacts the network.",
    )
    run_parser.add_argument(
        "--github-token-env",
        metavar="NAME",
        help="Read a GitHub API token from this environment variable.",
    )
    _add_case_arguments(run_parser)
    run_parser.set_defaults(handler=run)

    report = commands.add_parser(
        "report",
        help="Project what is known, what is not known, and what to do next.",
    )
    report.add_argument("--output", type=Path)
    _add_planning_arguments(report)
    _add_request_arguments(report)
    _add_case_arguments(report)
    report.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    request = _request_from_args(args)
    if args.investigate_command == "run":
        if args.deny_network and args.allow_network:
            raise ValueError(
                "--deny-network and --allow-network are contradictory"
            )
        if args.github_token_env is not None:
            raise ValueError(
                "authenticated GitHub investigation is not registered yet; "
                "omit --github-token-env and use the approved passive route"
            )
    with CaseStore.open(args.workspace, args.case) as case:
        if args.investigate_command == "plan":
            result: dict[str, Any] = plan_case_investigation(
                case,
                request=request,
            )
        elif args.investigate_command == "run":
            result = run_case_investigation(
                case,
                plan_digest=args.plan_digest,
                max_steps=args.max_steps,
                plan_max_steps=args.plan_max_steps,
                plan_max_network_steps=args.plan_max_network_steps,
                allow_network=args.allow_network,
                github_token=_token_from_environment(args.github_token_env),
                request=request,
            )
        else:
            result = report_case_investigation(case, request=request)
            if args.output is not None:
                atomic_write_text(args.output, canonical_json(result) + "\n")

    if args.json:
        print_json(result)
    elif args.investigate_command == "plan":
        _print_plan(result)
    elif args.investigate_command == "run":
        _print_run(result)
    else:
        _print_report(result, output=args.output)
    return 0


def _print_plan(result: dict[str, Any]) -> None:
    ledger = result["ledger"]
    counts = ledger["counts"]
    plan = result["plan"]
    print(f"Goal:        {plan['request']['goal']}")
    print(f"Case:        {result['case_slug']}")
    print(f"Graph:       sha256:{result['graph_sha256']}")
    print(f"Ledger:      sha256:{result['ledger_digest']}")
    print(
        f"Subjects:    {counts['subjects']} with "
        f"{counts['capabilities']} applicable capabilities"
    )
    print(
        f"Known:       {counts['complete']} complete, "
        f"{counts['unavailable']} unavailable, "
        f"{counts['not-applicable']} not applicable"
    )
    print(
        f"Unknown:     {counts['unknown_capabilities']} unresolved "
        f"({counts['open_capabilities']} actionable, "
        f"{counts['blocked_capabilities']} blocked, "
        f"{counts['unsupported_capabilities']} unsupported, "
        f"{counts['unavailable']} unavailable)"
    )
    unrouted = ledger.get("unrouted_kinds", [])
    _print_unrouted_kinds(unrouted)
    _print_plan_states(ledger["subjects"])
    print(f"Steps:       {plan['counts']['steps']}")
    _print_plan_steps(plan["steps"])
    if plan["truncated"]:
        print("Truncated:   yes — raise --max-steps to plan the remaining gaps")
    print(f"Plan:        sha256:{result['plan_digest']}")
    _print_plan_next(plan, unrouted)


def _print_plan_states(subjects: list[dict[str, Any]]) -> None:
    for subject in subjects:
        for state in subject["capabilities"]:
            is_open = state["capability"] in subject["open_capabilities"]
            if not is_open and state["disposition"] not in {
                "blocked",
                "unsupported",
            }:
                continue
            print(
                f"  [{state['status']}] {state['capability']} for "
                f"{subject['subject_kind']} {subject['subject_key']}"
            )
            if is_open:
                print(f"      Run:  {state['command']}")
            for gap in state["gaps"]:
                print(f"      Gap:  {gap}")
            if state["disposition"] in {"blocked", "unsupported"}:
                print(f"      State: {state['disposition']}")
                if state.get("blocked_reason"):
                    print(f"      Why:  {state['blocked_reason']}")


def _print_plan_steps(steps: list[dict[str, Any]]) -> None:
    for step in steps:
        contact = "offline"
        if step["network_required"]:
            contact = "network"
        print(
            f"  [{step['reason']}] {step['capability']} for "
            f"{step['subject_kind']} {step['subject_key']} "
            f"({step['provider']}; {step['provider_kind']}; {contact})"
        )
        print(
            f"      Tool: {step['tool_name']} {step['tool_version']} "
            f"({step['mode']}; risk={step['risk_class']}; "
            f"approval={str(step['approval_required']).lower()})"
        )
        print(f"      Call: sha256:{step['execution_sha256']}")
        print(f"      Limits: {json.dumps(step['limits'], sort_keys=True)}")
        print(f"      Run:  {step['command']}")


def _print_plan_next(
    plan: dict[str, Any],
    unrouted: list[dict[str, Any]],
) -> None:
    if plan["steps"]:
        print(
            "Next:        repeat these request options and pass this exact "
            "digest to investigate run --plan-digest"
        )
    elif unrouted:
        print(
            "Next:        no open capability remains for the routed kinds; "
            f"{len(unrouted)} entity kinds above have no route at all"
        )
    else:
        print("Next:        no open capability remains for the current ledger")


def _print_run(result: dict[str, Any]) -> None:
    print(f"Case:        {result['case_slug']}")
    print(f"Plan:        sha256:{result['plan_digest']}")
    print(f"Executed:    {len(result['executed'])}")
    for record in result["executed"]:
        print(
            f"  {record['capability']} for {record['subject_kind']} "
            f"{record['subject_key']} via {record['collector']} "
            f"{record['collector_version']}"
        )
    for label, key in (
        ("Failed", "failed"),
        ("Deferred", "deferred"),
        ("Refused", "refused"),
        ("Skipped", "skipped"),
    ):
        records = result[key]
        print(f"{label + ':':<12} {len(records)}")
        for record in records:
            print(
                f"  {record['capability']} for {record['subject_kind']} "
                f"{record['subject_key']}"
            )
            print(f"      Why:  {record['detail']}")
            print(f"      Run:  {record['command']}")
    for receipt in result["receipts"]:
        collector_counts = receipt["counts"]
        print(
            f"{receipt['collector']}: "
            f"{collector_counts['entities']} entities, "
            f"{collector_counts['relationships']} relationships, "
            f"{collector_counts['coverage']} coverage records"
        )
    for record in result["coverage"]:
        print(f"Coverage:    {record['capability']} ({record['status']})")
        for gap in record["gaps"]:
            print(f"  Gap:       {gap}")
    print(f"Ledger:      sha256:{result['ledger_digest_after']}")


def _print_report(result: dict[str, Any], *, output: Path | None) -> None:
    known = result["known"]
    unknown = result["unknown"]
    provenance = result["provenance"]
    print(f"Case:        {result['case_slug']}")
    print(f"Graph:       sha256:{provenance['graph_sha256']}")
    print(
        f"Known:       {known['counts']['subjects']} subjects, "
        f"{known['counts']['coverage_records']} coverage records, "
        f"{known['counts']['subjects_fully_covered']} fully covered"
    )
    _print_known_inventory(known, provenance)
    print(f"Unknown:     {unknown['counts']['open_capabilities']} open capabilities")
    _print_open_capabilities(unknown["open_capabilities"])
    _print_unavailable_capabilities(unknown.get("unavailable_capabilities", []))
    _print_terminal_capabilities(unknown)
    _print_unrouted_kinds(unknown.get("unrouted_kinds", []))
    _print_recorded_gaps(unknown)
    print(f"Next:        {len(result['next_actions']['steps'])} actions")
    for step in result["next_actions"]["steps"]:
        print(f"  {step['command']}")
    print(f"Ledger:      sha256:{provenance['ledger_digest']}")
    print(f"Plan:        sha256:{provenance['plan_digest']}")
    if output is not None:
        print(f"Report:      {output}")


def _print_known_inventory(
    known: dict[str, Any],
    provenance: dict[str, Any],
) -> None:
    for kind, count in known["entity_counts"].items():
        print(f"  Entities:  {count} {kind}")
    for record in provenance["observations"]:
        print(
            f"  Evidence:  {record['observations']} from {record['collector']} "
            f"{record['version']} ({record['mode']})"
        )


def _print_open_capabilities(records: list[dict[str, Any]]) -> None:
    for state in records:
        print(
            f"  [{state['status']}] {state['capability']} for "
            f"{state['subject_kind']} {state['subject_key']}"
        )
        print(f"      Run:  {state['command']}")
        for gap in state["gaps"]:
            print(f"      Gap:  {gap}")


def _print_unavailable_capabilities(
    unavailable: list[dict[str, Any]],
) -> None:
    if unavailable:
        print(
            f"Unavailable: {len(unavailable)} capabilities could not run and "
            "are not planned"
        )
        for state in unavailable:
            print(
                f"  [unavailable] {state['capability']} for "
                f"{state['subject_kind']} {state['subject_key']}"
            )
            for gap in state["gaps"]:
                print(f"      Gap:  {gap}")
        print(f"      Note: {UNAVAILABLE_CAPABILITY_NOTE}")


def _print_terminal_capabilities(unknown: dict[str, Any]) -> None:
    for label, key in (
        ("Blocked", "blocked_capabilities"),
        ("Unsupported", "unsupported_capabilities"),
    ):
        records = unknown.get(key, [])
        if not records:
            continue
        print(f"{label + ':':<12} {len(records)}")
        for state in records:
            print(
                f"  [{state['disposition']}] {state['capability']} for "
                f"{state['subject_kind']} {state['subject_key']}"
            )
            if state.get("blocked_reason"):
                print(f"      Why:  {state['blocked_reason']}")
            for gap in state["gaps"]:
                print(f"      Gap:  {gap}")


def _print_recorded_gaps(unknown: dict[str, Any]) -> None:
    print(f"Gaps:        {unknown['counts']['recorded_gaps']} recorded")
    for record in unknown["recorded_gaps"]:
        print(f"  {record['capability']} ({record['status']}): {record['gap']}")
        print(f"      Evidence: {', '.join(record['coverage_ids'])}")


def _print_unrouted_kinds(records: list[dict[str, Any]]) -> None:
    """Name every entity kind the capability matrix cannot reach.

    An empty open-capability list means nothing was left open *among routed
    kinds*.  Printing this line whenever unrouted kinds exist is what stops
    the rest of the output reading as "everything is covered".
    """

    if not records:
        return
    print(
        f"Unrouted:    {len(records)} entity kinds have no built-in capability"
    )
    for record in records:
        print(
            f"  [unrouted] {record['kind']}: {record['entity_count']} entities, "
            f"{record['subject_count']} subjects — nothing examined them"
        )
    print(f"      Note: {UNROUTED_KIND_NOTE}")


def _add_planning_arguments(
    parser: argparse.ArgumentParser,
    *,
    flag: str = "--max-steps",
    help_text: str = (
        "Maximum planned steps before the plan reports truncation "
        f"(default: {DEFAULT_MAX_INVESTIGATION_STEPS})."
    ),
) -> None:
    parser.add_argument(
        flag,
        type=int,
        default=DEFAULT_MAX_INVESTIGATION_STEPS,
        help=help_text,
    )


def _add_request_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--goal",
        default=DEFAULT_INVESTIGATION_GOAL,
        help="Analyst question or investigation outcome this plan serves.",
    )
    parser.add_argument("--target-kind", metavar="KIND")
    parser.add_argument("--target-key", metavar="KEY")
    parser.add_argument(
        "--allow-capability",
        action="append",
        default=[],
        metavar="NAME",
        help="Allow one registered capability (repeatable; default: all).",
    )
    parser.add_argument(
        "--allow-provider",
        action="append",
        default=[],
        metavar="NAME",
        help="Allow one registered provider alias (repeatable; default: all).",
    )
    parser.add_argument(
        "--allow-provider-kind",
        action="append",
        default=[],
        choices=("analyzer", "collector"),
        metavar="KIND",
        help="Allow one provider kind (repeatable; default: both).",
    )
    parser.add_argument(
        "--allow-risk-class",
        action="append",
        default=[],
        choices=sorted(RISK_CLASSES),
        metavar="CLASS",
        help="Allow one contact/risk class (repeatable; default: all non-active).",
    )
    parser.add_argument(
        "--deny-network",
        action="store_true",
        help="Do not include network-requiring calls in the plan.",
    )
    parser.add_argument(
        "--allow-active",
        action="store_true",
        help="Allow registered active-risk calls to be proposed.",
    )
    if not any(action.dest == "plan_max_network_steps" for action in parser._actions):
        parser.add_argument(
            "--max-network-steps",
            type=int,
            default=DEFAULT_MAX_NETWORK_STEPS,
            help=(
                "Maximum network calls retained in the plan "
                f"(default: {DEFAULT_MAX_NETWORK_STEPS})."
            ),
        )


def _request_from_args(args: argparse.Namespace) -> InvestigationRequest:
    if (args.target_kind is None) != (args.target_key is None):
        raise ValueError("--target-kind and --target-key must be supplied together")
    is_run = args.investigate_command == "run"
    if is_run:
        max_steps = args.plan_max_steps
        max_network_steps = args.plan_max_network_steps
    else:
        max_steps = args.max_steps
        max_network_steps = args.max_network_steps
    network_policy = "propose"
    if args.deny_network:
        network_policy = "deny"
    return InvestigationRequest(
        goal=args.goal,
        target_kind=args.target_kind,
        target_key=args.target_key,
        allowed_capabilities=tuple(args.allow_capability),
        allowed_providers=tuple(args.allow_provider),
        allowed_provider_kinds=tuple(
            args.allow_provider_kind or ("analyzer", "collector")
        ),
        allowed_risk_classes=tuple(args.allow_risk_class),
        max_steps=max_steps,
        max_network_steps=max_network_steps,
        network_policy=network_policy,
        allow_active=args.allow_active,
    )


def _add_case_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    parser.add_argument("--json", action="store_true")


def _token_from_environment(name: str | None) -> str | None:
    if name is None:
        return None
    if not _ENVIRONMENT_NAME.fullmatch(name):
        raise ValueError(f"invalid environment variable name: {name!r}")
    token = os.environ.get(name)
    if not token:
        raise ValueError(f"environment variable {name!r} is unset or empty")
    if "\x00" in token:
        raise ValueError(f"environment variable {name!r} contains a NUL byte")
    return token


__all__ = ["configure", "run"]
