"""Run deterministic, provenance-bound case agents."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.agents import (
    agent_names,
    build_agent,
    run_case_agent,
)


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "agent",
        help="Run controlled graph-review agents inside a case.",
    )
    commands = parser.add_subparsers(dest="agent_command", required=True)

    list_parser = commands.add_parser("list", help="List built-in case agents.")
    list_parser.add_argument("--json", action="store_true")
    list_parser.set_defaults(handler=run)

    run_parser = commands.add_parser("run", help="Run one agent on a case snapshot.")
    run_parser.add_argument("agent", choices=agent_names())
    run_parser.add_argument("--case", required=True)
    run_parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    run_parser.add_argument("--json", action="store_true")
    run_parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    if args.agent_command == "list":
        result = {"agents": agent_names()}
    else:
        with CaseStore.open(args.workspace, args.case) as case:
            result = run_case_agent(case, build_agent(args.agent))
    if args.json:
        print_json(result)
    elif args.agent_command == "list":
        for name in result["agents"]:
            print(name)
    elif result["status"] == "no-change":
        print(f"{result['agent']}: no new findings")
    else:
        print(
            f"{result['agent']}: committed "
            f"{result['finding_count']} finding(s)"
        )
    return 0


__all__ = ["configure", "run"]
