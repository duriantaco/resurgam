"""Case lifecycle commands for the technical-intelligence workspace."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam._json import atomic_write_text
from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.operations import list_cases


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "case",
        help="Create, inspect, and export technical-intelligence cases.",
    )
    commands = parser.add_subparsers(dest="case_command", required=True)

    create = commands.add_parser("create", help="Create a private case workspace.")
    create.add_argument("name")
    _add_workspace(create)
    create.add_argument("--json", action="store_true")
    create.set_defaults(handler=run)

    list_parser = commands.add_parser("list", help="List validated cases.")
    _add_workspace(list_parser)
    list_parser.add_argument("--json", action="store_true")
    list_parser.set_defaults(handler=run)

    show = commands.add_parser("show", help="Show one case summary.")
    show.add_argument("case")
    _add_workspace(show)
    show.add_argument("--json", action="store_true")
    show.set_defaults(handler=run)

    export = commands.add_parser(
        "export",
        help="Export a deterministic, portable intelligence graph.",
    )
    export.add_argument("case")
    export.add_argument("--output", type=Path, required=True)
    _add_workspace(export)
    export.add_argument("--json", action="store_true")
    export.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    if args.case_command == "create":
        with CaseStore.create(args.workspace, args.name) as case:
            result = case.summary()
        if args.json:
            print_json(result)
        else:
            print(f"Created case: {result['case_slug']}")
            print(f"Workspace:    {args.workspace / 'cases' / result['case_slug']}")
        return 0

    if args.case_command == "list":
        cases = list_cases(args.workspace)
        if args.json:
            print_json({"cases": cases})
        elif not cases:
            print("No cases.")
        else:
            for summary in cases:
                counts = summary["counts"]
                print(
                    f"{summary['case_slug']}: "
                    f"{counts['entities']} entities, "
                    f"{counts['observations']} observations, "
                    f"{counts['findings']} findings"
                )
        return 0

    with CaseStore.open(args.workspace, args.case) as case:
        if args.case_command == "show":
            result = case.summary()
        else:
            rendered = case.export_json() + "\n"
            atomic_write_text(args.output, rendered)
            result = {
                "case_slug": case.slug,
                "output": str(args.output),
                "bytes": len(rendered.encode("utf-8")),
            }
    if args.json:
        print_json(result)
    elif args.case_command == "show":
        counts = result["counts"]
        print(f"Case:          {result['case_slug']}")
        print(f"Entities:      {counts['entities']}")
        print(f"Relationships: {counts['relationships']}")
        print(f"Observations:  {counts['observations']}")
        print(f"Findings:      {counts['findings']}")
        print(f"Subjects:      {counts['subjects']}")
        print(f"Claims:        {counts['claims']}")
        print(f"Coverage:      {counts['coverage']}")
    else:
        print(f"Exported case {result['case_slug']} to {result['output']}")
    return 0


def _add_workspace(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
        help="Root containing the cases directory (default: .resurgam).",
    )


__all__ = ["configure", "run"]
