"""List assessed known and candidate vulnerability findings."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore, Finding


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "finding",
        help="Inspect evidence-backed case findings.",
    )
    commands = parser.add_subparsers(dest="finding_command", required=True)
    list_parser = commands.add_parser("list", help="List findings.")
    list_parser.add_argument(
        "--status",
        choices=("candidate", "confirmed", "rejected", "resolved"),
    )
    list_parser.add_argument(
        "--severity",
        choices=("informational", "low", "medium", "high", "critical"),
    )
    list_parser.add_argument("--case", required=True)
    list_parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    list_parser.add_argument("--json", action="store_true")
    list_parser.set_defaults(handler=run)

    add_parser = commands.add_parser(
        "add",
        help="Record a human-assessed finding against existing evidence.",
    )
    add_parser.add_argument("--title", required=True)
    add_parser.add_argument("--category", required=True)
    add_parser.add_argument(
        "--status",
        choices=("candidate", "confirmed", "rejected", "resolved"),
        default="candidate",
    )
    add_parser.add_argument(
        "--severity",
        choices=("informational", "low", "medium", "high", "critical"),
        default="informational",
    )
    add_parser.add_argument("--entity", action="append", required=True)
    add_parser.add_argument("--evidence", action="append", required=True)
    details = add_parser.add_mutually_exclusive_group(required=True)
    details.add_argument("--details")
    details.add_argument("--details-file", type=Path)
    _add_case_arguments(add_parser)
    add_parser.set_defaults(handler=run)

    show_parser = commands.add_parser("show", help="Show one finding by ID.")
    show_parser.add_argument("finding_id")
    _add_case_arguments(show_parser)
    show_parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    with CaseStore.open(args.workspace, args.case) as case:
        if args.finding_command == "add":
            details = (
                _read_details(args.details_file)
                if args.details_file is not None
                else args.details
            )
            finding = Finding(
                title=args.title,
                category=args.category,
                status=args.status,
                severity=args.severity,
                entity_ids=args.entity,
                evidence_ids=args.evidence,
                details=details,
            )
            case.add_finding(finding)
            result: object = finding.to_dict()
            findings = (finding.to_dict(),)
        elif args.finding_command == "show":
            finding = case.get_finding(args.finding_id)
            if finding is None:
                raise ValueError(
                    f"finding is not present in this case: {args.finding_id}"
                )
            result = finding.to_dict()
            findings = (finding.to_dict(),)
        else:
            findings = tuple(
                finding
                for finding in case.export_graph()["findings"]
                if (args.status is None or finding["status"] == args.status)
                and (
                    args.severity is None
                    or finding["severity"] == args.severity
                )
            )
            result = {"case_slug": case.slug, "findings": findings}
    if args.json:
        print_json(result)
    elif args.finding_command == "add":
        print(f"Recorded finding: {findings[0]['id']}")
    elif args.finding_command == "show":
        finding = findings[0]
        print(f"Finding:  {finding['id']}")
        print(f"Status:   {finding['status']}")
        print(f"Severity: {finding['severity']}")
        print(f"Title:    {finding['title']}")
        print(finding["details"])
    elif not findings:
        print("No matching findings.")
    else:
        for finding in findings:
            print(
                f"{finding['severity']:13} "
                f"{finding['status']:9} "
                f"{finding['title']} ({finding['id']})"
            )
    return 0


def _add_case_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    parser.add_argument("--json", action="store_true")


def _read_details(path: Path) -> str:
    try:
        status = path.lstat()
    except FileNotFoundError as error:
        raise ValueError(f"finding details file does not exist: {path}") from error
    if not path.is_file() or path.is_symlink():
        raise ValueError("finding details file must be a real regular file")
    if status.st_size > 1024 * 1024:
        raise ValueError("finding details file exceeds 1 MiB")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeError as error:
        raise ValueError("finding details file must be UTF-8") from error


__all__ = ["configure", "run"]
