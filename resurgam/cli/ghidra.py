"""Commands for opening verified case evidence in Ghidra's native desktop UI."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.ghidra_desktop import open_case_ghidra
from resurgam.ghidra_extension.builder import build_ghidra_extension
from resurgam.intelligence import CaseStore


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "ghidra",
        help="Open verified analysis evidence in Ghidra's native desktop UI.",
    )
    commands = parser.add_subparsers(dest="ghidra_command", required=True)
    open_parser = commands.add_parser(
        "open",
        help="Import a case's packed Ghidra program and launch the desktop app.",
    )
    open_parser.add_argument("--case", required=True)
    open_parser.add_argument(
        "--analysis",
        help="Analysis entity ID, key, or result SHA-256 (required if ambiguous).",
    )
    open_parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
        help="Root containing the cases directory (default: .resurgam).",
    )
    open_parser.add_argument(
        "--ghidra-home",
        type=Path,
        help=(
            "Ghidra 12.1.2 installation root; otherwise use "
            "GHIDRA_HOME, GHIDRA_INSTALL_DIR, or PATH."
        ),
    )
    open_parser.add_argument(
        "--project-directory",
        type=Path,
        help="Mutable destination for the imported Ghidra project.",
    )
    open_parser.add_argument(
        "--prepare-only",
        action="store_true",
        help="Create or verify the project without launching the desktop app.",
    )
    open_parser.add_argument("--json", action="store_true")
    open_parser.set_defaults(handler=run)

    extension_parser = commands.add_parser(
        "extension",
        help="Build the native Resurgam Results extension ZIP for Ghidra.",
    )
    extension_parser.add_argument(
        "--ghidra-home",
        type=Path,
        required=True,
        help="Ghidra 12.1.2 installation root used to compile the extension.",
    )
    extension_parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist"),
        help="Directory for the installable ZIP (default: dist).",
    )
    extension_parser.add_argument(
        "--gradle",
        type=Path,
        help="Gradle executable; otherwise use Ghidra's wrapper or PATH.",
    )
    extension_parser.add_argument("--json", action="store_true")
    extension_parser.set_defaults(handler=run_extension)


def run(args: argparse.Namespace) -> int:
    with CaseStore.open(args.workspace, args.case) as case:
        result = open_case_ghidra(
            case,
            analysis_reference=args.analysis,
            ghidra_home=args.ghidra_home,
            project_directory=args.project_directory,
            prepare_only=args.prepare_only,
        )
    if args.json:
        print_json(result)
    else:
        action = "Launched" if result["launched"] else "Prepared"
        print(f"{action} Ghidra {result['ghidra_version']}")
        print(f"Analysis: {result['analysis_id']}")
        print(f"Project:  {result['project_file']}")
        print(f"Results:  {result['results_file']}")
        if result["launched"]:
            print(
                "Open the imported program in CodeBrowser; the enabled Resurgam "
                "Results plugin loads this case snapshot."
            )
    return 0


def run_extension(args: argparse.Namespace) -> int:
    result = build_ghidra_extension(
        args.ghidra_home,
        args.output,
        gradle_executable=args.gradle,
    )
    if args.json:
        print_json(result)
    else:
        print(f"Built Resurgam extension for Ghidra {result['ghidra_version']}")
        print(f"Archive: {result['archive']}")
        print(f"SHA-256: {result['sha256']}")
        print(
            "Install the ZIP with File -> Install Extensions, restart Ghidra, "
            "then enable Resurgam Results Plugin once under File -> Configure."
        )
    return 0


__all__ = ["configure", "run", "run_extension"]
