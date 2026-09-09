from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path
from typing import Sequence

from resurgam import __version__
from resurgam.cli import (
    agent,
    ai,
    analyse,
    artifact,
    case,
    collect,
    dashboard,
    explain,
    explore,
    finding,
    ghidra,
    graph,
    investigate,
    integrations,
    observe,
    reconstruct,
    report,
    sandbox,
    sbom,
    verify,
)
from resurgam.cli.common import (
    add_interface_arguments,
    add_output_arguments,
    add_sandbox_arguments,
)
from resurgam.sandbox import SandboxError
from resurgam.sandbox.config import DEFAULT_GHIDRA_IMAGE, DEFAULT_SANDBOX_IMAGE
from resurgam.tooling import ToolExecutorError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="resurgam",
        description=(
            "Technical OSINT, reverse engineering, and behaviourally verified "
            "software reconstruction."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    case.configure(subparsers)
    collect.configure(subparsers)
    artifact.configure(subparsers)
    graph.configure(subparsers)
    finding.configure(subparsers)
    investigate.configure(subparsers)
    agent.configure(subparsers)
    ai.configure(subparsers)
    sbom.configure(subparsers)
    integrations.configure(subparsers)
    dashboard.configure(subparsers)
    ghidra.configure(subparsers)

    observe_parser = subparsers.add_parser(
        "observe",
        help="Run a target once and emit a deterministic observation record.",
    )
    observe_parser.add_argument("--target", type=Path, required=True)
    source = observe_parser.add_mutually_exclusive_group()
    source.add_argument("--stdin")
    source.add_argument("--stdin-file", type=Path)
    observe_parser.add_argument("--target-arg", action="append", default=[])
    observe_parser.add_argument("--env", action="append", default=[])
    observe_parser.add_argument("--replay", type=int, default=1)
    observe_parser.add_argument("--output", type=Path)
    add_sandbox_arguments(observe_parser)
    observe_parser.set_defaults(handler=observe.run)

    analyse_parser = subparsers.add_parser(
        "analyse",
        help="Create a stable machine-readable binary inventory.",
    )
    analyse_parser.add_argument("target", type=Path)
    analyse_parser.add_argument("--output", type=Path)
    analyse_parser.add_argument(
        "--ghidra",
        action="store_true",
        help=(
            "Enrich the standalone inventory through the fixed isolated Ghidra adapter."
        ),
    )
    analyse_parser.add_argument(
        "--ghidra-image",
        default=DEFAULT_GHIDRA_IMAGE,
        help=(
            "Versioned linux/amd64 image used by the isolated Ghidra adapter "
            f"(default: {DEFAULT_GHIDRA_IMAGE})."
        ),
    )
    analyse_parser.add_argument("--ghidra-timeout", type=float, default=900)
    add_interface_arguments(analyse_parser)
    add_output_arguments(analyse_parser)
    analyse_parser.set_defaults(handler=analyse.run)

    explore_parser = subparsers.add_parser(
        "explore",
        help="Generate inputs, execute them, and refine behavior boundaries.",
    )
    explore_parser.add_argument("target", type=Path)
    explore_parser.add_argument("--schema", type=Path, required=True)
    explore_parser.add_argument("--runs", type=int, default=100)
    explore_parser.add_argument("--seed", type=int, default=0)
    explore_parser.add_argument("--artifact", type=Path)
    explore_parser.add_argument("--report", type=Path)
    add_interface_arguments(explore_parser)
    add_sandbox_arguments(explore_parser)
    add_output_arguments(explore_parser)
    explore_parser.set_defaults(handler=explore.run)

    reconstruct_parser = subparsers.add_parser(
        "reconstruct",
        help="Synthesize a probe-verified Python replacement.",
    )
    reconstruct_parser.add_argument(
        "target",
        type=Path,
        nargs="?",
        help=("Standalone target path. Omit only with --plan --case and --artifact."),
    )
    reconstruct_parser.add_argument(
        "--plan",
        action="store_true",
        help=(
            "Produce an execution-free case-bound reconstruction plan; "
            "does not run or publish the artifact."
        ),
    )
    reconstruct_parser.add_argument(
        "--case",
        help="Existing case containing the artifact selected for --plan.",
    )
    reconstruct_parser.add_argument(
        "--artifact",
        help="Case-attached digest, URI, or entity identifier selected for --plan.",
    )
    reconstruct_parser.add_argument("--schema", type=Path, required=True)
    reconstruct_parser.add_argument("--language", default="python")
    reconstruct_parser.add_argument("--output", type=Path)
    reconstruct_parser.add_argument("--runs", type=int, default=100)
    reconstruct_parser.add_argument("--seed", type=int, default=0)
    reconstruct_parser.add_argument("--max-counterexamples", type=int, default=100)
    reconstruct_parser.add_argument("--known-good", action="append", default=[])
    reconstruct_parser.add_argument("--known-good-file", type=Path)
    add_interface_arguments(reconstruct_parser)
    add_sandbox_arguments(reconstruct_parser)
    add_output_arguments(reconstruct_parser)
    reconstruct_parser.set_defaults(handler=reconstruct.run)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Differentially compare an original and reconstructed target.",
    )
    verify_parser.add_argument("original", type=Path)
    verify_parser.add_argument("clone", type=Path)
    verify_parser.add_argument("--cases", type=Path)
    verify_parser.add_argument("--schema", type=Path)
    verify_parser.add_argument("--runs", type=int, default=100)
    verify_parser.add_argument("--seed", type=int, default=0)
    verify_parser.add_argument("--include-invalid", action="store_true")
    verify_parser.add_argument("--clone-arg", action="append", default=[])
    verify_parser.add_argument("--strict-stdout", action="store_true")
    verify_parser.add_argument("--raw-stdout", action="store_true")
    verify_parser.add_argument("--ignore-stderr", action="store_true")
    verify_parser.add_argument("--ignore-exit", action="store_true")
    verify_parser.add_argument("--ignore-filesystem", action="store_true")
    verify_parser.add_argument("--report", type=Path)
    verify_parser.add_argument("--regressions", type=Path)
    add_interface_arguments(verify_parser)
    add_sandbox_arguments(verify_parser)
    add_output_arguments(verify_parser)
    verify_parser.set_defaults(handler=verify.run)

    explain_parser = subparsers.add_parser(
        "explain",
        help="Trace a generated source line back to behavioral evidence.",
    )
    explain_parser.add_argument("location")
    explain_parser.add_argument("--source-map", type=Path)
    explain_parser.add_argument("--evidence", type=Path)
    explain_parser.add_argument("--json", action="store_true")
    explain_parser.set_defaults(handler=explain.run)

    report_parser = subparsers.add_parser(
        "report",
        help="Render saved differential verification reports.",
    )
    report_parser.add_argument("--path", type=Path)
    report_parser.add_argument("--workspace", type=Path, default=Path(".resurgam"))
    report_parser.add_argument("--json", action="store_true")
    report_parser.set_defaults(handler=report.run)

    sandbox_parser = subparsers.add_parser(
        "sandbox",
        help="Build or export the packaged production sandbox image.",
    )
    sandbox_commands = sandbox_parser.add_subparsers(
        dest="sandbox_command",
        required=True,
    )
    sandbox_build = sandbox_commands.add_parser(
        "build",
        help="Build the versioned linux/amd64 Docker sandbox.",
    )
    sandbox_build.add_argument(
        "--tag",
        default=DEFAULT_SANDBOX_IMAGE,
        help=f"Image tag (default: {DEFAULT_SANDBOX_IMAGE}).",
    )
    sandbox_build.set_defaults(handler=sandbox.run)
    sandbox_dockerfile = sandbox_commands.add_parser(
        "dockerfile",
        help="Print or export the packaged sandbox Dockerfile.",
    )
    sandbox_dockerfile.add_argument("--output", type=Path)
    sandbox_dockerfile.set_defaults(handler=sandbox.run)
    ghidra_build = sandbox_commands.add_parser(
        "ghidra-build",
        help="Build the pinned linux/amd64 isolated Ghidra image.",
    )
    ghidra_build.add_argument(
        "--tag",
        default=DEFAULT_GHIDRA_IMAGE,
        help=f"Image tag (default: {DEFAULT_GHIDRA_IMAGE}).",
    )
    ghidra_build.set_defaults(handler=sandbox.run)
    ghidra_context = sandbox_commands.add_parser(
        "ghidra-context",
        help="Export the packaged Ghidra Docker build context.",
    )
    ghidra_context.add_argument("--output", type=Path, required=True)
    ghidra_context.set_defaults(handler=sandbox.run)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "replay", 1) < 1:
        parser.error("--replay must be positive")
    try:
        return int(args.handler(args))
    except KeyboardInterrupt:
        print("resurgam: interrupted", file=sys.stderr)
        return 130
    except (
        SandboxError,
        ToolExecutorError,
        OSError,
        sqlite3.Error,
        ValueError,
        TypeError,
    ) as error:
        print(f"resurgam: error: {error}", file=sys.stderr)
        return 2
