"""Run bounded passive collectors and commit their provenance atomically."""

from __future__ import annotations

import argparse
import os
import re
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore, Entity
from resurgam.intelligence.collectors.registry import (
    collector_names,
    select_collectors,
)
from resurgam.intelligence.identifiers import normalize_identifier, normalize_kind
from resurgam.intelligence.operations import commit_collection_batches


_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "collect",
        help="Collect passive technical intelligence for a typed seed.",
    )
    parser.add_argument("seed_kind")
    parser.add_argument("seed")
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--collector",
        action="append",
        choices=("auto", *collector_names()),
        help="Collector to run; repeat to combine compatible collectors.",
    )
    parser.add_argument(
        "--github-token-env",
        metavar="NAME",
        help="Read a GitHub API token from this environment variable.",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    kind = normalize_kind(args.seed_kind)
    key = normalize_identifier(kind, args.seed)
    seed = Entity(kind=kind, key=key, label=key, properties={})
    token = _token_from_environment(args.github_token_env)
    collectors = select_collectors(
        kind,
        args.collector,
        github_token=token,
    )
    with CaseStore.open(args.workspace, args.case) as case:
        batches = tuple(collector.collect(seed) for collector in collectors)
        receipts = commit_collection_batches(case, batches)
        result = {
            "case_slug": case.slug,
            "seed": seed.to_dict(),
            "collections": receipts,
            "summary": case.summary(),
        }
    if args.json:
        print_json(result)
    else:
        print(f"Case: {result['case_slug']}")
        for receipt in receipts:
            counts = receipt["counts"]
            print(
                f"{receipt['collector']}: "
                f"{counts['entities']} entities, "
                f"{counts['relationships']} relationships, "
                f"{counts['findings']} findings, "
                f"{counts['coverage']} coverage records"
            )
            for coverage in receipt["coverage_records"]:
                print(f"Coverage: {coverage['capability']} ({coverage['status']})")
                for gap in coverage["gaps"]:
                    print(f"  Gap: {gap}")
            for warning in receipt["warnings"]:
                print(f"Warning: {warning}")
    return 0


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
