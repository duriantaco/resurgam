from __future__ import annotations

import argparse

from resurgam._json import read_json
from resurgam.cli.common import print_json


def run(args: argparse.Namespace) -> int:
    paths = (
        [args.path]
        if args.path is not None
        else sorted(args.workspace.glob("*/verification.json"))
    )
    if not paths:
        raise ValueError(
            "no verification reports found; provide --path or run resurgam verify"
        )
    reports = [read_json(path) for path in paths]
    if args.json:
        print_json(reports[0] if len(reports) == 1 else reports)
    else:
        for index, (path, report) in enumerate(zip(paths, reports)):
            if index:
                print()
            summary = report.get("summary", {})
            print(f"Report:                  {path}")
            print(f"Cases:                   {summary.get('cases', 0)}")
            print(f"Matched:                 {summary.get('matched', 0)}")
            print(f"Known mismatches:        {summary.get('known_mismatches', 0)}")
            agreement = summary.get("observed_agreement", 0.0)
            print(f"Observed agreement:      {agreement:.2%}")
            print(
                "Confidence scope:        "
                + summary.get("confidence_scope", "unspecified")
            )
    return 0
