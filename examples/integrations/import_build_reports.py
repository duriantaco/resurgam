"""Import build-produced reports and write selected-software review artifacts.

Run this from the repository root, or in a Python environment with Resurgam
installed. The case and software must already exist. This script consumes
reports; it never runs the supplied software or the report-producing tools.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path(".resurgam"))
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--artifact", required=True, help="Attached artifact ID or SHA-256."
    )
    parser.add_argument("--cyclonedx", type=Path)
    parser.add_argument("--capa", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    reports = [
        (kind, getattr(args, kind))
        for kind in ("cyclonedx", "capa")
        if getattr(args, kind)
    ]
    if not reports:
        parser.error("provide --cyclonedx and/or --capa")
    outputs = {
        "markdown": "review.md",
        "cyclonedx": "components.cdx.json",
        "json": "evidence.json",
    }
    if any((args.output_dir / name).exists() for name in outputs.values()):
        parser.error("choose an output directory without existing review exports")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    common = [
        "--case",
        args.case,
        "--artifact",
        args.artifact,
        "--workspace",
        str(args.workspace),
    ]
    for kind, path in reports:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "resurgam",
                "integrations",
                "import",
                str(path),
                "--format",
                kind,
                *common,
            ],
            check=True,
        )
    for kind, name in outputs.items():
        subprocess.run(
            [
                sys.executable,
                "-m",
                "resurgam",
                "integrations",
                "export",
                "--format",
                kind,
                "--output",
                str(args.output_dir / name),
                *common,
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
