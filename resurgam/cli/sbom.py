"""Export a case as CycloneDX and import supplied documents as assertions."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TextIO

from resurgam._json import atomic_write_text, canonical_json
from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.operations import get_case_artifact
from resurgam.intelligence.sbom import SUPPORTED_EXPORT_FORMATS, SbomExportResult
from resurgam.intelligence.sbom_operations import (
    export_case_sbom,
    import_case_sbom,
)

SUPPORTED_IMPORT_FORMATS = ("auto", "cyclonedx")


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "sbom",
        help="Exchange CycloneDX software bills of materials with a case.",
    )
    commands = parser.add_subparsers(dest="sbom_command", required=True)

    export = commands.add_parser(
        "export",
        help=(
            "Export the case package graph as CycloneDX 1.6 with per-component "
            "evidence and coverage annotations."
        ),
    )
    export.add_argument(
        "--format",
        default=SUPPORTED_EXPORT_FORMATS[0],
        metavar="FORMAT",
        help=("Export format; supported: " + ", ".join(SUPPORTED_EXPORT_FORMATS) + "."),
    )
    export.add_argument(
        "--root",
        metavar="ENTITY_OR_DIGEST",
        help="Case artifact used as the document's root component.",
    )
    export.add_argument(
        "--timestamp",
        metavar="ISO8601",
        help=(
            "Explicit metadata timestamp. Omitted by default so two exports of "
            "an unchanged case are byte-identical."
        ),
    )
    export.add_argument(
        "--output",
        type=Path,
        help="Write the document here instead of printing it.",
    )
    _add_case_arguments(export)
    export.set_defaults(handler=run)

    import_parser = commands.add_parser(
        "import",
        help=(
            "Record a third-party CycloneDX document as asserted component "
            "claims; nothing in it is treated as observed."
        ),
    )
    import_parser.add_argument("path", type=Path)
    import_parser.add_argument(
        "--format",
        default=SUPPORTED_IMPORT_FORMATS[0],
        metavar="FORMAT",
        help=("Import format; supported: " + ", ".join(SUPPORTED_IMPORT_FORMATS) + "."),
    )
    import_parser.add_argument(
        "--source-uri",
        help="Acquisition context retained with the supplied observation.",
    )
    import_parser.add_argument("--artifact", help="Associate this supplied inventory with a case artifact ID or digest.")
    _add_case_arguments(import_parser)
    import_parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    if args.sbom_command == "export":
        return _run_export(args)
    return _run_import(args)


def _run_export(args: argparse.Namespace) -> int:
    if args.format not in SUPPORTED_EXPORT_FORMATS:
        supported = ", ".join(SUPPORTED_EXPORT_FORMATS)
        raise ValueError(
            f"unsupported SBOM export format {args.format!r}; supported: {supported}"
        )
    with CaseStore.open(args.workspace, args.case) as case:
        root_entity_id = None
        if args.root is not None:
            root_entity_id = str(get_case_artifact(case, args.root)["id"])
        result = export_case_sbom(
            case,
            root_entity_id=root_entity_id,
            timestamp=args.timestamp,
        )
        case_slug = case.slug
    rendered = canonical_json(result.document)
    if args.output is not None:
        atomic_write_text(args.output, rendered)

    if args.json:
        _print_export_json(
            result,
            case_slug=case_slug,
            format_name=args.format,
            output=args.output,
        )
        return 0

    _print_export_human(
        result,
        rendered=rendered,
        case_slug=case_slug,
        format_name=args.format,
        output=args.output,
    )
    return 0


def _print_export_json(
    result: SbomExportResult,
    *,
    case_slug: str,
    format_name: str,
    output: Path | None,
) -> None:
    output_path = None
    if output is not None:
        output_path = str(output)
    summary = {
        "schema_version": "resurgam.sbom-export.v1",
        "case_slug": case_slug,
        "format": format_name,
        "serial_number": result.serial_number,
        "document_sha256": result.digest,
        "counts": {
            "components": result.component_count,
            "dependencies": result.dependency_count,
            "annotations": result.annotation_count,
        },
        "coverage_gaps": list(result.coverage_gaps),
        "warnings": list(result.warnings),
        "output": output_path,
    }
    if output is None:
        summary["document"] = result.document
    print_json(summary)


def _print_export_human(
    result: SbomExportResult,
    *,
    rendered: str,
    case_slug: str,
    format_name: str,
    output: Path | None,
) -> None:
    # Without --output the document owns stdout so piping still works, and the
    # summary goes to stderr. The gaps are the part of this export a normal
    # SBOM cannot state, so the default invocation must not drop them.
    summary: TextIO = sys.stderr
    if output is not None:
        summary = sys.stdout
    if output is None:
        print(rendered)

    print(f"Case:          {case_slug}", file=summary)
    print(f"Format:        {format_name}", file=summary)
    print(f"Serial:        {result.serial_number}", file=summary)
    print(f"Digest:        sha256:{result.digest}", file=summary)
    print(f"Components:    {result.component_count}", file=summary)
    print(f"Dependencies:  {result.dependency_count}", file=summary)
    print(f"Annotations:   {result.annotation_count}", file=summary)
    if output is not None:
        print(f"Output:        {output}", file=summary)
    for gap in result.coverage_gaps:
        print(f"  Gap: {gap}", file=summary)
    for warning in result.warnings:
        print(f"Warning: {warning}", file=summary)


def _run_import(args: argparse.Namespace) -> int:
    if args.format not in SUPPORTED_IMPORT_FORMATS:
        supported = ", ".join(SUPPORTED_IMPORT_FORMATS)
        raise ValueError(
            f"unsupported SBOM import format {args.format!r}; supported: {supported}"
        )
    with CaseStore.open(args.workspace, args.case) as case:
        result = import_case_sbom(
            case,
            args.path,
            source_uri=args.source_uri,
            artifact_reference=args.artifact,
        )
    if args.json:
        print_json(result)
        return 0

    document = result["document"]
    counts = result["counts"]
    print(f"Case:          {result['case_slug']}")
    print(f"Document:      sha256:{document['sha256']}")
    print(f"Format:        CycloneDX {document['spec_version']}")
    print(f"Components:    {counts['components']}")
    print(f"Entities:      {counts['entities']}")
    print(f"Relationships: {counts['relationships']}")
    print(f"Skipped:       {counts['skipped']}")
    for coverage in result["collection"]["coverage_records"]:
        print(f"Coverage: {coverage['capability']} ({coverage['status']})")
        for gap in coverage["gaps"]:
            print(f"  Gap: {gap}")
    for warning in result["warnings"]:
        print(f"Warning: {warning}")
    return 0


def _add_case_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
        help="Root containing the cases directory (default: .resurgam).",
    )
    parser.add_argument("--json", action="store_true")


__all__ = ["SUPPORTED_IMPORT_FORMATS", "configure", "run"]
