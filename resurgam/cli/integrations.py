"""Import external tool reports and export one software review for local pipelines."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam._json import atomic_write_text, canonical_json
from resurgam.cli.common import print_json
from resurgam.intelligence.case import CaseStore


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "integrations", help="Import tool reports and share a selected-software review."
    )
    commands = parser.add_subparsers(dest="integration_action", required=True)
    importer = commands.add_parser(
        "import",
        help="Attach a CycloneDX or static capa JSON report as supplied evidence.",
    )
    importer.add_argument("path", type=Path)
    importer.add_argument("--format", choices=("cyclonedx", "capa"), required=True)
    exporter = commands.add_parser(
        "export",
        help="Export only the selected software's components, capabilities, and sources.",
    )
    exporter.add_argument(
        "--format", choices=("markdown", "cyclonedx", "json"), default="markdown"
    )
    exporter.add_argument("--output", type=Path)
    for command in (importer, exporter):
        command.add_argument("--case", required=True)
        command.add_argument(
            "--artifact", required=True, help="Case artifact ID or SHA-256 digest."
        )
        command.add_argument("--workspace", type=Path, default=Path(".resurgam"))
        command.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    from resurgam.dashboard.integrations import (
        export_artifact_cyclonedx,
        get_artifact_integrations,
        render_artifact_review,
    )
    from resurgam.dashboard.workflow import DashboardWorkflow
    from resurgam.intelligence.capability_reports import import_case_capabilities
    from resurgam.intelligence.operations import get_case_artifact
    from resurgam.intelligence.sbom import SbomImportLimits
    from resurgam.intelligence.sbom_operations import import_case_sbom

    with CaseStore.open(args.workspace, args.case) as case:
        artifact_id = str(get_case_artifact(case, args.artifact)["id"])
        if args.integration_action == "import":
            if args.format == "cyclonedx":
                result = import_case_sbom(
                    case,
                    args.path,
                    artifact_reference=artifact_id,
                    limits=SbomImportLimits(
                        max_document_bytes=4 * 1024 * 1024,
                        max_components=1000,
                        max_dependencies=10_000,
                        max_string_bytes=2048,
                        max_nesting_depth=32,
                    ),
                )
            else:
                result = import_case_capabilities(
                    case, args.path, artifact_reference=artifact_id
                )
            print_json(
                {
                    "schema_version": result["schema_version"],
                    "case_slug": case.slug,
                    "artifact_id": artifact_id,
                    "document": result["document"],
                    "counts": result["counts"],
                }
            )
            return 0

        if args.format == "cyclonedx":
            rendered = (
                canonical_json(export_artifact_cyclonedx(case, artifact_id)) + "\n"
            )
        else:
            data = get_artifact_integrations(case, artifact_id)
            if args.format == "json":
                rendered = canonical_json(data) + "\n"
            else:
                reader = DashboardWorkflow(args.workspace, args.case, read_only=True)
                rendered = render_artifact_review(data, reader.reviews_for(artifact_id))
        if args.output is not None:
            atomic_write_text(args.output, rendered)
        else:
            print(rendered, end="" if rendered.endswith("\n") else "\n")
    return 0
