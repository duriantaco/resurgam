"""Immutable artifact ingestion and reverse-engineering bridge commands."""

from __future__ import annotations

import argparse
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore
from resurgam.intelligence.decomposition import DecompositionLimits
from resurgam.intelligence.operations import (
    analyse_case_artifact,
    compare_case_artifacts,
    decompose_case_artifact,
    get_case_artifact,
    ingest_case_artifact,
    list_case_artifacts,
    plan_case_artifact_analysis,
)
from resurgam.sandbox.config import DEFAULT_GHIDRA_IMAGE, DEFAULT_SANDBOX_IMAGE


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "artifact",
        help="Ingest and analyse APKs, IPAs, firmware, packages, and binaries.",
    )
    commands = parser.add_subparsers(dest="artifact_command", required=True)

    add = commands.add_parser("add", help="Content-address one supplied file.")
    add.add_argument("path", type=Path)
    add.add_argument("--source-uri")
    add.add_argument("--max-size-mib", type=int, default=2048)
    _add_case_arguments(add)
    add.set_defaults(handler=run)

    list_parser = commands.add_parser(
        "list",
        help="List artifacts attached to a case.",
    )
    _add_case_arguments(list_parser)
    list_parser.set_defaults(handler=run)

    show = commands.add_parser(
        "show",
        help="Show an artifact by digest, URI, or entity identifier.",
    )
    show.add_argument("reference")
    _add_case_arguments(show)
    show.set_defaults(handler=run)

    analyse = commands.add_parser(
        "analyse",
        help=(
            "Run routed static, package, container, or mobile analysis, with "
            "optional Ghidra enrichment."
        ),
    )
    analyse.add_argument(
        "reference",
        help="Attached digest/entity ID, or a local file to ingest first.",
    )
    analyse.add_argument("--ghidra", action="store_true")
    analyse.add_argument("--ghidra-timeout", type=float, default=900)
    analyse.add_argument(
        "--ghidra-image",
        default=DEFAULT_GHIDRA_IMAGE,
        help=(
            "Versioned linux/amd64 image used by the isolated Ghidra adapter "
            f"(default: {DEFAULT_GHIDRA_IMAGE})."
        ),
    )
    analyse.add_argument(
        "--tool-image",
        default=DEFAULT_SANDBOX_IMAGE,
        help=(
            "Versioned linux/amd64 image used by isolated artifact tools "
            f"(default: {DEFAULT_SANDBOX_IMAGE})."
        ),
    )
    _add_case_arguments(analyse)
    analyse.set_defaults(handler=run)

    compare = commands.add_parser(
        "compare",
        help=(
            "Compare two exact analyzed artifacts and record a conservative "
            "release-review result."
        ),
    )
    compare.add_argument("baseline", help="Baseline artifact digest or entity ID.")
    compare.add_argument("candidate", help="Candidate artifact digest or entity ID.")
    compare.add_argument(
        "--question",
        default="What changed between the supplied artifacts?",
        help=(
            "Analyst review context preserved with the evidence; free text is "
            "not automatically adjudicated."
        ),
    )
    compare.add_argument(
        "--baseline-analysis",
        help="Analysis entity, key, or result digest when the baseline has several.",
    )
    compare.add_argument(
        "--candidate-analysis",
        help="Analysis entity, key, or result digest when the candidate has several.",
    )
    compare.add_argument(
        "--baseline-decomposition",
        help=(
            "Depth-one decomposition entity, key, or receipt digest when the "
            "baseline has several."
        ),
    )
    compare.add_argument(
        "--candidate-decomposition",
        help=(
            "Depth-one decomposition entity, key, or receipt digest when the "
            "candidate has several."
        ),
    )
    compare.add_argument(
        "--max-changes",
        type=int,
        default=2_000,
        help="Maximum observed field deltas retained in the case record (default: 2000).",
    )
    _add_case_arguments(compare)
    compare.set_defaults(handler=run)

    decompose = commands.add_parser(
        "decompose",
        help="Safely materialise bounded ZIP or TAR layers into child artifacts.",
    )
    decompose.add_argument("reference")
    decompose.add_argument(
        "--max-depth",
        type=int,
        default=1,
        help="Archive layers to process; depth 1 preserves one-level output.",
    )
    decompose.add_argument("--max-entries", type=int, default=10_000)
    decompose.add_argument("--max-member-mib", type=int, default=128)
    decompose.add_argument("--max-total-mib", type=int, default=512)
    decompose.add_argument("--max-path-bytes", type=int, default=4096)
    decompose.add_argument("--max-ratio", type=float, default=100.0)
    decompose.add_argument("--decomposition-timeout", type=float, default=60.0)
    _add_case_arguments(decompose)
    decompose.set_defaults(handler=run)

    plan = commands.add_parser(
        "plan",
        help="Plan a typed artifact capability without executing a tool.",
    )
    plan.add_argument("reference")
    plan.add_argument(
        "--capability",
        action="append",
        required=True,
        help="Typed capability to request; repeat for multiple capabilities.",
    )
    plan.add_argument("--tool", help="Explicit registered analyser identifier.")
    plan.add_argument(
        "--ghidra-available",
        action="store_true",
        help="Declare that a later explicitly configured Ghidra route is available.",
    )
    _add_case_arguments(plan)
    plan.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    if getattr(args, "max_size_mib", 1) < 1:
        raise ValueError("--max-size-mib must be positive")
    with CaseStore.open(args.workspace, args.case) as case:
        if args.artifact_command == "add":
            result: object = ingest_case_artifact(
                case,
                args.path,
                source_uri=args.source_uri,
                max_artifact_bytes=args.max_size_mib * 1024 * 1024,
            )
        elif args.artifact_command == "list":
            result = {
                "case_slug": case.slug,
                "artifacts": list_case_artifacts(case),
            }
        elif args.artifact_command == "show":
            result = get_case_artifact(case, args.reference)
        elif args.artifact_command == "analyse":
            reference = args.reference
            candidate = Path(reference).expanduser()
            if candidate.is_file():
                ingested = ingest_case_artifact(case, candidate)
                reference = str(ingested["artifact"]["sha256"])
            result = analyse_case_artifact(
                case,
                reference,
                ghidra=args.ghidra,
                ghidra_timeout=args.ghidra_timeout,
                tool_image=args.tool_image,
                ghidra_image=args.ghidra_image,
            )
        elif args.artifact_command == "compare":
            result = compare_case_artifacts(
                case,
                args.baseline,
                args.candidate,
                question=args.question,
                baseline_analysis=args.baseline_analysis,
                candidate_analysis=args.candidate_analysis,
                baseline_decomposition=args.baseline_decomposition,
                candidate_decomposition=args.candidate_decomposition,
                max_changes=args.max_changes,
            )
        elif args.artifact_command == "decompose":
            result = decompose_case_artifact(
                case,
                args.reference,
                limits=DecompositionLimits(
                    max_depth=args.max_depth,
                    max_entries=args.max_entries,
                    max_member_bytes=args.max_member_mib * 1024 * 1024,
                    max_total_bytes=args.max_total_mib * 1024 * 1024,
                    max_path_bytes=args.max_path_bytes,
                    max_expansion_ratio=args.max_ratio,
                    timeout_seconds=args.decomposition_timeout,
                ),
            )
        else:
            result = plan_case_artifact_analysis(
                case,
                args.reference,
                capabilities=args.capability,
                explicit_analyzer=args.tool,
                ghidra_available=args.ghidra_available,
            )

    if args.json:
        print_json(result)
    elif args.artifact_command == "list":
        artifacts = result["artifacts"]
        if not artifacts:
            print("No artifacts.")
        for record in artifacts:
            properties = record["properties"]
            print(
                f"{properties['sha256']}  "
                f"{properties['format']}  "
                f"{properties['size']} bytes"
            )
    elif args.artifact_command == "add":
        artifact = result["artifact"]
        print(f"SHA-256: {artifact['sha256']}")
        print(f"Format:  {artifact['format']}")
        print(f"Stored:  {artifact['stored_path']}")
    elif args.artifact_command == "show":
        properties = result["properties"]
        print(f"Entity:       {result['id']}")
        print(f"SHA-256:      {properties['sha256']}")
        print(f"Format:       {properties['format']}")
        print(f"Architecture: {properties['architecture'] or 'unknown'}")
        print(f"Size:         {properties['size']} bytes")
    elif args.artifact_command == "analyse":
        print(f"Analysis:    {result['analysis']['id']}")
        print(f"Artifacts:   {result['analysis']['properties']['output_path']}")
        ecosystem = result.get("ecosystem", {})
        if ecosystem.get("selected"):
            counts = ecosystem.get("counts", {})
            print(f"Manifests:   {counts.get('manifests_emitted', 0)}")
            print(f"Dependencies: {counts.get('dependency_declarations', 0)}")
            packages = ecosystem.get("packages", ())
            if packages:
                rendered_packages = ", ".join(
                    f"{item['canonical_name']}@{item.get('version') or '?'}"
                    for item in packages[:5]
                )
                print(f"Packages:    {rendered_packages}")
            technologies = ecosystem.get("technologies", ())
            if technologies:
                rendered_technologies = ", ".join(
                    str(item["technology"]) for item in technologies[:8]
                )
                print(f"Technologies: {rendered_technologies}")
        container = result.get("container", {})
        if container.get("selected"):
            counts = container.get("counts", {})
            print(f"Container:   {container.get('status', 'unknown')}")
            print(f"Images:      {counts.get('images', 0)}")
            print(f"Layers:      {counts.get('layers', 0)}")
            images = container.get("images", ())
            if images:
                first_image = images[0]
                references = first_image.get("references", ())
                platform = first_image.get("platform", {})
                print(
                    "Image:       "
                    + str(
                        references[0]
                        if references
                        else first_image.get("image_digest") or "unlabelled"
                    )
                )
                print(
                    "Platform:    "
                    + (
                        "/".join(
                            str(value)
                            for value in (
                                platform.get("os"),
                                platform.get("architecture"),
                                platform.get("variant"),
                            )
                            if value
                        )
                        or "unknown"
                    )
                )
        mobile = result.get("mobile", {})
        if mobile.get("selected"):
            counts = mobile.get("counts", {})
            application = mobile.get("application", {})
            print(
                "Mobile:      "
                f"{mobile.get('platform', 'unknown')}/"
                f"{mobile.get('packaging', 'unknown')} "
                f"({mobile.get('status', 'unknown')})"
            )
            print(
                "Application: "
                + str(
                    application.get("bundle_id")
                    or application.get("display_name")
                    or application.get("name")
                    or "not recovered"
                )
            )
            print(
                "Components:  "
                f"{counts.get('frameworks', 0)} frameworks, "
                f"{counts.get('native_libraries', 0)} native libraries, "
                f"{counts.get('dex_files', 0)} DEX files"
            )
        ghidra = result["ghidra"]
        if ghidra["available"]:
            ghidra_status = str(ghidra.get("status", "available"))
        elif ghidra["selected"]:
            ghidra_status = "unavailable"
        else:
            ghidra_status = "not selected"
        print(f"Ghidra:      {ghidra_status}")
        for tool_run in result.get("tool_runs", ()):
            isolation = tool_run["receipt"]["isolation"]
            print(f"Tool:        {tool_run['analyzer']} ({isolation['backend']})")
            print(f"Receipt:     sha256:{tool_run['receipt_sha256']}")
        for coverage in result.get("coverage", ()):
            print(f"Coverage:    {coverage['capability']} ({coverage['status']})")
            for gap in coverage["gaps"]:
                print(f"  Gap:       {gap}")
    elif args.artifact_command == "compare":
        comparison = result["comparison"]
        properties = comparison["properties"]
        disposition = properties["disposition"]
        totals = {
            kind: sum(
                int(dimension["counts"][kind]) for dimension in properties["dimensions"]
            )
            for kind in ("added", "removed", "modified")
        }
        print(f"Outcome:     {disposition['status']}")
        print(f"Summary:     {disposition['summary']}")
        print(f"Question:    {properties['question_status']} review context")
        print(f"Caveat:      {disposition['caveat']}")
        print(f"Status:      {properties['status']}")
        print(f"Baseline:    sha256:{properties['baseline']['sha256']}")
        print(f"Candidate:   sha256:{properties['candidate']['sha256']}")
        print(
            "Changes:     "
            f"{totals['added']} added, {totals['removed']} removed, "
            f"{totals['modified']} modified"
        )
        change_counts = properties.get("change_counts", {})
        observed = int(change_counts.get("observed", len(properties["changes"])))
        retained = int(change_counts.get("retained", len(properties["changes"])))
        print(f"Evidence rows: {retained} retained of {observed} observed")
        if properties.get("truncated", {}).get("changes") is True:
            print("Truncated:   yes — inspect the versioned JSON receipt for bounds")
        for dimension in properties["dimensions"]:
            methodology = dimension.get("methodology", {})
            print(
                f"Coverage:    {dimension['label']} "
                f"({dimension['change_status']}; "
                f"{dimension['coverage_status']}; "
                f"method {methodology.get('status', 'unknown')})"
            )
            for gap in dimension["gaps"]:
                print(f"  Gap:       {gap}")
        print(
            "Verification: "
            + ("not run" if properties.get("verification") is None else "recorded")
        )
        print(f"Evidence:    {result['raw_path']}")
    elif args.artifact_command == "decompose":
        receipt = result["receipt"]
        print(f"Status:      {receipt['status']}")
        if receipt["schema_version"] == "resurgam.recursive-decomposition.v1":
            print(f"Layers:      {receipt['counts']['layers_executed']}")
            print(f"Artifacts:   {receipt['counts']['nodes_discovered']}")
            print(f"Children:    {receipt['counts']['children_emitted']}")
        else:
            print(f"Archive:     {receipt['archive_kind'] or 'unsupported'}")
            print(f"Children:    {receipt['counts']['children_emitted']}")
            print(f"Skipped:     {receipt['counts']['members_skipped']}")
        if receipt["stop_reason"] is not None:
            print(f"Stop reason: {receipt['stop_reason']}")
    else:
        plan = result["plan"]
        print(f"Status:   {plan['status']}")
        print(f"Reason:   {plan['reason']}")
        print(f"Plan:     sha256:{result['plan_sha256']}")
        print(f"Analyzer: {plan['selected_analyzer'] or 'none'}")
    return 0


def _add_case_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    parser.add_argument("--json", action="store_true")


__all__ = ["configure", "run"]
