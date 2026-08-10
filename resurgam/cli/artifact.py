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
from resurgam.intelligence.pivot_operations import (
    execute_case_artifact_pivots,
    plan_case_artifact_pivots,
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

    pivot_plan = commands.add_parser(
        "pivot-plan",
        help=(
            "Recover public-looking URL/domain leads and plan bounded "
            "infrastructure collection without contacting them."
        ),
    )
    pivot_plan.add_argument("reference")
    _add_pivot_collectors(pivot_plan)
    _add_case_arguments(pivot_plan)
    pivot_plan.set_defaults(handler=run)

    pivot_run = commands.add_parser(
        "pivot-run",
        help=("Recompute and execute an exact approved artifact-infrastructure plan."),
    )
    pivot_run.add_argument("reference")
    pivot_run.add_argument(
        "--approve-plan",
        required=True,
        metavar="SHA256",
        help="Exact digest printed by pivot-plan; stale plans are rejected.",
    )
    _add_pivot_collectors(pivot_run)
    _add_case_arguments(pivot_run)
    pivot_run.set_defaults(handler=run)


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
        elif args.artifact_command == "pivot-plan":
            result = plan_case_artifact_pivots(
                case,
                args.reference,
                collectors=_pivot_collectors(args),
            )
        elif args.artifact_command == "pivot-run":
            result = execute_case_artifact_pivots(
                case,
                args.reference,
                approved_plan_sha256=args.approve_plan,
                collectors=_pivot_collectors(args),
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
                image_reference = first_image.get("image_digest") or "unlabelled"
                if references:
                    image_reference = references[0]
                print("Image:       " + str(image_reference))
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
        verification_status = "recorded"
        if properties.get("verification") is None:
            verification_status = "not run"
        print("Verification: " + verification_status)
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
    elif args.artifact_command == "pivot-plan":
        plan = result["plan"]
        indicators = result["indicators"]
        candidates = indicators["candidates"]
        indicator_counts = indicators["counts"]
        truncated = indicators["truncated"] is True
        extraction_status = "bounded — no truncation recorded"
        if truncated:
            extraction_status = "partial — configured bounds omitted input"
        print(f"Artifact:    sha256:{result['artifact']['properties']['sha256']}")
        print(f"Extraction:  {extraction_status}")
        print(
            "Sources:     "
            f"{indicator_counts['sources_examined']}/"
            f"{indicator_counts['linked_sources']} examined; "
            f"{indicator_counts['sources_omitted']} omitted; "
            f"{indicator_counts['sources_rejected']} rejected"
        )
        print(
            "Values:      "
            f"{indicator_counts['values_omitted']} omitted; "
            f"{indicator_counts['values_rejected']} rejected"
        )
        print(
            f"Candidates:  {len(candidates)} retained; "
            f"{indicator_counts['candidates_omitted']} omitted"
        )
        if truncated:
            print(
                "Warning:     the action plan covers only the retained "
                "candidate projection"
            )
        print(f"Actions:     {len(plan['actions'])}")
        for envelope in plan["actions"]:
            action = envelope["action"]
            approval = "bounded"
            if action["approval_required"]:
                approval = "approval required"
            print(
                f"  [{action['ordinal']}] {action['collector']} "
                f"{action['target_key']} ({action['risk_class']}; {approval})"
            )
            scope = action["scope"]
            print(
                f"      Source:  {scope['source_basis']} @ "
                f"{scope['source_location']}"
            )
            print(
                f"      Contact: {_pivot_contact_summary(action['collector'], scope['contact'])}"
            )
            print("      Limits:")
            for limit in _pivot_limit_lines(action):
                print(f"        {limit}")
        posture = result.get(
            "coverage_posture",
            {
                "satisfied": [],
                "retryable": [],
                "blocked": [],
                "unavailable": [],
                "not_applicable": [],
            },
        )
        for label, key in (
            ("Satisfied", "satisfied"),
            ("Retryable", "retryable"),
            ("Blocked", "blocked"),
            ("Unavailable", "unavailable"),
            ("Not applicable", "not_applicable"),
        ):
            records = posture[key]
            if not records:
                continue
            print(f"{label + ':':<12} {len(records)}")
            for record in records:
                print(
                    f"  [{record['status']}] {record['collector']} "
                    f"{record['target_key']} ({record['attempts']}/"
                    f"{record['max_attempts']} attempts)"
                )
                print(f"      Why: {record['reason']}")
                for gap in record["gaps"]:
                    print(f"      Gap: {gap}")
        print(f"Plan:        sha256:{result['plan_sha256']}")
        if plan["actions"]:
            print(
                "Next:        pass this exact digest to artifact pivot-run --approve-plan"
            )
        elif any(
            posture[key]
            for key in ("blocked", "unavailable", "not_applicable")
        ):
            print(
                "Next:        no actionable call remains; review the "
                "non-satisfied posture above"
            )
        else:
            print("Next:        no uncollected actions remain for this selection")
    elif args.artifact_command == "pivot-run":
        print(f"Plan:        sha256:{result['plan_sha256']}")
        print(f"Succeeded:   {result['actions_executed']}")
        print(f"Failed:      {result.get('actions_failed', 0)}")
        for outcome in result.get("outcomes", ()):
            if outcome["status"] == "failed":
                print(f"  Failure:   {outcome['detail']}")
        for receipt in result["collections"]:
            counts = receipt["counts"]
            print(
                f"{receipt['collector']}: "
                f"{counts['entities']} entities, "
                f"{counts['relationships']} relationships, "
                f"{counts['coverage']} coverage records"
            )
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


def _add_pivot_collectors(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--collector",
        action="append",
        choices=("dns", "web-surface"),
        help=(
            "Bounded collector to plan or run; repeat to combine. Defaults to "
            "DNS only. web-surface directly contacts the target HTTPS root."
        ),
    )


def _pivot_collectors(args: argparse.Namespace) -> tuple[str, ...]:
    return tuple(args.collector or ("dns",))


def _pivot_contact_summary(collector: str, contact: object) -> str:
    if collector == "dns":
        return f"{contact} (reviewed name disclosed to configured resolver)"
    if collector == "web-surface":
        return (
            f"{contact} (DNS + separate TLS probe + HTTPS-root retrieval; "
            "up to 10 same-origin redirects)"
        )
    return str(contact)


def _pivot_limit_lines(action: dict[str, object]) -> tuple[str, ...]:
    limits = action["limits"]
    if not isinstance(limits, dict):
        raise ValueError("pivot action limits must be an object")
    rendered: list[str] = []
    for key in sorted(limits):
        value = limits[key]
        if isinstance(value, list):
            display = ",".join(str(item) for item in value)
        else:
            display = str(value)
            if isinstance(value, bool):
                display = display.lower()
        rendered.append(f"{key}={display}")
    return tuple(rendered)


__all__ = ["configure", "run"]
