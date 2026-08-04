"""Inspect and export the case-level intelligence knowledge graph."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from resurgam._json import atomic_write_text, canonical_json
from resurgam.cli.common import print_json
from resurgam.intelligence import CaseStore


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "graph",
        help="Inspect the provenance-bearing case knowledge graph.",
    )
    commands = parser.add_subparsers(dest="graph_command", required=True)

    show = commands.add_parser("show", help="Show the graph or one neighborhood.")
    show.add_argument("--entity")
    _add_case_arguments(show)
    show.set_defaults(handler=run)

    export = commands.add_parser(
        "export",
        help="Write a deterministic graph JSON document.",
    )
    export.add_argument("--output", type=Path, required=True)
    export.add_argument(
        "--with-knowledge",
        action="store_true",
        help=(
            "Include stable subjects, timestamped claims, evidence links, "
            "and declared coverage alongside the compatible graph export."
        ),
    )
    _add_case_arguments(export)
    export.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    with CaseStore.open(args.workspace, args.case) as case:
        if args.graph_command == "export" and args.with_knowledge:
            with case.transaction():
                graph = case.export_graph()
                knowledge = case.export_intelligence()
        else:
            graph = case.export_graph()
            knowledge = None
        if args.graph_command == "show" and args.entity:
            graph = _neighborhood(graph, args.entity)
        if args.graph_command == "export":
            if args.with_knowledge:
                assert knowledge is not None
                document = {**graph, "knowledge": knowledge}
            else:
                document = graph
            rendered = canonical_json(document) + "\n"
            atomic_write_text(args.output, rendered)
            result: dict[str, Any] = {
                "case_slug": case.slug,
                "output": str(args.output),
                "bytes": len(rendered.encode("utf-8")),
                "includes_knowledge": args.with_knowledge,
            }
        else:
            result = graph

    if args.json:
        print_json(result)
    elif args.graph_command == "export":
        suffix = " with subject history and coverage" if args.with_knowledge else ""
        print(
            f"Exported graph{suffix} for "
            f"{result['case_slug']} to {result['output']}"
        )
    else:
        for entity in result["entities"]:
            print(f"{entity['id']}  {entity['kind']}  {entity['key']}")
        for relationship in result["relationships"]:
            print(
                f"{relationship['source_id']} "
                f"-[{relationship['predicate']}]-> "
                f"{relationship['target_id']}"
            )
        print(
            f"{len(result['entities'])} entities, "
            f"{len(result['relationships'])} relationships, "
            f"{len(result['observations'])} observations, "
            f"{len(result['findings'])} findings"
        )
    return 0


def _neighborhood(graph: dict[str, Any], entity_id: str) -> dict[str, Any]:
    selected = [
        entity for entity in graph["entities"] if entity["id"] == entity_id
    ]
    if not selected:
        raise ValueError(f"entity is not present in this case: {entity_id}")
    relationships = [
        relationship
        for relationship in graph["relationships"]
        if entity_id in {
            relationship["source_id"],
            relationship["target_id"],
        }
    ]
    entity_ids = {
        entity_id,
        *(
            identifier
            for relationship in relationships
            for identifier in (
                relationship["source_id"],
                relationship["target_id"],
            )
        ),
    }
    observation_ids = {
        link["evidence_id"]
        for link in graph["evidence_links"]["entities"]
        if link["entity_id"] in entity_ids
    } | {
        link["evidence_id"]
        for link in graph["evidence_links"]["relationships"]
        if link["relationship_id"]
        in {relationship["id"] for relationship in relationships}
    }
    return {
        **graph,
        "entities": [
            entity for entity in graph["entities"] if entity["id"] in entity_ids
        ],
        "relationships": relationships,
        "observations": [
            observation
            for observation in graph["observations"]
            if observation["id"] in observation_ids
        ],
        "findings": [
            finding
            for finding in graph["findings"]
            if entity_ids.intersection(finding["entity_ids"])
        ],
        "evidence_links": {
            "entities": [
                link
                for link in graph["evidence_links"]["entities"]
                if link["entity_id"] in entity_ids
                and link["evidence_id"] in observation_ids
            ],
            "relationships": [
                link
                for link in graph["evidence_links"]["relationships"]
                if link["relationship_id"]
                in {relationship["id"] for relationship in relationships}
                and link["evidence_id"] in observation_ids
            ],
        },
    }


def _add_case_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
    )
    parser.add_argument("--json", action="store_true")


__all__ = ["configure", "run"]
