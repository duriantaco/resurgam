from __future__ import annotations

import argparse
from pathlib import Path

from resurgam.cli.common import print_json
from resurgam.codegen import SourceMap
from resurgam.evidence import EvidenceGraph


def run(args: argparse.Namespace) -> int:
    source_path, line = _location(args.location)
    source_map_path = args.source_map or (source_path.parent / "source-map.json")
    evidence_path = args.evidence or (source_path.parent / "evidence.json")
    source_map = SourceMap.from_json(source_map_path.read_text(encoding="utf-8"))
    entries = source_map.for_line(line)
    if not entries:
        raise ValueError(f"no generated rule is mapped to {source_path}:{line}")
    graph = EvidenceGraph.read_json(evidence_path)
    evidence_ids = tuple(
        dict.fromkeys(
            evidence_id for entry in entries for evidence_id in entry.evidence_ids
        )
    )
    rendered = {
        "location": f"{source_path}:{line}",
        "source": (
            source_path.read_text(encoding="utf-8").splitlines()[line - 1]
            if 0 < line <= len(source_path.read_text(encoding="utf-8").splitlines())
            else None
        ),
        "source_map": [entry.to_dict() for entry in entries],
        "evidence": [
            graph.nodes[evidence_id].to_dict()
            for evidence_id in evidence_ids
            if evidence_id in graph.nodes
        ],
        "rules": [
            rule.to_dict()
            for rule in graph.rules.values()
            if set(rule.evidence_ids).intersection(evidence_ids)
        ],
    }
    if args.json:
        print_json(rendered)
    else:
        print("Generated rule:")
        print(rendered["source"] or "(source line unavailable)")
        print("\nEvidence:")
        for evidence in rendered["evidence"]:
            print(f"- {evidence['id']}: {evidence['label']}")
        if rendered["rules"]:
            confidence = max(rule["confidence"] for rule in rendered["rules"])
            print(f"\nConfidence: {confidence:.2f} (observed-probe support)")
    return 0


def _location(value: str) -> tuple[Path, int]:
    path_text, separator, line_text = value.rpartition(":")
    if not separator:
        raise ValueError("location must use FILE:LINE syntax")
    try:
        line = int(line_text)
    except ValueError as error:
        raise ValueError("location line must be an integer") from error
    if line < 1:
        raise ValueError("location line must be positive")
    path = Path(path_text).expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"generated source does not exist: {path}")
    return path, line
