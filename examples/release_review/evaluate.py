"""Evaluate supplied, digest-pinned wheels statically and run owned fixtures.

Run from the repository root with ``python -m examples.release_review.evaluate``.
The harness never downloads, installs, imports, or executes wheel code. Its
independent oracle uses stdlib ZIP and metadata headers, not Resurgam parsers.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from configparser import ConfigParser
from datetime import datetime, timezone
from email.parser import BytesHeaderParser
import hashlib
import json
from pathlib import Path
import platform
import re
import tempfile
import time
from typing import Any
import zipfile

from resurgam.dashboard.repository import DashboardRepository, PageRequest
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.operations import (
    analyse_case_artifact,
    compare_case_artifacts,
    decompose_case_artifact,
    ingest_case_artifact,
)
from resurgam.intelligence.verification_reports import import_case_verification
from resurgam.sandbox.limits import ExecutionLimits
from resurgam.sandbox.runner import SandboxRunner
from resurgam.targets import TargetSpec
from resurgam.verify.differential import DifferentialVerifier


HERE = Path(__file__).resolve().parent
MAX_WHEEL_BYTES = 2 * 1024 * 1024
MAX_MEMBERS = 1_000
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_EXPANDED_BYTES = 32 * 1024 * 1024


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def wheel_oracle(path: Path, pin: dict[str, Any]) -> dict[str, Any]:
    """Inventory exact archive paths and declared requirements independently.

    The pilot is deliberately bounded to the locked corpus. Metadata body text
    is not inspected, and archives with README members are rejected before any
    member content is opened. No files are extracted by this oracle.
    """

    if path.stat().st_size > MAX_WHEEL_BYTES:
        raise ValueError("wheel exceeds pilot size limit")
    payload = path.read_bytes()
    if len(payload) != pin["size"] or sha256(payload) != pin["sha256"]:
        raise ValueError("wheel does not match the locked release digest and size")
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        names = [member.filename for member in members]
        if len(members) > MAX_MEMBERS or len(set(names)) != len(names):
            raise ValueError("pilot requires bounded, unique archive paths")
        if any("readme" in Path(name).name.casefold() for name in names):
            raise ValueError("pilot does not open README members")
        if any(member.file_size > MAX_MEMBER_BYTES for member in members):
            raise ValueError("archive member exceeds pilot limit")
        if sum(member.file_size for member in members) > MAX_EXPANDED_BYTES:
            raise ValueError("expanded wheel exceeds pilot limit")
        files = {}
        metadata = []
        entry_points = {}
        for member in members:
            if member.is_dir():
                continue
            content = archive.read(member)
            files[member.filename] = {
                "sha256": sha256(content),
                "size": len(content),
            }
            if member.filename.endswith(".dist-info/METADATA"):
                # Only parse the email-style headers; ignore description body.
                headers = re.split(rb"\r?\n\r?\n", content, maxsplit=1)[0]
                metadata.append(BytesHeaderParser().parsebytes(headers + b"\n\n"))
            if member.filename.endswith(".dist-info/entry_points.txt"):
                parser = ConfigParser(interpolation=None)
                parser.optionxform = str
                parser.read_string(content.decode("utf-8"))
                for group in parser.sections():
                    for name, target in parser.items(group):
                        key = f"{group}:{name}"
                        if key in entry_points:
                            raise ValueError("entry-point identity exceeds pilot scope")
                        entry_points[key] = target
    if len(metadata) != 1:
        raise ValueError("pilot requires exactly one wheel METADATA record")
    headers = metadata[0]
    if headers.get("Version") != pin["version"]:
        raise ValueError("wheel metadata version does not match corpus pin")
    dependencies: dict[str, list[str]] = defaultdict(list)
    for declaration in headers.get_all("Requires-Dist", []):
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", declaration)
        if match is None:
            raise ValueError("requirement is outside this pilot's supported grammar")
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        dependencies[name].append(declaration)
    return {
        "name": headers.get("Name"),
        "version": headers.get("Version"),
        "requires_python": headers.get("Requires-Python"),
        "files": files,
        "dependencies": {key: sorted(values) for key, values in dependencies.items()},
        "entry_points": entry_points,
    }


def expected_changes(before: dict, after: dict) -> dict[tuple[str, str], dict]:
    result = {}
    for name in sorted(before.keys() | after.keys()):
        if name not in before:
            kind = "added"
        elif name not in after:
            kind = "removed"
        elif before[name] != after[name]:
            kind = "modified"
        else:
            continue
        result[(kind, name)] = {"before": before.get(name), "after": after.get(name)}
    return result


def normalized_files(oracle: dict) -> dict:
    """Compare release-specific wheel metadata directories by logical path.

    Keep the original ZIP paths in the saved oracle. This declared baseline
    policy normalizes only the exact distribution/version METADATA prefix;
    regular source paths and file bytes are never normalized.
    """

    prefix = f"{oracle['name']}-{oracle['version']}.dist-info/"
    replacement = f"{oracle['name']}-<version>.dist-info/"
    return {
        replacement + path[len(prefix) :] if path.startswith(prefix) else path: value
        for path, value in oracle["files"].items()
    }


def score_changes(expected: dict, observed: dict) -> dict[str, Any]:
    """Count wrong values as both an unsupported claim and a missed fact."""

    correct = {
        key
        for key in expected.keys() & observed.keys()
        if expected[key] == observed[key]
    }
    misses = expected.keys() - correct
    unsupported = observed.keys() - correct
    return {
        "expected": len(expected),
        "reported": len(observed),
        "correct": len(correct),
        "missed": [list(key) for key in sorted(misses)],
        "unsupported": [list(key) for key in sorted(unsupported)],
        "precision": len(correct) / len(observed) if observed else None,
        "recall": len(correct) / len(expected) if expected else None,
    }


def observed_changes(report: dict, kind: str) -> dict:
    result = {}
    for change in report["changes"]:
        if change["subject"]["kind"] != kind:
            continue
        key = (change["kind"], change["subject"]["label"])
        if key in result:
            raise ValueError("duplicate comparison fact is outside pilot scope")
        values = {}
        for side in ("before", "after"):
            value = change[side]
            if value is None:
                values[side] = None
            elif kind == "shipped-file":
                values[side] = {field: value[field] for field in ("sha256", "size")}
            elif kind == "dependency-declaration":
                records = value if isinstance(value, list) else [value]
                values[side] = sorted(record["declaration"] for record in records)
            else:
                values[side] = value["target"]
        result[key] = values
    return result


def evaluate_wheels(wheel_directory: Path, output: Path) -> dict:
    corpus = json.loads((HERE / "corpus.json").read_text())
    started = time.perf_counter()
    paths = [
        wheel_directory / corpus[side]["filename"] for side in ("baseline", "candidate")
    ]
    oracles = [
        wheel_oracle(path, corpus[side])
        for path, side in zip(paths, ("baseline", "candidate"), strict=True)
    ]
    oracle_seconds = time.perf_counter() - started
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="resurgam-release-pilot-") as workspace:
        with CaseStore.create(workspace, "HTTPX release pilot") as case:
            digests = []
            for path in paths:
                digest = ingest_case_artifact(case, path)["artifact"]["sha256"]
                digests.append(digest)
                analyse_case_artifact(case, digest)
                decompose_case_artifact(case, digest)
            report = compare_case_artifacts(
                case,
                *digests,
                question="Which declared dependencies and shipped files changed?",
            )["comparison"]["properties"]
    analysis_seconds = time.perf_counter() - started
    if report["truncated"]["changes"]:
        raise ValueError("comparison was truncated; cannot score the complete pilot")
    scores = {}
    for collection, kind in (
        ("files", "shipped-file"),
        ("dependencies", "dependency-declaration"),
        ("entry_points", "package-entry-point"),
    ):
        values = [
            normalized_files(oracle) if collection == "files" else oracle[collection]
            for oracle in oracles
        ]
        expected = expected_changes(*values)
        scores[collection] = score_changes(expected, observed_changes(report, kind))
    behavior = next(d for d in report["dimensions"] if d["id"] == "behavior")
    result = {
        "schema_version": "resurgam.release-review-pilot.v1",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "corpus": corpus,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "implementation_sha256": {
            relative: sha256((HERE.parents[1] / relative).read_bytes())
            for relative in (
                "examples/release_review/evaluate.py",
                "resurgam/intelligence/comparison.py",
                "resurgam/intelligence/decomposition.py",
                "resurgam/intelligence/ecosystem_manifests.py",
            )
        },
        "budgets": {
            "max_wheel_bytes": MAX_WHEEL_BYTES,
            "max_members": MAX_MEMBERS,
            "max_member_bytes": MAX_MEMBER_BYTES,
            "max_expanded_bytes": MAX_EXPANDED_BYTES,
            "comparison_max_changes": 2_000,
        },
        "runtime_seconds": {
            "oracle": round(oracle_seconds, 6),
            "case_analysis_and_comparison": round(analysis_seconds, 6),
        },
        "scores": scores,
        "file_identity_policy": "Normalize only the exact distribution-version.dist-info prefix; preserve original paths in httpx-oracle.json.",
        "raw_zip_path_changes": len(
            expected_changes(oracles[0]["files"], oracles[1]["files"])
        ),
        "scope_checks": {
            "behavior_not_compared": behavior["change_status"] == "not-compared",
            "verification_absent": report["verification"] is None,
            "question_is_context_only": report["question_status"] == "context-only",
        },
        "limitations": [
            "One public Python wheel release pair; not a representative benchmark.",
            "Measures file hashes, declared dependencies, and entry-point targets, not API semantics.",
            "Dependency grouping is intentionally limited to this corpus grammar.",
            "No wheel code was installed, imported, or executed.",
            "No human comprehension, time savings, or competing-tool benchmark measured.",
        ],
    }
    write_json(
        output / "httpx-oracle.json", {"baseline": oracles[0], "candidate": oracles[1]}
    )
    write_json(output / "httpx-comparison.json", report)
    write_json(output / "static-evaluation.json", result)
    return result


def evaluate_owned_fixture(output: Path) -> dict:
    """Execute only the two repository-owned fixture files at fixed paths."""

    fixture = HERE / "owned_config"
    cases_path = fixture / "cases.json"
    cases = json.loads(cases_path.read_text())
    targets = [
        TargetSpec(fixture / name).pinned() for name in ("baseline.py", "candidate.py")
    ]
    runner = SandboxRunner(
        backend="local",
        allow_local=True,
        limits=ExecutionLimits(
            timeout_seconds=2,
            cpu_seconds=2,
            max_output_bytes=4096,
            max_stdin_bytes=4096,
        ),
    )
    started = time.perf_counter()
    report = DifferentialVerifier(runner).verify(*targets, cases)
    elapsed = time.perf_counter() - started
    report_path = output / "owned-config-verification.json"
    DifferentialVerifier.write_report(report, report_path)
    result = {
        "fixture": "owned_config",
        "original_sha256": targets[0].sha256(),
        "clone_sha256": targets[1].sha256(),
        "cases_sha256": sha256(cases_path.read_bytes()),
        "expected_mismatch_inputs": [{}],
        "observed_mismatch_inputs": [
            c.input_value for c in report.cases if not c.matched
        ],
        "cases": len(report.cases),
        "matched": report.matched,
        "mismatched": report.mismatched,
        "runtime_seconds": round(elapsed, 6),
        "runner": "local; fixed repository-owned fixtures only",
        "scope": "Four provided examples; no generated cases or branch coverage.",
    }
    with tempfile.TemporaryDirectory(
        prefix="resurgam-owned-review-pilot-"
    ) as workspace:
        with CaseStore.create(workspace, "Owned configuration review") as case:
            for target in targets:
                artifact = ingest_case_artifact(case, target.path)
                analyse_case_artifact(case, artifact["artifact"]["sha256"])
            comparison = compare_case_artifacts(
                case, *(target.sha256() for target in targets)
            )
            attachment = import_case_verification(
                case,
                report_path.read_bytes(),
                comparison_id=comparison["comparison"]["id"],
                source_name=report_path.name,
            )
            before_projection = case.export_graph()
            dashboard = DashboardRepository(
                Path(workspace),
                case.slug,
                cursor_secret=b"pilot-only-local-projection-key!!",
            )
            projected = dashboard.comparisons(PageRequest())["items"][0]
            result["attachment"] = {
                "comparison_id": attachment["comparison_id"],
                "document": attachment["document"],
                "counts": attachment["counts"],
                "verification": projected["verification"],
                "projection_did_not_mutate_case": before_projection
                == case.export_graph(),
            }
    write_json(output / "owned-config-evaluation.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wheel-dir",
        type=Path,
        required=True,
        help="Directory containing the two corpus.json wheels",
    )
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    arguments.output.mkdir(parents=True, exist_ok=True)
    static = evaluate_wheels(arguments.wheel_dir, arguments.output)
    behavior = evaluate_owned_fixture(arguments.output)
    print(
        json.dumps({"static": static["scores"], "owned_behavior": behavior}, indent=2)
    )
    if any(
        score["missed"] or score["unsupported"] for score in static["scores"].values()
    ):
        raise SystemExit(1)
    if not all(static["scope_checks"].values()) or behavior[
        "observed_mismatch_inputs"
    ] != [{}]:
        raise SystemExit(1)
    if behavior["attachment"]["verification"]["status"] != "differences-reported":
        raise SystemExit(1)
    if not behavior["attachment"]["projection_did_not_mutate_case"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
