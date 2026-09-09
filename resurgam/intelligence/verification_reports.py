"""Import supplied compatibility results for an exact, ordered version pair.

These operations only parse saved DifferentialVerifier v1 documents. They do
not execute programs or independently verify the supplied observations. Counts
are checked against every case, and the original JSON remains immutable evidence.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from resurgam._json import canonical_json, strict_json_loads
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import CollectionBatch, CollectorMetadata
from resurgam.intelligence.model import Entity, Observation, Relationship
from resurgam.intelligence.operations import commit_collection_batch, get_case_artifact

MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_CASES = 1000
MAX_EXAMPLES = 3
MAX_REPORT_PREVIEWS = 5
REPORT_SCHEMA = "resurgam.supplied-verification.v1"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_POLICY_FIELDS = (
    "compare_stdout",
    "compare_stderr",
    "compare_exit",
    "compare_filesystem",
    "structured_json",
    "require_raw_stdout_when_json",
)
_COLLECTOR = CollectorMetadata(
    name="verification.supplied",
    version="1",
    seed_kinds=("verification-report",),
    mode="supplied",
    network_required=False,
    description="Attach supplied compatibility test results to a matching version pair.",
)


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("verification report requires JSON objects")
    return value


def _boolean(value: object) -> bool:
    if type(value) is not bool:
        raise ValueError("verification flags must be booleans")
    return value


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("verification report requires lowercase SHA-256 digests")
    return value


def _text(value: object, limit: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > limit:
        raise ValueError("verification text is missing or exceeds its limit")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("verification identifiers must contain printable text")
    return value


def _bounded_json(payload: bytes) -> dict[str, Any]:
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_REPORT_BYTES:
        raise ValueError("verification JSON must contain between 1 byte and 4 MiB")
    text = payload.decode("utf-8")
    # Reject excessive depth before calling the recursive JSON decoder.
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > 32:
                raise ValueError("verification JSON exceeds the nesting limit")
        elif char in "]}":
            depth -= 1
    document = _object(strict_json_loads(text))
    pending: list[Any] = [document]
    nodes = 0
    while pending:
        value = pending.pop()
        nodes += 1
        if nodes > 100_000:
            raise ValueError("verification JSON exceeds the node limit")
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str) and len(value.encode("utf-8")) > 64 * 1024:
            raise ValueError("verification JSON contains an oversized string")
    return document


def _preview(value: Any) -> Any:
    if len(canonical_json(value).encode("utf-8")) <= 512:
        return value
    return {
        "omitted": True,
        "reason": "Value exceeds preview limit; retained in supplied JSON.",
    }


def _expected_dimensions(result: dict, policy: dict) -> set[str]:
    raw = _boolean(result.get("raw_stdout_match"))
    structured = result.get("structured_output_match")
    if structured is not None:
        _boolean(structured)
        if not policy["structured_json"]:
            raise ValueError("structured output result conflicts with the policy")
    expected: set[str] = set()
    if policy["compare_stdout"]:
        if structured is not None and not policy["require_raw_stdout_when_json"]:
            if not structured:
                expected.add("structured_output")
        elif not raw:
            expected.add("stdout")
        if (
            policy["structured_json"]
            and policy["require_raw_stdout_when_json"]
            and structured is False
            and "stdout" not in expected
        ):
            expected.add("structured_output")
    for flag, dimension in (
        ("stderr_match", "stderr"),
        ("termination_match", "termination"),
        ("filesystem_match", "filesystem"),
    ):
        matched = _boolean(result.get(flag))
        policy_key = (
            "compare_exit" if dimension == "termination" else f"compare_{dimension}"
        )
        if policy[policy_key] and not matched:
            expected.add(dimension)
    return expected


def parse_verification_report(
    payload: bytes, *, baseline_sha256: str, candidate_sha256: str
) -> dict[str, Any]:
    document = _bounded_json(payload)
    if (
        type(document.get("schema_version")) is not int
        or document["schema_version"] != 1
    ):
        raise ValueError("choose a Resurgam differential verification v1 JSON report")
    if _digest(document.get("original_sha256")) != _digest(baseline_sha256) or _digest(
        document.get("clone_sha256")
    ) != _digest(candidate_sha256):
        raise ValueError(
            "verification original/clone SHA-256 must match baseline/candidate in order"
        )
    raw_policy = _object(document.get("policy"))
    if set(raw_policy) != set(_POLICY_FIELDS):
        raise ValueError(
            "verification report must declare every supported comparison policy flag"
        )
    policy = {key: _boolean(raw_policy[key]) for key in _POLICY_FIELDS}
    cases = document.get("cases")
    if not isinstance(cases, list) or len(cases) > MAX_CASES:
        raise ValueError("verification report must contain at most 1000 cases")
    identifiers: set[str] = set()
    matched_count = generated = 0
    examples = []
    for value in cases:
        case = _object(value)
        case_id = _text(case.get("case_id"))
        if case_id in identifiers:
            raise ValueError("verification case identifiers must be unique")
        identifiers.add(case_id)
        if "input_value" not in case:
            raise ValueError("verification case is missing its input")
        _digest(case.get("original_observation_digest"))
        _digest(case.get("clone_observation_digest"))
        origin = case.get("origin")
        if origin not in {"provided", "generated"}:
            raise ValueError("verification case origin is unsupported")
        generated += origin == "generated"
        result = _object(case.get("comparison"))
        expected = _expected_dimensions(result, policy)
        mismatches = result.get("mismatches")
        if not isinstance(mismatches, list) or len(mismatches) > 5:
            raise ValueError(
                "verification mismatches are missing or exceed their limit"
            )
        actual: set[str] = set()
        differences = []
        for mismatch in mismatches:
            item = _object(mismatch)
            dimension = _text(item.get("dimension"))
            if dimension in actual or "original" not in item or "clone" not in item:
                raise ValueError("verification mismatch is incomplete or repeated")
            actual.add(dimension)
            differences.append(
                {
                    "dimension": dimension,
                    "before": _preview(item["original"]),
                    "after": _preview(item["clone"]),
                }
            )
        matched = _boolean(case.get("matched"))
        if (
            actual != expected
            or matched != (not expected)
            or _boolean(result.get("equivalent")) != matched
        ):
            raise ValueError("verification outcomes contradict the checks or policy")
        matched_count += matched
        if not matched and len(examples) < MAX_EXAMPLES:
            examples.append(
                {
                    "case_id": case_id,
                    "input": _preview(case["input_value"]),
                    "differences": differences,
                }
            )
    summary = _object(document.get("summary"))
    counts = {
        "cases": len(cases),
        "matched": matched_count,
        "known_mismatches": len(cases) - matched_count,
        "generated_probes": generated,
    }
    for key, expected in counts.items():
        if type(summary.get(key)) is not int or summary[key] != expected:
            raise ValueError("verification summary totals contradict its cases")
    agreement = matched_count / len(cases) if cases else 0.0
    for key in ("observed_agreement", "behavioural_confidence"):
        value = summary.get(key)
        if (
            type(value) not in (int, float)
            or not 0 <= value <= 1
            or abs(value - agreement) > 1e-12
        ):
            raise ValueError("verification summary agreement contradicts its cases")
    return {
        "cases": len(cases),
        "matched": matched_count,
        "mismatched": len(cases) - matched_count,
        "policy": policy,
        "examples": examples,
        "examples_truncated": len(cases) - matched_count > len(examples),
    }


def import_case_verification(
    case: CaseStore,
    payload: bytes,
    *,
    comparison_id: str,
    source_name: str = "verification.json",
    validate_case: Callable[[CaseStore], None] | None = None,
) -> dict[str, Any]:
    """Validate fully before atomically attaching supplied report evidence."""
    if not isinstance(comparison_id, str) or not _ENTITY_ID.fullmatch(comparison_id):
        raise ValueError("select a comparison saved in this case")
    source_name = _text(source_name, 240)
    with case.transaction():
        comparison = case.get_entity(comparison_id)
        if comparison is None or comparison.kind != "artifact-comparison":
            raise ValueError("select a comparison saved in this case")
        properties = comparison.to_dict()["properties"]
        anchors = [_object(properties.get(role)) for role in ("baseline", "candidate")]
        for anchor in anchors:
            artifact = get_case_artifact(case, str(anchor.get("artifact_id", "")))
            if artifact["properties"].get("sha256") != _digest(anchor.get("sha256")):
                raise ValueError("comparison artifact identity is unavailable")
        baseline, candidate = (anchor["sha256"] for anchor in anchors)
        parsed = parse_verification_report(
            payload,
            baseline_sha256=baseline,
            candidate_sha256=candidate,
        )
        digest = hashlib.sha256(payload).hexdigest()
        timestamp = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        binding = {
            "comparison_id": comparison_id,
            "baseline_sha256": baseline,
            "candidate_sha256": candidate,
            "document_sha256": digest,
        }
        seed = Entity(
            kind="verification-report",
            key=f"urn:resurgam:verification:{comparison_id}:{digest}",
            label=f"Supplied compatibility results: {source_name}",
            properties={
                "schema_version": REPORT_SCHEMA,
                **binding,
                **parsed,
                "basis": "supplied",
                "source_name": source_name,
            },
        )
        observation = Observation(
            collector=_COLLECTOR.name,
            version="1",
            mode="supplied",
            source_uri=f"urn:resurgam:verification:{digest}",
            retrieved_at=timestamp,
            raw_sha256=digest,
            properties={
                **binding,
                "document_bytes": len(payload),
                "source_name": source_name,
            },
        )
        relationship = Relationship(
            comparison.id,
            "has-verification-report",
            seed.id,
            binding,
        )
        batch = CollectionBatch(
            collector=_COLLECTOR,
            seed=seed,
            observation=observation,
            raw_payload=payload,
            raw_media_type="application/json",
        )

        def attach_and_validate(store: CaseStore) -> None:
            # Supplied JSON supports its test assertions and attachment, never
            # fresh claims about the existing static comparison's properties.
            store.add_relationship(relationship)
            store.link_relationship_evidence(relationship.id, observation.id)
            if validate_case is not None:
                validate_case(store)

        receipt = commit_collection_batch(
            case, batch, before_commit=attach_and_validate
        )
    return {
        "schema_version": "resurgam.verification-import.v1",
        "comparison_id": comparison_id,
        "document": {
            "sha256": digest,
            "source_name": source_name,
            "bytes": len(payload),
        },
        "counts": {key: parsed[key] for key in ("cases", "matched", "mismatched")},
        "seed": seed.to_dict(),
        "attachment_id": relationship.id,
        "collection": receipt,
    }


def comparison_verification_index(snapshot: dict[str, Any]) -> dict[str, dict]:
    """Join only explicitly attached, digest-bound supplied observations."""
    entities = {record["id"]: record for record in snapshot["entities"]}
    observations = {record["id"]: record for record in snapshot["observations"]}
    entity_evidence: dict[str, set[str]] = {}
    for link in snapshot["evidence_links"]["entities"]:
        entity_evidence.setdefault(link["entity_id"], set()).add(link["evidence_id"])
    relationship_evidence: dict[str, set[str]] = {}
    for link in snapshot["evidence_links"]["relationships"]:
        relationship_evidence.setdefault(link["relationship_id"], set()).add(
            link["evidence_id"]
        )
    by_comparison: dict[str, dict[str, dict]] = {}
    for relationship in snapshot["relationships"]:
        if relationship["predicate"] != "has-verification-report":
            continue
        comparison = entities.get(relationship["source_id"], {})
        report = entities.get(relationship["target_id"], {})
        if (
            comparison.get("kind") != "artifact-comparison"
            or report.get("kind") != "verification-report"
        ):
            continue
        properties = report.get("properties", {})
        anchors = comparison.get("properties", {})
        binding = {
            "comparison_id": comparison["id"],
            "baseline_sha256": anchors.get("baseline", {}).get("sha256"),
            "candidate_sha256": anchors.get("candidate", {}).get("sha256"),
            "document_sha256": properties.get("document_sha256"),
        }
        if (
            properties.get("schema_version") != REPORT_SCHEMA
            or not isinstance(binding["document_sha256"], str)
            or not _SHA256.fullmatch(binding["document_sha256"])
            or any(
                properties.get(key) != value
                or relationship.get("properties", {}).get(key) != value
                for key, value in binding.items()
            )
        ):
            continue
        valid_evidence = []
        for evidence_id in entity_evidence.get(
            report["id"], set()
        ) & relationship_evidence.get(relationship["id"], set()):
            observation = observations.get(evidence_id, {})
            if (
                observation.get("collector") == _COLLECTOR.name
                and observation.get("mode") == "supplied"
                and observation.get("raw_sha256") == binding["document_sha256"]
                and all(
                    observation.get("properties", {}).get(key) == value
                    for key, value in binding.items()
                )
            ):
                valid_evidence.append(evidence_id)
        if not valid_evidence:
            continue
        valid_evidence.sort()
        normalized = {
            "id": report["id"],
            "sha256": binding["document_sha256"],
            "imported_at": max(
                observations[key]["retrieved_at"] for key in valid_evidence
            ),
            "evidence_ids": valid_evidence[:4],
            **{
                key: properties[key]
                for key in (
                    "cases",
                    "matched",
                    "mismatched",
                    "policy",
                    "examples",
                    "examples_truncated",
                )
            },
        }
        indexed = by_comparison.setdefault(comparison["id"], {})
        # Re-uploading identical bytes under another filename is one supplied
        # document, not additional independent test evidence.
        previous = indexed.get(binding["document_sha256"])
        if previous is None or (normalized["imported_at"], normalized["id"]) > (
            previous["imported_at"],
            previous["id"],
        ):
            indexed[binding["document_sha256"]] = normalized
    result = {}
    for identifier, indexed in by_comparison.items():
        reports = sorted(
            indexed.values(),
            key=lambda value: (value["imported_at"], value["id"]),
            reverse=True,
        )
        if any(report["mismatched"] for report in reports):
            status = "differences-reported"
        elif any(
            report["cases"] and any(report["policy"][key] for key in _POLICY_FIELDS[:4])
            for report in reports
        ):
            status = "matches-reported"
        else:
            status = "not-tested"
        # Prefer disagreements so a newer matching subset cannot hide them.
        reports.sort(key=lambda value: not bool(value["mismatched"]))
        result[identifier] = {
            "status": status,
            "reports": reports[:MAX_REPORT_PREVIEWS],
            "total_reports": len(reports),
            "truncated": len(reports) > MAX_REPORT_PREVIEWS,
        }
    return result
