"""Deterministic, evidence-scoped comparison of two artifact analyses.

This module is deliberately pure.  It does not resolve case references, read
analysis publications, mutate a case, or execute a target.  Its caller must
provide already validated artifact and analysis records plus the observation
identifiers that support each side.  The returned document is suitable for a
later content-addressed publication step.

An observed static difference is not a vulnerability or a behavioural result.
The report therefore keeps vulnerability applicability, reachability, and
runtime behaviour as explicit, unexamined dimensions.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from resurgam._json import canonical_json, stable_digest, strict_json_loads


ARTIFACT_COMPARISON_SCHEMA = "resurgam.artifact-comparison.v2"
_CHANGE_SCHEMA = "resurgam.artifact-comparison-change.v2"
_FACT_MULTISET_SCHEMA = "resurgam.artifact-comparison-fact-multiset.v1"
_OMITTED_VALUE_SCHEMA = "resurgam.artifact-comparison-omitted-value.v1"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENTITY_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_OBSERVATION_ID = re.compile(r"observation_[0-9a-f]{64}\Z")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_MAX_CHANGES = 10_000
_MAX_TEXT_BYTES = 16 * 1024
_MAX_CHANGE_VALUE_BYTES = 4 * 1024
_MAX_RETAINED_CHANGES_BYTES = 4 * 1024 * 1024
# Operations reads decomposition receipts through a 64 MiB immutable-payload
# ceiling. Skipped archive names are provenance explaining why a member was not
# materialized, so they may intentionally violate the configured safe-path
# limit; retain only this outer receipt bound when validating them here.
_MAX_SKIPPED_MEMBER_PATH_BYTES = 64 * 1024 * 1024

_DIMENSION_ORDER = {
    "artifact": 0,
    "shipped-files": 1,
    "composition": 2,
    "static": 3,
    "container": 4,
    "mobile": 5,
    "vulnerability-applicability": 6,
    "reachability": 7,
    "behavior": 8,
}

_ARCHIVE_MEMBER_FORMATS = frozenset(
    {
        "android_apk",
        "android_app_bundle",
        "docker_image_archive",
        "gzip",
        "ios_ipa",
        "java_archive",
        "oci_image_archive",
        "python_wheel",
        "tar",
        "zip",
    }
)


@dataclass(frozen=True, slots=True)
class _Anchor:
    artifact_id: str
    analysis_id: str
    label: str
    sha256: str
    result_sha256: str
    evidence_ids: tuple[str, ...]
    observed_at: str | None
    artifact_properties: Mapping[str, Any]
    analysis_properties: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "analysis_id": self.analysis_id,
            "label": self.label,
            "sha256": self.sha256,
            "result_sha256": self.result_sha256,
            "evidence_ids": list(self.evidence_ids),
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class _Fact:
    gate: str
    dimension: str
    subject_kind: str
    subject_key: str
    subject_label: str
    # Colliding logical identities are represented as one flat, canonical
    # multiset. Keeping members separate from their rendered JSON avoids using
    # a normal record field such as ``records`` as an internal sentinel.
    members: tuple[Any, ...]


@dataclass(frozen=True, slots=True)
class _Profile:
    selected: bool
    status: str
    complete: bool
    facts: Mapping[tuple[str, str], _Fact]
    gaps: tuple[str, ...]
    # A partial profile normally suppresses every directional absence claim.
    # When incompleteness is confined to known fact kinds, unaffected fact
    # kinds may still make bounded addition/removal claims.
    directional_incomplete_kinds: frozenset[str] = frozenset()
    methodology: Mapping[str, Any] | None = None
    # Some dimensions are supported by evidence publications other than the
    # selected artifact-analysis receipt. ``None`` means use the anchor's
    # analysis evidence; a tuple is an explicit dimension-specific binding.
    evidence_ids: tuple[str, ...] | None = None
    # Ambiguous alignment can invalidate absence claims in either direction,
    # even when the opposite side has a complete source inventory.
    identity_ambiguous: bool = False


@dataclass(frozen=True, slots=True)
class _Change:
    gate: str
    record: Mapping[str, Any]


def build_artifact_comparison(
    *,
    baseline_artifact: Mapping[str, Any],
    candidate_artifact: Mapping[str, Any],
    baseline_analysis: Mapping[str, Any],
    candidate_analysis: Mapping[str, Any],
    baseline_evidence_ids: Iterable[str] = (),
    candidate_evidence_ids: Iterable[str] = (),
    baseline_observed_at: str | None = None,
    candidate_observed_at: str | None = None,
    baseline_static_documents: Mapping[str, Any] | None = None,
    candidate_static_documents: Mapping[str, Any] | None = None,
    baseline_decomposition: Mapping[str, Any] | None = None,
    candidate_decomposition: Mapping[str, Any] | None = None,
    question: str,
    created_at: str,
    max_changes: int = 2000,
) -> dict[str, Any]:
    """Build one bounded, deterministic baseline-to-candidate comparison.

    ``baseline_artifact`` and ``candidate_artifact`` are case artifact entity
    records.  The analysis arguments are their corresponding analysis entity
    records.  A caller may provide validated ``imports.json``, ``exports.json``,
    and ``functions.json`` documents to compare symbol names; this function
    never opens an analysis path itself.
    """

    _validate_text(question, "question")
    _validate_timestamp(created_at, "created_at", optional=False)
    _validate_max_changes(max_changes)
    baseline = _anchor(
        baseline_artifact,
        baseline_analysis,
        evidence_ids=baseline_evidence_ids,
        observed_at=baseline_observed_at,
        role="baseline",
    )
    candidate = _anchor(
        candidate_artifact,
        candidate_analysis,
        evidence_ids=candidate_evidence_ids,
        observed_at=candidate_observed_at,
        role="candidate",
    )

    profiles = (
        (
            "artifact",
            "Artifact identity and envelope",
            _artifact_profile(baseline),
            _artifact_profile(candidate),
        ),
        (
            "shipped-files",
            "Shipped archive members",
            _shipped_member_profile(
                baseline.artifact_properties,
                baseline_decomposition,
                "Baseline",
            ),
            _shipped_member_profile(
                candidate.artifact_properties,
                candidate_decomposition,
                "Candidate",
            ),
        ),
        (
            "composition",
            "Declared composition",
            _ecosystem_profile(baseline.analysis_properties, "Baseline"),
            _ecosystem_profile(candidate.analysis_properties, "Candidate"),
        ),
        (
            "static",
            "Static binary inventory",
            _static_profile(
                baseline.analysis_properties,
                baseline_static_documents,
                "Baseline",
            ),
            _static_profile(
                candidate.analysis_properties,
                candidate_static_documents,
                "Candidate",
            ),
        ),
        (
            "container",
            "Container metadata",
            _container_profile(baseline.analysis_properties, "Baseline"),
            _container_profile(candidate.analysis_properties, "Candidate"),
        ),
        (
            "mobile",
            "Mobile metadata",
            _mobile_profile(baseline.analysis_properties, "Baseline"),
            _mobile_profile(candidate.analysis_properties, "Candidate"),
        ),
    )

    all_changes: list[_Change] = []
    dimensions: list[dict[str, Any]] = []
    for identifier, label, before_profile, after_profile in profiles:
        before_evidence = (
            before_profile.evidence_ids
            if before_profile.evidence_ids is not None
            else baseline.evidence_ids
        )
        after_evidence = (
            after_profile.evidence_ids
            if after_profile.evidence_ids is not None
            else candidate.evidence_ids
        )
        dimension, changes = _compare_profile(
            identifier=identifier,
            label=label,
            baseline=before_profile,
            candidate=after_profile,
            baseline_evidence_ids=before_evidence,
            candidate_evidence_ids=after_evidence,
        )
        dimensions.append(dimension)
        all_changes.extend(changes)

    incomplete_supported_dimensions = tuple(
        dimension["label"]
        for dimension in dimensions
        if dimension["coverage_status"] in {"partial", "unavailable", "failed"}
    )
    failed_supported_dimensions = tuple(
        dimension["label"]
        for dimension in dimensions
        if dimension["coverage_status"] == "failed"
    )
    dimensions.extend(_unexamined_dimensions())
    all_changes.sort(key=_change_sort_key)
    observed_changes = len(all_changes)
    displayed_changes, retained_change_bytes = _bounded_changes(
        all_changes,
        max_changes=max_changes,
    )
    if observed_changes:
        disposition_status = "observed-field-delta"
        summary = (
            f"{observed_changes} scoped field delta"
            f"{'s were' if observed_changes != 1 else ' was'} observed across "
            "the compared evidence."
        )
    elif failed_supported_dimensions:
        disposition_status = "failed"
        summary = (
            "No field delta conclusion was produced because comparison failed "
            "for: " + ", ".join(failed_supported_dimensions) + "."
        )
    elif incomplete_supported_dimensions:
        disposition_status = "inconclusive"
        summary = (
            "No field delta was observed, but a negative conclusion is "
            "not supported because coverage was incomplete for: "
            + ", ".join(incomplete_supported_dimensions)
            + "."
        )
    else:
        disposition_status = "no-observed-field-delta"
        summary = "No field delta was observed within the compared fields."
    caveat = (
        "The free-text question is review context only and was not automatically "
        "adjudicated. This comparison does not establish safety, behavioral "
        "equivalence, vulnerability applicability, reachability, exploitability, "
        "or runtime behavior."
    )
    return {
        "schema_version": ARTIFACT_COMPARISON_SCHEMA,
        "question": question,
        "question_status": "context-only",
        "created_at": created_at,
        # The run is necessarily partial while the three explicit review
        # gates below remain unexamined.
        "status": "partial",
        "baseline": baseline.to_dict(),
        "candidate": candidate.to_dict(),
        "disposition": {
            "status": disposition_status,
            "summary": summary,
            "caveat": caveat,
        },
        "dimensions": dimensions,
        "changes": displayed_changes,
        "verification": None,
        "next_steps": _next_steps(
            baseline.analysis_properties,
            candidate.analysis_properties,
        ),
        "change_counts": {
            "observed": observed_changes,
            "retained": len(displayed_changes),
            "retained_serialized_bytes": retained_change_bytes,
        },
        "truncated": {"changes": len(displayed_changes) < observed_changes},
    }


def _anchor(
    artifact: Mapping[str, Any],
    analysis: Mapping[str, Any],
    *,
    evidence_ids: Iterable[str],
    observed_at: str | None,
    role: str,
) -> _Anchor:
    artifact_record = _mapping(artifact, f"{role}_artifact")
    analysis_record = _mapping(analysis, f"{role}_analysis")
    artifact_properties = _properties(artifact_record, f"{role}_artifact")
    analysis_properties = _properties(analysis_record, f"{role}_analysis")
    artifact_id = _entity_id(artifact_record.get("id"), f"{role} artifact id")
    analysis_id = _entity_id(analysis_record.get("id"), f"{role} analysis id")
    sha256 = _sha256(artifact_properties.get("sha256"), f"{role} artifact sha256")
    analysis_sha256 = _sha256(
        analysis_properties.get("artifact_sha256"),
        f"{role} analysis artifact_sha256",
    )
    if analysis_sha256 != sha256:
        raise ValueError(f"{role} analysis is not bound to its artifact digest")
    result_sha256 = _sha256(
        analysis_properties.get("result_sha256"),
        f"{role} analysis result_sha256",
    )
    label = artifact_record.get("label")
    if not isinstance(label, str) or not label.strip():
        label = f"artifact {sha256[:12]}"
    _validate_text(label, f"{role} artifact label")
    _validate_timestamp(observed_at, f"{role}_observed_at", optional=True)
    return _Anchor(
        artifact_id=artifact_id,
        analysis_id=analysis_id,
        label=label,
        sha256=sha256,
        result_sha256=result_sha256,
        evidence_ids=_evidence_ids(evidence_ids, f"{role}_evidence_ids"),
        observed_at=observed_at,
        artifact_properties=artifact_properties,
        analysis_properties=analysis_properties,
    )


def _artifact_profile(anchor: _Anchor) -> _Profile:
    properties = anchor.artifact_properties
    facts: dict[tuple[str, str], _Fact] = {}
    fields = (
        ("sha256", "Artifact content SHA-256", "artifact identity"),
        ("format", "Artifact format", "artifact envelope"),
        ("architecture", "Artifact architecture", "artifact envelope"),
        ("size", "Artifact size", "artifact envelope"),
    )
    for name, label, dimension in fields:
        if name not in properties:
            raise ValueError(f"artifact properties are missing {name}")
        value = properties[name]
        if name == "size" and (
            not isinstance(value, int) or isinstance(value, bool) or value < 0
        ):
            raise ValueError("artifact size must be a non-negative integer")
        if name == "sha256":
            _sha256(value, "artifact sha256")
        elif name in {"format", "architecture"} and value is not None:
            _validate_text(value, f"artifact {name}")
        _put_fact(
            facts,
            _Fact(
                gate="artifact",
                dimension=dimension,
                subject_kind="artifact-property",
                subject_key=name,
                subject_label=label,
                members=(_json_copy(value),),
            ),
        )
    return _Profile(True, "complete", True, facts, ())


def _shipped_member_profile(
    artifact: Mapping[str, Any],
    publication: Mapping[str, Any] | None,
    role: str,
) -> _Profile:
    """Project one verified depth-one decomposition into comparable facts."""

    artifact_format = artifact.get("format")
    if not isinstance(artifact_format, str):
        raise TypeError(f"{role} artifact format must be text")
    if artifact_format not in _ARCHIVE_MEMBER_FORMATS:
        return _Profile(
            False,
            "not-applicable",
            False,
            {},
            (f"{role} artifact is not a supported ZIP, TAR, or gzip archive.",),
        )
    if publication is None:
        return _Profile(
            True,
            "unavailable",
            False,
            {},
            (
                f"{role} has no selected, verified depth-one decomposition; "
                "run artifact decompose before comparison.",
            ),
            evidence_ids=(),
        )

    record = _mapping(publication, f"{role} decomposition publication")
    receipt = _mapping(record.get("receipt"), f"{role} decomposition receipt")
    _require_exact_keys(
        receipt,
        {
            "schema_version",
            "root_sha256",
            "analyzer",
            "archive_kind",
            "status",
            "limits",
            "counts",
            "children",
            "skipped",
            "warnings",
            "stop_reason",
        },
        f"{role} decomposition receipt",
    )
    root_sha256 = _sha256(
        receipt.get("root_sha256"),
        f"{role} decomposition root sha256",
    )
    if root_sha256 != artifact.get("sha256"):
        raise ValueError(f"{role} decomposition is not bound to its artifact")
    if receipt.get("schema_version") != "resurgam.decomposition.v1":
        raise ValueError(f"{role} decomposition has an unsupported schema")
    analyzer = _mapping(receipt.get("analyzer"), f"{role} decomposition analyzer")
    if dict(analyzer) != {"name": "archive.structure", "version": "1"}:
        raise ValueError(f"{role} decomposition analyzer is unsupported")
    status = receipt.get("status")
    if status not in {"complete", "partial", "unavailable", "failed"}:
        raise ValueError(f"{role} decomposition status is invalid")
    archive_kind = receipt.get("archive_kind")
    if archive_kind not in {"zip", "tar", None}:
        raise ValueError(f"{role} decomposition archive kind is invalid")

    limits = _validated_decomposition_limits(receipt.get("limits"), role=role)
    counts = _validated_decomposition_counts(receipt.get("counts"), role=role)
    members = _required_record_list(receipt, "children", f"{role} decomposition")
    skipped = _required_record_list(receipt, "skipped", f"{role} decomposition")
    if len(members) > 10_000 or len(skipped) > 10_000:
        raise ValueError(f"{role} decomposition exceeds 10000 member records")
    normalization = _validated_member_normalization(
        record.get("path_normalization"),
        role=role,
        max_path_bytes=limits["max_path_bytes"],
    )

    facts: dict[tuple[str, str], _Fact] = {}
    ordinals: set[int] = set()
    ordered_members: list[tuple[int, Mapping[str, Any]]] = []
    for index, member in enumerate(members):
        ordinal = member.get("ordinal")
        if (
            not isinstance(ordinal, int)
            or isinstance(ordinal, bool)
            or ordinal < 0
            or ordinal in ordinals
        ):
            raise ValueError(
                f"{role} decomposition member {index} has an invalid ordinal"
            )
        ordinals.add(ordinal)
        ordered_members.append((ordinal, member))

    for ordinal, member in sorted(ordered_members, key=lambda item: item[0]):
        _require_exact_keys(
            member,
            {
                "ordinal",
                "member_path",
                "depth",
                "declared_size",
                "compressed_size",
                "artifact",
            },
            f"{role} decomposition member {ordinal}",
        )
        member_path = member.get("member_path")
        _validate_member_path(
            member_path,
            role=role,
            max_bytes=limits["max_path_bytes"],
        )
        assert isinstance(member_path, str)
        if member.get("depth") != 1:
            raise ValueError(f"{role} decomposition member {ordinal} is not depth one")
        identity, label = _member_identity(member_path, normalization)
        member_artifact = _mapping(
            member.get("artifact"),
            f"{role} decomposition member {ordinal} artifact",
        )
        _require_exact_keys(
            member_artifact,
            {
                "sha256",
                "size",
                "format",
                "media_type",
                "architecture",
                "identification",
            },
            f"{role} decomposition member {ordinal} artifact",
        )
        digest = _sha256(
            member_artifact.get("sha256"),
            f"{role} decomposition member {ordinal} sha256",
        )
        size = member_artifact.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(
                f"{role} decomposition member {ordinal} has an invalid size"
            )
        if member.get("declared_size") != size:
            raise ValueError(
                f"{role} decomposition member {ordinal} size does not match"
            )
        if size > limits["max_member_bytes"]:
            raise ValueError(
                f"{role} decomposition member {ordinal} exceeds its byte limit"
            )
        compressed_size = member.get("compressed_size")
        if archive_kind == "zip" and (
            not isinstance(compressed_size, int)
            or isinstance(compressed_size, bool)
            or compressed_size < 0
        ):
            raise ValueError(
                f"{role} decomposition member {ordinal} compressed size is invalid"
            )
        if archive_kind == "tar" and compressed_size is not None:
            raise ValueError(
                f"{role} TAR decomposition member {ordinal} has a compressed size"
            )
        for field in ("format", "media_type"):
            _validate_text(
                member_artifact.get(field),
                f"{role} decomposition member {ordinal} {field}",
            )
        architecture = member_artifact.get("architecture")
        if architecture is not None:
            _validate_text(
                architecture,
                f"{role} decomposition member {ordinal} architecture",
            )
        if not isinstance(member_artifact.get("identification"), Mapping):
            raise TypeError(
                f"{role} decomposition member {ordinal} identification must be an object"
            )
        value = {
            "sha256": digest,
            "size": size,
            "format": _json_copy(member_artifact.get("format")),
            "media_type": _json_copy(member_artifact.get("media_type")),
            "architecture": _json_copy(member_artifact.get("architecture")),
        }
        _put_fact(
            facts,
            _Fact(
                gate="shipped-files",
                dimension="shipped file content",
                subject_kind="shipped-file",
                subject_key=identity,
                subject_label=label,
                members=(value,),
            ),
        )

    if normalization["kind"] == "python-wheel":
        root_prefix = str(normalization["dist_info_root"]) + "/"
        if not any(
            isinstance(member.get("member_path"), str)
            and str(member["member_path"]).startswith(root_prefix)
            for member in members
        ):
            raise ValueError(f"{role} wheel normalization root has no shipped members")

    for index, skipped_member in enumerate(skipped):
        _require_exact_keys(
            skipped_member,
            {"ordinal", "member_path", "reason", "declared_size"},
            f"{role} skipped decomposition member {index}",
        )
        ordinal = skipped_member.get("ordinal")
        if (
            not isinstance(ordinal, int)
            or isinstance(ordinal, bool)
            or ordinal < 0
            or ordinal in ordinals
        ):
            raise ValueError(
                f"{role} skipped decomposition member {index} has an invalid ordinal"
            )
        ordinals.add(ordinal)
        _validate_skipped_member_path(
            skipped_member.get("member_path"),
            role=role,
        )
        _validate_text(
            skipped_member.get("reason"),
            f"{role} skipped decomposition member reason",
        )
        declared_size = skipped_member.get("declared_size")
        if declared_size is not None and (
            not isinstance(declared_size, int)
            or isinstance(declared_size, bool)
            or declared_size < 0
        ):
            raise ValueError(f"{role} skipped decomposition member size is invalid")

    emitted_bytes = sum(
        int(member["artifact"]["size"])
        for member in members
        if isinstance(member.get("artifact"), Mapping)
    )
    if counts["children_emitted"] != len(members):
        raise ValueError(f"{role} decomposition child count is inconsistent")
    if counts["members_skipped"] != len(skipped):
        raise ValueError(f"{role} decomposition skipped count is inconsistent")
    if counts["total_emitted_bytes"] != emitted_bytes:
        raise ValueError(f"{role} decomposition emitted bytes are inconsistent")
    if counts["entries_seen"] > limits["max_entries"]:
        raise ValueError(f"{role} decomposition exceeded its entry limit")
    if counts["regular_entries_seen"] > counts["entries_seen"]:
        raise ValueError(f"{role} decomposition regular-entry count is inconsistent")
    if len(members) + len(skipped) > counts["entries_seen"]:
        raise ValueError(f"{role} decomposition member counts are inconsistent")
    if ordinals and max(ordinals) >= counts["entries_seen"]:
        raise ValueError(f"{role} decomposition ordinal exceeds entries seen")
    if emitted_bytes > limits["max_total_bytes"]:
        raise ValueError(f"{role} decomposition emitted bytes exceed its limit")

    warnings = receipt.get("warnings")
    if not isinstance(warnings, Sequence) or isinstance(warnings, (str, bytes)):
        raise TypeError(f"{role} decomposition warnings must be an array")
    if len(warnings) > 10_000:
        raise ValueError(f"{role} decomposition warnings exceed 10000 entries")
    for warning in warnings:
        _validate_text(warning, f"{role} decomposition warning")
    stop_reason = receipt.get("stop_reason")
    gaps: set[str] = set()
    if skipped:
        reasons = sorted(
            {
                str(item.get("reason"))
                for item in skipped
                if isinstance(item.get("reason"), str) and item.get("reason")
            }
        )
        rendered_reasons = ", ".join(reasons[:8]) or "unspecified reasons"
        gaps.add(
            f"{role} decomposition skipped {len(skipped)} member(s): "
            f"{rendered_reasons}."
        )
    if isinstance(stop_reason, str) and stop_reason:
        gaps.add(f"{role} decomposition stopped because of {stop_reason}.")
    elif stop_reason is not None:
        raise TypeError(f"{role} decomposition stop reason must be text or null")
    if status == "complete" and (
        archive_kind not in {"zip", "tar"} or skipped or stop_reason is not None
    ):
        raise ValueError(f"{role} complete decomposition has incomplete signals")
    if status == "partial" and (
        archive_kind not in {"zip", "tar"} or not (skipped or stop_reason)
    ):
        raise ValueError(f"{role} partial decomposition lacks a bounded gap")
    if status == "failed" and stop_reason is None:
        raise ValueError(f"{role} failed decomposition lacks a stop reason")
    if status == "unavailable" and (
        archive_kind is not None
        or members
        or skipped
        or stop_reason != "not-a-supported-archive"
        or any(counts.values())
    ):
        raise ValueError(f"{role} unavailable decomposition is inconsistent")
    complete = status == "complete"
    evidence_ids = _evidence_ids(
        record.get("evidence_ids", ()),
        f"{role} decomposition evidence_ids",
    )
    if not evidence_ids:
        raise ValueError(f"{role} decomposition has no verified evidence")
    if len(evidence_ids) > 32:
        raise ValueError(f"{role} decomposition evidence exceeds 32 observations")
    methodology = _validated_methodology(
        record.get("methodology"),
        f"{role} shipped-files comparison methodology",
    )
    expected_methodology = _decomposition_methodology(receipt)
    if methodology != expected_methodology:
        raise ValueError(
            f"{role} shipped-files methodology is not bound to its receipt"
        )
    return _Profile(
        True,
        str(status),
        complete,
        facts,
        _bounded_gaps(gaps),
        methodology=methodology,
        evidence_ids=evidence_ids,
    )


def _member_identity(
    member_path: str,
    normalization: Mapping[str, Any],
) -> tuple[str, str]:
    if normalization["kind"] == "python-wheel":
        root = str(normalization["dist_info_root"])
        prefix = root + "/"
        if member_path.startswith(prefix):
            relative = member_path[len(prefix) :]
            distribution = str(normalization["distribution"])
            return (
                f"wheel-dist-info:{canonical_json(distribution)}:{relative}",
                f"{distribution}-<version>.dist-info/{relative}",
            )
    return f"archive-path:{member_path}", member_path


def _validated_decomposition_limits(value: Any, *, role: str) -> dict[str, Any]:
    record = _mapping(value, f"{role} decomposition limits")
    _require_exact_keys(
        record,
        {
            "max_depth",
            "max_entries",
            "max_member_bytes",
            "max_total_bytes",
            "max_path_bytes",
            "max_expansion_ratio",
            "timeout_seconds",
        },
        f"{role} decomposition limits",
    )
    for name in (
        "max_depth",
        "max_entries",
        "max_member_bytes",
        "max_total_bytes",
        "max_path_bytes",
    ):
        item = record[name]
        if not isinstance(item, int) or isinstance(item, bool) or item < 1:
            raise ValueError(f"{role} decomposition limit {name} is invalid")
    for name in ("max_expansion_ratio", "timeout_seconds"):
        item = record[name]
        if (
            not isinstance(item, (int, float))
            or isinstance(item, bool)
            or not math.isfinite(float(item))
            or item <= 0
        ):
            raise ValueError(f"{role} decomposition limit {name} is invalid")
    if record["max_depth"] != 1:
        raise ValueError(f"{role} decomposition must be depth one")
    return dict(record)


def _validated_decomposition_counts(value: Any, *, role: str) -> dict[str, int]:
    record = _mapping(value, f"{role} decomposition counts")
    _require_exact_keys(
        record,
        {
            "entries_seen",
            "regular_entries_seen",
            "children_emitted",
            "members_skipped",
            "total_emitted_bytes",
        },
        f"{role} decomposition counts",
    )
    result: dict[str, int] = {}
    for name, item in record.items():
        if not isinstance(item, int) or isinstance(item, bool) or item < 0:
            raise ValueError(f"{role} decomposition count {name} is invalid")
        result[name] = item
    return result


def _validated_member_normalization(
    value: Any,
    *,
    role: str,
    max_path_bytes: int,
) -> dict[str, Any]:
    record = _mapping(value, f"{role} decomposition path normalization")
    kind = record.get("kind")
    if kind == "none":
        _require_exact_keys(
            record,
            {"kind"},
            f"{role} decomposition path normalization",
        )
        return {"kind": "none"}
    if kind != "python-wheel":
        raise ValueError(f"{role} decomposition path normalization kind is invalid")
    _require_exact_keys(
        record,
        {"kind", "distribution", "dist_info_root"},
        f"{role} decomposition path normalization",
    )
    distribution = record.get("distribution")
    root = record.get("dist_info_root")
    _validate_text(distribution, f"{role} wheel distribution")
    assert isinstance(distribution, str)
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", distribution):
        raise ValueError(f"{role} wheel distribution is not canonical")
    _validate_member_path(root, role=role, max_bytes=max_path_bytes)
    assert isinstance(root, str)
    if "/" in root or not root.endswith(".dist-info"):
        raise ValueError(f"{role} wheel dist-info root is invalid")
    wheel_distribution = re.sub(r"[-_.]+", "_", distribution).lower()
    if not root[:-10].lower().startswith(wheel_distribution + "-"):
        raise ValueError(f"{role} wheel dist-info root does not match its distribution")
    return {
        "kind": "python-wheel",
        "distribution": distribution,
        "dist_info_root": root,
    }


def _decomposition_methodology(receipt: Mapping[str, Any]) -> Mapping[str, Any]:
    limits = _mapping(receipt.get("limits"), "decomposition methodology limits")
    analyzer = _mapping(
        receipt.get("analyzer"),
        "decomposition methodology analyzer",
    )
    method = {
        "schema_version": "resurgam.decomposition-comparison-methodology.v1",
        "receipt_schema_version": receipt.get("schema_version"),
        "dimension": "shipped-files",
        "analyzer": _json_copy(analyzer),
        "archive_kind": receipt.get("archive_kind"),
        "limits": _json_copy(limits),
    }
    return {
        "sha256": stable_digest(method),
        "analyzers": [
            {
                "name": analyzer.get("name"),
                "version": analyzer.get("version"),
                "tool_sha256": None,
                "limits_sha256": stable_digest(limits),
            }
        ],
    }


def _validate_member_path(
    member_path: Any,
    *,
    role: str,
    max_bytes: int,
) -> None:
    if not isinstance(member_path, str):
        raise TypeError(f"{role} decomposition member path must be text")
    if not member_path or "\x00" in member_path:
        raise ValueError(f"{role} decomposition member path is invalid")
    try:
        encoded = member_path.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(
            f"{role} decomposition member path contains invalid text"
        ) from error
    if len(encoded) > max_bytes:
        raise ValueError(f"{role} decomposition member path exceeds {max_bytes} bytes")
    if "\\" in member_path:
        raise ValueError(f"{role} decomposition member path contains a backslash")
    if member_path.startswith("/") or _WINDOWS_DRIVE.match(member_path):
        raise ValueError(f"{role} decomposition member path is absolute")
    if any(part in {"", ".", ".."} for part in member_path.split("/")):
        raise ValueError(f"{role} decomposition member path is ambiguous")


def _validate_skipped_member_path(value: Any, *, role: str) -> None:
    """Validate opaque skipped-member provenance without treating it as safe."""

    if not isinstance(value, str):
        raise TypeError(f"{role} skipped decomposition member path must be text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(
            f"{role} skipped decomposition member path contains invalid text"
        ) from error
    if len(encoded) > _MAX_SKIPPED_MEMBER_PATH_BYTES:
        raise ValueError(
            f"{role} skipped decomposition member path exceeds receipt bounds"
        )


def _ecosystem_profile(
    analysis: Mapping[str, Any],
    role: str,
) -> _Profile:
    raw = analysis.get("ecosystem")
    if not isinstance(raw, Mapping) or raw.get("selected") is not True:
        reason = raw.get("reason") if isinstance(raw, Mapping) else None
        gap = (
            str(reason)
            if isinstance(reason, str) and reason
            else (f"{role} ecosystem analysis was not selected.")
        )
        return _Profile(False, "not-applicable", False, {}, (gap,))
    record = _mapping(raw, f"{role} ecosystem summary")
    gaps = _profile_gaps(record, role, "ecosystem")
    complete = _profile_complete(record)
    manifest_paths: dict[str, str] = {}
    original_paths: dict[str, str] = {}
    canonical_sources: dict[str, set[str]] = {}
    manifests = _record_list(record, "manifests", f"{role} ecosystem")
    for index, manifest in enumerate(manifests):
        identifier = manifest.get("id")
        path = manifest.get("path")
        if isinstance(identifier, str) and isinstance(path, str) and path:
            canonical = _stable_manifest_path(manifest, path)
            manifest_paths[identifier] = canonical
            original_paths[identifier] = path
            canonical_sources.setdefault(canonical, set()).add(path)
        else:
            gaps.add(f"{role} manifest record {index} lacked a stable path mapping.")
    collisions = {
        canonical
        for canonical, sources in canonical_sources.items()
        if len(sources) > 1
    }
    if collisions:
        # Two releases/distributions in one archive must not be collapsed into
        # one logical manifest. Retain their original identities and suppress
        # absence claims because cross-release alignment is ambiguous.
        gaps.add(
            f"{role} wheel manifest path normalization was ambiguous; "
            "original paths were retained for colliding identities."
        )
        manifest_paths = {
            identifier: original_paths[identifier]
            if canonical in collisions
            else canonical
            for identifier, canonical in manifest_paths.items()
        }

    facts: dict[tuple[str, str], _Fact] = {}
    _ecosystem_facts(
        facts,
        record,
        manifest_paths=manifest_paths,
        gaps=gaps,
        role=role,
    )
    return _Profile(
        True,
        str(record.get("status", "partial")),
        complete and not gaps,
        facts,
        _bounded_gaps(gaps),
        methodology=_analysis_methodology(analysis, "composition", role),
        identity_ambiguous=bool(collisions),
    )


def _ecosystem_facts(
    facts: dict[tuple[str, str], _Fact],
    record: Mapping[str, Any],
    *,
    manifest_paths: Mapping[str, str],
    gaps: set[str],
    role: str,
) -> None:
    specifications = (
        ("packages", "declared packages", "package"),
        ("dependencies", "dependency declarations", "dependency-declaration"),
        ("locked_packages", "locked packages", "locked-package"),
        ("scripts", "package scripts", "package-script"),
        ("entry_points", "entry points", "package-entry-point"),
        ("technologies", "technology signals", "technology"),
    )
    for collection, dimension, subject_kind in specifications:
        for index, item in enumerate(
            _record_list(record, collection, f"{role} ecosystem")
        ):
            manifest_path = _manifest_path(
                item,
                manifest_paths,
                gaps=gaps,
                role=role,
                collection=collection,
                index=index,
            )
            identity, label = _ecosystem_identity(
                collection,
                item,
                manifest_path,
                index,
            )
            value = {
                key: _json_copy(item[key])
                for key in sorted(item)
                if key != "manifest_id"
            }
            value["manifest_path"] = manifest_path
            _put_fact(
                facts,
                _Fact(
                    gate="composition",
                    dimension=dimension,
                    subject_kind=subject_kind,
                    subject_key=identity,
                    subject_label=label,
                    members=(value,),
                ),
            )


def _ecosystem_identity(
    collection: str,
    item: Mapping[str, Any],
    manifest_path: str,
    index: int,
) -> tuple[str, str]:
    if collection in {"packages", "dependencies", "locked_packages"}:
        name = _first_text(item, "canonical_name", "raw_name", "purl")
        ecosystem = _first_text(item, "ecosystem") or "unknown"
        purl = _first_text(item, "purl") or f"{ecosystem}:{name or index}"
        qualifiers: tuple[Any, ...]
        if collection == "dependencies":
            qualifiers = (item.get("scope"), item.get("source_field"))
        elif collection == "locked_packages":
            qualifiers = (item.get("install_path"),)
        else:
            qualifiers = ()
        suffix = ":".join(canonical_json(value) for value in qualifiers)
        key = f"{manifest_path}|{purl}" + (f"|{suffix}" if suffix else "")
        return key, name or purl
    if collection in {"scripts", "entry_points"}:
        group = _first_text(item, "group", "kind") or collection
        name = _first_text(item, "name") or str(index)
        kind = _first_text(item, "kind") or collection
        return f"{manifest_path}|{kind}|{group}|{name}", f"{group}:{name}"
    technology = _first_text(item, "technology") or f"technology-{index}"
    category = _first_text(item, "category") or "unspecified"
    return f"{manifest_path}|{technology}|{category}", technology


def _stable_manifest_path(manifest: Mapping[str, Any], path: str) -> str:
    """Remove release-version churn from a manifest's comparison identity.

    Wheel metadata lives below ``distribution-version.dist-info``.  Keeping
    that directory verbatim turns a normal version update into remove/add
    noise for every unchanged dependency.  The exact source path remains in
    the immutable analysis publication; the comparison identity uses a stable
    placeholder only for recognised wheel metadata kinds.
    """

    kind = manifest.get("kind")
    if kind == "python-entry-points":
        parts = path.split("/")
        if len(parts) < 2 or parts[-1] != "entry_points.txt":
            return path
        root = parts[-2]
        if not root.endswith(".dist-info"):
            return path
        distribution, separator, version = root[: -len(".dist-info")].rpartition("-")
        if not separator or not distribution or not version:
            return path
        # Entry-point names alone do not identify their distribution. Keep
        # that identity while removing only the release-directory version.
        parts[-2] = f"{distribution}-<version>.dist-info"
        return "/".join(parts)
    if not isinstance(kind, str) or not kind.startswith("python-wheel-"):
        return path
    return "/".join(
        "<distribution>.dist-info" if part.endswith(".dist-info") else part
        for part in path.split("/")
    )


def _static_profile(
    analysis: Mapping[str, Any],
    documents: Mapping[str, Any] | None,
    role: str,
) -> _Profile:
    inventory = analysis.get("inventory")
    if not isinstance(inventory, Mapping):
        return _Profile(
            True,
            "unavailable",
            False,
            {},
            (f"{role} static inventory was unavailable.",),
        )
    facts: dict[tuple[str, str], _Fact] = {}
    excluded = {"schema_version", "path", "sha256", "size", "format", "architecture"}
    for name in sorted(inventory):
        if name in excluded:
            continue
        _put_fact(
            facts,
            _Fact(
                gate="static",
                dimension="static inventory",
                subject_kind="binary-property",
                subject_key=name,
                subject_label=name.replace("_", " "),
                members=(_json_copy(inventory[name]),),
            ),
        )

    analysis_status, inventory_complete, gaps = _static_analysis_coverage(
        analysis,
        role,
    )
    capabilities = inventory.get("capabilities")
    symbols_available = (
        isinstance(capabilities, Mapping) and capabilities.get("symbols") is True
    )
    symbol_kinds = frozenset({"native-import", "native-export", "native-function"})
    documents_complete = symbols_available and documents is not None
    if not symbols_available:
        gaps.add(
            f"{role} static inventory did not establish symbol extraction capability."
        )
    elif documents is None:
        gaps.add(f"{role} import, export, and function documents were not supplied.")
    else:
        for document_name, list_name, subject_kind, dimension in (
            ("imports.json", "imports", "native-import", "imports"),
            ("exports.json", "exports", "native-export", "exports"),
            ("functions.json", "functions", "native-function", "functions"),
        ):
            records, complete = _static_records(
                documents,
                document_name,
                list_name,
                role,
            )
            documents_complete = documents_complete and complete
            if not complete:
                gaps.add(f"{role} {document_name} was unavailable or incomplete.")
            for item in records:
                name = item.get("name") if isinstance(item, Mapping) else None
                if not isinstance(name, str) or not name:
                    continue
                _put_fact(
                    facts,
                    _Fact(
                        gate="static",
                        dimension=dimension,
                        subject_kind=subject_kind,
                        subject_key=name,
                        subject_label=name,
                        # Addresses are deliberately excluded: this first
                        # comparison is about recovered symbol names, not
                        # relocation-sensitive coordinates.
                        members=({"name": name},),
                    ),
                )
    complete = inventory_complete and documents_complete
    profile_status = (
        "complete"
        if complete
        else ("failed" if analysis_status == "failed" else "partial")
    )
    return _Profile(
        True,
        profile_status,
        complete,
        facts,
        _bounded_gaps(gaps),
        # Missing symbol support/documents only make symbol absence uncertain.
        # Analyzer warnings or incomplete execution make every static absence
        # uncertain and therefore leave this set empty (the conservative
        # global fallback in ``_can_claim_absence``).
        symbol_kinds if inventory_complete and not documents_complete else frozenset(),
        _analysis_methodology(analysis, "static", role),
    )


def _static_analysis_coverage(
    analysis: Mapping[str, Any],
    role: str,
) -> tuple[str, bool, set[str]]:
    results = analysis.get("analyzer_results")
    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)):
        return (
            "partial",
            False,
            {f"{role} static analyzer receipt was unavailable."},
        )

    matches: list[Mapping[str, Any]] = []
    malformed = False
    for result in results:
        if not isinstance(result, Mapping):
            malformed = True
            continue
        requested = result.get("requested_capabilities")
        if not isinstance(requested, Sequence) or isinstance(requested, (str, bytes)):
            continue
        if "artifact.static-inventory" in requested:
            matches.append(result)
    if not matches:
        return (
            "partial",
            False,
            {f"{role} static analyzer receipt was unavailable."},
        )

    gaps: set[str] = set()
    complete = not malformed
    failed = False
    for result in matches:
        status = result.get("status")
        completed = result.get("completed_capabilities")
        completed_static = (
            isinstance(completed, Sequence)
            and not isinstance(completed, (str, bytes))
            and "artifact.static-inventory" in completed
        )
        if status != "complete" or not completed_static:
            complete = False
            failed = failed or status == "failed"
            gaps.add(
                f"{role} static analyzer status was "
                f"{status if isinstance(status, str) and status else 'unknown'}."
            )
        warnings = result.get("warnings")
        if isinstance(warnings, Sequence) and not isinstance(warnings, (str, bytes)):
            for warning in warnings:
                if isinstance(warning, str) and warning:
                    complete = False
                    gaps.add(f"{role} static analyzer warning: {warning}")
        else:
            complete = False
            gaps.add(f"{role} static analyzer warnings were malformed.")
    if malformed:
        gaps.add(f"{role} static analyzer receipts were malformed.")
    return (
        "complete" if complete else ("failed" if failed else "partial"),
        complete,
        gaps,
    )


def _analysis_methodology(
    analysis: Mapping[str, Any],
    dimension: str,
    role: str,
) -> Mapping[str, Any] | None:
    """Return a bounded fingerprint derived from an already verified receipt.

    Aggregate analysis configuration hashes are intentionally unsuitable here:
    their request/plan material is bound to the artifact digest.  Operations
    instead supplies a semantic, per-dimension fingerprint with those
    artifact-bound fields removed.
    """

    root = analysis.get("comparison_methodologies")
    if root is None:
        return None
    if not isinstance(root, Mapping):
        raise TypeError(f"{role} comparison methodologies must be an object")
    raw = root.get(dimension)
    if raw is None:
        return None
    return _validated_methodology(
        raw,
        f"{role} {dimension} comparison methodology",
    )


def _validated_methodology(value: Any, field_name: str) -> Mapping[str, Any]:
    record = _mapping(value, field_name)
    digest = _sha256(
        record.get("sha256"),
        f"{field_name} sha256",
    )
    analyzers_raw = record.get("analyzers")
    if not isinstance(analyzers_raw, Sequence) or isinstance(
        analyzers_raw, (str, bytes)
    ):
        raise TypeError(f"{field_name} analyzers must be a list")
    if len(analyzers_raw) > 32:
        raise ValueError(f"{field_name} exceeds 32 analyzers")
    analyzers: list[dict[str, Any]] = []
    for index, value in enumerate(analyzers_raw):
        analyzer = _mapping(value, f"{field_name} analyzer {index}")
        name = analyzer.get("name")
        version = analyzer.get("version")
        _validate_text(name, f"{field_name} analyzer name")
        _validate_text(version, f"{field_name} analyzer version")
        tool_sha256 = analyzer.get("tool_sha256")
        if tool_sha256 is not None:
            tool_sha256 = _sha256(tool_sha256, f"{field_name} tool sha256")
        limits_sha256 = _sha256(
            analyzer.get("limits_sha256"),
            f"{field_name} limits sha256",
        )
        analyzers.append(
            {
                "name": name,
                "version": version,
                "tool_sha256": tool_sha256,
                "limits_sha256": limits_sha256,
            }
        )
    analyzers.sort(key=canonical_json)
    return {"sha256": digest, "analyzers": analyzers}


def _container_profile(
    analysis: Mapping[str, Any],
    role: str,
) -> _Profile:
    raw = analysis.get("container")
    if not isinstance(raw, Mapping) or raw.get("selected") is not True:
        reason = raw.get("reason") if isinstance(raw, Mapping) else None
        return _Profile(
            False,
            "not-applicable",
            False,
            {},
            (
                str(reason)
                if isinstance(reason, str) and reason
                else f"{role} container analysis was not selected.",
            ),
        )
    record = _mapping(raw, f"{role} container summary")
    gaps = _profile_gaps(record, role, "container")
    facts: dict[tuple[str, str], _Fact] = {}
    if "layout_version" in record:
        _put_fact(
            facts,
            _Fact(
                "container",
                "container metadata",
                "container-property",
                "layout-version",
                "Container layout version",
                (_json_copy(record["layout_version"]),),
            ),
        )
    images = _record_list(record, "images", f"{role} container")
    for index, image in enumerate(images):
        references = image.get("references")
        references = (
            references
            if isinstance(references, Sequence)
            and not isinstance(references, (str, bytes))
            else ()
        )
        first_reference = next(
            (value for value in references if isinstance(value, str) and value),
            None,
        )
        reference_identity = _container_reference_identity(first_reference)
        image_digest = _first_text(image, "image_digest")
        analyzer_id = _first_text(image, "id")
        if reference_identity is not None:
            base_identity = f"reference:{reference_identity}"
        elif image_digest is not None:
            base_identity = f"digest:{image_digest}"
        elif analyzer_id is not None:
            base_identity = f"id:{analyzer_id}"
        else:
            base_identity = f"unstable-index:{index}"
            gaps.add(
                f"{role} container image {index} lacked a stable reference, "
                "image digest, or analyzer identifier."
            )
        platform_identity = _container_platform_identity(image)
        identity = f"{base_identity}|platform:{platform_identity}"
        label = first_reference or f"container image {index + 1}"
        image_value = {
            key: _json_copy(image[key])
            for key in sorted(image)
            if key not in {"id", "layers"}
        }
        _put_fact(
            facts,
            _Fact(
                "container",
                "container images",
                "container-image",
                identity,
                label,
                (image_value,),
            ),
        )
        layers = image.get("layers")
        if not isinstance(layers, Sequence) or isinstance(layers, (str, bytes)):
            gaps.add(f"{role} container image {index} lacked a layer list.")
            continue
        digest_occurrences: dict[str, int] = {}
        layer_sequence: list[str] = []
        for layer_index, layer in enumerate(layers):
            if not isinstance(layer, Mapping):
                gaps.add(f"{role} container layer {layer_index} was malformed.")
                continue
            ordinal = layer.get("ordinal")
            ordinal = (
                ordinal
                if isinstance(ordinal, int) and not isinstance(ordinal, bool)
                else layer_index
            )
            digest = layer.get("digest")
            if isinstance(digest, str) and digest:
                layer_sequence.append(digest)
                occurrence = digest_occurrences.get(digest, 0) + 1
                digest_occurrences[digest] = occurrence
                layer_identity = f"{identity}|digest:{digest}|occurrence:{occurrence}"
                layer_label = f"{label} layer {digest[:24]}"
            else:
                layer_sequence.append(f"unknown-layer:{layer_index}")
                layer_identity = f"{identity}|ordinal:{ordinal}"
                layer_label = f"{label} layer {ordinal}"
            _put_fact(
                facts,
                _Fact(
                    "container",
                    "container layers",
                    "container-layer",
                    layer_identity,
                    layer_label,
                    (
                        {
                            key: _json_copy(layer[key])
                            for key in sorted(layer)
                            if key != "ordinal"
                        },
                    ),
                ),
            )
        _put_fact(
            facts,
            _Fact(
                "container",
                "container layer order",
                "container-layer-sequence",
                f"{identity}|layer-sequence",
                f"{label} layer order",
                ({"digests": layer_sequence},),
            ),
        )
    return _Profile(
        True,
        str(record.get("status", "partial")),
        _profile_complete(record) and not gaps,
        facts,
        _bounded_gaps(gaps),
        methodology=_analysis_methodology(analysis, "container", role),
    )


def _mobile_profile(
    analysis: Mapping[str, Any],
    role: str,
) -> _Profile:
    raw = analysis.get("mobile")
    if not isinstance(raw, Mapping) or raw.get("selected") is not True:
        reason = raw.get("reason") if isinstance(raw, Mapping) else None
        return _Profile(
            False,
            "not-applicable",
            False,
            {},
            (
                str(reason)
                if isinstance(reason, str) and reason
                else f"{role} mobile analysis was not selected.",
            ),
        )
    record = _mapping(raw, f"{role} mobile summary")
    gaps = _profile_gaps(record, role, "mobile")
    facts: dict[tuple[str, str], _Fact] = {}
    application = record.get("application")
    if isinstance(application, Mapping):
        app_label = (
            _first_text(
                application,
                "display_name",
                "name",
                "bundle_id",
            )
            or "mobile application"
        )
        for name in sorted(application):
            _put_fact(
                facts,
                _Fact(
                    "mobile",
                    "mobile application metadata",
                    "mobile-application-property",
                    f"application:{name}",
                    f"{app_label}: {name.replace('_', ' ')}",
                    (_json_copy(application[name]),),
                ),
            )
    else:
        gaps.add(f"{role} mobile summary lacked application metadata.")
    security = record.get("security")
    if isinstance(security, Mapping):
        for name in sorted(security):
            _put_fact(
                facts,
                _Fact(
                    "mobile",
                    "mobile security metadata",
                    "mobile-security-property",
                    f"security:{name}",
                    name.replace("_", " "),
                    (_json_copy(security[name]),),
                ),
            )
    else:
        gaps.add(f"{role} mobile summary lacked security metadata.")

    for collection, subject_kind, dimension in (
        ("extensions", "mobile-extension", "mobile extensions"),
        ("frameworks", "embedded-component", "mobile frameworks"),
        ("native_libraries", "embedded-component", "native libraries"),
        ("dex_files", "embedded-component", "DEX files"),
        ("android_modules", "android-module", "Android modules"),
    ):
        for index, item in enumerate(
            _record_list(record, collection, f"{role} mobile")
        ):
            identity = _first_text(item, "bundle_id", "path", "name")
            evidence = item.get("evidence")
            if identity is None and isinstance(evidence, Mapping):
                identity = _first_text(evidence, "path", "sha256")
            if identity is None:
                identity = f"unstable-index:{collection}:{index}"
                gaps.add(
                    f"{role} {collection} record {index} lacked a stable identity."
                )
            _put_fact(
                facts,
                _Fact(
                    "mobile",
                    dimension,
                    subject_kind,
                    f"{collection}:{identity}",
                    identity,
                    (_json_copy(item),),
                ),
            )
    return _Profile(
        True,
        str(record.get("status", "partial")),
        _profile_complete(record) and not gaps,
        facts,
        _bounded_gaps(gaps),
        methodology=_analysis_methodology(analysis, "mobile", role),
    )


def _compare_profile(
    *,
    identifier: str,
    label: str,
    baseline: _Profile,
    candidate: _Profile,
    baseline_evidence_ids: tuple[str, ...],
    candidate_evidence_ids: tuple[str, ...],
) -> tuple[dict[str, Any], list[_Change]]:
    evidence_ids = tuple(sorted({*baseline_evidence_ids, *candidate_evidence_ids}))
    gaps = {*baseline.gaps, *candidate.gaps}
    changes: list[_Change] = []
    if identifier == "artifact":
        methodology_status = "direct"
        methodology_compatible = True
    elif not baseline.selected and not candidate.selected:
        methodology_status = "not-applicable"
        methodology_compatible = False
    elif not baseline.selected or not candidate.selected:
        methodology_status = "unavailable"
        methodology_compatible = False
    elif baseline.methodology is None or candidate.methodology is None:
        methodology_status = "unavailable"
        methodology_compatible = False
        gaps.add(
            "A verified methodology fingerprint was unavailable on at least one "
            "side; directional absence claims were suppressed."
        )
    elif baseline.methodology["sha256"] != candidate.methodology["sha256"]:
        methodology_status = "incompatible"
        methodology_compatible = False
        gaps.add(
            "Analyzer, tool, semantic configuration, capability, or limit "
            "fingerprints differ; directional absence claims were suppressed."
        )
    else:
        methodology_status = "comparable"
        methodology_compatible = True
    if not baseline.selected and not candidate.selected:
        change_status = "not-compared"
        coverage_status = "not-applicable"
    elif not baseline.selected or not candidate.selected:
        change_status = "not-compared"
        coverage_status = "unavailable"
        gaps.add(
            "The dimension was selected on only one side, so no directional "
            "absence claim was made."
        )
    elif baseline.status == "unavailable" or candidate.status == "unavailable":
        change_status = "not-compared"
        coverage_status = "unavailable"
        gaps.add("At least one required evidence publication was unavailable.")
    elif baseline.status == "failed" or candidate.status == "failed":
        change_status = "failed"
        coverage_status = "failed"
        gaps.add("At least one source analysis failed.")
    else:
        changes = _diff_facts(
            baseline.facts,
            candidate.facts,
            baseline_evidence_ids=baseline_evidence_ids,
            candidate_evidence_ids=candidate_evidence_ids,
            baseline_profile=baseline,
            candidate_profile=candidate,
            allow_directional_absence=(
                methodology_compatible
                and not baseline.identity_ambiguous
                and not candidate.identity_ambiguous
            ),
        )
        if not baseline.complete:
            gaps.add(
                "Baseline coverage was incomplete; uncertain candidate-only "
                "facts were not classified as additions."
            )
        if not candidate.complete:
            gaps.add(
                "Candidate coverage was incomplete; uncertain baseline-only "
                "facts were not classified as removals."
            )
        coverage_status = (
            "complete"
            if baseline.complete and candidate.complete and methodology_compatible
            else "partial"
        )
        change_status = "changed" if changes else "no-observed-change"
    counts = {
        kind: sum(item.record["kind"] == kind for item in changes)
        for kind in ("added", "removed", "modified")
    }
    return (
        {
            "id": identifier,
            "label": label,
            "change_status": change_status,
            "coverage_status": coverage_status,
            "counts": counts,
            "evidence_ids": list(
                evidence_ids if baseline.selected or candidate.selected else ()
            ),
            "methodology": {
                "status": methodology_status,
                "baseline": _json_copy(baseline.methodology),
                "candidate": _json_copy(candidate.methodology),
            },
            "gaps": list(_bounded_gaps(gaps)),
        },
        changes,
    )


def _diff_facts(
    baseline: Mapping[tuple[str, str], _Fact],
    candidate: Mapping[tuple[str, str], _Fact],
    *,
    baseline_evidence_ids: tuple[str, ...],
    candidate_evidence_ids: tuple[str, ...],
    baseline_profile: _Profile,
    candidate_profile: _Profile,
    allow_directional_absence: bool,
) -> list[_Change]:
    result: list[_Change] = []
    for key in sorted({*baseline, *candidate}):
        before = baseline.get(key)
        after = candidate.get(key)
        if before is None:
            if (
                after is not None
                and allow_directional_absence
                and _can_claim_absence(baseline_profile, after)
            ):
                result.append(
                    _change(
                        "added",
                        after,
                        None,
                        _render_fact_members(after),
                        candidate_evidence_ids,
                    )
                )
            continue
        if after is None:
            if allow_directional_absence and _can_claim_absence(
                candidate_profile, before
            ):
                result.append(
                    _change(
                        "removed",
                        before,
                        _render_fact_members(before),
                        None,
                        baseline_evidence_ids,
                    )
                )
            continue
        if _fact_member_signature(before) != _fact_member_signature(after):
            result.append(
                _change(
                    "modified",
                    after,
                    _render_fact_members(before),
                    _render_fact_members(after),
                    tuple(sorted({*baseline_evidence_ids, *candidate_evidence_ids})),
                )
            )
    return result


def _can_claim_absence(profile: _Profile, fact: _Fact) -> bool:
    if profile.complete:
        return True
    if profile.directional_incomplete_kinds:
        return fact.subject_kind not in profile.directional_incomplete_kinds
    return False


def _fact_member_signature(fact: _Fact) -> tuple[str, ...]:
    return tuple(canonical_json(member) for member in fact.members)


def _render_fact_members(fact: _Fact) -> Any:
    if len(fact.members) == 1:
        return _json_copy(fact.members[0])
    return {
        "schema_version": _FACT_MULTISET_SCHEMA,
        "cardinality": len(fact.members),
        "members": [_json_copy(member) for member in fact.members],
    }


def _change(
    kind: str,
    fact: _Fact,
    before: Any,
    after: Any,
    evidence_ids: tuple[str, ...],
) -> _Change:
    content = {
        "dimension": fact.dimension,
        "kind": kind,
        "subject": {
            "kind": fact.subject_kind,
            "key": fact.subject_key,
            "label": fact.subject_label,
        },
        "before": _bounded_change_value(before),
        "after": _bounded_change_value(after),
        "evidence_ids": list(evidence_ids),
    }
    return _Change(
        gate=fact.gate,
        record={
            "id": "change_"
            + stable_digest(
                {
                    "schema_version": _CHANGE_SCHEMA,
                    "content": content,
                }
            ),
            **content,
        },
    )


def _bounded_change_value(value: Any) -> Any:
    copied = _json_copy(value)
    encoded = canonical_json(copied).encode("utf-8")
    if len(encoded) <= _MAX_CHANGE_VALUE_BYTES:
        return copied
    return {
        "schema_version": _OMITTED_VALUE_SCHEMA,
        "omitted": True,
        "sha256": stable_digest(copied),
        "bytes": len(encoded),
    }


def _bounded_changes(
    changes: Sequence[_Change],
    *,
    max_changes: int,
) -> tuple[list[dict[str, Any]], int]:
    retained: list[dict[str, Any]] = []
    retained_bytes = 2  # JSON list delimiters.
    for change in changes[:max_changes]:
        record = dict(change.record)
        record_bytes = len(canonical_json(record).encode("utf-8"))
        separator_bytes = 1 if retained else 0
        if (
            retained_bytes + separator_bytes + record_bytes
            > _MAX_RETAINED_CHANGES_BYTES
        ):
            break
        retained.append(record)
        retained_bytes += separator_bytes + record_bytes
    return retained, retained_bytes


def _unexamined_dimensions() -> list[dict[str, Any]]:
    return [
        _not_compared_dimension(
            "vulnerability-applicability",
            "Vulnerability applicability",
            "No exact component/version-to-advisory applicability decision was run.",
        ),
        _not_compared_dimension(
            "reachability",
            "Code reachability",
            "No call, import, or data-flow result established that a changed component or function is reachable.",
        ),
        _not_compared_dimension(
            "behavior",
            "Runtime behavior",
            "No baseline-versus-candidate execution corpus was run.",
        ),
    ]


def _not_compared_dimension(
    identifier: str,
    label: str,
    gap: str,
) -> dict[str, Any]:
    return {
        "id": identifier,
        "label": label,
        "change_status": "not-compared",
        "coverage_status": "unavailable",
        "counts": {"added": 0, "removed": 0, "modified": 0},
        "evidence_ids": [],
        "methodology": {
            "status": "not-run",
            "baseline": None,
            "candidate": None,
        },
        "gaps": [gap],
    }


def _next_steps(
    baseline_analysis: Mapping[str, Any],
    candidate_analysis: Mapping[str, Any],
) -> list[dict[str, str]]:
    behavior_supported = all(
        isinstance(analysis.get("inventory"), Mapping)
        and analysis["inventory"].get("initial_scope_supported") is True
        for analysis in (baseline_analysis, candidate_analysis)
    )
    behavior_reason = (
        "Run both owned targets under one bounded corpus to test observed behavior "
        "instead of inferring equivalence from static fields."
        if behavior_supported
        else (
            "These artifact records do not establish two directly runnable targets. "
            "Supply an owned entry point or target-specific harness before running a "
            "behavior differential."
        )
    )
    behavior_command = (
        "resurgam verify BASELINE_PATH CANDIDATE_PATH "
        "--cases CASES.json --backend docker"
        if behavior_supported
        else "Not available for these artifacts."
    )
    return [
        {
            "capability": "vulnerability.applicability",
            "reason": (
                "Match an exact component version and affected range before "
                "treating a published advisory as applicable."
            ),
            "command": "Not available in this release.",
        },
        {
            "capability": "code.reachability",
            "reason": (
                "Establish whether a relevant component, symbol, or path can be "
                "reached before making an exploitability claim."
            ),
            "command": "Not available in this release.",
        },
        {
            "capability": "behavior.differential",
            "reason": behavior_reason,
            "command": behavior_command,
        },
    ]


def _profile_gaps(
    record: Mapping[str, Any],
    role: str,
    profile: str,
) -> set[str]:
    gaps: set[str] = set()
    status = record.get("status")
    if status != "complete":
        gaps.add(f"{role} {profile} analysis status was {status or 'unknown'}.")
    truncated = record.get("truncated")
    if isinstance(truncated, Mapping):
        for name in sorted(truncated):
            if truncated[name] is True:
                gaps.add(f"{role} {profile} summary truncated {name}.")
    for field in ("gaps", "warnings", "limits_hit"):
        values = record.get(field)
        if isinstance(values, Sequence) and not isinstance(values, (str, bytes)):
            for value in values:
                if isinstance(value, str) and value:
                    gaps.add(f"{role}: {value}")
    stop_reason = record.get("stop_reason")
    if isinstance(stop_reason, str) and stop_reason:
        gaps.add(f"{role}: {stop_reason}")
    return gaps


def _profile_complete(record: Mapping[str, Any]) -> bool:
    if record.get("status") != "complete":
        return False
    truncated = record.get("truncated")
    return not (
        isinstance(truncated, Mapping)
        and any(value is True for value in truncated.values())
    )


def _manifest_path(
    item: Mapping[str, Any],
    manifest_paths: Mapping[str, str],
    *,
    gaps: set[str],
    role: str,
    collection: str,
    index: int,
) -> str:
    identifier = item.get("manifest_id")
    if isinstance(identifier, str) and identifier in manifest_paths:
        return manifest_paths[identifier]
    gaps.add(
        f"{role} {collection} record {index} could not be normalized to a manifest path."
    )
    return f"$unknown-manifest:{identifier or index}"


def _static_records(
    documents: Mapping[str, Any],
    document_name: str,
    list_name: str,
    role: str,
) -> tuple[tuple[Mapping[str, Any], ...], bool]:
    root: Mapping[str, Any] = documents
    nested = root.get("documents")
    if isinstance(nested, Mapping):
        root = nested
    document = root.get(document_name, root.get(list_name))
    if not isinstance(document, Mapping):
        return (), False
    values = document.get(list_name)
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        return (), False
    records: list[Mapping[str, Any]] = []
    for index, value in enumerate(values):
        if not isinstance(value, Mapping):
            raise TypeError(f"{role} {document_name} item {index} must be an object")
        records.append(value)
    status = document.get("status")
    complete = status in {None, "complete"}
    truncated = document.get("truncated")
    if isinstance(truncated, Mapping) and any(
        value is True for value in truncated.values()
    ):
        complete = False
    elif truncated is not None and not isinstance(truncated, Mapping):
        complete = False
    for field in ("warnings", "gaps", "limits_hit"):
        signals = document.get(field)
        if isinstance(signals, Sequence) and not isinstance(signals, (str, bytes)):
            if any(isinstance(signal, str) and signal for signal in signals):
                complete = False
        elif signals is not None:
            complete = False
    stop_reason = document.get("stop_reason")
    if isinstance(stop_reason, str) and stop_reason:
        complete = False
    elif stop_reason is not None and not isinstance(stop_reason, str):
        complete = False
    return tuple(records), complete


def _container_reference_identity(value: str | None) -> str | None:
    if value is None:
        return None
    base = value.split("@", 1)[0]
    slash = base.rfind("/")
    colon = base.rfind(":")
    if colon > slash:
        base = base[:colon]
    return base or value


def _container_platform_identity(image: Mapping[str, Any]) -> str:
    platform = image.get("platform")
    if not isinstance(platform, Mapping):
        return "unknown/unknown/unknown"
    os_name = _first_text(platform, "os") or "unknown"
    architecture = _first_text(platform, "architecture") or "unknown"
    variant = _first_text(platform, "variant") or "unknown"
    return f"{os_name}/{architecture}/{variant}"


def _put_fact(
    facts: dict[tuple[str, str], _Fact],
    fact: _Fact,
) -> None:
    key = (fact.subject_kind, fact.subject_key)
    existing = facts.get(key)
    if existing is None:
        facts[key] = fact
        return
    if (
        existing.gate != fact.gate
        or existing.dimension != fact.dimension
        or existing.subject_kind != fact.subject_kind
        or existing.subject_key != fact.subject_key
    ):
        raise ValueError("colliding comparison facts have incompatible metadata")
    members = tuple(
        sorted(
            (*existing.members, *fact.members),
            key=canonical_json,
        )
    )
    facts[key] = _Fact(
        gate=fact.gate,
        dimension=fact.dimension,
        subject_kind=fact.subject_kind,
        subject_key=fact.subject_key,
        subject_label=min(existing.subject_label, fact.subject_label),
        members=members,
    )


def _change_sort_key(item: _Change) -> tuple[Any, ...]:
    record = item.record
    subject = record["subject"]
    return (
        _DIMENSION_ORDER[item.gate],
        str(record["dimension"]),
        str(subject["kind"]),
        str(subject["key"]),
        str(record["kind"]),
        str(record["id"]),
    )


def _properties(record: Mapping[str, Any], field_name: str) -> Mapping[str, Any]:
    properties = record.get("properties")
    if not isinstance(properties, Mapping):
        raise TypeError(f"{field_name} must contain a properties object")
    return properties


def _mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be an object")
    if any(not isinstance(key, str) for key in value):
        raise TypeError(f"{field_name} keys must be strings")
    return value


def _require_exact_keys(
    record: Mapping[str, Any],
    expected: set[str],
    field_name: str,
) -> None:
    if set(record) != expected:
        raise ValueError(f"{field_name} has unexpected or missing fields")


def _required_record_list(
    record: Mapping[str, Any],
    name: str,
    field_name: str,
) -> tuple[Mapping[str, Any], ...]:
    if name not in record:
        raise ValueError(f"{field_name} is missing {name}")
    return _record_list(record, name, field_name)


def _record_list(
    record: Mapping[str, Any],
    name: str,
    field_name: str,
) -> tuple[Mapping[str, Any], ...]:
    values = record.get(name, ())
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        raise TypeError(f"{field_name} {name} must be an array")
    result: list[Mapping[str, Any]] = []
    for index, value in enumerate(values):
        result.append(_mapping(value, f"{field_name} {name}[{index}]"))
    return tuple(result)


def _first_text(record: Mapping[str, Any], *names: str) -> str | None:
    for name in names:
        value = record.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def _evidence_ids(values: Iterable[str], field_name: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be an iterable of observation identifiers")
    identifiers = tuple(values)
    if len(set(identifiers)) != len(identifiers):
        raise ValueError(f"{field_name} cannot contain duplicate identifiers")
    for identifier in identifiers:
        if not isinstance(identifier, str) or not _OBSERVATION_ID.fullmatch(identifier):
            raise ValueError(
                f"{field_name} must contain deterministic observation identifiers"
            )
    return tuple(sorted(identifiers))


def _entity_id(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _ENTITY_ID.fullmatch(value):
        raise ValueError(f"{field_name} must be a deterministic entity identifier")
    return value


def _sha256(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")
    return value


def _validate_text(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} cannot be empty")
    if "\x00" in value or any("\ud800" <= character <= "\udfff" for character in value):
        raise ValueError(f"{field_name} contains invalid text")
    if len(value.encode("utf-8")) > _MAX_TEXT_BYTES:
        raise ValueError(f"{field_name} exceeds {_MAX_TEXT_BYTES} bytes")


def _validate_timestamp(
    value: str | None,
    field_name: str,
    *,
    optional: bool,
) -> None:
    if value is None and optional:
        return
    _validate_text(value, field_name)
    assert value is not None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{field_name} must be an ISO 8601 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must include a UTC offset")


def _validate_max_changes(value: Any) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= _MAX_CHANGES
    ):
        raise ValueError(f"max_changes must be between 1 and {_MAX_CHANGES}")


def _json_copy(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("comparison inputs cannot contain non-finite numbers")
    return strict_json_loads(canonical_json(value))


def _bounded_gaps(values: Iterable[str], *, limit: int = 64) -> tuple[str, ...]:
    rendered = sorted({value for value in values if isinstance(value, str) and value})
    if len(rendered) <= limit:
        return tuple(rendered)
    omitted = len(rendered) - (limit - 1)
    return (*rendered[: limit - 1], f"{omitted} additional gaps were omitted.")


__all__ = ["ARTIFACT_COMPARISON_SCHEMA", "build_artifact_comparison"]
