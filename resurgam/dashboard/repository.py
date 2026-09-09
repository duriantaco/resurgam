"""Bounded, presentation-safe projections over one selected case."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import shlex
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

from resurgam._json import canonical_json, strict_json_loads
from resurgam.intelligence import CaseStore, Subject
from resurgam.intelligence.artifact_indicators import (
    ArtifactIndicator,
    ArtifactIndicatorLimits,
    extract_artifact_indicators,
)
from resurgam.intelligence.investigation_operations import (
    report_case_investigation,
)

DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 500
MAX_CURSOR_BYTES = 512
MAX_SNAPSHOT_RECORDS = 25_000
MAX_GRAPH_RESPONSE_RECORDS = 1_501
MAX_TEXT = 2_048
MAX_DETAILS = 8_192
MAX_LIST_ITEMS = 128
MAX_DOSSIER_CLAIMS = 64
MAX_DOSSIER_COVERAGE = 32
MAX_DOSSIER_HISTORY = 64
MAX_SUBJECT_SNAPSHOTS = 128
MAX_CLAIM_VALUE_BYTES = 8 * 1024
MAX_DOSSIER_SOURCE_CLAIMS = 4_096
MAX_DOSSIER_SOURCE_COVERAGE = 1_024
MAX_COMPARISON_DIMENSIONS = 16
MAX_COMPARISON_CHANGES = 12
MAX_COMPARISON_NEXT_STEPS = 8
MAX_COMPARISON_EVIDENCE_IDS = 8
MAX_COMPARISON_GAPS = 8
MAX_COMPARISON_METHODOLOGY_ANALYZERS = 8
MAX_COMPARISON_VALUE_BYTES = 2 * 1024
MAX_COMPARISON_PAGE_SIZE = 10
MAX_COMPARISON_RECORD_BYTES = 160 * 1024
MAX_COMPARISON_OBSERVED_CHANGES = 1_000_000_000
MAX_COMPARISON_RETAINED_CHANGES = 10_000
MAX_COMPARISON_RETAINED_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_INFRASTRUCTURE_LEADS = 16
MAX_ARTIFACT_INFRASTRUCTURE_LINKS = 16
MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_RECORDS = 4_096
MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_PER_LEAD = 8
MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_GAPS = 8
MAX_INVESTIGATION_ANSWERED = 96
MAX_INVESTIGATION_OPEN = 128
MAX_INVESTIGATION_FAILED = 64
MAX_INVESTIGATION_BLOCKED = 64
MAX_INVESTIGATION_UNAVAILABLE = 64
MAX_INVESTIGATION_UNSUPPORTED = 64
MAX_INVESTIGATION_UNROUTED = 64
MAX_INVESTIGATION_GAPS = 128
MAX_INVESTIGATION_ACTIONS = 64
MAX_INVESTIGATION_ENTITY_KINDS = 64
MAX_INVESTIGATION_GAPS_PER_ITEM = 8
MAX_CODE_CONTEXT_FINDINGS = 64
MAX_CODE_CONTEXT_EVIDENCE = 64
MAX_CODE_CONTEXT_RELATIONSHIPS = 128
MAX_CODE_CONTEXT_PROVENANCE = 16
MAX_CODE_CONTEXT_SOURCES = 8

_GRAPH_SNAPSHOT_COUNT_KEYS = (
    "entities",
    "relationships",
    "observations",
    "findings",
    "entity_evidence_links",
    "relationship_evidence_links",
    "finding_entity_links",
    "finding_evidence_links",
)
_COVERAGE_SNAPSHOT_COUNT_KEYS = (
    "coverage",
    "coverage_evidence_links",
)
_CLAIM_SNAPSHOT_COUNT_KEYS = (
    "claims",
    "claim_evidence_links",
)

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_INFRASTRUCTURE_LINK_KINDS = frozenset({"ip", "web-service", "tls-certificate"})
_ARTIFACT_INFRASTRUCTURE_CAPABILITIES = frozenset(
    {"dns.resolve-addresses", "web.https-root"}
)

# Subject dossiers deliberately expose only analyst-useful, non-secret fields.
# Full values remain available in the authenticated local case export.
_SAFE_SUBJECT_PROPERTIES: dict[str, frozenset[str]] = {
    "analysis": frozenset(
        {
            "artifact_sha256",
            "configuration_sha256",
            "output_sha256",
            "result_sha256",
            "status",
        }
    ),
    "artifact": frozenset({"architecture", "format", "media_type", "sha256", "size"}),
    "container-image": frozenset(
        {"architecture", "config_digest", "created", "image_digest", "os"}
    ),
    "container-layer": frozenset({"declared_size", "digest", "media_type", "ordinal"}),
    "decomposition": frozenset(
        {"archive_kind", "artifact_sha256", "counts", "status", "stop_reason"}
    ),
    "domain": frozenset({"provider"}),
    "ip": frozenset({"public", "version"}),
    "mobile-application": frozenset(
        {"build_version", "bundle_id", "minimum_os", "platform", "version"}
    ),
    "package": frozenset(
        {"ecosystem", "name", "private", "purl", "requires_runtime", "version"}
    ),
    "package-manifest": frozenset({"ecosystem", "kind", "path", "sha256", "status"}),
    "release": frozenset(
        {
            "created_at",
            "draft",
            "prerelease",
            "provider_id",
            "published_at",
            "tag",
            "url",
        }
    ),
    "release-asset": frozenset({"content_type", "digest", "download_count", "size"}),
    "repository": frozenset({"provider"}),
    "technology": frozenset({"category", "name"}),
    "tls-certificate": frozenset(
        {"issuer", "leaf_sha256", "not_after", "not_before", "san_dns_names", "subject"}
    ),
    "url": frozenset({"reference_type"}),
    "vulnerability": frozenset(
        {"modified", "published", "schema_version", "withdrawn"}
    ),
    "web-origin": frozenset({"fetched"}),
    "web-resource": frozenset({"fetched", "kind", "same_origin", "sha256", "url"}),
    "web-service": frozenset(
        {
            "contact",
            "content_type",
            "final_url",
            "final_url_fragment_present",
            "final_url_query_present",
            "http_status",
            "port",
            "response_body_bytes",
            "response_body_sha256",
            "scheme",
        }
    ),
}


class DashboardQueryError(ValueError):
    """A safe client-facing dashboard query error."""

    def __init__(self, code: str, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class PageRequest:
    limit: int = DEFAULT_PAGE_SIZE
    cursor: str | None = None

    def __post_init__(self) -> None:
        if type(self.limit) is not int or not 1 <= self.limit <= MAX_PAGE_SIZE:
            raise DashboardQueryError(
                "invalid_limit",
                f"limit must be between 1 and {MAX_PAGE_SIZE}",
            )
        if self.cursor is not None and not isinstance(self.cursor, str):
            raise DashboardQueryError(
                "invalid_cursor",
                "cursor must be text",
            )
        if (
            self.cursor is not None
            and len(self.cursor.encode("utf-8")) > MAX_CURSOR_BYTES
        ):
            raise DashboardQueryError("invalid_cursor", "cursor is too long")


class DashboardRepository:
    """Expose one case through versioned, bounded read-only projections."""

    def __init__(
        self, workspace: Path, case_slug: str, *, cursor_secret: bytes
    ) -> None:
        if len(cursor_secret) < 32:
            raise ValueError("dashboard cursor secret must contain at least 32 bytes")
        self.workspace = Path(workspace)
        self.case_slug = case_slug
        self._cursor_secret = bytes(cursor_secret)
        with CaseStore.open(self.workspace, self.case_slug) as case:
            if case.slug != self.case_slug:
                raise ValueError("dashboard case slug does not match selected case")

    def case(self) -> dict[str, object]:
        with CaseStore.open(self.workspace, self.case_slug) as case:
            summary = case.summary()
        return {
            "schema_version": "resurgam.dashboard.case.v1",
            "case": summary,
        }

    def investigation(self) -> dict[str, object]:
        """Return a bounded, read-only analyst projection of the case plan."""

        with CaseStore.open(self.workspace, self.case_slug) as case:
            with case.transaction():
                summary = case.summary()
                _ensure_snapshot_within_limit(
                    summary,
                    include_coverage=True,
                )
                report = report_case_investigation(
                    case,
                    max_steps=MAX_INVESTIGATION_ACTIONS,
                )
        return _project_investigation_report(report, case_slug=self.case_slug)

    def entities(
        self,
        page: PageRequest,
        *,
        kind: str | None = None,
    ) -> dict[str, object]:
        filters = {"kind": kind or ""}
        records = self._snapshot()["entities"]
        if kind is not None:
            records = [record for record in records if record["kind"] == kind]
        return self._page(
            "entities",
            records,
            page,
            filters=filters,
            project=_project_entity,
            schema="resurgam.dashboard.entities-page.v1",
        )

    def relationships(
        self,
        page: PageRequest,
        *,
        predicate: str | None = None,
        entity_id: str | None = None,
    ) -> dict[str, object]:
        filters = {
            "predicate": predicate or "",
            "entity_id": entity_id or "",
        }
        records = self._snapshot()["relationships"]
        if predicate is not None:
            records = [record for record in records if record["predicate"] == predicate]
        if entity_id is not None:
            records = [
                record
                for record in records
                if entity_id in {record["source_id"], record["target_id"]}
            ]
        return self._page(
            "relationships",
            records,
            page,
            filters=filters,
            project=_project_relationship,
            schema="resurgam.dashboard.relationships-page.v1",
        )

    def observations(
        self,
        page: PageRequest,
        *,
        mode: str | None = None,
    ) -> dict[str, object]:
        filters = {"mode": mode or ""}
        records = self._snapshot()["observations"]
        if mode is not None:
            records = [record for record in records if record["mode"] == mode]
        return self._page(
            "observations",
            records,
            page,
            filters=filters,
            project=_project_observation,
            schema="resurgam.dashboard.observations-page.v1",
        )

    def findings(
        self,
        page: PageRequest,
        *,
        status: str | None = None,
        severity: str | None = None,
    ) -> dict[str, object]:
        filters = {"status": status or "", "severity": severity or ""}
        records = self._snapshot()["findings"]
        if status is not None:
            records = [record for record in records if record["status"] == status]
        if severity is not None:
            records = [record for record in records if record["severity"] == severity]
        return self._page(
            "findings",
            records,
            page,
            filters=filters,
            project=_project_finding,
            schema="resurgam.dashboard.findings-page.v1",
        )

    def artifacts(self, page: PageRequest) -> dict[str, object]:
        snapshot = self._snapshot(include_artifact_coverage=True)
        records = [
            record for record in snapshot["entities"] if record["kind"] == "artifact"
        ]
        infrastructure_index = _build_infrastructure_index(snapshot)
        source_names = _artifact_source_names(snapshot)
        coverage_index = _build_artifact_coverage_index(snapshot)
        coverage_source_truncated = snapshot.get("coverage_truncated") is True
        return self._page(
            "artifacts",
            records,
            page,
            filters={},
            project=lambda record: _project_artifact(
                record,
                source_name=source_names.get(str(record["id"])),
                infrastructure=_project_artifact_infrastructure(
                    snapshot,
                    record,
                    case_slug=self.case_slug,
                    workspace=self.workspace,
                    infrastructure_index=infrastructure_index,
                    coverage_index=coverage_index,
                    coverage_source_truncated=coverage_source_truncated,
                ),
            ),
            schema="resurgam.dashboard.artifacts-page.v1",
        )

    def analyses(self, page: PageRequest) -> dict[str, object]:
        snapshot = self._snapshot()
        artifact_by_analysis = {
            str(record["target_id"]): str(record["source_id"])
            for record in snapshot["relationships"]
            if record["predicate"] == "analysed-by"
        }
        records = [
            record for record in snapshot["entities"] if record["kind"] == "analysis"
        ]
        return self._page(
            "analyses",
            records,
            page,
            filters={},
            project=lambda record: _project_analysis(
                record,
                artifact_by_analysis.get(str(record["id"])),
            ),
            schema="resurgam.dashboard.analyses-page.v1",
        )

    def comparisons(self, page: PageRequest) -> dict[str, object]:
        from resurgam.intelligence.verification_reports import comparison_verification_index

        snapshot = self._snapshot(include_verification_evidence=True)
        verification = comparison_verification_index(snapshot)
        records = [
            record
            for record in snapshot["entities"]
            if record["kind"] == "artifact-comparison"
        ]
        # Comparison records carry bounded before/after evidence. A dedicated
        # ten-record page keeps the worst-case publication below the server's
        # 2 MiB response ceiling while preserving cursor pagination.
        bounded_page = PageRequest(
            limit=min(page.limit, MAX_COMPARISON_PAGE_SIZE),
            cursor=page.cursor,
        )
        return self._page(
            "comparisons",
            records,
            bounded_page,
            filters={},
            project=lambda record: _project_comparison(
                record, verification=verification.get(record["id"])
            ),
            schema="resurgam.dashboard.comparisons-page.v1",
        )

    def tool_runs(self, page: PageRequest) -> dict[str, object]:
        snapshot = self._snapshot()
        records: list[dict[str, object]] = []
        for analysis in snapshot["entities"]:
            if analysis["kind"] != "analysis":
                continue
            properties = _mapping(analysis.get("properties"))
            for index, run in enumerate(_mapping_items(properties.get("tool_runs"))):
                records.append(_project_tool_run(analysis, run, index))
        for observation in snapshot["observations"]:
            if observation["collector"] == "analysis.tool-run":
                records.append(_project_failed_tool_observation(observation))
        records.sort(key=lambda record: str(record["id"]))
        return self._page(
            "tool-runs",
            records,
            page,
            filters={},
            project=lambda record: record,
            schema="resurgam.dashboard.tool-runs-page.v1",
        )

    def code_evidence_context(
        self,
        publication: Mapping[str, Any],
    ) -> dict[str, object]:
        """Join one verified Ghidra function to its case graph and evidence."""

        if not isinstance(publication, Mapping):
            raise DashboardQueryError(
                "ghidra_context_unavailable",
                "verified function context is unavailable",
                status=409,
            )
        function = _mapping(publication.get("function"))
        analysis_id = _text(publication.get("analysis_id"), 96)
        result_sha256 = _text(publication.get("result_sha256"), 64)
        artifact_sha256 = _text(publication.get("artifact_sha256"), 64)
        output_sha256 = _text(publication.get("output_sha256"), 64)
        function_id = _text(function.get("id"), 512)
        entry = _text(function.get("entry"), 512)
        if (
            not re.fullmatch(r"entity_[0-9a-f]{64}", analysis_id)
            or not _SHA256.fullmatch(result_sha256)
            or not _SHA256.fullmatch(artifact_sha256)
            or not _SHA256.fullmatch(output_sha256)
            or not function_id
            or not entry
        ):
            raise DashboardQueryError(
                "ghidra_context_unavailable",
                "verified function context is unavailable",
                status=409,
            )

        with CaseStore.open(self.workspace, self.case_slug) as case:
            with case.transaction():
                candidates = _find_function_entities(
                    case,
                    artifact_sha256=artifact_sha256,
                    result_sha256=result_sha256,
                    function_id=function_id,
                    entry=entry,
                )
                entity = candidates[0] if len(candidates) == 1 else None
                entity_id = str(entity["id"]) if entity is not None else None
                relationships, relationship_count = _function_relationships(
                    case,
                    entity_id,
                )
                related = _related_function_entities(
                    case,
                    entity_id,
                    relationships,
                )
                findings, finding_count = _function_findings(case, entity_id)
                evidence, evidence_count = _finding_evidence(case, findings)
        if len(candidates) > 1:
            raise DashboardQueryError(
                "ghidra_context_ambiguous",
                "function context maps to more than one case entity",
                status=409,
            )

        provenance: list[dict[str, object]] = []
        if entity is not None:
            for value in _mapping_items(
                _mapping(entity.get("properties")).get("provenance")
            )[:MAX_CODE_CONTEXT_PROVENANCE]:
                tool = _mapping(value.get("tool"))
                source = _mapping(value.get("source"))
                provenance.append(
                    {
                        "tool": {
                            "name": _text(tool.get("name"), 256),
                            "version": _text(tool.get("version"), 256),
                            "sha256": _text(tool.get("sha256"), 64),
                        },
                        "configuration_sha256": _text(
                            value.get("configuration_sha256"), 64
                        ),
                        "run_receipt_sha256": _text(
                            value.get("run_receipt_sha256"), 64
                        ),
                        "output_manifest_sha256": _text(
                            value.get("output_manifest_sha256"), 64
                        ),
                        "analysis_result_sha256": _text(
                            value.get("analysis_result_sha256"), 64
                        ),
                        "source": {
                            "path": _text(source.get("path"), 4_096),
                            "size": _nonnegative_integer(source.get("size")) or 0,
                            "sha256": _text(source.get("sha256"), 64),
                        },
                    }
                )

        sources = []
        for value in _mapping_items(publication.get("sources"))[
            :MAX_CODE_CONTEXT_SOURCES
        ]:
            sources.append(
                {
                    "path": _text(value.get("path"), 4_096),
                    "size": _nonnegative_integer(value.get("size")) or 0,
                    "sha256": _text(value.get("sha256"), 64),
                }
            )
        return {
            "schema_version": "resurgam.dashboard.code-evidence-context.v1",
            "case_slug": self.case_slug,
            "analysis_id": analysis_id,
            "result_sha256": result_sha256,
            "artifact_sha256": artifact_sha256,
            "output_sha256": output_sha256,
            "function": {
                "id": function_id,
                "name": _text(function.get("name"), 4_096),
                "entry": entry,
            },
            "entity": _project_entity(entity) if entity is not None else None,
            "related_entities": related,
            "relationships": [
                _project_relationship(record) for record in relationships
            ],
            "findings": findings,
            "evidence": evidence,
            "provenance": provenance,
            "sources": sources,
            "truncated": {
                "relationships": relationship_count
                > MAX_CODE_CONTEXT_RELATIONSHIPS,
                "findings": finding_count > MAX_CODE_CONTEXT_FINDINGS,
                "evidence": evidence_count > MAX_CODE_CONTEXT_EVIDENCE,
            },
        }

    def graph(
        self,
        page: PageRequest,
        *,
        focus: str | None = None,
        depth: int = 0,
    ) -> dict[str, object]:
        if isinstance(depth, bool) or depth not in {0, 1}:
            raise DashboardQueryError(
                "invalid_depth",
                "graph depth must be zero or one",
            )
        if focus is None and depth != 0:
            raise DashboardQueryError(
                "invalid_focus",
                "graph depth one requires a focused entity",
            )
        if focus is not None and depth != 1:
            raise DashboardQueryError(
                "invalid_depth",
                "a focused graph requires depth one",
            )

        snapshot = self._snapshot()
        entities = {str(item["id"]): item for item in snapshot["entities"]}
        if focus is None:
            page_result = self._page(
                "graph",
                list(entities.values()),
                page,
                filters={"focus": "", "depth": 0},
                project=_project_entity,
                schema="resurgam.dashboard.graph.v1",
            )
            nodes = list(page_result.pop("items"))
            node_ids = {str(item["id"]) for item in nodes}
            edges = [
                _project_relationship(record)
                for record in snapshot["relationships"]
                if record["source_id"] in node_ids and record["target_id"] in node_ids
            ][: MAX_GRAPH_RESPONSE_RECORDS - len(nodes)]
        else:
            if focus not in entities:
                raise DashboardQueryError(
                    "entity_not_found",
                    "focused entity is not present in the selected case",
                    status=404,
                )
            incident = [
                record
                for record in snapshot["relationships"]
                if focus in {record["source_id"], record["target_id"]}
            ]
            page_result = self._page(
                "graph",
                incident,
                page,
                filters={"focus": focus, "depth": 1},
                project=_project_relationship,
                schema="resurgam.dashboard.graph.v1",
            )
            edges = list(page_result.pop("items"))
            node_ids = {
                focus,
                *(
                    identifier
                    for edge in edges
                    for identifier in (str(edge["source_id"]), str(edge["target_id"]))
                ),
            }
            nodes = [_project_entity(entities[item]) for item in sorted(node_ids)]

        return {
            **page_result,
            "nodes": nodes,
            "edges": edges,
            "focus": focus,
            "depth": depth,
        }

    def subject_dossier(self, entity_id: str) -> dict[str, object]:
        """Return one bounded, evidence-aware projection for a stable subject."""

        if not isinstance(entity_id, str) or not re.fullmatch(
            r"entity_[0-9a-f]{64}", entity_id
        ):
            raise DashboardQueryError(
                "entity_not_found",
                "entity is not present in the selected case",
                status=404,
            )
        with CaseStore.open(self.workspace, self.case_slug) as case:
            with case.transaction():
                summary = case.summary()
                _ensure_snapshot_within_limit(
                    summary,
                    include_coverage=True,
                    include_claims=True,
                )
                subject = case.subject_for_entity(entity_id)
                if subject is None:
                    raise DashboardQueryError(
                        "entity_not_found",
                        "entity is not present in the selected case",
                        status=404,
                    )
                subject_counts = case.subject_knowledge_counts(subject.id)
                if (
                    subject_counts["claims"] > MAX_DOSSIER_SOURCE_CLAIMS
                    or subject_counts["coverage"] > MAX_DOSSIER_SOURCE_COVERAGE
                ):
                    raise DashboardQueryError(
                        "subject_too_large",
                        "subject exceeds the current bounded dossier limit",
                        status=413,
                    )
                claims = case.list_claims(subject_id=subject.id)
                coverage = case.list_coverage(subject_id=subject.id)
                graph = case.export_graph()

        entity_versions = [
            record
            for record in graph["entities"]
            if record["kind"] == subject.kind and record["key"] == subject.key
        ]
        entity_ids = {str(record["id"]) for record in entity_versions}
        evidence_ids = {
            evidence_id
            for record in (*claims, *coverage)
            for evidence_id in record.evidence_ids
        }
        evidence_ids.update(
            str(link["evidence_id"])
            for link in graph["evidence_links"]["entities"]
            if str(link["entity_id"]) in entity_ids
        )
        observations = {str(record["id"]): record for record in graph["observations"]}
        history = sorted(
            (
                _project_subject_history(observations[evidence_id])
                for evidence_id in evidence_ids
                if evidence_id in observations
            ),
            key=lambda record: (
                _timestamp(str(record["retrieved_at"])),
                str(record["observation_id"]),
            ),
            reverse=True,
        )
        projected_claims, changed_claims, redacted_claims = _materialise_subject_claims(
            claims, subject_kind=subject.kind
        )
        ordered_coverage = sorted(
            (_project_subject_coverage(item.to_dict()) for item in coverage),
            key=lambda record: (
                _timestamp(str(record["finished_at"])),
                str(record["id"]),
            ),
            reverse=True,
        )
        labels = sorted({str(record["label"]) for record in entity_versions})
        latest_observed_at = None
        if history:
            latest_observed_at = str(history[0]["retrieved_at"])
        return {
            "schema_version": "resurgam.dashboard.subject-dossier.v1",
            "case_slug": self.case_slug,
            "subject": {
                "id": subject.id,
                "kind": _text(subject.kind, 128),
                "key": _text(subject.key, 1_024),
                "labels": [_text(label, 512) for label in labels[:MAX_LIST_ITEMS]],
                "entity_ids": sorted(entity_ids)[:MAX_SUBJECT_SNAPSHOTS],
                "snapshot_count": len(entity_ids),
            },
            "latest_observed_at": latest_observed_at,
            "claims": projected_claims[:MAX_DOSSIER_CLAIMS],
            "coverage": ordered_coverage[:MAX_DOSSIER_COVERAGE],
            "history": history[:MAX_DOSSIER_HISTORY],
            "counts": {
                "claims": subject_counts["claims"],
                "projected_claims": len(projected_claims),
                "redacted_claims": redacted_claims,
                "changed_claims": changed_claims,
                "coverage_records": subject_counts["coverage"],
                "evidence": len(history),
            },
            "truncated": {
                "claims": len(projected_claims) > MAX_DOSSIER_CLAIMS,
                "coverage": len(ordered_coverage) > MAX_DOSSIER_COVERAGE,
                "history": len(history) > MAX_DOSSIER_HISTORY,
                "subject_snapshots": len(entity_ids) > MAX_SUBJECT_SNAPSHOTS,
            },
        }

    def _snapshot(
        self,
        *,
        include_artifact_coverage: bool = False,
        include_verification_evidence: bool = False,
    ) -> dict[str, Any]:
        with CaseStore.open(self.workspace, self.case_slug) as case:
            with case.transaction():
                summary = case.summary()
                counts = _ensure_snapshot_within_limit(
                    summary,
                    include_coverage=False,
                )
                graph = case.export_graph()
                coverage: list[dict[str, Any]] = []
                coverage_truncated = False
                if include_artifact_coverage:
                    coverage_total = _summary_record_count(
                        counts,
                        _COVERAGE_SNAPSHOT_COUNT_KEYS,
                    )
                    coverage_truncated = (
                        coverage_total > MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_RECORDS
                    )
                    if not coverage_truncated:
                        graph_total = _summary_record_count(
                            counts,
                            _GRAPH_SNAPSHOT_COUNT_KEYS,
                        )
                        if graph_total + coverage_total > MAX_SNAPSHOT_RECORDS:
                            coverage_truncated = True
                    if not coverage_truncated:
                        coverage = [record.to_dict() for record in case.list_coverage()]
        snapshot: dict[str, Any] = {
            "entities": list(graph["entities"]),
            "relationships": list(graph["relationships"]),
            "observations": list(graph["observations"]),
            "findings": list(graph["findings"]),
        }
        if include_verification_evidence:
            snapshot["evidence_links"] = graph["evidence_links"]
        if include_artifact_coverage:
            snapshot["coverage"] = coverage
            snapshot["coverage_truncated"] = coverage_truncated
            snapshot["artifact_evidence_links"] = graph["evidence_links"]["entities"]
        return snapshot

    def _page(
        self,
        endpoint: str,
        records: Iterable[dict[str, Any]],
        page: PageRequest,
        *,
        filters: Mapping[str, object],
        project: Callable[[dict[str, Any]], dict[str, object]],
        schema: str,
    ) -> dict[str, object]:
        ordered = sorted(records, key=lambda record: str(record["id"]))
        last_id = self._decode_cursor(page.cursor, endpoint=endpoint, filters=filters)
        if last_id is not None:
            ordered = [record for record in ordered if str(record["id"]) > last_id]
        selected = ordered[: page.limit + 1]
        has_more = len(selected) > page.limit
        selected = selected[: page.limit]
        items = [project(record) for record in selected]
        next_cursor = None
        if has_more and selected:
            next_cursor = self._encode_cursor(
                endpoint=endpoint,
                filters=filters,
                last_id=str(selected[-1]["id"]),
            )
        return {
            "schema_version": schema,
            "case_slug": self.case_slug,
            "items": items,
            "page": {
                "limit": page.limit,
                "returned": len(items),
                "next_cursor": next_cursor,
            },
        }

    def _encode_cursor(
        self,
        *,
        endpoint: str,
        filters: Mapping[str, object],
        last_id: str,
    ) -> str:
        payload = canonical_json(
            {
                "v": 1,
                "case": self.case_slug,
                "endpoint": endpoint,
                "filters": dict(sorted(filters.items())),
                "last_id": last_id,
            }
        ).encode("utf-8")
        signature = hmac.digest(self._cursor_secret, payload, "sha256")
        return f"{_b64(payload)}.{_b64(signature)}"

    def _decode_cursor(
        self,
        cursor: str | None,
        *,
        endpoint: str,
        filters: Mapping[str, object],
    ) -> str | None:
        if cursor is None:
            return None
        try:
            encoded_payload, encoded_signature = cursor.split(".", 1)
            payload = _unb64(encoded_payload)
            signature = _unb64(encoded_signature)
        except (ValueError, UnicodeError) as error:
            raise DashboardQueryError("invalid_cursor", "cursor is invalid") from error
        expected = hmac.digest(self._cursor_secret, payload, "sha256")
        if not hmac.compare_digest(signature, expected):
            raise DashboardQueryError("invalid_cursor", "cursor is invalid")
        try:
            record = strict_json_loads(payload)
        except (TypeError, ValueError, UnicodeError) as error:
            raise DashboardQueryError("invalid_cursor", "cursor is invalid") from error
        expected_record = {
            "v": 1,
            "case": self.case_slug,
            "endpoint": endpoint,
            "filters": dict(sorted(filters.items())),
        }
        if not isinstance(record, dict) or any(
            record.get(key) != value for key, value in expected_record.items()
        ):
            raise DashboardQueryError("invalid_cursor", "cursor does not match query")
        last_id = record.get("last_id")
        if not isinstance(last_id, str) or not last_id or len(last_id) > MAX_TEXT:
            raise DashboardQueryError("invalid_cursor", "cursor is invalid")
        return last_id


def _ensure_snapshot_within_limit(
    summary: Mapping[str, Any],
    *,
    include_coverage: bool,
    include_claims: bool = False,
) -> Mapping[str, Any]:
    counts = summary.get("counts")
    if not isinstance(counts, Mapping):
        raise ValueError("case summary counts must be a mapping")
    keys = _GRAPH_SNAPSHOT_COUNT_KEYS
    if include_coverage:
        keys += _COVERAGE_SNAPSHOT_COUNT_KEYS
    if include_claims:
        keys += _CLAIM_SNAPSHOT_COUNT_KEYS
    total = _summary_record_count(counts, keys)
    if total > MAX_SNAPSHOT_RECORDS:
        raise DashboardQueryError(
            "case_too_large",
            "case exceeds the current bounded dashboard snapshot limit",
            status=413,
        )
    return counts


def _summary_record_count(
    counts: Mapping[str, Any],
    keys: Iterable[str],
) -> int:
    total = 0
    for key in keys:
        value = counts.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(
                f"case summary count {key!r} must be a non-negative integer"
            )
        total += value
    return total


def _project_entity(record: dict[str, Any]) -> dict[str, object]:
    return {
        "id": _text(record.get("id")),
        "kind": _text(record.get("kind"), 128),
        "key": _text(record.get("key"), 1_024),
        "label": _text(record.get("label"), 512),
    }


def _project_relationship(record: dict[str, Any]) -> dict[str, object]:
    return {
        "id": _text(record.get("id")),
        "source_id": _text(record.get("source_id")),
        "predicate": _text(record.get("predicate"), 128),
        "target_id": _text(record.get("target_id")),
    }


def _materialise_subject_claims(
    claims: Iterable[Any],
    *,
    subject_kind: str,
) -> tuple[list[dict[str, object]], int, int]:
    """Select the latest observed value per stable fact slot."""

    grouped: dict[str, list[tuple[dict[str, Any], str]]] = {}
    redacted = 0
    for claim in claims:
        record = claim.to_dict()
        selected = _claim_slot(record, subject_kind=subject_kind)
        if selected is None:
            redacted += 1
            continue
        slot, display = selected
        grouped.setdefault(slot, []).append((record, display))

    projected: list[dict[str, object]] = []
    changed_count = 0
    for slot in sorted(grouped):
        records = sorted(
            grouped[slot],
            key=lambda item: (
                _timestamp(str(item[0]["observed_at"])),
                str(item[0]["id"]),
            ),
        )
        signatures = {
            canonical_json(
                {
                    "value": record["value"],
                    "qualifiers": record["qualifiers"],
                }
            )
            for record, _display in records
        }
        changed = len(signatures) > 1
        if changed:
            changed_count += 1
        latest, display = records[-1]
        evidence_ids = latest.get("evidence_ids")
        projected.append(
            {
                "id": _text(latest.get("id")),
                "predicate": _text(display, 512),
                "value": _bounded_claim_value(latest.get("value")),
                "observed_at": _text(latest.get("observed_at"), 128),
                "basis": _text(latest.get("basis"), 64),
                "evidence_ids": _text_list(
                    evidence_ids,
                    limit=MAX_LIST_ITEMS,
                    text_limit=128,
                ),
                "changed": changed,
            }
        )
    projected.sort(key=lambda item: (str(item["predicate"]), str(item["id"])))
    return projected, changed_count, redacted


def _claim_slot(
    record: Mapping[str, Any],
    *,
    subject_kind: str,
) -> tuple[str, str] | None:
    predicate = _text(record.get("predicate"), 256)
    qualifiers = _mapping(record.get("qualifiers"))
    if predicate == "resurgam.entity.label":
        return "entity.label", "label"
    if predicate == "resurgam.entity.property":
        name = _text(qualifiers.get("name"), 256)
        if name not in _SAFE_SUBJECT_PROPERTIES.get(subject_kind, frozenset()):
            return None
        return f"entity.property:{name}", f"property · {name}"
    if predicate.startswith("relationship."):
        value = _mapping(record.get("value"))
        target_id = _optional_text(value.get("target_subject_id"), 128) or "unknown"
        target_kind = _optional_text(value.get("target_kind"), 128) or "subject"
        target_key = _optional_text(value.get("target_key"), 256) or target_id
        return (
            f"{predicate}:{target_id}",
            f"{predicate.removeprefix('relationship.')} → {target_kind}:{target_key}",
        )
    return predicate, predicate


def _bounded_claim_value(
    value: object,
    *,
    max_bytes: int = MAX_CLAIM_VALUE_BYTES,
) -> object:
    try:
        encoded = canonical_json(value).encode("utf-8")
    except (TypeError, ValueError):
        return {"omitted": True, "reason": "invalid JSON value"}
    if len(encoded) <= max_bytes:
        return value
    return {
        "omitted": True,
        "reason": "value exceeds dashboard bound",
        "canonical_bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _project_subject_coverage(record: Mapping[str, Any]) -> dict[str, object]:
    return {
        "id": _text(record.get("id")),
        "capability": _text(record.get("capability"), 256),
        "status": _text(record.get("status"), 64),
        "started_at": _text(record.get("started_at"), 128),
        "finished_at": _text(record.get("finished_at"), 128),
        "evidence_ids": _text_list(
            record.get("evidence_ids"),
            limit=MAX_LIST_ITEMS,
            text_limit=128,
        ),
        "scope": _bounded_claim_value(record.get("scope")),
        "gaps": _text_list(record.get("gaps"), limit=32, text_limit=512),
        "details": _text(record.get("details"), MAX_DETAILS),
    }


def _project_subject_history(record: Mapping[str, Any]) -> dict[str, object]:
    return {
        "observation_id": _text(record.get("id")),
        "collector": _text(record.get("collector"), 256),
        "mode": _text(record.get("mode"), 64),
        "retrieved_at": _text(record.get("retrieved_at"), 128),
    }


def _timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


InfrastructureIndex = tuple[
    dict[str, dict[str, Any]],
    dict[str, tuple[dict[str, Any], ...]],
    dict[str, tuple[dict[str, Any], ...]],
]
ArtifactCoverageIndex = dict[str, tuple[dict[str, object], ...]]


def _build_infrastructure_index(
    snapshot: Mapping[str, Any],
) -> InfrastructureIndex:
    entities = {
        str(record["id"]): record
        for record in snapshot["entities"]
        if isinstance(record.get("id"), str)
    }
    subject_entities: dict[str, list[dict[str, Any]]] = {}
    for record in entities.values():
        kind = record.get("kind")
        key = record.get("key")
        if not isinstance(kind, str) or not isinstance(key, str):
            continue
        try:
            subject_id = Subject(kind, key).id
        except (TypeError, ValueError):
            continue
        subject_entities.setdefault(subject_id, []).append(record)
    outgoing: dict[str, list[dict[str, Any]]] = {}
    for relationship in snapshot["relationships"]:
        if relationship.get("predicate") not in {
            "resolves-to",
            "exposes",
            "presents-certificate",
        }:
            continue
        source_id = relationship.get("source_id")
        if isinstance(source_id, str):
            outgoing.setdefault(source_id, []).append(relationship)
    return (
        entities,
        {
            subject_id: tuple(sorted(records, key=lambda item: str(item.get("id", ""))))
            for subject_id, records in subject_entities.items()
        },
        {
            source_id: tuple(
                sorted(
                    relationships,
                    key=lambda item: (
                        str(item.get("predicate", "")),
                        str(item.get("target_id", "")),
                        str(item.get("id", "")),
                    ),
                )
            )
            for source_id, relationships in outgoing.items()
        },
    )


def _build_artifact_coverage_index(
    snapshot: Mapping[str, Any],
) -> ArtifactCoverageIndex:
    grouped: dict[str, list[dict[str, object]]] = {}
    records = snapshot.get("coverage")
    if not isinstance(records, list):
        return {}
    for value in records:
        if not isinstance(value, Mapping):
            continue
        capability = value.get("capability")
        subject_id = value.get("subject_id")
        if capability not in _ARTIFACT_INFRASTRUCTURE_CAPABILITIES or not isinstance(
            subject_id, str
        ):
            continue
        gaps = _text_list(
            value.get("gaps"),
            limit=MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_GAPS,
            text_limit=512,
        )
        raw_gaps = value.get("gaps")
        total_gaps = len(gaps)
        if isinstance(raw_gaps, (list, tuple)):
            total_gaps = len(raw_gaps)
        evidence_ids = value.get("evidence_ids")
        evidence_count = 0
        if isinstance(evidence_ids, (list, tuple)):
            evidence_count = len(evidence_ids)
        grouped.setdefault(subject_id, []).append(
            {
                "id": _text(value.get("id"), 128),
                "capability": str(capability),
                "status": _text(value.get("status"), 64),
                "started_at": _text(value.get("started_at"), 128),
                "finished_at": _text(value.get("finished_at"), 128),
                "evidence_count": evidence_count,
                "gaps": gaps,
                "gaps_omitted": max(0, total_gaps - len(gaps)),
            }
        )
    return {
        subject_id: tuple(
            sorted(
                coverage,
                key=lambda item: (
                    _timestamp(str(item["finished_at"])),
                    str(item["id"]),
                ),
                reverse=True,
            )
        )
        for subject_id, coverage in grouped.items()
    }


def _project_artifact_infrastructure(
    snapshot: Mapping[str, Any],
    artifact: dict[str, Any],
    *,
    case_slug: str,
    workspace: Path,
    infrastructure_index: InfrastructureIndex,
    coverage_index: ArtifactCoverageIndex,
    coverage_source_truncated: bool,
) -> dict[str, object]:
    properties = _mapping(artifact.get("properties"))
    digest = properties.get("sha256")
    artifact_id = artifact.get("id")
    if (
        not isinstance(digest, str)
        or _SHA256.fullmatch(digest) is None
        or not isinstance(artifact_id, str)
    ):
        return {
            "leads": [],
            "omitted": 0,
            "truncated": False,
            "source_state": "unsupported",
            "gaps": [
                "Infrastructure extraction was not run because the artifact has no valid SHA-256 digest."
            ],
            "planned_command": None,
        }

    result = extract_artifact_indicators(
        snapshot,
        artifact_id,
        limits=ArtifactIndicatorLimits(
            max_candidates=MAX_ARTIFACT_INFRASTRUCTURE_LEADS
        ),
    )
    candidates = result.candidates[:MAX_ARTIFACT_INFRASTRUCTURE_LEADS]
    omitted_by_extractor = result.counts.get("candidates_omitted", 0)
    if not isinstance(omitted_by_extractor, int) or isinstance(
        omitted_by_extractor, bool
    ):
        omitted_by_extractor = 0
    known_candidates = len(result.candidates) + max(0, omitted_by_extractor)
    source_state = _artifact_infrastructure_source_state(
        snapshot,
        artifact_id=artifact_id,
        counts=result.counts,
    )
    suggested_command = None
    if candidates:
        suggested_command = shlex.join(
            (
                "resurgam",
                "artifact",
                "pivot-plan",
                f"sha256:{digest}",
                "--case",
                case_slug,
                "--collector",
                "dns",
                "--workspace",
                str(workspace),
            )
        )
    leads = [
        _project_infrastructure_lead(
            candidate,
            infrastructure_index=infrastructure_index,
            coverage_index=coverage_index,
            coverage_source_truncated=coverage_source_truncated,
        )
        for candidate in candidates
    ]
    gaps = _artifact_infrastructure_gaps(
        result.counts,
        extraction_truncated=result.truncated,
        coverage_source_truncated=coverage_source_truncated,
    )
    return {
        "leads": leads,
        "omitted": max(0, known_candidates - len(leads)),
        "truncated": result.truncated or coverage_source_truncated,
        "source_state": source_state,
        "gaps": gaps,
        "planned_command": suggested_command,
    }


def _artifact_infrastructure_source_state(
    snapshot: Mapping[str, Any],
    *,
    artifact_id: str,
    counts: Mapping[str, int],
) -> str:
    supported_sources = 0
    for key in ("native_string_sources", "mobile_analysis_sources"):
        count = counts.get(key, 0)
        if isinstance(count, int) and not isinstance(count, bool):
            supported_sources += max(0, count)
    if supported_sources > 0:
        return "available"
    relationships = snapshot.get("relationships")
    if not isinstance(relationships, list):
        return "not-analyzed"
    has_analysis_or_source = any(
        isinstance(record, Mapping)
        and record.get("source_id") == artifact_id
        and record.get("predicate") in {"analysed-by", "contains-native-string"}
        for record in relationships
    )
    if has_analysis_or_source:
        return "unsupported"
    return "not-analyzed"


def _artifact_infrastructure_gaps(
    counts: Mapping[str, int],
    *,
    extraction_truncated: bool,
    coverage_source_truncated: bool,
) -> list[str]:
    gaps: list[str] = []
    if extraction_truncated:
        detail: list[str] = []
        for key, label in (
            ("sources_omitted", "sources"),
            ("values_omitted", "source values"),
            ("candidates_omitted", "candidate occurrences"),
        ):
            count = counts.get(key, 0)
            if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                detail.append(f"{count} {label}")
        suffix = ""
        if detail:
            suffix = f" ({', '.join(detail)})"
        gaps.append(
            "Indicator extraction reached a configured bound or encountered a "
            f"truncated source; additional leads may exist{suffix}."
        )
    if coverage_source_truncated:
        gaps.append(
            "Domain collection coverage was not loaded because the case exceeds "
            f"the {MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_RECORDS}-record dashboard bound."
        )
    return gaps


def _project_infrastructure_lead(
    candidate: ArtifactIndicator,
    *,
    infrastructure_index: InfrastructureIndex,
    coverage_index: ArtifactCoverageIndex,
    coverage_source_truncated: bool,
) -> dict[str, object]:
    links, links_omitted = _linked_infrastructure(candidate, infrastructure_index)
    hostname = _indicator_hostname(candidate)
    coverage_records: tuple[dict[str, object], ...] = ()
    if hostname is not None:
        coverage_records = coverage_index.get(Subject("domain", hostname).id, ())
    selected_coverage = coverage_records[:MAX_ARTIFACT_INFRASTRUCTURE_COVERAGE_PER_LEAD]
    coverage_omitted = max(0, len(coverage_records) - len(selected_coverage))
    if coverage_source_truncated:
        collection_state = "unknown"
    elif coverage_records:
        collection_state = "recorded"
    else:
        collection_state = "not-recorded"
    collection_gaps: list[str] = []
    if coverage_source_truncated:
        collection_gaps.append(
            "Collection history is unknown because the case-wide coverage projection was bounded."
        )
    if coverage_omitted:
        omission_suffix = "s were"
        if coverage_omitted == 1:
            omission_suffix = " was"
        collection_gaps.append(
            f"{coverage_omitted} older coverage record{omission_suffix} omitted."
        )
    return {
        "id": _text(candidate.id, 128),
        "kind": candidate.kind,
        "value": _safe_indicator_value(candidate),
        "status": candidate.status,
        "source": {
            "label": _indicator_source_label(candidate.source_type),
            "location": _text(candidate.source_location, 1_024),
        },
        "uncertainty": _indicator_uncertainty(
            candidate,
            collection_state=collection_state,
            linked=bool(links),
        ),
        "collection": {
            "state": collection_state,
            "records": list(selected_coverage),
            "records_omitted": coverage_omitted,
            "truncated": coverage_source_truncated or coverage_omitted > 0,
            "gaps": collection_gaps,
        },
        "links": links,
        "links_omitted": links_omitted,
    }


def _linked_infrastructure(
    candidate: ArtifactIndicator,
    infrastructure_index: InfrastructureIndex,
) -> tuple[list[dict[str, str]], int]:
    entities, subject_entities, outgoing = infrastructure_index
    hostname = _indicator_hostname(candidate)
    if hostname is None:
        return [], 0
    domain_variants = tuple(
        record
        for record in subject_entities.get(Subject("domain", hostname).id, ())
        if record.get("kind") == "domain" and record.get("key") == hostname
    )
    if not domain_variants:
        return [], 0

    linked: dict[tuple[str, str], dict[str, str]] = {}

    def include(record: dict[str, Any], *, predicate: str) -> None:
        kind = record.get("kind")
        identifier = record.get("id")
        if kind not in _INFRASTRUCTURE_LINK_KINDS or not isinstance(identifier, str):
            return
        linked[(predicate, identifier)] = {
            "id": _text(identifier, 128),
            "kind": str(kind),
            "label": _text(record.get("label"), 512),
            "predicate": predicate,
        }

    services: dict[str, dict[str, Any]] = {}
    for domain in domain_variants:
        domain_id = str(domain.get("id", ""))
        for relationship in outgoing.get(domain_id, ()):
            predicate = relationship.get("predicate")
            target = entities.get(str(relationship.get("target_id", "")))
            if target is None:
                continue
            if predicate == "resolves-to" and target.get("kind") == "ip":
                include(target, predicate="resolves-to")
            elif predicate == "exposes" and target.get("kind") == "web-service":
                include(target, predicate="exposes")
                services[str(target.get("id", ""))] = target

    for service in sorted(services.values(), key=lambda item: str(item.get("id", ""))):
        for relationship in outgoing.get(str(service["id"]), ()):
            if relationship.get("predicate") != "presents-certificate":
                continue
            target = entities.get(str(relationship.get("target_id", "")))
            if target is not None and target.get("kind") == "tls-certificate":
                include(target, predicate="presents-certificate")

    ordered = sorted(
        linked.values(),
        key=lambda item: (
            item["predicate"],
            item["kind"],
            item["label"],
            item["id"],
        ),
    )
    selected = ordered[:MAX_ARTIFACT_INFRASTRUCTURE_LINKS]
    return selected, max(0, len(ordered) - len(selected))


def _indicator_hostname(candidate: ArtifactIndicator) -> str | None:
    if candidate.kind == "domain":
        return candidate.key
    try:
        return urlsplit(candidate.key).hostname
    except ValueError:
        return None


def _safe_indicator_value(candidate: ArtifactIndicator) -> str:
    if candidate.kind == "url":
        return _safe_source_uri(candidate.key)
    return _text(candidate.key, 1_024)


def _indicator_source_label(source_type: str) -> str:
    return {
        "mobile-ats-exception-domain": "Mobile ATS exception domain",
        "native-string-ghidra": "Ghidra string",
        "native-string-static": "Static string",
    }.get(source_type, "Artifact-derived reference")


def _indicator_uncertainty(
    candidate: ArtifactIndicator,
    *,
    collection_state: str,
    linked: bool,
) -> str:
    if collection_state == "recorded":
        return (
            "Coverage records describe the declared collection scope and outcome; "
            "they do not prove that this artifact contacted the endpoint."
        )
    if collection_state == "unknown":
        return (
            "Collection history was not fully projected, so the endpoint's collection "
            "state is unknown; the reference still does not prove runtime use."
        )
    if linked:
        return (
            "Related graph records exist, but no matching domain collection coverage is "
            "recorded; the reference still does not prove runtime use."
        )
    if candidate.source_type == "mobile-ats-exception-domain":
        return (
            "The declaration permits a connection but does not prove that the "
            "application used it."
        )
    return "The reference may be dead code, test data, or an inactive endpoint."


def _artifact_source_names(snapshot: Mapping[str, Any]) -> dict[str, str]:
    """Use bounded supplied basenames, linked to the exact artifact and digest."""

    artifacts = {
        record["id"]: _mapping(record.get("properties")).get("sha256")
        for record in snapshot["entities"]
        if record["kind"] == "artifact"
    }
    observations = {record["id"]: record for record in snapshot["observations"]}
    selected: dict[str, tuple[datetime, str, str]] = {}
    for link in snapshot["artifact_evidence_links"]:
        artifact_id = link["entity_id"]
        digest = artifacts.get(artifact_id)
        observation = observations.get(link["evidence_id"])
        if (
            not digest
            or observation is None
            or (
                observation.get("collector") != "artifact.supplied"
                or observation.get("mode") != "supplied"
                or observation.get("raw_sha256") != digest
            )
        ):
            continue
        name = _mapping(observation.get("properties")).get("source_name")
        if (
            not isinstance(name, str)
            or not name.strip()
            or name in {".", ".."}
            or len(name.encode("utf-8")) > 240
            or any(ord(character) < 32 or ord(character) == 127 for character in name)
            or "/" in name
            or "\\" in name
        ):
            continue
        candidate = (
            _timestamp(str(observation["retrieved_at"])),
            str(observation["id"]),
            name,
        )
        if artifact_id not in selected or candidate > selected[artifact_id]:
            selected[artifact_id] = candidate
    return {artifact_id: value[2] for artifact_id, value in selected.items()}


def _project_artifact(
    record: dict[str, Any],
    *,
    infrastructure: Mapping[str, object],
    source_name: str | None = None,
) -> dict[str, object]:
    properties = _mapping(record.get("properties"))
    projected = _project_entity(record)
    return {
        **projected,
        "label": source_name or projected["label"],
        "source_name": source_name,
        "sha256": _optional_text(properties.get("sha256"), 64),
        "format": _optional_text(properties.get("format"), 128),
        "architecture": _optional_text(properties.get("architecture"), 128),
        "size": _nonnegative_integer(properties.get("size")),
        "infrastructure": dict(infrastructure),
    }


def _project_analysis(
    record: dict[str, Any],
    artifact_id: str | None,
) -> dict[str, object]:
    properties = _mapping(record.get("properties"))
    analyzers = []
    statuses: list[str] = []
    for item in _mapping_items(properties.get("analyzer_results"))[:MAX_LIST_ITEMS]:
        status = _optional_text(item.get("status"), 64) or "unknown"
        statuses.append(status)
        analyzers.append(
            {
                "name": _optional_text(item.get("analyzer_name"), 256) or "unknown",
                "version": _optional_text(item.get("analyzer_version"), 128),
                "status": status,
                "requested_capabilities": _text_list(
                    item.get("requested_capabilities"), limit=32, text_limit=256
                ),
                "completed_capabilities": _text_list(
                    item.get("completed_capabilities"), limit=32, text_limit=256
                ),
                "warnings": _text_list(item.get("warnings"), limit=32),
            }
        )
    return {
        "id": _text(record.get("id")),
        "label": _text(record.get("label"), 512),
        "artifact_id": artifact_id,
        "artifact_sha256": _optional_text(properties.get("artifact_sha256"), 64),
        "result_sha256": _optional_text(properties.get("result_sha256"), 64),
        "output_sha256": _optional_text(properties.get("output_sha256"), 64),
        "status": _aggregate_status(statuses),
        "analyzers": analyzers,
        "ecosystem": _project_ecosystem(properties.get("ecosystem")),
        "container": _project_container(properties.get("container")),
        "mobile": _project_mobile(properties.get("mobile")),
        "ghidra": _project_ghidra(properties.get("ghidra")),
    }


def _project_comparison(
    record: dict[str, Any], *, verification: dict[str, Any] | None = None
) -> dict[str, object]:
    properties = _mapping(record.get("properties"))
    dimensions = _mapping_items(properties.get("dimensions"))
    changes = _mapping_items(properties.get("changes"))
    next_steps = _mapping_items(properties.get("next_steps"))
    projected_changes = []
    for item in _select_dimension_balanced_changes(
        changes,
        limit=MAX_COMPARISON_CHANGES,
    ):
        subject = _mapping(item.get("subject"))
        projected_changes.append(
            {
                "id": _text(item.get("id"), 128),
                "dimension": _text(item.get("dimension"), 128),
                "kind": _text(item.get("kind"), 64),
                "subject": {
                    "kind": _text(subject.get("kind"), 128),
                    "key": _text(subject.get("key"), 512),
                    "label": _text(subject.get("label"), 512),
                },
                "before": _bounded_claim_value(
                    item.get("before"), max_bytes=MAX_COMPARISON_VALUE_BYTES
                ),
                "after": _bounded_claim_value(
                    item.get("after"), max_bytes=MAX_COMPARISON_VALUE_BYTES
                ),
                "evidence_ids": _text_list(
                    item.get("evidence_ids"),
                    limit=MAX_COMPARISON_EVIDENCE_IDS,
                    text_limit=128,
                ),
            }
        )
    stored_truncation = _mapping(properties.get("truncated"))
    change_counts = _project_comparison_change_counts(
        properties.get("change_counts"),
        retained_records=len(changes),
    )
    projected = {
        "id": _text(record.get("id"), 128),
        "report_sha256": _optional_text(properties.get("report_sha256"), 64),
        "label": _text(record.get("label"), 512),
        "question": _text(properties.get("question"), 2_048),
        # Comparison v1 predates the explicit question classification. Its
        # free-text question was always review context, never a policy verdict.
        "question_status": _text(properties.get("question_status"), 64)
        or "context-only",
        "created_at": _text(properties.get("created_at"), 128),
        "status": _text(properties.get("status"), 64),
        "baseline": _project_comparison_anchor(properties.get("baseline")),
        "candidate": _project_comparison_anchor(properties.get("candidate")),
        "disposition": _project_comparison_disposition(properties.get("disposition")),
        "dimensions": [
            _project_comparison_dimension(item)
            for item in dimensions[:MAX_COMPARISON_DIMENSIONS]
        ],
        "changes": projected_changes,
        "change_counts": change_counts,
        "verification": verification,
        "next_steps": [
            {
                "capability": _text(item.get("capability"), 256),
                "reason": _text(item.get("reason"), 1_024),
                "command": _text(item.get("command"), 2_048),
            }
            for item in next_steps[:MAX_COMPARISON_NEXT_STEPS]
        ],
        "truncated": {
            "dimensions": len(dimensions) > MAX_COMPARISON_DIMENSIONS,
            "changes": stored_truncation.get("changes") is True
            or len(changes) > MAX_COMPARISON_CHANGES
            or change_counts["observed"] > change_counts["retained"],
            "next_steps": len(next_steps) > MAX_COMPARISON_NEXT_STEPS,
        },
    }
    if len(canonical_json(projected).encode("utf-8")) <= MAX_COMPARISON_RECORD_BYTES:
        return projected

    # Escape-heavy source strings can expand after JSON encoding. Preserve the
    # fixed A/B anchors and observed outcome, but omit variable-length lists
    # rather than letting the complete API response exceed its hard ceiling.
    return {
        **projected,
        "dimensions": [],
        "changes": [],
        "next_steps": [],
        "truncated": {
            "dimensions": bool(dimensions),
            "changes": bool(changes) or stored_truncation.get("changes") is True,
            "next_steps": bool(next_steps),
        },
    }


def _select_dimension_balanced_changes(
    changes: list[dict[str, Any]],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Select a bounded cross-section without starving later dimensions."""

    if limit <= 0 or not changes:
        return []

    buckets: dict[str, list[dict[str, Any]]] = {}
    for change in changes:
        dimension = _text(change.get("dimension"), 128)
        buckets.setdefault(dimension, []).append(change)

    selected: list[dict[str, Any]] = []
    offset = 0
    while len(selected) < limit:
        advanced = False
        for bucket in buckets.values():
            if offset >= len(bucket):
                continue
            selected.append(bucket[offset])
            advanced = True
            if len(selected) == limit:
                break
        if not advanced:
            break
        offset += 1
    return selected


def _project_comparison_anchor(value: object) -> dict[str, object]:
    record = _mapping(value)
    return {
        "artifact_id": _text(record.get("artifact_id"), 128),
        "analysis_id": _text(record.get("analysis_id"), 128),
        "label": _text(record.get("label"), 512),
        "sha256": _text(record.get("sha256"), 64),
        "result_sha256": _text(record.get("result_sha256"), 64),
        "evidence_ids": _text_list(
            record.get("evidence_ids"),
            limit=MAX_COMPARISON_EVIDENCE_IDS,
            text_limit=128,
        ),
        "observed_at": _optional_text(record.get("observed_at"), 128),
    }


def _project_comparison_disposition(value: object) -> dict[str, object]:
    record = _mapping(value)
    status = _text(record.get("status"), 64)
    status = {
        "material-change-observed": "observed-field-delta",
        "no-material-change-observed": "no-observed-field-delta",
    }.get(status, status)
    return {
        "status": status,
        "summary": _text(record.get("summary"), 2_048),
        "caveat": _text(record.get("caveat"), 2_048),
    }


def _project_comparison_dimension(value: Mapping[str, Any]) -> dict[str, object]:
    counts = _mapping(value.get("counts"))
    return {
        "id": _text(value.get("id"), 128),
        "label": _text(value.get("label"), 512),
        "change_status": _text(value.get("change_status"), 64),
        "coverage_status": _text(value.get("coverage_status"), 64),
        "counts": {
            name: _nonnegative_integer(counts.get(name)) or 0
            for name in ("added", "removed", "modified")
        },
        "evidence_ids": _text_list(
            value.get("evidence_ids"),
            limit=MAX_COMPARISON_EVIDENCE_IDS,
            text_limit=128,
        ),
        "methodology": _project_comparison_methodology(value.get("methodology")),
        "gaps": _text_list(
            value.get("gaps"), limit=MAX_COMPARISON_GAPS, text_limit=512
        ),
    }


def _project_comparison_methodology(value: object) -> dict[str, object]:
    record = _mapping(value)
    status = _text(record.get("status"), 64)
    if status not in {
        "comparable",
        "incompatible",
        "unavailable",
        "not-applicable",
        "not-run",
        "direct",
    }:
        status = "unavailable"
    return {
        "status": status,
        "baseline": _project_comparison_methodology_side(record.get("baseline")),
        "candidate": _project_comparison_methodology_side(record.get("candidate")),
    }


def _project_comparison_methodology_side(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    analyzers = _mapping_items(value.get("analyzers"))
    return {
        "sha256": _optional_text(value.get("sha256"), 64),
        "analyzers": [
            {
                "name": _text(analyzer.get("name"), 128),
                "version": _text(analyzer.get("version"), 128),
                "tool_sha256": _optional_text(analyzer.get("tool_sha256"), 64),
                "limits_sha256": _optional_text(analyzer.get("limits_sha256"), 64),
            }
            for analyzer in analyzers[:MAX_COMPARISON_METHODOLOGY_ANALYZERS]
        ],
        "truncated": len(analyzers) > MAX_COMPARISON_METHODOLOGY_ANALYZERS,
    }


def _project_comparison_change_counts(
    value: object,
    *,
    retained_records: int,
) -> dict[str, object]:
    record = _mapping(value)
    retained_fallback = min(retained_records, MAX_COMPARISON_RETAINED_CHANGES)
    retained = _bounded_nonnegative_integer(
        record.get("retained"), MAX_COMPARISON_RETAINED_CHANGES
    )
    retained = max(retained_fallback, retained or 0)
    observed = _bounded_nonnegative_integer(
        record.get("observed"), MAX_COMPARISON_OBSERVED_CHANGES
    )
    observed = max(retained, observed or 0)
    retained_bytes = _bounded_nonnegative_integer(
        record.get("retained_serialized_bytes"),
        MAX_COMPARISON_RETAINED_BYTES,
    )
    return {
        "observed": observed,
        "retained": retained,
        "retained_serialized_bytes": retained_bytes,
    }


def _project_ghidra(value: object) -> dict[str, object]:
    record = _mapping(value)
    analyzer = _mapping(record.get("analyzer"))
    archive = _mapping(record.get("program_archive"))
    archive_size = archive.get("size")
    archive_sha256 = archive.get("sha256")
    return {
        "selected": record.get("selected") is True,
        "available": record.get("available") is True,
        "status": _optional_text(record.get("status"), 64),
        "version": _optional_text(analyzer.get("ghidra_version"), 128),
        "receipt_sha256": _optional_text(record.get("receipt_sha256"), 64),
        "native_program": (
            archive.get("format") == "ghidra-program-gzf"
            and archive.get("path") == "ghidra/program.gzf"
            and isinstance(archive_size, int)
            and not isinstance(archive_size, bool)
            and archive_size > 0
            and isinstance(archive_sha256, str)
            and _SHA256.fullmatch(archive_sha256) is not None
        ),
        "warnings": _text_list(record.get("warnings"), limit=32),
    }


def _project_ecosystem(value: object) -> dict[str, object] | None:
    record = _mapping(value)
    if record.get("selected") is not True:
        return None
    counts = _mapping(record.get("counts"))
    return {
        "selected": True,
        "applicable": record.get("applicable") is True,
        "status": _optional_text(record.get("status"), 64) or "unknown",
        "counts": {
            key: _nonnegative_integer(counts.get(key)) or 0
            for key in (
                "manifests_emitted",
                "valid_manifests",
                "invalid_manifests",
                "packages",
                "dependency_declarations",
                "locked_packages",
                "scripts",
                "entry_points",
                "technology_signals",
                "members_skipped",
            )
        },
        "manifests": [
            {
                "id": _text(item.get("id"), 64),
                "path": _text(item.get("path"), 1_024),
                "kind": _text(item.get("kind"), 128),
                "status": _text(item.get("status"), 64),
                "sha256": _text(item.get("sha256"), 64),
                "diagnostics": [
                    {
                        "code": _text(diagnostic.get("code"), 128),
                        "field": _optional_text(diagnostic.get("field"), 256),
                        "message": _text(diagnostic.get("message"), 512),
                    }
                    for diagnostic in _mapping_items(item.get("diagnostics"))[:16]
                ],
            }
            for item in _mapping_items(record.get("manifests"))[:8]
        ],
        "packages": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "ecosystem": _text(item.get("ecosystem"), 64),
                "name": _text(item.get("canonical_name"), 512),
                "purl": _text(item.get("purl"), 1_024),
                "version": _optional_text(item.get("version"), 512),
                "requires_runtime": _optional_text(item.get("requires_runtime"), 1_024),
                "private": _boolean_or_none(item.get("private")),
            }
            for item in _mapping_items(record.get("packages"))[:8]
        ],
        "dependencies": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "ecosystem": _text(item.get("ecosystem"), 64),
                "name": _text(item.get("canonical_name"), 512),
                "purl": _text(item.get("purl"), 1_024),
                "scope": _text(item.get("scope"), 256),
                "declaration": _optional_text(item.get("declaration"), 1_024),
                "optional": item.get("optional") is True,
                "conditional": item.get("conditional") is True,
                "marker": _optional_text(item.get("marker"), 1_024),
            }
            for item in _mapping_items(record.get("dependencies"))[:12]
        ],
        "locked_packages": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "name": _text(item.get("canonical_name"), 512),
                "version": _optional_text(item.get("version"), 512),
                "install_path": _text(item.get("install_path"), 1_024),
                "integrity": _optional_text(item.get("integrity"), 1_024),
            }
            for item in _mapping_items(record.get("locked_packages"))[:12]
        ],
        "scripts": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "name": _text(item.get("name"), 512),
                "target": _text(item.get("target"), 2_048),
            }
            for item in _mapping_items(record.get("scripts"))[:8]
        ],
        "entry_points": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "group": _text(item.get("group"), 512),
                "name": _text(item.get("name"), 512),
                "target": _text(item.get("target"), 2_048),
            }
            for item in _mapping_items(record.get("entry_points"))[:8]
        ],
        "technologies": [
            {
                "manifest_id": _text(item.get("manifest_id"), 64),
                "technology": _text(item.get("technology"), 512),
                "category": _text(item.get("category"), 256),
                "basis": _text(item.get("basis"), 256),
                "scope": _optional_text(item.get("scope"), 256),
                "declaration": _optional_text(item.get("declaration"), 1_024),
            }
            for item in _mapping_items(record.get("technologies"))[:8]
        ],
        "truncated": {
            key: _mapping(record.get("truncated")).get(key) is True
            or len(_mapping_items(record.get(key))) > limit
            for key, limit in (
                ("manifests", 8),
                ("packages", 8),
                ("dependencies", 12),
                ("locked_packages", 12),
                ("scripts", 8),
                ("entry_points", 8),
                ("technologies", 8),
            )
        },
        "warnings": _text_list(record.get("warnings"), limit=16, text_limit=512),
        "stop_reason": _optional_text(record.get("stop_reason"), 256),
    }


def _project_container(value: object) -> dict[str, object] | None:
    record = _mapping(value)
    if record.get("selected") is not True:
        return None
    counts = _mapping(record.get("counts"))
    images = []
    for item in _mapping_items(record.get("images"))[:8]:
        platform = _mapping(item.get("platform"))
        runtime = _mapping(item.get("runtime"))
        images.append(
            {
                "id": _text(item.get("id"), 128),
                "layout": _optional_text(item.get("layout"), 128),
                "references": _text_list(item.get("references"), limit=16),
                "image_digest": _optional_text(item.get("image_digest"), 128),
                "digest_basis": _optional_text(item.get("digest_basis"), 128),
                "config_digest": _optional_text(item.get("config_digest"), 128),
                "created": _optional_text(item.get("created"), 128),
                "architecture": _optional_text(platform.get("architecture"), 128),
                "os": _optional_text(platform.get("os"), 128),
                "variant": _optional_text(platform.get("variant"), 128),
                "platform_basis": _optional_text(platform.get("basis"), 128),
                "entrypoint": _text_list(runtime.get("entrypoint"), limit=32),
                "cmd": _text_list(runtime.get("cmd"), limit=32),
                "env_keys": _text_list(runtime.get("env_keys"), limit=64),
                "working_dir": _optional_text(runtime.get("working_dir"), 1_024),
                "user": _optional_text(runtime.get("user"), 512),
                "ports": _text_list(runtime.get("ports"), limit=64),
                "volumes": _text_list(runtime.get("volumes"), limit=64),
                "layers": [
                    {
                        "ordinal": _nonnegative_integer(layer.get("ordinal")) or 0,
                        "digest": _optional_text(layer.get("digest"), 128),
                        "media_type": _optional_text(layer.get("media_type"), 256),
                        "declared_size": _nonnegative_integer(
                            layer.get("declared_size")
                        ),
                        "archive_path": _optional_text(
                            layer.get("archive_path"), 1_024
                        ),
                    }
                    for layer in _mapping_items(item.get("layers"))[:32]
                ],
            }
        )
    return {
        "selected": True,
        "status": _optional_text(record.get("status"), 64) or "unknown",
        "counts": {
            key: _nonnegative_integer(counts.get(key)) or 0
            for key in ("images", "references", "layers", "environment_keys")
        },
        "images": images,
        "gaps": _text_list(record.get("gaps"), limit=32),
        "diagnostics": [
            {
                "code": _text(item.get("code"), 128),
                "location": _text(item.get("location"), 1_024),
                "message": _text(item.get("message"), 512),
            }
            for item in _mapping_items(record.get("diagnostics"))[:32]
        ],
        "limits_hit": _text_list(record.get("limits_hit"), limit=32),
        "warnings": _text_list(record.get("warnings"), limit=16),
        "stop_reason": _optional_text(record.get("stop_reason"), 256),
    }


def _project_mobile(value: object) -> dict[str, object] | None:
    record = _mapping(value)
    if record.get("selected") is not True:
        return None
    counts = _mapping(record.get("counts"))
    application = _mapping(record.get("application"))
    permissions = _mapping(application.get("permissions"))
    ats = _mapping(application.get("ats"))
    security = _mapping(record.get("security"))
    signing = _mapping(security.get("signing"))
    executable_encryption = _mapping(security.get("main_executable_encryption"))

    def paths(field: str) -> list[str]:
        return [
            _text(item.get("path"), 1_024)
            for item in _mapping_items(record.get(field))[:32]
        ]

    return {
        "selected": True,
        "status": _optional_text(record.get("status"), 64) or "unknown",
        "platform": _optional_text(record.get("platform"), 64),
        "packaging": _optional_text(record.get("packaging"), 64),
        "counts": {
            key: _nonnegative_integer(counts.get(key)) or 0
            for key in (
                "metadata_documents",
                "extensions",
                "frameworks",
                "native_libraries",
                "dex_files",
                "android_modules",
                "members_skipped",
            )
        },
        "application": {
            "bundle_id": _optional_text(application.get("bundle_id"), 512),
            "name": _optional_text(application.get("display_name"), 512)
            or _optional_text(application.get("name"), 512),
            "version": _optional_text(application.get("version"), 256),
            "build_version": _optional_text(application.get("build_version"), 256),
            "minimum_os": _optional_text(application.get("minimum_os"), 256),
            "executable": _optional_text(application.get("executable"), 512),
            "url_schemes": _text_list(application.get("url_schemes"), limit=32),
            "permission_keys": _text_list(
                permissions.get("usage_description_keys"), limit=64
            ),
            "ats_status": _optional_text(ats.get("status"), 128),
            "background_modes": _text_list(
                application.get("background_modes"), limit=32
            ),
        },
        "security": {
            "signing_status": _optional_text(signing.get("status"), 128),
            "signing_validation": _optional_text(signing.get("validation"), 128),
            "main_executable_encryption": _optional_text(
                executable_encryption.get("status"), 128
            ),
        },
        "frameworks": paths("frameworks"),
        "native_libraries": paths("native_libraries"),
        "dex_files": paths("dex_files"),
        "extensions": paths("extensions"),
        "gaps": _text_list(record.get("gaps"), limit=64),
        "limits_hit": _text_list(record.get("limits_hit"), limit=32),
        "skipped_records_omitted": _nonnegative_integer(
            record.get("skipped_records_omitted")
        )
        or 0,
        "warnings": _text_list(record.get("warnings"), limit=16),
        "stop_reason": _optional_text(record.get("stop_reason"), 256),
    }


def _project_observation(record: dict[str, Any]) -> dict[str, object]:
    return {
        "id": _text(record.get("id")),
        "collector": _text(record.get("collector"), 256),
        "version": _text(record.get("version"), 128),
        "mode": _text(record.get("mode"), 64),
        "source_uri": _safe_source_uri(record.get("source_uri")),
        "retrieved_at": _text(record.get("retrieved_at"), 128),
        "raw_sha256": _text(record.get("raw_sha256"), 64),
    }


def _project_finding(record: dict[str, Any]) -> dict[str, object]:
    details = _text(record.get("details"), MAX_DETAILS)
    original = record.get("details")
    return {
        "id": _text(record.get("id")),
        "title": _text(record.get("title"), 512),
        "category": _text(record.get("category"), 128),
        "status": _text(record.get("status"), 64),
        "severity": _text(record.get("severity"), 64),
        "entity_ids": _text_list(record.get("entity_ids"), limit=MAX_LIST_ITEMS),
        "evidence_ids": _text_list(record.get("evidence_ids"), limit=MAX_LIST_ITEMS),
        "details": details,
        "details_truncated": isinstance(original, str) and len(original) > len(details),
    }


def _find_function_entities(
    case: CaseStore,
    *,
    artifact_sha256: str,
    result_sha256: str,
    function_id: str,
    entry: str,
) -> list[dict[str, Any]]:
    connection = case._require_open()
    rows = connection.execute(
        """
        SELECT id
        FROM entities
        WHERE kind = ? AND properties_json LIKE ?
        ORDER BY id
        """,
        ("native-function", f'%"artifact_sha256":"{artifact_sha256}"%'),
    )
    candidates: list[dict[str, Any]] = []
    for row in rows:
        entity = case.get_entity(str(row["id"]))
        if entity is None:
            continue
        record = entity.to_dict()
        properties = _mapping(record.get("properties"))
        if properties.get("artifact_sha256") != artifact_sha256:
            continue
        provenance = _mapping_items(properties.get("provenance"))
        if not any(
            value.get("analysis_result_sha256") == result_sha256
            and _mapping(value.get("tool")).get("name") == "ghidra.headless"
            for value in provenance
        ):
            continue
        records = _mapping_items(properties.get("records"))
        if any(
            value.get("source") == "ghidra"
            and value.get("id") == function_id
            and _same_code_address(value.get("entry"), entry)
            for value in records
        ):
            candidates.append(record)
            if len(candidates) > 1:
                break
    return candidates


def _function_relationships(
    case: CaseStore,
    entity_id: str | None,
) -> tuple[list[dict[str, Any]], int]:
    if entity_id is None:
        return [], 0
    connection = case._require_open()
    rows = list(
        connection.execute(
            """
            SELECT id
            FROM relationships
            WHERE source_id = ? OR target_id = ?
            ORDER BY id
            LIMIT ?
            """,
            (entity_id, entity_id, MAX_CODE_CONTEXT_RELATIONSHIPS + 1),
        )
    )
    records = []
    for row in rows[:MAX_CODE_CONTEXT_RELATIONSHIPS]:
        relationship = case.get_relationship(str(row["id"]))
        if relationship is not None:
            records.append(relationship.to_dict())
    return records, len(rows)


def _related_function_entities(
    case: CaseStore,
    entity_id: str | None,
    relationships: Sequence[Mapping[str, Any]],
) -> list[dict[str, object]]:
    if entity_id is None:
        return []
    identifiers = sorted(
        {
            str(value)
            for relationship in relationships
            for value in (
                relationship.get("source_id"),
                relationship.get("target_id"),
            )
            if isinstance(value, str) and value != entity_id
        }
    )
    records = []
    for identifier in identifiers:
        entity = case.get_entity(identifier)
        if entity is not None:
            records.append(_project_entity(entity.to_dict()))
    return records


def _function_findings(
    case: CaseStore,
    entity_id: str | None,
) -> tuple[list[dict[str, object]], int]:
    if entity_id is None:
        return [], 0
    connection = case._require_open()
    rows = list(
        connection.execute(
            """
            SELECT finding_id
            FROM finding_entities
            WHERE entity_id = ?
            ORDER BY finding_id
            LIMIT ?
            """,
            (entity_id, MAX_CODE_CONTEXT_FINDINGS + 1),
        )
    )
    records = []
    for row in rows[:MAX_CODE_CONTEXT_FINDINGS]:
        finding = case.get_finding(str(row["finding_id"]))
        if finding is not None:
            records.append(_project_finding(finding.to_dict()))
    return records, len(rows)


def _finding_evidence(
    case: CaseStore,
    findings: Sequence[Mapping[str, object]],
) -> tuple[list[dict[str, object]], int]:
    identifiers = sorted(
        {
            value
            for finding in findings
            for value in finding.get("evidence_ids", [])
            if isinstance(value, str)
        }
    )
    count = len(identifiers)
    records = []
    for identifier in identifiers[:MAX_CODE_CONTEXT_EVIDENCE]:
        observation = case.get_observation(identifier)
        if observation is not None:
            records.append(_project_observation(observation.to_dict()))
    return records, count


def _same_code_address(left: object, right: object) -> bool:
    """Compare Ghidra RAM coordinates with normalised virtual addresses."""

    def normalise(value: object) -> str | None:
        if not isinstance(value, str):
            return None
        selected = value
        if selected.lower().startswith("ram:"):
            selected = selected[4:]
        if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", selected):
            return value
        return f"0x{int(selected, 16):x}"

    selected_left = normalise(left)
    selected_right = normalise(right)
    return selected_left is not None and selected_left == selected_right


def _project_investigation_report(
    value: object,
    *,
    case_slug: str,
) -> dict[str, object]:
    """Reduce the full investigation report to a stable browser-safe view.

    The investigation report is deliberately richer than the dashboard needs.
    This projection keeps analyst decisions visible while bounding every
    collection and text field independently of the case size.  It also treats
    future report fields as optional so the read-only dashboard does not become
    an execution-time dependency of the planner schema.
    """

    report = _mapping(value)
    known = _mapping(report.get("known"))
    unknown = _mapping(report.get("unknown"))
    actions = _mapping(report.get("next_actions"))
    request = _mapping(actions.get("request"))
    provenance = _mapping(report.get("provenance"))

    answered_source: list[dict[str, object]] = []
    for subject in _mapping_items(known.get("subjects")):
        for capability in _mapping_items(subject.get("complete_capabilities")):
            answered_source.append(
                {
                    "subject_id": _investigation_text(subject.get("subject_id"), 96),
                    "subject_kind": _investigation_text(
                        subject.get("subject_kind"), 48
                    ),
                    "subject_key": _investigation_text(subject.get("subject_key"), 192),
                    "capability": _investigation_text(capability.get("capability"), 96),
                    "coverage_ids": _investigation_text_list(
                        capability.get("coverage_ids"),
                        limit=4,
                        text_limit=96,
                    ),
                }
            )

    open_source = _mapping_items(unknown.get("open_capabilities"))
    failed_source = [item for item in open_source if item.get("status") == "failed"]
    pending_source = [item for item in open_source if item.get("status") != "failed"]
    unavailable_source = _mapping_items(unknown.get("unavailable_capabilities"))
    blocked_source = _mapping_items(unknown.get("blocked_capabilities"))
    unsupported_source = _mapping_items(unknown.get("unsupported_capabilities"))
    unrouted_source = _mapping_items(unknown.get("unrouted_kinds"))
    gaps_source = _mapping_items(unknown.get("recorded_gaps"))
    steps_source = _mapping_items(actions.get("steps"))

    answered = answered_source[:MAX_INVESTIGATION_ANSWERED]
    pending = [
        _project_investigation_capability(item)
        for item in pending_source[:MAX_INVESTIGATION_OPEN]
    ]
    failed = [
        _project_investigation_capability(item)
        for item in failed_source[:MAX_INVESTIGATION_FAILED]
    ]
    unavailable = [
        {
            **_project_investigation_capability(item),
            "note": _optional_investigation_text(item.get("note"), 192),
        }
        for item in unavailable_source[:MAX_INVESTIGATION_UNAVAILABLE]
    ]
    blocked = [
        {
            **_project_investigation_capability(item),
            "note": _optional_investigation_text(item.get("note"), 192),
        }
        for item in blocked_source[:MAX_INVESTIGATION_BLOCKED]
    ]
    unsupported = [
        _project_investigation_capability(item)
        for item in unsupported_source[:MAX_INVESTIGATION_UNSUPPORTED]
    ]
    unrouted = [
        {
            "kind": _investigation_text(item.get("kind"), 48),
            "entity_count": _nonnegative_integer(item.get("entity_count")) or 0,
            "subject_count": _nonnegative_integer(item.get("subject_count")) or 0,
            "note": _optional_investigation_text(item.get("note"), 192),
        }
        for item in unrouted_source[:MAX_INVESTIGATION_UNROUTED]
    ]
    gaps = [
        {
            "subject_id": _investigation_text(item.get("subject_id"), 96),
            "capability": _investigation_text(item.get("capability"), 96),
            "status": _investigation_text(item.get("status"), 32),
            "coverage_ids": _investigation_text_list(
                item.get("coverage_ids"),
                limit=4,
                text_limit=96,
            ),
            "gap": _investigation_text(item.get("gap"), 320),
        }
        for item in gaps_source[:MAX_INVESTIGATION_GAPS]
    ]
    next_steps = [
        {
            "ordinal": index + 1,
            **_project_investigation_capability(item),
            "reason": _investigation_text(item.get("reason"), 32),
            "tool_name": _investigation_text(item.get("tool_name"), 96),
            "tool_version": _investigation_text(item.get("tool_version"), 64),
            "mode": _investigation_text(item.get("mode"), 64),
            "risk_class": _optional_investigation_text(item.get("risk_class"), 64),
            "approval_required": item.get("approval_required") is True,
            "execution_sha256": _optional_investigation_text(
                item.get("execution_sha256"), 64
            ),
            "limits": _investigation_json(item.get("limits"), 2_048),
            "scope": _investigation_json(item.get("scope"), 2_048),
        }
        for index, item in enumerate(steps_source[:MAX_INVESTIGATION_ACTIONS])
    ]

    known_counts = _mapping(known.get("counts"))
    entity_counts_source = _mapping(known.get("entity_counts"))
    entity_counts: dict[str, int] = {}
    for kind, value in sorted(
        (
            (kind, value)
            for kind, value in entity_counts_source.items()
            if isinstance(kind, str)
        ),
        key=lambda item: item[0],
    ):
        count = _nonnegative_integer(value)
        if count is not None:
            entity_counts[_investigation_text(kind, 48)] = count
        if len(entity_counts) == MAX_INVESTIGATION_ENTITY_KINDS:
            break
    counts = {
        "routed_subjects": _nonnegative_integer(known_counts.get("subjects")) or 0,
        "fully_covered_subjects": _nonnegative_integer(
            known_counts.get("subjects_fully_covered")
        )
        or 0,
        "coverage_records": _nonnegative_integer(known_counts.get("coverage_records"))
        or 0,
        "answered_capabilities": len(answered_source),
        "open_capabilities": len(pending_source),
        "failed_capabilities": len(failed_source),
        "unavailable_capabilities": len(unavailable_source),
        "blocked_capabilities": len(blocked_source),
        "unsupported_capabilities": len(unsupported_source),
        "unrouted_kinds": len(unrouted_source),
        "recorded_gaps": len(gaps_source),
        "next_actions": len(steps_source),
    }
    target_scope = "case"
    if request.get("target_subject_id"):
        target_scope = "subject"

    return {
        "schema_version": "resurgam.dashboard.investigation.v1",
        "case_slug": case_slug,
        "target": {
            "scope": target_scope,
            "label": (
                _optional_investigation_text(request.get("target_key"), 192)
                or case_slug
            ),
            "subject_id": _optional_investigation_text(
                request.get("target_subject_id"), 96
            ),
            "subject_kind": _optional_investigation_text(
                request.get("target_kind"), 48
            ),
            "subject_key": _optional_investigation_text(request.get("target_key"), 192),
            "entity_counts": entity_counts,
            "entity_kinds_omitted": max(
                0,
                len(entity_counts_source) - len(entity_counts),
            ),
        },
        "summary": counts,
        "goal": (
            _optional_investigation_text(request.get("goal"), 512)
            or "Improve declared capability coverage for the selected case scope."
        ),
        "policy": {
            "network_policy": (
                _optional_investigation_text(request.get("network_policy"), 32)
                or "propose"
            ),
            "allow_active": request.get("allow_active") is True,
            "max_steps": _nonnegative_integer(request.get("max_steps")) or 0,
            "max_network_steps": (
                _nonnegative_integer(request.get("max_network_steps")) or 0
            ),
            "allowed_capabilities": _investigation_text_list(
                request.get("allowed_capabilities"), limit=32, text_limit=96
            ),
            "allowed_providers": _investigation_text_list(
                request.get("allowed_providers"), limit=32, text_limit=96
            ),
            "allowed_provider_kinds": _investigation_text_list(
                request.get("allowed_provider_kinds"), limit=8, text_limit=32
            ),
            "allowed_risk_classes": _investigation_text_list(
                request.get("allowed_risk_classes"), limit=16, text_limit=64
            ),
        },
        "questions": {
            "answered": answered,
            "open": pending,
            "failed": failed,
            "unavailable": unavailable,
            "blocked": blocked,
            "unsupported": unsupported,
            "unrouted": unrouted,
            "recorded_gaps": gaps,
        },
        "next_actions": {
            "planner": _optional_investigation_text(actions.get("planner"), 96),
            "planner_version": _optional_investigation_text(
                actions.get("planner_version"),
                64,
            ),
            "request_digest": _optional_investigation_text(
                actions.get("request_digest"), 64
            ),
            "omitted_by_policy": (
                _nonnegative_integer(actions.get("omitted_by_policy")) or 0
            ),
            "omitted_by_planner": (
                _nonnegative_integer(actions.get("omitted_by_planner")) or 0
            ),
            "omitted_by_budget": (
                _nonnegative_integer(actions.get("omitted_by_budget")) or 0
            ),
            "steps": next_steps,
        },
        "provenance": {
            "graph_sha256": _optional_investigation_text(
                provenance.get("graph_sha256"), 64
            ),
            "ledger_digest": _optional_investigation_text(
                provenance.get("ledger_digest"), 64
            ),
            "coverage_sha256": _optional_investigation_text(
                provenance.get("coverage_sha256"), 64
            ),
            "plan_digest": _optional_investigation_text(
                provenance.get("plan_digest"), 64
            ),
        },
        "truncated": {
            "answered": len(answered_source) > len(answered),
            "open": len(pending_source) > len(pending),
            "failed": len(failed_source) > len(failed),
            "unavailable": len(unavailable_source) > len(unavailable),
            "blocked": len(blocked_source) > len(blocked),
            "unsupported": len(unsupported_source) > len(unsupported),
            "unrouted": len(unrouted_source) > len(unrouted),
            "recorded_gaps": len(gaps_source) > len(gaps),
            "next_actions": (
                actions.get("truncated") is True or len(steps_source) > len(next_steps)
            ),
            "entity_kinds": len(entity_counts_source) > len(entity_counts),
        },
    }


def _project_investigation_capability(record: dict[str, Any]) -> dict[str, object]:
    provider_kind = _investigation_text(record.get("provider_kind"), 32)
    if provider_kind not in {"collector", "analyzer"}:
        provider_kind = "unknown"
    status = _investigation_text(record.get("status"), 32)
    if status not in {
        "absent",
        "complete",
        "failed",
        "not-applicable",
        "partial",
        "unavailable",
    }:
        status = _investigation_text(record.get("reason"), 32)
    if status not in {
        "absent",
        "complete",
        "failed",
        "not-applicable",
        "partial",
        "unavailable",
    }:
        status = "unknown"
    return {
        "subject_id": _investigation_text(record.get("subject_id"), 96),
        "subject_kind": _investigation_text(record.get("subject_kind"), 48),
        "subject_key": _investigation_text(record.get("subject_key"), 192),
        "capability": _investigation_text(record.get("capability"), 96),
        "status": status,
        "provider": _investigation_text(record.get("provider"), 96),
        "provider_kind": provider_kind,
        "network_required": record.get("network_required") is True,
        "disposition": _optional_investigation_text(record.get("disposition"), 32),
        "retry_policy": _optional_investigation_text(record.get("retry_policy"), 32),
        "attempts": _nonnegative_integer(record.get("attempts")) or 0,
        "definition_sha256": _optional_investigation_text(
            record.get("definition_sha256"), 64
        ),
        "blocked_reason": _optional_investigation_text(
            record.get("blocked_reason"), 320
        ),
        "last_finished_at": _optional_investigation_text(
            record.get("last_finished_at"), 128
        ),
        "temporal_basis": _optional_investigation_text(
            record.get("temporal_basis"), 32
        ),
        "command": _optional_investigation_text(record.get("command"), 320),
        "coverage_ids": _investigation_text_list(
            record.get("coverage_ids"),
            limit=4,
            text_limit=96,
        ),
        "gaps": _investigation_text_list(
            record.get("gaps"),
            limit=min(MAX_INVESTIGATION_GAPS_PER_ITEM, 4),
            text_limit=192,
        ),
    }


def _investigation_json(value: object, maximum_bytes: int) -> str | None:
    """Render bounded canonical call metadata for the read-only UI."""

    if not isinstance(value, (Mapping, list, tuple)):
        return None
    try:
        rendered = canonical_json(value)
    except (TypeError, ValueError):
        return None
    return _optional_investigation_text(rendered, maximum_bytes)


def _investigation_text(value: object, maximum_bytes: int) -> str:
    if not isinstance(value, str):
        return ""
    characters: list[str] = []
    for character in value:
        if ord(character) >= 0x20 and not "\ud800" <= character <= "\udfff":
            characters.append(character)
        else:
            characters.append(" ")
    normalized = "".join(characters)
    return normalized.encode("utf-8")[:maximum_bytes].decode("utf-8", errors="ignore")


def _optional_investigation_text(value: object, maximum_bytes: int) -> str | None:
    rendered = _investigation_text(value, maximum_bytes)
    return rendered or None


def _investigation_text_list(
    value: object,
    *,
    limit: int,
    text_limit: int,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [
        rendered
        for item in value[:limit]
        if (rendered := _investigation_text(item, text_limit))
    ]


def _project_tool_run(
    analysis: dict[str, Any], run: dict[str, Any], index: int
) -> dict[str, object]:
    receipt = _mapping(run.get("receipt"))
    metadata = _mapping(run.get("analyzer_metadata"))
    analyzer = _mapping(receipt.get("analyzer"))
    isolation = _mapping(receipt.get("isolation"))
    identifier = _optional_text(run.get("receipt_sha256"), 64)
    if identifier is None:
        identifier = hashlib.sha256(
            f"{analysis.get('id')}:{index}".encode("utf-8")
        ).hexdigest()
    return {
        "id": f"toolrun_{identifier}",
        "analysis_id": _text(analysis.get("id")),
        "tool": _optional_text(run.get("analyzer"), 256) or "unknown",
        "version": (
            _optional_text(metadata.get("version"), 128)
            or _optional_text(analyzer.get("version"), 128)
        ),
        "status": _optional_text(receipt.get("status"), 64) or "unknown",
        "execution_kind": _optional_text(run.get("execution_kind"), 128),
        "receipt_sha256": _optional_text(run.get("receipt_sha256"), 64),
        "receipt_available": bool(receipt),
        "isolation": {
            "backend": _optional_text(isolation.get("backend"), 128),
            "profile": _optional_text(isolation.get("profile"), 128),
            "isolated": isolation.get("isolated") is True,
            "network_disabled": isolation.get("network_disabled") is True,
            "read_only_root": isolation.get("read_only_root") is True,
        },
        "returncode": _integer_or_none(receipt.get("returncode")),
        "timed_out": receipt.get("timed_out") is True,
        "warnings": _text_list(receipt.get("warnings"), limit=32),
        "stdout": _project_stream(receipt.get("stdout")),
        "stderr": _project_stream(receipt.get("stderr")),
    }


def _project_failed_tool_observation(record: dict[str, Any]) -> dict[str, object]:
    properties = _mapping(record.get("properties"))
    return {
        "id": f"toolrun_failed_{_text(record.get('id'))}",
        "analysis_id": None,
        "tool": _optional_text(properties.get("analyzer"), 256) or "unknown",
        "version": None,
        "status": _optional_text(properties.get("status"), 64) or "failed",
        "execution_kind": "external-isolated",
        "receipt_sha256": _optional_text(properties.get("receipt_sha256"), 64),
        "receipt_available": False,
        "isolation": {
            "backend": None,
            "profile": None,
            "isolated": True,
            "network_disabled": True,
            "read_only_root": True,
        },
        "returncode": None,
        "timed_out": False,
        "warnings": [],
        "stdout": None,
        "stderr": None,
    }


def _project_stream(value: object) -> dict[str, object] | None:
    record = _mapping(value)
    if not record:
        return None
    return {
        "sha256": _optional_text(record.get("sha256"), 64),
        "total_bytes": _nonnegative_integer(record.get("total_bytes")),
        "captured_bytes": _nonnegative_integer(record.get("captured_bytes")),
        "truncated": record.get("truncated") is True,
    }


def _aggregate_status(statuses: list[str]) -> str:
    if not statuses:
        return "unknown"
    for value in ("failed", "partial", "unavailable", "complete"):
        if value in statuses:
            return value
    return statuses[0]


def _mapping(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    return dict(value)


def _mapping_items(value: object) -> list[dict[str, Any]]:
    if isinstance(value, (str, bytes, bytearray)):
        return []
    if not isinstance(value, Sequence):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _text(value: object, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return value[:limit]


def _optional_text(value: object, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value[:limit]


def _text_list(
    value: object,
    *,
    limit: int,
    text_limit: int = MAX_TEXT,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item[:text_limit] for item in value[:limit] if isinstance(item, str)]


def _nonnegative_integer(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _boolean_or_none(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _bounded_nonnegative_integer(value: object, maximum: int) -> int | None:
    integer = _nonnegative_integer(value)
    if integer is None or integer > maximum:
        return None
    return integer


def _integer_or_none(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _safe_source_uri(value: object) -> str:
    if not isinstance(value, str) or not value:
        return ""
    if value.startswith("file:"):
        return "file:[local evidence]"
    try:
        parsed = urlsplit(value)
    except ValueError:
        return "[redacted source]"
    if parsed.scheme not in {"http", "https", "dns", "urn"}:
        return f"{parsed.scheme or 'source'}:[redacted]"
    if parsed.scheme == "urn":
        return value[:MAX_TEXT]
    hostname = parsed.hostname or ""
    try:
        parsed_port = parsed.port
    except ValueError:
        return "[redacted source]"
    port = ""
    if parsed_port is not None:
        port = f":{parsed_port}"
    return urlunsplit((parsed.scheme, f"{hostname}{port}", parsed.path[:1_024], "", ""))


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    if not value or any(
        character
        not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for character in value
    ):
        raise ValueError("invalid base64url")
    padding = "=" * (-len(value) % 4)
    return base64.b64decode(value + padding, altchars=b"-_", validate=True)


__all__ = [
    "DEFAULT_PAGE_SIZE",
    "MAX_CURSOR_BYTES",
    "MAX_PAGE_SIZE",
    "DashboardQueryError",
    "DashboardRepository",
    "PageRequest",
]
