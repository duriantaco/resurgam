"""Bounded, presentation-safe projections over one selected case."""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from resurgam._json import canonical_json, strict_json_loads
from resurgam.intelligence import CaseStore


DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 500
MAX_CURSOR_BYTES = 512
MAX_SNAPSHOT_RECORDS = 25_000
MAX_GRAPH_RESPONSE_RECORDS = 1_501
MAX_TEXT = 2_048
MAX_DETAILS = 8_192
MAX_LIST_ITEMS = 128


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
        if isinstance(self.limit, bool) or not 1 <= self.limit <= MAX_PAGE_SIZE:
            raise DashboardQueryError(
                "invalid_limit",
                f"limit must be between 1 and {MAX_PAGE_SIZE}",
            )
        if self.cursor is not None and len(self.cursor.encode("utf-8")) > MAX_CURSOR_BYTES:
            raise DashboardQueryError("invalid_cursor", "cursor is too long")


class DashboardRepository:
    """Expose one case through versioned, bounded read-only projections."""

    def __init__(self, workspace: Path, case_slug: str, *, cursor_secret: bytes) -> None:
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
        records = [
            record
            for record in self._snapshot()["entities"]
            if record["kind"] == "artifact"
        ]
        return self._page(
            "artifacts",
            records,
            page,
            filters={},
            project=_project_artifact,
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

    def _snapshot(self) -> dict[str, list[dict[str, Any]]]:
        with CaseStore.open(self.workspace, self.case_slug) as case:
            summary = case.summary()
            counts = summary["counts"]
            total = sum(
                int(counts[name])
                for name in ("entities", "relationships", "observations", "findings")
            )
            if total > MAX_SNAPSHOT_RECORDS:
                raise DashboardQueryError(
                    "case_too_large",
                    "case exceeds the current bounded dashboard snapshot limit",
                    status=413,
                )
            graph = case.export_graph()
        return {
            "entities": list(graph["entities"]),
            "relationships": list(graph["relationships"]),
            "observations": list(graph["observations"]),
            "findings": list(graph["findings"]),
        }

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


def _project_artifact(record: dict[str, Any]) -> dict[str, object]:
    properties = _mapping(record.get("properties"))
    return {
        **_project_entity(record),
        "sha256": _optional_text(properties.get("sha256"), 64),
        "format": _optional_text(properties.get("format"), 128),
        "architecture": _optional_text(properties.get("architecture"), 128),
        "size": _nonnegative_integer(properties.get("size")),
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
        "ghidra": _project_ghidra(properties.get("ghidra")),
    }


def _project_ghidra(value: object) -> dict[str, object]:
    record = _mapping(value)
    analyzer = _mapping(record.get("analyzer"))
    return {
        "selected": record.get("selected") is True,
        "available": record.get("available") is True,
        "status": _optional_text(record.get("status"), 64),
        "version": _optional_text(analyzer.get("ghidra_version"), 128),
        "receipt_sha256": _optional_text(record.get("receipt_sha256"), 64),
        "warnings": _text_list(record.get("warnings"), limit=32),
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
        "evidence_ids": _text_list(
            record.get("evidence_ids"), limit=MAX_LIST_ITEMS
        ),
        "details": details,
        "details_truncated": isinstance(original, str) and len(original) > len(details),
    }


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
    return dict(value) if isinstance(value, dict) else {}


def _mapping_items(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, dict)]


def _text(value: object, limit: int = MAX_TEXT) -> str:
    return value[:limit] if isinstance(value, str) else ""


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


def _integer_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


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
    port = f":{parsed_port}" if parsed_port is not None else ""
    return urlunsplit((parsed.scheme, f"{hostname}{port}", parsed.path[:1_024], "", ""))


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    if not value or any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for character in value):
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
