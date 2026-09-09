"""Authenticated loopback HTTP service for the local analyst workbench."""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import os
import re
import secrets
import stat
import threading
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Mapping
from urllib.parse import parse_qs, quote, unquote_to_bytes, urlsplit

from resurgam._json import canonical_json, strict_json_loads
from resurgam.assistant import AssistantError, AssistantService
from resurgam.dashboard.assistant_context import (
    build_assistant_context,
    parse_context_descriptor,
)
from resurgam.dashboard.ghidra_documents import (
    GhidraDocumentError,
    GhidraDocuments,
)
from resurgam.dashboard.repository import (
    DEFAULT_PAGE_SIZE,
    DashboardQueryError,
    DashboardRepository,
    PageRequest,
)
from resurgam.dashboard.workflow import (
    DashboardWorkflow,
    MAX_REPORT_BYTES,
    MAX_UPLOAD_BYTES,
    WORKFLOW_SCHEMA,
    validate_filename,
)
from resurgam.intelligence import CaseStore

API_PREFIX = "/api/v1/cases/"
MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_STATIC_FILE_BYTES = 8 * 1024 * 1024
MAX_CACHED_GHIDRA_READERS = 8
MAX_ASSISTANT_REQUEST_BYTES = 64 * 1024
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_PERCENT_ESCAPE = re.compile(r"%(?:[0-9A-Fa-f]{2})")
_KNOWN_QUERY_KEYS = {
    "analyses": frozenset({"limit", "cursor"}),
    "artifacts": frozenset({"limit", "cursor"}),
    "comparisons": frozenset({"limit", "cursor"}),
    "entities": frozenset({"limit", "cursor", "kind"}),
    "findings": frozenset({"limit", "cursor", "status", "severity"}),
    "graph": frozenset({"limit", "cursor", "focus", "depth"}),
    "observations": frozenset({"limit", "cursor", "mode"}),
    "relationships": frozenset(
        {"limit", "cursor", "predicate", "entity_id"}
    ),
    "tool-runs": frozenset({"limit", "cursor"}),
}
_OBSERVATION_MODES = frozenset(
    {"passive", "authenticated", "active", "supplied", "derived"}
)
_FINDING_STATUSES = frozenset({"candidate", "confirmed", "rejected", "resolved"})
_FINDING_SEVERITIES = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)


class _AssetsUnavailable(OSError):
    """The packaged dashboard asset root is absent or unusable."""


class _AssetNotFound(OSError):
    """A requested asset is absent or fails the regular-file policy."""


class _AssetChanged(OSError):
    """A requested asset changed while it was being read."""


class DashboardServer(ThreadingHTTPServer):
    """One process-bound, selected-case dashboard service."""

    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 16

    repository: DashboardRepository
    token: str
    assets_root: Path
    selected_case: str
    ghidra_lock: threading.Lock
    ghidra_readers: OrderedDict[str, GhidraDocuments]
    assistant_service: AssistantService
    workflow: DashboardWorkflow | None

    def server_close(self) -> None:
        workflow = getattr(self, "workflow", None)
        if workflow is not None:
            workflow.close()
        super().server_close()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    @property
    def launch_url(self) -> str:
        case = quote(self.selected_case, safe="")
        return f"{self.origin}/?case={case}#token={self.token}"

    def ghidra_documents(self, analysis_id: str) -> GhidraDocuments:
        """Resolve and retain a small set of verified immutable publications."""

        with self.ghidra_lock:
            cached = self.ghidra_readers.get(analysis_id)
            if cached is not None:
                self.ghidra_readers.move_to_end(analysis_id)
                return cached
            with CaseStore.open(
                self.repository.workspace,
                self.selected_case,
            ) as case:
                reader = GhidraDocuments.for_analysis(case, analysis_id)
            self.ghidra_readers[analysis_id] = reader
            self.ghidra_readers.move_to_end(analysis_id)
            while len(self.ghidra_readers) > MAX_CACHED_GHIDRA_READERS:
                self.ghidra_readers.popitem(last=False)
            return reader


def create_dashboard_server(
    workspace: Path,
    case_slug: str,
    *,
    port: int = 0,
    token: str | None = None,
    assets_root: Path | None = None,
    assistant_service: AssistantService | None = None,
    workflow_enabled: bool = True,
) -> DashboardServer:
    """Create, but do not start, a loopback-only selected-case server."""

    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65_535:
        raise ValueError("dashboard port must be an integer between 0 and 65535")
    launch_token = token or secrets.token_urlsafe(32)
    if not TOKEN_PATTERN.fullmatch(launch_token):
        raise ValueError("dashboard token must be a 256-bit base64url value")
    static_root = _resolve_assets_root(assets_root)
    repository = DashboardRepository(
        workspace,
        case_slug,
        cursor_secret=hashlib.sha256(launch_token.encode("ascii")).digest(),
    )
    workflow = DashboardWorkflow(workspace, case_slug) if workflow_enabled else None
    try:
        server = DashboardServer(("127.0.0.1", port), DashboardRequestHandler)
    except BaseException:
        if workflow is not None:
            workflow.close()
        raise
    server.workflow = workflow
    server.repository = repository
    server.token = launch_token
    server.assets_root = static_root
    server.selected_case = case_slug
    server.ghidra_lock = threading.Lock()
    server.ghidra_readers = OrderedDict()
    server.assistant_service = assistant_service or AssistantService()
    return server


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """Serve packaged assets, read projections, and explicit assistant chat."""

    server: DashboardServer
    protocol_version = "HTTP/1.1"
    server_version = "ResurgamDashboard/1"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._dispatch(include_body=True)

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._dispatch(include_body=False)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._dispatch_post()

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._method_not_allowed()

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def version_string(self) -> str:
        """Return a minimal product identifier without Python version leakage."""

        return self.server_version

    def _dispatch(self, *, include_body: bool) -> None:
        try:
            self._validate_host()
            parsed = urlsplit(self.path)
            path = _decode_path(parsed.path)
            if path.startswith("/api/"):
                self._serve_api(path, parsed.query, include_body=include_body)
            else:
                self._serve_static(path, include_body=include_body)
        except DashboardQueryError as error:
            self._json_error(
                error.status,
                error.code,
                str(error),
                include_body=include_body,
            )
        except AssistantError as error:
            self._json_error(
                error.status,
                error.code,
                str(error),
                include_body=include_body,
            )
        except (OSError, ValueError, TypeError):
            self._json_error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "dashboard_error",
                "the dashboard could not complete this request",
                include_body=include_body,
            )

    def _serve_api(self, path: str, query: str, *, include_body: bool) -> None:
        self._validate_api_auth()
        self._validate_origin()
        prefix = f"{API_PREFIX}{self.server.selected_case}"
        if path == prefix:
            if query:
                raise DashboardQueryError(
                    "unexpected_query",
                    "case summary does not accept query parameters",
                )
            self._json_response(self.server.repository.case(), include_body=include_body)
            return
        if not path.startswith(prefix + "/"):
            raise DashboardQueryError(
                "case_not_found",
                "the requested case is not available in this dashboard session",
                status=404,
            )
        endpoint = path[len(prefix) + 1 :]
        if endpoint.startswith("artifacts/"):
            self._serve_integrations(endpoint, query, include_body=include_body)
            return
        if endpoint == "workflow":
            if query:
                raise DashboardQueryError(
                    "unexpected_query", "workflow does not accept query parameters"
                )
            result = (
                self.server.workflow.snapshot()
                if self.server.workflow
                else {
                    "schema_version": WORKFLOW_SCHEMA,
                    "enabled": False,
                    "max_upload_bytes": MAX_UPLOAD_BYTES,
                    "jobs": [],
                    "reviews": [],
                }
            )
            self._json_response(result, include_body=include_body)
            return
        if endpoint == "assistant/status":
            if query:
                raise DashboardQueryError(
                    "unexpected_query",
                    "assistant status does not accept query parameters",
                )
            self._json_response(
                self.server.assistant_service.status(),
                include_body=include_body,
            )
            return
        if endpoint == "assistant/context":
            parameters = _query_parameters(
                query,
                allowed=frozenset({"view", "analysis_id", "function_id", "artifact_id"}),
            )
            descriptor = parse_context_descriptor(parameters)
            try:
                context = build_assistant_context(
                    self.server.repository,
                    descriptor,
                    ghidra_documents=self.server.ghidra_documents,
                )
            except GhidraDocumentError as error:
                raise DashboardQueryError(
                    "ghidra_document_unavailable",
                    "verified Ghidra documents are unavailable for this analysis",
                    status=409,
                ) from error
            self._json_response(context.public_record(), include_body=include_body)
            return
        if endpoint.startswith("analyses/"):
            self._serve_ghidra(endpoint, query, include_body=include_body)
            return
        if endpoint.startswith("entities/"):
            segments = endpoint.split("/")
            if len(segments) != 3 or segments[2] != "dossier":
                raise DashboardQueryError(
                    "route_not_found",
                    "dashboard API route was not found",
                    status=404,
                )
            if query:
                raise DashboardQueryError(
                    "unexpected_query",
                    "subject dossier does not accept query parameters",
                )
            result = self.server.repository.subject_dossier(segments[1])
            self._json_response(result, include_body=include_body)
            return
        if endpoint == "investigation":
            if query:
                raise DashboardQueryError(
                    "unexpected_query",
                    "investigation report does not accept query parameters",
                )
            result = self.server.repository.investigation()
            self._json_response(result, include_body=include_body)
            return
        if "/" in endpoint or endpoint not in _KNOWN_QUERY_KEYS:
            raise DashboardQueryError(
                "route_not_found",
                "dashboard API route was not found",
                status=404,
            )
        parameters = _query_parameters(query, allowed=_KNOWN_QUERY_KEYS[endpoint])
        page = PageRequest(
            limit=_integer_parameter(
                parameters.get("limit"),
                name="limit",
                default=DEFAULT_PAGE_SIZE,
            ),
            cursor=parameters.get("cursor"),
        )
        repository = self.server.repository
        if endpoint == "entities":
            result = repository.entities(page, kind=parameters.get("kind"))
        elif endpoint == "relationships":
            result = repository.relationships(
                page,
                predicate=parameters.get("predicate"),
                entity_id=parameters.get("entity_id"),
            )
        elif endpoint == "observations":
            mode = _choice(parameters.get("mode"), "mode", _OBSERVATION_MODES)
            result = repository.observations(page, mode=mode)
        elif endpoint == "findings":
            status = _choice(
                parameters.get("status"), "status", _FINDING_STATUSES
            )
            severity = _choice(
                parameters.get("severity"), "severity", _FINDING_SEVERITIES
            )
            result = repository.findings(page, status=status, severity=severity)
        elif endpoint == "artifacts":
            result = repository.artifacts(page)
        elif endpoint == "analyses":
            result = repository.analyses(page)
        elif endpoint == "comparisons":
            result = repository.comparisons(page)
        elif endpoint == "tool-runs":
            result = repository.tool_runs(page)
        else:
            focus = parameters.get("focus")
            depth_default = 0
            if focus is not None:
                depth_default = 1
            depth = _integer_parameter(
                parameters.get("depth"),
                name="depth",
                default=depth_default,
            )
            result = repository.graph(page, focus=focus, depth=depth)
        self._json_response(result, include_body=include_body)

    def _serve_integrations(self, endpoint: str, query: str, *, include_body: bool) -> None:
        from resurgam.dashboard.integrations import (
            export_artifact_cyclonedx, get_artifact_integrations, render_artifact_review,
        )

        segments = endpoint.split("/")
        if len(segments) != 3 or segments[2] not in {"integrations", "export"}:
            raise DashboardQueryError("route_not_found", "The requested route was not found.", status=404)
        artifact_id, action = segments[1:]
        if not re.fullmatch(r"entity_[a-f0-9]{64}", artifact_id):
            raise DashboardQueryError("artifact_not_found", "Select software saved in this case.", status=404)
        parameters = _query_parameters(
            query, allowed=frozenset({"format"}) if action == "export" else frozenset()
        )
        export_format = parameters.get("format", "markdown")
        if export_format not in {"markdown", "cyclonedx"}:
            raise DashboardQueryError("invalid_export_format", "Choose Markdown or CycloneDX.")
        with CaseStore.open(self.server.repository.workspace, self.server.selected_case) as case:
            artifact = case.get_entity(artifact_id)
            if artifact is None or artifact.kind != "artifact":
                raise DashboardQueryError("artifact_not_found", "This software is not in the selected case.", status=404)
            if action == "integrations":
                self._json_response(get_artifact_integrations(case, artifact_id), include_body=include_body)
                return
            if export_format == "cyclonedx":
                payload = (canonical_json(export_artifact_cyclonedx(case, artifact_id)) + "\n").encode("utf-8")
                media_type, extension = "application/vnd.cyclonedx+json", "cdx.json"
            else:
                data = get_artifact_integrations(case, artifact_id)
                reader = self.server.workflow or DashboardWorkflow(
                    self.server.repository.workspace, self.server.selected_case, read_only=True
                )
                payload = render_artifact_review(data, reader.reviews_for(artifact_id)).encode("utf-8")
                media_type, extension = "text/markdown; charset=utf-8", "md"
        if len(payload) > 8 * 1024 * 1024:
            raise DashboardQueryError("response_too_large", "The export exceeds the 8 MiB download limit.", status=413)
        self._response(
            HTTPStatus.OK, payload, content_type=media_type, include_body=include_body,
            extra_headers={"Content-Disposition": f'attachment; filename="{self.server.selected_case}-{artifact_id[7:19]}.{extension}"'},
        )

    def _dispatch_post(self) -> None:
        # Mutation requests are deliberately one request per connection. This
        # prevents surplus bytes after the declared body from becoming another
        # authenticated request on the same HTTP/1.1 connection.
        self.close_connection = True
        try:
            self._validate_host()
            parsed = urlsplit(self.path)
            path = _decode_path(parsed.path)
            workflow_prefix = f"{API_PREFIX}{self.server.selected_case}/workflow/"
            if "/workflow/" in path and path.startswith(API_PREFIX):
                self._validate_api_auth()
                self._validate_origin()
                if not path.startswith(workflow_prefix):
                    raise DashboardQueryError(
                        "case_not_found",
                        "The selected case is not available in this session.",
                        status=404,
                    )
                if parsed.query:
                    raise DashboardQueryError(
                        "unexpected_query",
                        "workflow actions do not accept query parameters",
                    )
                self._workflow_post(path[len(workflow_prefix) :])
                return
            expected = f"{API_PREFIX}{self.server.selected_case}/assistant/chat"
            if path != expected:
                self._method_not_allowed()
                return
            if parsed.query:
                raise DashboardQueryError(
                    "unexpected_query",
                    "assistant chat does not accept query parameters",
                )
            self._validate_api_auth()
            self._validate_origin()
            request = self._read_assistant_request()
            if not isinstance(request, Mapping) or set(request) != {
                "context",
                "history",
                "question",
            }:
                raise DashboardQueryError(
                    "invalid_assistant_request",
                    "assistant request fields are invalid",
                )
            descriptor = parse_context_descriptor(request.get("context"))
            try:
                context = build_assistant_context(
                    self.server.repository,
                    descriptor,
                    ghidra_documents=self.server.ghidra_documents,
                )
            except GhidraDocumentError as error:
                raise DashboardQueryError(
                    "ghidra_document_unavailable",
                    "verified Ghidra documents are unavailable for this analysis",
                    status=409,
                ) from error
            response = self.server.assistant_service.chat(
                question=request.get("question"),
                history=request.get("history"),
                sources=context.sources,
            )
            self._json_response(
                {
                    **response,
                    "context_label": context.context_label,
                },
                include_body=True,
            )
        except DashboardQueryError as error:
            self._json_error(
                error.status,
                error.code,
                str(error),
                include_body=True,
            )
        except AssistantError as error:
            self._json_error(
                error.status,
                error.code,
                str(error),
                include_body=True,
            )
        except (OSError, ValueError, TypeError):
            self._json_error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "dashboard_error",
                "the dashboard could not complete this request",
                include_body=True,
            )

    def _workflow_post(self, endpoint: str) -> None:
        workflow = self.server.workflow
        if workflow is None:
            raise DashboardQueryError(
                "workflow_disabled",
                "This session does not allow case changes.",
                status=409,
            )
        if endpoint in {"upload", "reports", "verification-reports"}:
            names = self.headers.get_all("X-File-Name") or []
            if len(names) != 1:
                raise DashboardQueryError(
                    "invalid_file_name", "Provide one filename for the upload."
                )
            name = validate_filename(_decode_path(names[0]))
            artifact_id = report_format = comparison_id = ""
            if endpoint == "reports":
                artifacts = self.headers.get_all("X-Artifact-Id") or []
                formats = self.headers.get_all("X-Report-Format") or []
                if len(artifacts) != 1 or len(formats) != 1 or formats[0] not in {"cyclonedx", "capa"}:
                    raise DashboardQueryError("invalid_report", "Provide one selected file and supported report format.")
                artifact_id = workflow._artifact(artifacts[0])
                report_format = formats[0]
            elif endpoint == "verification-reports":
                comparisons = self.headers.get_all("X-Comparison-Id") or []
                if len(comparisons) != 1 or not re.fullmatch(r"entity_[a-f0-9]{64}", comparisons[0]):
                    raise DashboardQueryError("invalid_report", "Provide one saved comparison identifier.")
                comparison_id = comparisons[0]
            if not workflow.upload_slot.acquire(blocking=False):
                raise DashboardQueryError(
                    "workflow_busy",
                    "Another file is being added. Wait for that upload to finish.",
                    status=409,
                )
            try:
                payload = self._read_workflow_body(
                    content_type="application/octet-stream",
                    maximum=MAX_UPLOAD_BYTES if endpoint == "upload" else MAX_REPORT_BYTES,
                    minimum=0 if endpoint == "upload" else 1,
                )
                if endpoint == "verification-reports":
                    result = workflow.import_verification_report(name, payload, comparison_id)
                elif endpoint == "reports":
                    result = workflow.import_report(name, payload, artifact_id, report_format)
                else:
                    result = workflow.upload(name, payload)
            finally:
                workflow.upload_slot.release()
        elif endpoint in {"jobs", "reviews"} or re.fullmatch(
            r"jobs/[0-9a-f]{32}/cancel", endpoint
        ):
            payload = self._read_workflow_body(
                content_type="application/json", maximum=16 * 1024
            )
            try:
                request = strict_json_loads(payload)
            except (ValueError, TypeError, UnicodeError, RecursionError) as error:
                raise DashboardQueryError(
                    "invalid_workflow_request", "The action body must be valid JSON."
                ) from error
            if endpoint == "jobs":
                result = workflow.enqueue(request)
            elif endpoint == "reviews":
                result = workflow.review(request)
            else:
                result = workflow.cancel(endpoint.split("/")[1], request)
        else:
            raise DashboardQueryError(
                "route_not_found", "The requested action was not found.", status=404
            )
        self._json_response(result, include_body=True)

    def _read_workflow_body(
        self, *, content_type: str, maximum: int, minimum: int = 1
    ) -> bytes:
        if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Expect"):
            raise DashboardQueryError(
                "invalid_workflow_request",
                "Send the complete action body with its content length.",
            )
        content_types = self.headers.get_all("Content-Type") or []
        lengths = self.headers.get_all("Content-Length") or []
        if (
            len(content_types) != 1
            or content_types[0].split(";", 1)[0].strip().lower() != content_type
        ):
            raise DashboardQueryError(
                "invalid_workflow_request",
                "The action has an unsupported content type.",
            )
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            raise DashboardQueryError(
                "invalid_workflow_request", "Provide one valid content length."
            )
        length = int(lengths[0])
        if not minimum <= length <= maximum:
            raise DashboardQueryError(
                "upload_too_large" if length > maximum else "invalid_workflow_request",
                "The action body exceeds its size limit."
                if length > maximum
                else "The action body is empty.",
                status=413 if length > maximum else 400,
            )
        previous_timeout = self.connection.gettimeout()
        self.connection.settimeout(15)
        try:
            payload = self.rfile.read(length)
        except TimeoutError as error:
            raise DashboardQueryError(
                "invalid_workflow_request",
                "The upload timed out. Try again.",
                status=408,
            ) from error
        finally:
            self.connection.settimeout(previous_timeout)
        if len(payload) != length:
            raise DashboardQueryError(
                "invalid_workflow_request",
                "The action body was interrupted. Try again.",
            )
        return payload

    def _read_assistant_request(self) -> object:
        if self.headers.get_all("Transfer-Encoding"):
            raise DashboardQueryError(
                "invalid_assistant_request",
                "streamed assistant requests are not accepted",
            )
        if self.headers.get_all("Expect"):
            raise DashboardQueryError(
                "invalid_assistant_request",
                "deferred assistant request bodies are not accepted",
            )
        content_types = self.headers.get_all("Content-Type") or []
        if len(content_types) != 1:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request content type is ambiguous",
            )
        content_type = content_types[0]
        if content_type.split(";", 1)[0].strip().lower() != "application/json":
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request must be application/json",
            )
        rendered_lengths = self.headers.get_all("Content-Length") or []
        if len(rendered_lengths) != 1:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request length is ambiguous",
            )
        rendered_length = rendered_lengths[0]
        try:
            length = int(rendered_length or "")
        except ValueError as error:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request length is invalid",
            ) from error
        if not 1 <= length <= MAX_ASSISTANT_REQUEST_BYTES:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request length is outside the configured bound",
                status=413 if length > MAX_ASSISTANT_REQUEST_BYTES else 400,
            )
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request was truncated",
            )
        try:
            return strict_json_loads(payload)
        except (TypeError, ValueError, UnicodeError) as error:
            raise DashboardQueryError(
                "invalid_assistant_request",
                "assistant request JSON is invalid",
            ) from error

    def _serve_ghidra(
        self,
        endpoint: str,
        query: str,
        *,
        include_body: bool,
    ) -> None:
        segments = endpoint.split("/")
        collection_route = (
            len(segments) == 4
            and segments[0] == "analyses"
            and segments[2] == "ghidra"
            and segments[3] in {"functions", "imports", "strings", "callgraph"}
        )
        function_route = (
            len(segments) == 6
            and segments[0] == "analyses"
            and segments[2] == "ghidra"
            and segments[3] == "functions"
            and segments[5] in {
                "decompilation",
                "disassembly",
                "cfg",
                "pcode",
                "context",
            }
        )
        if not collection_route and not function_route:
            raise DashboardQueryError(
                "route_not_found",
                "dashboard API route was not found",
                status=404,
            )

        operation = segments[-1]
        paged = operation not in {"decompilation", "context"}
        allowed_parameters = frozenset()
        if paged:
            allowed_parameters = frozenset({"offset", "limit"})
        parameters = _query_parameters(
            query,
            allowed=allowed_parameters,
        )
        offset = _integer_parameter(
            parameters.get("offset"),
            name="offset",
            default=0,
        )
        limit = _integer_parameter(
            parameters.get("limit"),
            name="limit",
            default=DEFAULT_PAGE_SIZE,
        )
        if offset < 0:
            raise DashboardQueryError(
                "invalid_offset",
                "offset must be a non-negative integer",
            )
        if not 1 <= limit <= 500:
            raise DashboardQueryError(
                "invalid_limit",
                "limit must be between 1 and 500",
            )

        try:
            reader = self.server.ghidra_documents(segments[1])
            if collection_route:
                if operation == "functions":
                    result = reader.function_summaries(offset=offset, limit=limit)
                elif operation == "imports":
                    result = reader.imports(offset=offset, limit=limit)
                elif operation == "strings":
                    result = reader.strings(offset=offset, limit=limit)
                else:
                    result = reader.callgraph(offset=offset, limit=limit)
            else:
                function_id = segments[4]
                if operation == "decompilation":
                    result = reader.decompilation(function_id)
                elif operation == "disassembly":
                    result = reader.disassembly(
                        function_id,
                        offset=offset,
                        limit=limit,
                    )
                elif operation == "cfg":
                    result = reader.control_flow(
                        function_id,
                        offset=offset,
                        limit=limit,
                    )
                elif operation == "pcode":
                    result = reader.pcode(
                        function_id,
                        offset=offset,
                        limit=limit,
                    )
                else:
                    publication = reader.function_publication(function_id)
                    result = self.server.repository.code_evidence_context(publication)
        except GhidraDocumentError as error:
            raise DashboardQueryError(
                "ghidra_document_unavailable",
                "verified Ghidra documents are unavailable for this analysis",
                status=409,
            ) from error
        self._json_response(result, include_body=include_body)

    def _serve_static(self, path: str, *, include_body: bool) -> None:
        if path in {"", "/", "/index.html"}:
            relative = Path("index.html")
        else:
            relative_text = path.removeprefix("/")
            if not relative_text.startswith("assets/"):
                self._plain_error(
                    HTTPStatus.NOT_FOUND,
                    "dashboard asset was not found",
                    include_body=include_body,
                )
                return
            relative = Path(relative_text)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or any("\\" in part or "\x00" in part for part in relative.parts)
        ):
            self._plain_error(
                HTTPStatus.NOT_FOUND,
                "dashboard asset was not found",
                include_body=include_body,
            )
            return
        try:
            payload = _read_static_asset(self.server.assets_root, relative)
        except _AssetsUnavailable:
            self._plain_error(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "dashboard assets are not installed; rebuild the dashboard bundle",
                include_body=include_body,
            )
            return
        except _AssetNotFound:
            self._plain_error(
                HTTPStatus.NOT_FOUND,
                "dashboard asset was not found",
                include_body=include_body,
            )
            return
        except _AssetChanged:
            self._plain_error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "dashboard asset changed while it was being read",
                include_body=include_body,
            )
            return
        content_type = mimetypes.guess_type(relative.name)[0] or "application/octet-stream"
        self._response(
            HTTPStatus.OK,
            payload,
            content_type=content_type,
            include_body=include_body,
        )

    def _validate_host(self) -> None:
        expected = f"127.0.0.1:{self.server.server_address[1]}"
        values = self.headers.get_all("Host") or []
        if values != [expected]:
            raise DashboardQueryError(
                "invalid_host",
                "request host is not the dashboard loopback origin",
                status=421,
            )

    def _validate_origin(self) -> None:
        values = self.headers.get_all("Origin") or []
        if len(values) > 1:
            raise DashboardQueryError(
                "invalid_origin",
                "multiple request origins are not allowed",
                status=403,
            )
        origin = values[0] if values else None
        if origin is not None and origin != self.server.origin:
            raise DashboardQueryError(
                "invalid_origin",
                "cross-origin dashboard API requests are not allowed",
                status=403,
            )

    def _validate_api_auth(self) -> None:
        values = self.headers.get_all("Authorization") or []
        authorization = values[0] if len(values) == 1 else ""
        expected = f"Bearer {self.server.token}"
        if not hmac.compare_digest(authorization, expected):
            raise DashboardQueryError(
                "unauthorized",
                "a valid dashboard launch token is required",
                status=401,
            )

    def _method_not_allowed(self) -> None:
        assistant_path = f"{API_PREFIX}{self.server.selected_case}/assistant/chat"
        workflow_prefix = f"{API_PREFIX}{self.server.selected_case}/workflow/"
        workflow_action = self.path.startswith(workflow_prefix) and (
            self.path[len(workflow_prefix) :] in {"upload", "reports", "verification-reports", "jobs", "reviews"}
            or re.fullmatch(
                r"jobs/[0-9a-f]{32}/cancel", self.path[len(workflow_prefix) :]
            )
        )
        allow = (
            "POST" if self.path == assistant_path or workflow_action else "GET, HEAD"
        )
        self._json_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "this dashboard route does not accept the request method",
            include_body=True,
            extra_headers={"Allow": allow},
        )

    def _json_response(self, value: object, *, include_body: bool) -> None:
        payload = (canonical_json(value) + "\n").encode("utf-8")
        if len(payload) > MAX_API_RESPONSE_BYTES:
            raise DashboardQueryError(
                "response_too_large",
                "dashboard response exceeds the configured bound",
                status=413,
            )
        self._response(
            HTTPStatus.OK,
            payload,
            content_type="application/json; charset=utf-8",
            include_body=include_body,
        )

    def _json_error(
        self,
        status: int,
        code: str,
        message: str,
        *,
        include_body: bool,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        payload = (
            canonical_json({"error": {"code": code, "message": message}}) + "\n"
        ).encode("utf-8")
        self._response(
            status,
            payload,
            content_type="application/json; charset=utf-8",
            include_body=include_body,
            extra_headers=extra_headers,
        )

    def _plain_error(self, status: int, message: str, *, include_body: bool) -> None:
        self._response(
            status,
            (message + "\n").encode("utf-8"),
            content_type="text/plain; charset=utf-8",
            include_body=include_body,
        )

    def _response(
        self,
        status: int,
        payload: bytes,
        *,
        content_type: str,
        include_body: bool,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _content_security_policy())
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers is not None:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if include_body:
            self.wfile.write(payload)


def _resolve_assets_root(value: Path | None) -> Path:
    root = Path(__file__).with_name("assets")
    if value is not None:
        root = value
    try:
        status = root.lstat()
    except FileNotFoundError:
        return root
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ValueError("dashboard assets root must be a real directory")
    return root


def _read_static_asset(root: Path, relative: Path) -> bytes:
    """Read one asset through descriptor-relative, no-follow traversal."""

    directory_flags = os.O_RDONLY
    directory_flags |= getattr(os, "O_CLOEXEC", 0)
    directory_flags |= getattr(os, "O_DIRECTORY", 0)
    directory_flags |= getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY
    file_flags |= getattr(os, "O_CLOEXEC", 0)
    file_flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptors: list[int] = []
    try:
        try:
            root_descriptor = os.open(root, directory_flags)
        except OSError as error:
            raise _AssetsUnavailable from error
        descriptors.append(root_descriptor)
        if not stat.S_ISDIR(os.fstat(root_descriptor).st_mode):
            raise _AssetsUnavailable

        parent_descriptor = root_descriptor
        for part in relative.parts[:-1]:
            try:
                parent_descriptor = os.open(
                    part,
                    directory_flags,
                    dir_fd=parent_descriptor,
                )
            except OSError as error:
                raise _AssetNotFound from error
            descriptors.append(parent_descriptor)
            if not stat.S_ISDIR(os.fstat(parent_descriptor).st_mode):
                raise _AssetNotFound

        try:
            file_descriptor = os.open(
                relative.parts[-1],
                file_flags,
                dir_fd=parent_descriptor,
            )
        except OSError as error:
            raise _AssetNotFound from error
        descriptors.append(file_descriptor)
        before = os.fstat(file_descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > MAX_STATIC_FILE_BYTES
        ):
            raise _AssetNotFound

        chunks: list[bytes] = []
        remaining = MAX_STATIC_FILE_BYTES + 1
        while remaining:
            chunk = os.read(file_descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(file_descriptor)
        identity = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if (
            len(payload) > MAX_STATIC_FILE_BYTES
            or len(payload) != before.st_size
            or any(getattr(before, name) != getattr(after, name) for name in identity)
        ):
            raise _AssetChanged
        return payload
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _decode_path(value: str) -> str:
    without_escapes = _PERCENT_ESCAPE.sub("", value)
    if "%" in without_escapes:
        raise DashboardQueryError("invalid_path", "request path is invalid", status=404)
    try:
        decoded = unquote_to_bytes(value).decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise DashboardQueryError(
            "invalid_path", "request path is invalid", status=404
        ) from error
    if "\x00" in decoded or "\\" in decoded:
        raise DashboardQueryError("invalid_path", "request path is invalid", status=404)
    return decoded


def _query_parameters(query: str, *, allowed: frozenset[str]) -> dict[str, str]:
    try:
        parsed = parse_qs(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=16,
        )
    except ValueError as error:
        raise DashboardQueryError("invalid_query", "query string is invalid") from error
    unknown = set(parsed) - allowed
    if unknown:
        raise DashboardQueryError(
            "unknown_query_parameter",
            f"unsupported query parameter: {sorted(unknown)[0]}",
        )
    result: dict[str, str] = {}
    for name, values in parsed.items():
        if len(values) != 1:
            raise DashboardQueryError(
                "duplicate_query_parameter",
                f"query parameter may appear only once: {name}",
            )
        value = values[0]
        if len(value.encode("utf-8")) > 512:
            raise DashboardQueryError(
                "query_parameter_too_long",
                f"query parameter is too long: {name}",
            )
        if value:
            result[name] = value
    return result


def _integer_parameter(value: str | None, *, name: str, default: int) -> int:
    if value is None:
        return default
    if not value.isascii() or not value.isdecimal():
        raise DashboardQueryError(
            f"invalid_{name}", f"{name} must be a non-negative decimal integer"
        )
    return int(value)


def _choice(value: str | None, name: str, choices: frozenset[str]) -> str | None:
    if value is None:
        return None
    if value not in choices:
        raise DashboardQueryError(
            f"invalid_{name}",
            f"unsupported {name}: {value}",
        )
    return value


def _content_security_policy() -> str:
    return "; ".join(
        (
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "font-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        )
    )


__all__ = [
    "API_PREFIX",
    "DashboardRequestHandler",
    "DashboardServer",
    "create_dashboard_server",
]
