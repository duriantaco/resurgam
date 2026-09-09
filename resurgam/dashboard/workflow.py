"""Bounded, explicit local intake and review actions for one dashboard case."""

from __future__ import annotations

import fcntl
import os
import re
import stat
import tempfile
import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from resurgam._json import canonical_json, strict_json_loads
from resurgam.dashboard.repository import DashboardQueryError, _ensure_snapshot_within_limit
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.decomposition import DecompositionLimits
from resurgam.intelligence.operations import (
    analyse_case_artifact,
    compare_case_artifacts,
    decompose_case_artifact,
    ingest_case_artifact,
)

WORKFLOW_SCHEMA = "resurgam.dashboard.workflow.v1"
MAX_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_UPLOAD_TOTAL_BYTES = 512 * 1024 * 1024
MAX_UPLOADS = 128
MAX_QUEUED_JOBS = 8
MAX_JOBS = 200
MAX_REVIEWS = 500
MAX_NOTE_CHARACTERS = 2000
MAX_STATE_BYTES = 8 * 1024 * 1024
_ARTIFACT_ID = re.compile(r"entity_[0-9a-f]{64}\Z")
_JOB_STATUSES = {
    "queued",
    "running",
    "complete",
    "failed",
    "cancelled",
    "interrupted",
}
_ACTIONS = {"analyse", "decompose", "compare"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _limit(message: str) -> DashboardQueryError:
    return DashboardQueryError("workflow_limit", message, status=429)


def validate_filename(value: str) -> str:
    """Accept a display filename, never an arbitrary source or destination path."""

    if (
        not isinstance(value, str)
        or not value.strip()
        or value in {".", ".."}
        or len(value.encode("utf-8")) > 240
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        or "/" in value
        or "\\" in value
    ):
        raise DashboardQueryError(
            "invalid_file_name",
            "Choose a file with a simple name of at most 240 bytes.",
        )
    return value


def _run_local_action(case: CaseStore, artifact_id: str, action: str) -> Mapping:
    if action == "analyse":
        # The fixed static route does not run the supplied program or enable Ghidra.
        return analyse_case_artifact(case, artifact_id, ghidra=False)
    return decompose_case_artifact(
        case,
        artifact_id,
        limits=DecompositionLimits(
            max_depth=1,
            max_entries=1000,
            max_member_bytes=MAX_UPLOAD_BYTES,
            max_total_bytes=64 * 1024 * 1024,
            timeout_seconds=30,
        ),
    )


def _run_comparison(case: CaseStore, baseline: str, candidate: str) -> Mapping:
    return compare_case_artifacts(
        case,
        baseline,
        candidate,
        question="What changed between these software versions?",
    )


class DashboardWorkflow:
    """One serial worker, durable bounded history, and no implicit execution.

    A process lock prevents two dashboards from consuming the same queue. It is
    created only on the first mutation; reading an untouched case creates no
    workflow files. Unfinished work from a previous process is never resumed.
    """

    def __init__(
        self,
        workspace: Path,
        case_slug: str,
        *,
        analyzer: Callable[[CaseStore, str, str], Mapping] | None = None,
        comparator: Callable[[CaseStore, str, str], Mapping] | None = None,
        read_only: bool = False,
    ) -> None:
        self.workspace = Path(workspace)
        self.case_slug = case_slug
        self._read_only = read_only
        with CaseStore.open(self.workspace, case_slug) as case:
            self.root = case.root / "dashboard-workflow"
        self._analyzer = analyzer or _run_local_action
        self._comparator = comparator or _run_comparison
        self.upload_slot = threading.BoundedSemaphore(1)
        self._mutex = threading.RLock()
        self._lock_fd: int | None = None
        self._worker: threading.Thread | None = None
        self._closed = False
        self._state = self._empty_state()
        if not read_only and (self.root.exists() or self.root.is_symlink()):
            try:
                self._claim()
            except DashboardQueryError as error:
                if error.code != "workflow_busy":
                    raise

    @staticmethod
    def _empty_state() -> dict[str, Any]:
        return {
            "schema_version": WORKFLOW_SCHEMA,
            "jobs": [],
            "reviews": [],
            "upload_count": 0,
            "upload_bytes": 0,
        }

    def snapshot(self) -> dict[str, Any]:
        with self._mutex:
            state = self._state if self._lock_fd is not None else self._read_state()
            active = [
                job for job in state["jobs"] if job["status"] in {"queued", "running"}
            ]
            recent_finished = sorted(
                (
                    job
                    for job in state["jobs"]
                    if job["status"] not in {"queued", "running"}
                ),
                key=lambda job: (job["updated_at"], job["id"]),
            )
            # Keep active work visible even if many newer checks were cancelled.
            # Creation order remains newest first within the fixed response bound.
            selected = {
                job["id"] for job in active + recent_finished[-(50 - len(active)) :]
            }
            return {
                "schema_version": WORKFLOW_SCHEMA,
                "enabled": True,
                "max_upload_bytes": MAX_UPLOAD_BYTES,
                "jobs": [
                    dict(job)
                    for job in reversed(state["jobs"])
                    if job["id"] in selected
                ],
                "reviews": [
                    dict(review) for review in reversed(state["reviews"][-100:])
                ],
                "jobs_truncated": len(state["jobs"]) > 50,
                "reviews_truncated": len(state["reviews"]) > 100,
            }

    def upload(self, name: str, payload: bytes) -> dict[str, str]:
        name = validate_filename(name)
        if len(payload) > MAX_UPLOAD_BYTES:
            raise DashboardQueryError(
                "upload_too_large", "Choose a file of 32 MiB or smaller.", status=413
            )
        with self._mutex:
            self._claim()
            if self._state["upload_count"] >= MAX_UPLOADS or (
                self._state["upload_bytes"] + len(payload) > MAX_UPLOAD_TOTAL_BYTES
            ):
                raise _limit(
                    "This case has reached its dashboard upload allowance. Start a new case."
                )
            # Reserve durably before ingest. Even interrupted submissions count
            # toward the allowance, so retry cannot bypass the storage bound.
            self._state["upload_count"] += 1
            self._state["upload_bytes"] += len(payload)
            self._save()
            with tempfile.TemporaryDirectory(prefix="upload-", dir=self.root) as stage:
                source = Path(stage) / name
                descriptor = os.open(
                    source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(payload)
                with CaseStore.open(self.workspace, self.case_slug) as case:
                    result = ingest_case_artifact(
                        case, source, max_artifact_bytes=MAX_UPLOAD_BYTES
                    )
            return {
                "artifact_id": result["entity"]["id"],
                "sha256": result["artifact"]["sha256"],
                "name": name,
            }

    def import_report(
        self, name: str, payload: bytes, artifact_id: str, report_format: str
    ) -> dict[str, Any]:
        from resurgam.intelligence.capability_reports import import_case_capabilities
        from resurgam.intelligence.sbom import SbomImportLimits
        from resurgam.intelligence.sbom_operations import import_case_sbom

        name = validate_filename(name)
        artifact_id = self._artifact(artifact_id)
        if report_format not in {"cyclonedx", "capa"}:
            raise DashboardQueryError("invalid_report", "Choose CycloneDX or capa JSON.")
        if not payload or len(payload) > MAX_REPORT_BYTES:
            raise DashboardQueryError(
                "invalid_report", "Choose a JSON report between 1 byte and 4 MiB.",
                status=413 if payload else 400,
            )
        with self._mutex:
            self._claim()
            if self._state["upload_count"] >= MAX_UPLOADS or (
                self._state["upload_bytes"] + len(payload) > MAX_UPLOAD_TOTAL_BYTES
            ):
                raise _limit("This case has reached its dashboard upload allowance.")
            self._state["upload_count"] += 1
            self._state["upload_bytes"] += len(payload)
            self._save()
            try:
                with tempfile.TemporaryDirectory(prefix="report-", dir=self.root) as stage:
                    source = Path(stage) / name
                    descriptor = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(descriptor, "wb") as stream:
                        stream.write(payload)
                    with CaseStore.open(self.workspace, self.case_slug) as case:
                        with case.transaction():
                            if report_format == "cyclonedx":
                                result = import_case_sbom(
                                    case, source, artifact_reference=artifact_id,
                                    limits=SbomImportLimits(
                                        max_document_bytes=MAX_REPORT_BYTES,
                                        max_components=1000, max_dependencies=10_000,
                                        max_string_bytes=2048, max_nesting_depth=32,
                                    ),
                                )
                            else:
                                result = import_case_capabilities(
                                    case, source, artifact_reference=artifact_id
                                )
                            _ensure_snapshot_within_limit(
                                case.summary(), include_coverage=True, include_claims=True
                            )
                # Upload responses contain the receipt, not the supplied document.
                return {
                    "schema_version": "resurgam.dashboard.report-import.v1",
                    "artifact_id": artifact_id,
                    "document": result["document"],
                    "counts": result["counts"],
                }
            except DashboardQueryError:
                raise
            except (ValueError, TypeError, UnicodeError, RecursionError) as error:
                raise DashboardQueryError(
                    "invalid_report",
                    "The report could not be imported. Check the selected format, report limits, "
                    "and any sample SHA-256 against the selected file.",
                ) from error

    def import_verification_report(
        self, name: str, payload: bytes, comparison_id: str
    ) -> dict[str, Any]:
        from resurgam.intelligence.verification_reports import import_case_verification

        name = validate_filename(name)
        if not isinstance(comparison_id, str) or not _ARTIFACT_ID.fullmatch(comparison_id):
            raise DashboardQueryError("invalid_report", "Select a saved version comparison.")
        if not payload or len(payload) > MAX_REPORT_BYTES:
            raise DashboardQueryError(
                "invalid_report", "Choose a JSON report between 1 byte and 4 MiB.",
                status=413 if payload else 400,
            )
        with self._mutex:
            self._claim()
            if self._state["upload_count"] >= MAX_UPLOADS or (
                self._state["upload_bytes"] + len(payload) > MAX_UPLOAD_TOTAL_BYTES
            ):
                raise _limit("This case has reached its dashboard upload allowance.")
            self._state["upload_count"] += 1
            self._state["upload_bytes"] += len(payload)
            self._save()
            try:
                with CaseStore.open(self.workspace, self.case_slug) as case:
                    with case.transaction():
                        result = import_case_verification(
                            case, payload, comparison_id=comparison_id, source_name=name,
                            validate_case=lambda store: _ensure_snapshot_within_limit(
                                store.summary(), include_coverage=True, include_claims=True
                            ),
                        )
                return {
                    "schema_version": result["schema_version"],
                    "comparison_id": comparison_id,
                    "document": result["document"], "counts": result["counts"],
                }
            except DashboardQueryError:
                raise
            except (ValueError, TypeError, UnicodeError, RecursionError) as error:
                raise DashboardQueryError(
                    "invalid_report",
                    "Choose a Resurgam verification v1 JSON report for this exact pair. "
                    "The original SHA-256 must match the baseline and the clone SHA-256 "
                    "the candidate. Its case results, totals, and check policy must agree.",
                ) from error

    def reviews_for(self, artifact_id: str) -> list[dict[str, Any]]:
        artifact_id = self._artifact(artifact_id)
        with self._mutex:
            state = self._state if self._lock_fd is not None else self._read_state()
            return [dict(review) for review in state["reviews"] if review["artifact_id"] == artifact_id]

    def enqueue(self, request: object) -> dict[str, Any]:
        fields = {"artifact_id", "action"}
        if isinstance(request, dict) and request.get("action") == "compare":
            fields.add("candidate_artifact_id")
        self._fields(request, fields)
        assert isinstance(request, dict)
        if not isinstance(request["action"], str) or request["action"] not in _ACTIONS:
            raise DashboardQueryError(
                "invalid_workflow_request",
                "Choose Inspect software, Look inside archive, or Compare versions.",
            )
        artifact_id = self._artifact(request["artifact_id"])
        candidate = None
        if request["action"] == "compare":
            candidate = self._artifact(request["candidate_artifact_id"])
            if candidate == artifact_id:
                raise DashboardQueryError(
                    "invalid_workflow_request",
                    "Choose two different software versions to compare.",
                )
        with self._mutex:
            self._claim()
            if len(self._state["jobs"]) >= MAX_JOBS:
                raise _limit(
                    "This case has reached its job history limit. Start a new case."
                )
            active = [
                job
                for job in self._state["jobs"]
                if job["status"] in {"queued", "running"}
            ]
            if any(
                job["artifact_id"] == artifact_id
                and job["action"] == request["action"]
                and job.get("candidate_artifact_id") == candidate
                for job in active
            ):
                raise DashboardQueryError(
                    "workflow_busy",
                    "This check is already queued or running.",
                    status=409,
                )
            if sum(job["status"] == "queued" for job in active) >= MAX_QUEUED_JOBS:
                raise _limit(
                    "The queue is full. Wait for a check to finish or cancel a queued check."
                )
            timestamp = _now()
            job = {
                "id": uuid.uuid4().hex,
                "artifact_id": artifact_id,
                "action": request["action"],
                "status": "queued",
                "created_at": timestamp,
                "updated_at": timestamp,
                "message": "Waiting for the current check to finish.",
            }
            if candidate is not None:
                job["candidate_artifact_id"] = candidate
            self._state["jobs"].append(job)
            self._save()
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._work, name="resurgam-dashboard-workflow", daemon=True
                )
                self._worker.start()
            return dict(job)

    def cancel(self, job_id: str, request: object) -> dict[str, Any]:
        self._fields(request, set())
        with self._mutex:
            self._claim()
            job = next(
                (job for job in self._state["jobs"] if job["id"] == job_id), None
            )
            if job is None:
                raise DashboardQueryError(
                    "job_not_found", "This check was not found.", status=404
                )
            if job["status"] != "queued":
                raise DashboardQueryError(
                    "workflow_busy",
                    "Only queued checks can be cancelled. A running check must finish before you retry.",
                    status=409,
                )
            self._set_job(job, "cancelled", "Cancelled before the check started.")
            return dict(job)

    def review(self, request: object) -> dict[str, Any]:
        self._fields(request, {"artifact_id", "outcome", "note"})
        assert isinstance(request, dict)
        if not isinstance(request["outcome"], str) or request["outcome"] not in {
            "reviewed",
            "follow-up",
        }:
            raise DashboardQueryError(
                "invalid_workflow_request", "Choose Reviewed or Follow-up needed."
            )
        note = request["note"]
        if (
            not isinstance(note, str)
            or len(note) > MAX_NOTE_CHARACTERS
            or "\x00" in note
        ):
            raise DashboardQueryError(
                "invalid_workflow_request",
                "Review notes must contain at most 2000 characters.",
            )
        artifact_id = self._artifact(request["artifact_id"])
        with self._mutex:
            self._claim()
            if len(self._state["reviews"]) >= MAX_REVIEWS:
                raise _limit(
                    "This case has reached its review history limit. Start a new case."
                )
            review = {
                "id": uuid.uuid4().hex,
                "artifact_id": artifact_id,
                "outcome": request["outcome"],
                "note": note.strip(),
                "created_at": _now(),
            }
            self._state["reviews"].append(review)
            self._save()
            return dict(review)

    def close(self) -> None:
        with self._mutex:
            self._closed = True
            if self._lock_fd is not None:
                for job in self._state["jobs"]:
                    if job["status"] == "queued":
                        self._set_job(
                            job,
                            "cancelled",
                            "Dashboard closed before the check started.",
                        )
                if self._worker is None or not self._worker.is_alive():
                    self._release()

    @staticmethod
    def _fields(request: object, fields: set[str]) -> None:
        if not isinstance(request, dict) or set(request) != fields:
            raise DashboardQueryError(
                "invalid_workflow_request", "The requested action has invalid fields."
            )

    def _artifact(self, value: object) -> str:
        if not isinstance(value, str) or not _ARTIFACT_ID.fullmatch(value):
            raise DashboardQueryError(
                "artifact_not_found",
                "Select software already saved in this case.",
                status=404,
            )
        with CaseStore.open(self.workspace, self.case_slug) as case:
            entity = case.get_entity(value)
            if entity is None or entity.kind != "artifact":
                raise DashboardQueryError(
                    "artifact_not_found",
                    "This software is not in the selected case.",
                    status=404,
                )
        return value

    def _work(self) -> None:
        while True:
            with self._mutex:
                job = next(
                    (job for job in self._state["jobs"] if job["status"] == "queued"),
                    None,
                )
                if self._closed or job is None:
                    self._worker = None
                    if self._closed:
                        self._release()
                    return
                self._set_job(
                    job,
                    "running",
                    "Comparing the saved versions."
                    if job["action"] == "compare"
                    else "Inspecting the saved file. This can take a few minutes.",
                )
            try:
                with CaseStore.open(self.workspace, self.case_slug) as case:
                    if job["action"] == "compare":
                        result = self._comparator(
                            case, job["artifact_id"], job["candidate_artifact_id"]
                        )
                    else:
                        result = self._analyzer(case, job["artifact_id"], job["action"])
                status, message = self._result_message(job["action"], result)
            except Exception:
                # Paths, tool output and parser exceptions are never returned
                # as user-facing markup or mistaken for a successful result.
                status = "failed"
                message = (
                    "The comparison could not finish. Inspect both software versions first, "
                    "then retry and review the available evidence."
                    if job["action"] == "compare"
                    else "The check could not finish. Review available evidence and tool receipts; "
                    "native file inspection may require the configured Docker tools."
                )
            with self._mutex:
                self._set_job(job, status, message)

    @staticmethod
    def _result_message(action: str, result: Mapping) -> tuple[str, str]:
        if action == "compare":
            return (
                "complete",
                "Comparison saved. Review the differences and any checks that could not be compared.",
            )
        if action == "decompose":
            state = result.get("receipt", {}).get("status")
            if state == "unavailable":
                return (
                    "failed",
                    "This file is not a supported archive. Choose Inspect software instead.",
                )
            if state == "failed":
                return (
                    "failed",
                    "The archive could not be inspected. Review its saved evidence before retrying.",
                )
            if state == "partial":
                return (
                    "complete",
                    "Archive inspection finished with limits. Some members were skipped; review the saved evidence.",
                )
            return (
                "complete",
                "Archive inspection finished. Included files are available in this case.",
            )
        return (
            "complete",
            "Inspection finished. Review the available evidence and any unanswered questions.",
        )

    def _set_job(self, job: dict, status: str, message: str) -> None:
        job.update(status=status, message=message, updated_at=_now())
        self._save()

    def _directory(self, *, create: bool = False) -> None:
        case_metadata = self.root.parent.lstat()
        if not stat.S_ISDIR(case_metadata.st_mode) or case_metadata.st_mode & 0o077:
            raise ValueError("workflow case must remain a private directory")
        if create:
            self.root.mkdir(mode=0o700, exist_ok=True)
        metadata = self.root.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError(
                "workflow storage must be a private directory, not a symlink"
            )

    def _claim(self) -> None:
        if self._read_only:
            raise DashboardQueryError("workflow_disabled", "This review reader cannot change the case.", status=409)
        if self._closed:
            raise DashboardQueryError(
                "workflow_disabled", "This dashboard session has closed.", status=409
            )
        if self._lock_fd is not None:
            self._directory()
            return
        self._directory(create=True)
        descriptor = os.open(
            self.root / ".lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        try:
            self._check_file(os.fstat(descriptor))
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise DashboardQueryError(
                    "workflow_busy",
                    "Another dashboard is managing this case. Use that session or close it first.",
                    status=409,
                ) from error
            self._state = self._read_state()
            self._lock_fd = descriptor
            changed = False
            for job in self._state["jobs"]:
                if job["status"] in {"queued", "running"}:
                    job.update(
                        status="interrupted",
                        updated_at=_now(),
                        message="The previous dashboard stopped before confirming this check. Review saved evidence, then retry if needed.",
                    )
                    changed = True
            if changed:
                self._save()
        except BaseException:
            self._lock_fd = None
            os.close(descriptor)
            raise

    @staticmethod
    def _check_file(metadata: os.stat_result) -> None:
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o077
        ):
            raise ValueError("workflow storage must use private regular files")

    def _read_state(self) -> dict[str, Any]:
        if not self.root.exists() and not self.root.is_symlink():
            return self._empty_state()
        self._directory()
        try:
            descriptor = os.open(
                self.root / "state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        except FileNotFoundError:
            return self._empty_state()
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            self._check_file(metadata)
            if metadata.st_size > MAX_STATE_BYTES:
                raise ValueError("workflow history exceeds its storage bound")
            state = strict_json_loads(stream.read(MAX_STATE_BYTES + 1))
        self._validate_state(state)
        return state

    @staticmethod
    def _validate_state(state: object) -> None:
        if (
            not isinstance(state, dict)
            or set(state)
            != {
                "schema_version",
                "jobs",
                "reviews",
                "upload_count",
                "upload_bytes",
            }
            or state["schema_version"] != WORKFLOW_SCHEMA
        ):
            raise ValueError("invalid workflow history")
        for name, maximum in (
            ("upload_count", MAX_UPLOADS),
            ("upload_bytes", MAX_UPLOAD_TOTAL_BYTES),
        ):
            if type(state[name]) is not int or not 0 <= state[name] <= maximum:
                raise ValueError("invalid workflow upload allowance")
        for name, maximum in (("jobs", MAX_JOBS), ("reviews", MAX_REVIEWS)):
            records = state[name]
            if not isinstance(records, list) or len(records) > maximum:
                raise ValueError("invalid workflow history bounds")
            seen = set()
            for record in records:
                if not isinstance(record, dict):
                    raise ValueError("invalid workflow history record")
                expected = {"id", "artifact_id", "created_at"} | (
                    {"action", "status", "updated_at", "message"}
                    if name == "jobs"
                    else {"outcome", "note"}
                )
                if name == "jobs" and record.get("action") == "compare":
                    expected.add("candidate_artifact_id")
                if (
                    not isinstance(record, dict)
                    or set(record) != expected
                    or not all(isinstance(value, str) for value in record.values())
                ):
                    raise ValueError("invalid workflow history record")
                if (
                    not re.fullmatch(r"[0-9a-f]{32}", record["id"])
                    or record["id"] in seen
                    or not _ARTIFACT_ID.fullmatch(record["artifact_id"])
                ):
                    raise ValueError("invalid workflow record identity")
                if (
                    name == "jobs"
                    and record["action"] == "compare"
                    and (
                        not _ARTIFACT_ID.fullmatch(record["candidate_artifact_id"])
                        or record["candidate_artifact_id"] == record["artifact_id"]
                    )
                ):
                    raise ValueError("invalid comparison artifact identity")
                seen.add(record["id"])
                if any(len(value) > MAX_NOTE_CHARACTERS for value in record.values()):
                    raise ValueError("workflow history field exceeds its bound")
                if name == "jobs" and (
                    record["action"] not in _ACTIONS
                    or record["status"] not in _JOB_STATUSES
                ):
                    raise ValueError("invalid workflow job state")
                if name == "reviews" and record["outcome"] not in {
                    "reviewed",
                    "follow-up",
                }:
                    raise ValueError("invalid workflow review outcome")
        if (
            sum(job["status"] == "queued" for job in state["jobs"]) > MAX_QUEUED_JOBS
            or sum(job["status"] == "running" for job in state["jobs"]) > 1
        ):
            raise ValueError("workflow history exceeds the active job bound")

    def _save(self) -> None:
        self._directory()
        payload = (canonical_json(self._state) + "\n").encode("utf-8")
        if len(payload) > MAX_STATE_BYTES:
            raise ValueError("workflow history exceeds its storage bound")
        descriptor, name = tempfile.mkstemp(prefix=".state-", dir=self.root)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.root / "state.json")
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def _release(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None
