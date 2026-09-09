"""Bounded imports of supplied static capa results for one case artifact.

Only report metadata and capability summaries enter the case graph. Rule
sources, match trees, and locations remain in the immutable raw JSON document;
they are never evaluated. A matching sample digest binds the supplied report
to the selected bytes, but does not independently verify its assertions.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from resurgam._json import strict_json_loads
from resurgam.intelligence.case import CaseStore
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.operations import (
    commit_collection_batch,
    get_case_artifact,
)

CAPABILITY_IMPORT_SCHEMA = "resurgam.capability-import.v1"
CAPABILITY_REPORT_SCHEMA = "resurgam.capability-report.v1"
MAX_CAPABILITY_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_CAPABILITY_RULES = 1_000
MAX_CAPABILITY_NESTING = 32
_MAX_JSON_NODES = 100_000
_MAX_STRING_BYTES = 64 * 1024
_MAX_MATCHES_PER_RULE = 10_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_STATIC_FORMATS = frozenset({"pe", "elf", "dotnet", "sc32", "sc64"})
_STATIC_SCOPES = frozenset({"file", "function", "basic block", "instruction"})
_SUPPLIED_GAPS = (
    "Supplied static rule matches do not confirm runtime behavior.",
    "A matching sample digest associates this report with the selected file; "
    "the report contents and producer were not independently verified.",
    "No matched capabilities does not establish that the file is safe.",
)
CAPABILITY_IMPORT_COLLECTOR = CollectorMetadata(
    name="capa.supplied",
    version="1",
    seed_kinds=("capability-report",),
    mode="supplied",
    network_required=False,
    description="Import supplied static capa rule matches for a matching artifact.",
)


@dataclass(frozen=True, slots=True)
class CapaCapability:
    name: str
    namespace: str | None
    description: str
    scope: str
    match_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "namespace": self.namespace,
            "description": self.description,
            "scope": self.scope,
            "match_count": self.match_count,
        }


@dataclass(frozen=True, slots=True)
class CapaDocument:
    artifact_sha256: str
    tool_version: str
    sample_format: str
    capabilities: tuple[CapaCapability, ...]
    helper_rule_count: int = 0


def parse_capa_document(payload: bytes, *, expected_sha256: str) -> CapaDocument:
    """Normalize bounded, static capa JSON without loading or executing code.

    The accepted report shape follows capa's ``render/result_document.py``:
    ``meta.flavor``, ``meta.sample.sha256``, and ``meta.analysis.format`` identify
    the static input; ``rules`` contains metadata and successful match pairs.
    The raw rule source is optional so a report can omit that unprojected field.
    """

    if not isinstance(payload, bytes):
        raise TypeError("capa document must be bytes")
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise ValueError("selected artifact must have a lowercase SHA-256 digest")
    if not payload or len(payload) > MAX_CAPABILITY_DOCUMENT_BYTES:
        raise ValueError("capa document must contain between 1 byte and 4 MiB")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("capa document must be UTF-8 JSON") from error
    _check_nesting(text)
    try:
        document = strict_json_loads(text)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"capa document is not valid strict JSON: {error}") from error
    _check_json_bounds(document)
    root = _object(document, "capa document")
    metadata = _object(root.get("meta"), "capa meta")
    if metadata.get("flavor") != "static":
        raise ValueError("only capa reports with meta.flavor='static' are supported")
    sample = _object(metadata.get("sample"), "capa meta.sample")
    sample_sha256 = sample.get("sha256")
    if not isinstance(sample_sha256, str) or not _SHA256.fullmatch(sample_sha256):
        raise ValueError("capa meta.sample.sha256 must be a lowercase SHA-256 digest")
    if sample_sha256 != expected_sha256:
        raise ValueError("capa sample SHA-256 does not match the selected artifact")
    analysis = _object(metadata.get("analysis"), "capa meta.analysis")
    sample_format = analysis.get("format")
    if not isinstance(sample_format, str) or sample_format not in _STATIC_FORMATS:
        raise ValueError("unsupported static capa sample format")
    tool_version = _text(metadata.get("version"), "capa version", max_bytes=128)
    rules = _object(root.get("rules"), "capa rules")
    if len(rules) > MAX_CAPABILITY_RULES:
        raise ValueError("capa report exceeds the 1000-rule limit")
    capabilities: list[CapaCapability] = []
    helper_rule_count = 0
    for key, raw_rule in sorted(rules.items()):
        _text(key, "capa rule key", max_bytes=512)
        rule = _object(raw_rule, "capa rule")
        meta = _object(rule.get("meta"), "capa rule meta")
        name = _text(meta.get("name"), "capa rule name", max_bytes=512)
        if name != key:
            raise ValueError("capa rule name does not match its rules object key")
        namespace = meta.get("namespace")
        if namespace is not None:
            namespace = _text(namespace, "capa namespace", max_bytes=512)
        description = _text(
            meta.get("description", ""),
            "capa description",
            max_bytes=4096,
            allow_empty=True,
        )
        scopes = _object(meta.get("scopes"), "capa rule scopes")
        scope = scopes.get("static")
        if not isinstance(scope, str) or scope not in _STATIC_SCOPES:
            raise ValueError("capa rule must declare a supported static scope")
        for flag in ("lib", "is_subscope_rule", "capa/subscope-rule"):
            if not isinstance(meta.get(flag, False), bool):
                raise ValueError(f"capa rule {flag} must be boolean")
        if (
            "is_subscope_rule" in meta
            and "capa/subscope-rule" in meta
            and meta["is_subscope_rule"] != meta["capa/subscope-rule"]
        ):
            raise ValueError("capa rule has conflicting subscope helper flags")
        if "source" in rule:
            _text(rule["source"], "capa rule source", allow_empty=True)
        matches = rule.get("matches")
        if (
            not isinstance(matches, list)
            or not 1 <= len(matches) <= _MAX_MATCHES_PER_RULE
        ):
            raise ValueError("capa rule matches must contain 1 to 10000 match pairs")
        for pair in matches:
            _validate_match_pair(pair)
        if (
            meta.get("lib", False)
            or meta.get("is_subscope_rule", False)
            or meta.get("capa/subscope-rule", False)
        ):
            helper_rule_count += 1
            continue
        capabilities.append(
            CapaCapability(name, namespace, description, scope, len(matches))
        )
    return CapaDocument(
        sample_sha256,
        tool_version,
        sample_format,
        tuple(capabilities),
        helper_rule_count,
    )


def import_case_capabilities(
    case: CaseStore,
    source: Path,
    *,
    artifact_reference: str,
) -> dict[str, Any]:
    """Atomically attach a supplied capa report to its matching case artifact."""

    if not isinstance(case, CaseStore):
        raise TypeError("case must be a CaseStore")
    if not isinstance(artifact_reference, str) or not artifact_reference:
        raise ValueError("a selected case artifact is required")
    record = get_case_artifact(case, artifact_reference)
    artifact = Entity(
        kind=record["kind"],
        key=record["key"],
        label=record["label"],
        properties=record["properties"],
    )
    source = Path(source)
    source_name = _text(source.name, "capa source filename", max_bytes=1024)
    payload = _read_document(source)
    parsed = parse_capa_document(
        payload,
        expected_sha256=str(record["properties"].get("sha256", "")),
    )
    digest = hashlib.sha256(payload).hexdigest()
    timestamp = (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    capabilities = [capability.to_dict() for capability in parsed.capabilities]
    gaps = _SUPPLIED_GAPS
    if parsed.helper_rule_count:
        gaps += (
            f"{parsed.helper_rule_count} library or subscope helper rules were omitted "
            "from the displayed capability list.",
        )
    seed = Entity(
        kind="capability-report",
        key=f"urn:resurgam:capa:{digest}",
        label=f"capa capability report: {source_name}",
        properties={
            "schema_version": CAPABILITY_REPORT_SCHEMA,
            "basis": "supplied-capa",
            "binding": "matched-digest",
            "artifact_sha256": parsed.artifact_sha256,
            "document_sha256": digest,
            "format": "capa",
            "sample_format": parsed.sample_format,
            "source_name": source_name,
            "tool_name": "capa",
            "tool_version": parsed.tool_version,
            "capability_count": len(capabilities),
            "helper_rule_count": parsed.helper_rule_count,
            "status": "complete",
            "capabilities": capabilities,
            "gaps": gaps,
        },
    )
    observation = Observation(
        collector=CAPABILITY_IMPORT_COLLECTOR.name,
        version=CAPABILITY_IMPORT_COLLECTOR.version,
        mode="supplied",
        source_uri=f"urn:resurgam:capa:{digest}",
        retrieved_at=timestamp,
        raw_sha256=digest,
        properties={
            "format": "capa",
            "tool_name": "capa",
            "tool_version": parsed.tool_version,
            "source_name": source_name,
            "artifact_sha256": parsed.artifact_sha256,
            "binding": "sample-sha256-match",
            "document_bytes": len(payload),
        },
    )
    relationship = Relationship(
        source_id=artifact.id,
        predicate="has-capability-report",
        target_id=seed.id,
        properties={
            "basis": "supplied-capa",
            "artifact_sha256": parsed.artifact_sha256,
        },
    )
    coverage = Coverage(
        subject_id=Subject(seed.kind, seed.key).id,
        capability="capa.supplied-import",
        status="complete",
        started_at=timestamp,
        finished_at=timestamp,
        evidence_ids=(observation.id,),
        scope={
            "artifact_id": artifact.id,
            "artifact_sha256": parsed.artifact_sha256,
            "document_sha256": digest,
            "capability_count": len(capabilities),
            "helper_rule_count": parsed.helper_rule_count,
        },
        gaps=gaps,
        details="Parsed one supplied static capa report with a matching sample digest.",
    )
    batch = CollectionBatch(
        collector=CAPABILITY_IMPORT_COLLECTOR,
        seed=seed,
        observation=observation,
        entities=(artifact,),
        relationships=(relationship,),
        coverage=(coverage,),
        raw_payload=payload,
        raw_media_type="application/json",
    )
    receipt = commit_collection_batch(case, batch)
    return {
        "schema_version": CAPABILITY_IMPORT_SCHEMA,
        "case_slug": case.slug,
        "artifact_id": artifact.id,
        "document": {
            "sha256": digest,
            "source_name": source_name,
            "format": "capa",
            "bytes": len(payload),
        },
        "seed": seed.to_dict(),
        "counts": {
            "capabilities": len(capabilities),
            "helper_rules": parsed.helper_rule_count,
        },
        "collection": receipt,
    }


def _read_document(path: Path) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("capa document cannot be a symlink") from error
        raise
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise ValueError("capa document must be a regular file")
        if status.st_size > MAX_CAPABILITY_DOCUMENT_BYTES:
            raise ValueError("capa document exceeds the 4 MiB limit")
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            return handle.read(MAX_CAPABILITY_DOCUMENT_BYTES + 1)
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _check_nesting(text: str) -> None:
    # Check depth before the recursive JSON decoder and strict-value helpers.
    depth = 0
    quoted = False
    escaped = False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > MAX_CAPABILITY_NESTING:
                raise ValueError("capa document exceeds the 32-level nesting limit")
        elif character in "]}":
            depth -= 1


def _check_json_bounds(document: Any) -> None:
    pending = [document]
    count = 0
    while pending:
        value = pending.pop()
        count += 1
        if count > _MAX_JSON_NODES:
            raise ValueError("capa document exceeds the 100000-value limit")
        if isinstance(value, str) and len(value.encode("utf-8")) > _MAX_STRING_BYTES:
            raise ValueError("capa JSON strings must not exceed 64 KiB")
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be a JSON object")
    return value


def _text(
    value: Any,
    field: str,
    *,
    max_bytes: int = _MAX_STRING_BYTES,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    if (not allow_empty and not value.strip()) or len(
        value.encode("utf-8")
    ) > max_bytes:
        raise ValueError(f"{field} is empty or exceeds its {max_bytes}-byte limit")
    if any(ord(character) < 32 and character not in "\n\r\t" for character in value):
        raise ValueError(f"{field} contains unsupported control characters")
    return value


def _validate_match_pair(value: Any) -> None:
    if not isinstance(value, list) or len(value) != 2:
        raise ValueError("capa match must be an address/result pair")
    _validate_address(value[0])
    root = _object(value[1], "capa match result")
    if root.get("success") is not True:
        raise ValueError("capa rule matches must contain successful results")
    pending = [root]
    while pending:
        result = _object(pending.pop(), "capa match result")
        if not isinstance(result.get("success"), bool):
            raise ValueError("capa match success must be boolean")
        node = _object(result.get("node"), "capa match node")
        kind = node.get("type")
        if kind not in ("feature", "statement"):
            raise ValueError("capa match node must be a feature or statement")
        _object(node.get(kind), "capa match node content")
        children = result.get("children")
        locations = result.get("locations")
        if not isinstance(children, list) or not isinstance(locations, list):
            raise ValueError("capa match children and locations must be arrays")
        pending.extend(children)
        for address in locations:
            _validate_address(address)
        captures = _object(result.get("captures", {}), "capa match captures")
        for addresses in captures.values():
            if not isinstance(addresses, list):
                raise ValueError("capa match capture locations must be arrays")
            for address in addresses:
                _validate_address(address)


def _validate_address(value: Any) -> None:
    address = _object(value, "capa static match address")
    kind = address.get("type")
    location = address.get("value")
    if kind == "no address" and location is None:
        return
    if kind in ("absolute", "relative", "file", "dn token"):
        if type(location) is int and -(2**63) <= location < 2**64:
            return
    if kind == "dn token offset" and isinstance(location, list) and len(location) == 2:
        if all(type(part) is int and 0 <= part < 2**64 for part in location):
            return
    raise ValueError("capa match contains an invalid or unsupported static address")


__all__ = [
    "CAPABILITY_IMPORT_COLLECTOR",
    "CAPABILITY_IMPORT_SCHEMA",
    "CAPABILITY_REPORT_SCHEMA",
    "CapaCapability",
    "CapaDocument",
    "MAX_CAPABILITY_DOCUMENT_BYTES",
    "MAX_CAPABILITY_RULES",
    "import_case_capabilities",
    "parse_capa_document",
]
