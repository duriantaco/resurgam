"""OSV vulnerability-record collector."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.collectors.http import BoundedHTTPClient
from resurgam.intelligence.identifiers import normalize_identifier
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)
from resurgam.intelligence.package_identity import canonical_package_entity


class OSVVulnerabilityCollector:
    metadata = CollectorMetadata(
        name="vulnerability.osv",
        version="1",
        seed_kinds=("cve", "vulnerability"),
        mode="passive",
        network_required=True,
        description="Retrieve a published vulnerability record from OSV.dev.",
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._client = client or BoundedHTTPClient(
            allowed_hosts=frozenset({"api.osv.dev"}),
        )
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def collect(self, seed: Entity) -> CollectionBatch:
        if seed.kind not in self.metadata.seed_kinds:
            raise ValueError("OSV collector requires a CVE or vulnerability seed")
        identifier = normalize_identifier("vulnerability", seed.key)
        started_at = _render_timestamp(self._clock())
        endpoint = "https://api.osv.dev/v1/vulns/" + quote(identifier, safe="-")
        response = self._client.get(endpoint)
        value = response.json()
        if not isinstance(value, dict):
            raise ValueError("OSV returned a non-object vulnerability record")
        observed_identifier = value.get("id")
        if not isinstance(observed_identifier, str) or not observed_identifier:
            raise ValueError("OSV vulnerability record is missing its identifier")
        summary = value.get("summary")
        summary = summary if isinstance(summary, str) and summary else observed_identifier
        vulnerability = Entity(
            kind="vulnerability",
            key=observed_identifier,
            label=summary,
            properties={
                "published": _optional_string(value.get("published")),
                "modified": _optional_string(value.get("modified")),
                "withdrawn": _optional_string(value.get("withdrawn")),
                "schema_version": _optional_string(value.get("schema_version")),
            },
        )
        entities: dict[str, Entity] = {vulnerability.id: vulnerability}
        relationships: dict[str, Relationship] = {}
        if vulnerability.id != seed.id:
            seed_relation = Relationship(
                source_id=seed.id,
                predicate="describes",
                target_id=vulnerability.id,
                properties={"source": "OSV"},
            )
            relationships[seed_relation.id] = seed_relation

        for alias in _string_list(value.get("aliases")):
            alias_entity = Entity(
                kind="vulnerability",
                key=alias,
                label=alias,
                properties={},
            )
            entities[alias_entity.id] = alias_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="aliases",
                target_id=alias_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        for affected in _object_list(value.get("affected")):
            package = affected.get("package")
            if not isinstance(package, dict):
                continue
            package_name = package.get("name")
            ecosystem = package.get("ecosystem")
            purl = package.get("purl")
            if not isinstance(ecosystem, str) or not isinstance(package_name, str):
                continue
            try:
                package_entity = canonical_package_entity(
                    ecosystem,
                    package_name,
                    supplied_purl=purl if isinstance(purl, str) else None,
                )
            except ValueError:
                continue
            entities[package_entity.id] = package_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="affects",
                target_id=package_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        for reference in _object_list(value.get("references")):
            url = reference.get("url")
            if not isinstance(url, str) or not url:
                continue
            reference_entity = Entity(
                kind="url",
                key=url,
                label=url,
                properties={"reference_type": _optional_string(reference.get("type"))},
            )
            entities[reference_entity.id] = reference_entity
            relation = Relationship(
                source_id=vulnerability.id,
                predicate="references",
                target_id=reference_entity.id,
                properties={},
            )
            relationships[relation.id] = relation

        finished_at = _render_timestamp(self._clock())
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=response.url,
            retrieved_at=finished_at,
            raw_sha256=response.sha256,
            properties={
                "record_id": observed_identifier,
                "http_status": response.status,
            },
        )
        finding = Finding(
            title=summary,
            category="known-vulnerability",
            status="resolved" if value.get("withdrawn") else "confirmed",
            severity=_severity(value),
            entity_ids=tuple(sorted({seed.id, vulnerability.id})),
            evidence_ids=(observation.id,),
            details=_optional_string(value.get("details")) or summary,
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=seed,
            observation=observation,
            entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships.values(), key=lambda item: item.id)
            ),
            findings=(finding,),
            coverage=(
                Coverage(
                    subject_id=Subject(
                        vulnerability.kind,
                        vulnerability.key,
                    ).id,
                    capability="vulnerability.osv-record",
                    status="complete",
                    started_at=started_at,
                    finished_at=finished_at,
                    evidence_ids=(observation.id,),
                    scope={
                        "provider": "OSV",
                        "requested_identifier": identifier,
                        "record_identifier": observed_identifier,
                    },
                    gaps=(
                        "Artifact presence, affected-version matching, reachability, and exploitability were not evaluated.",
                    ),
                    details="One published OSV advisory record was retrieved.",
                ),
            ),
            raw_payload=response.body,
            raw_media_type=response.headers.get(
                "content-type",
                "application/json",
            ).split(";", 1)[0],
        )


def _severity(value: dict[str, Any]) -> str:
    database_specific = value.get("database_specific")
    candidates: list[str] = []
    if isinstance(database_specific, dict):
        candidate = database_specific.get("severity")
        if isinstance(candidate, str):
            candidates.append(candidate.lower())
    for item in _object_list(value.get("severity")):
        score = item.get("score")
        if isinstance(score, str):
            candidates.append(score.lower())
    for severity in ("critical", "high", "medium", "low"):
        if any(severity in candidate for candidate in candidates):
            return severity
    for candidate in candidates:
        score = _cvss_v3_base_score(candidate)
        if score is None:
            continue
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    return "informational"


def _cvss_v3_base_score(vector: str) -> float | None:
    """Calculate the CVSS v3.0/v3.1 base score without an optional dependency."""

    if not vector.startswith(("cvss:3.0/", "cvss:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for component in vector.upper().split("/")[1:]:
        if ":" not in component:
            return None
        name, selected = component.split(":", 1)
        if name in metrics:
            return None
        metrics[name] = selected
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        return None
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return None
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    privileges = (
        {"N": 0.85, "L": 0.62, "H": 0.27}
        if scope == "U"
        else {"N": 0.85, "L": 0.68, "H": 0.50}
    )
    try:
        exploitability = (
            8.22
            * weights["AV"][metrics["AV"]]
            * weights["AC"][metrics["AC"]]
            * privileges[metrics["PR"]]
            * weights["UI"][metrics["UI"]]
        )
        impact_base = 1.0
        for name in ("C", "I", "A"):
            impact_base *= 1.0 - weights[name][metrics[name]]
        impact_base = 1.0 - impact_base
    except KeyError:
        return None
    if scope == "U":
        impact = 6.42 * impact_base
    else:
        impact = (
            7.52 * (impact_base - 0.029)
            - 3.25 * (impact_base - 0.02) ** 15
        )
    if impact <= 0:
        return 0.0
    combined = impact + exploitability
    base = min(combined if scope == "U" else 1.08 * combined, 10.0)
    return math.ceil((base * 10.0) - 1e-10) / 10.0


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _string_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str) and item)


def _object_list(value: object) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, dict))


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = ["OSVVulnerabilityCollector"]
