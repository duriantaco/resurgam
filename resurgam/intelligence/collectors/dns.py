"""System-resolver DNS collector for reviewed concrete domain seeds."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
from collections.abc import Callable, Iterable
from datetime import datetime, timezone

from resurgam._json import canonical_json
from resurgam.intelligence.collectors.base import (
    CollectionBatch,
    CollectorMetadata,
)
from resurgam.intelligence.identifiers import normalize_domain
from resurgam.intelligence.model import (
    Coverage,
    Entity,
    Observation,
    Relationship,
    Subject,
)


class DNSCollector:
    metadata = CollectorMetadata(
        name="dns.system-resolver",
        version="1",
        seed_kinds=("domain",),
        mode="passive",
        network_required=True,
        description="Resolve A and AAAA addresses using the system resolver.",
    )

    def __init__(
        self,
        *,
        resolver: Callable[..., Iterable[tuple[object, ...]]] = socket.getaddrinfo,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._resolver = resolver
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def collect(self, seed: Entity) -> CollectionBatch:
        if seed.kind != "domain":
            raise ValueError("DNS collector requires a domain seed")
        domain = normalize_domain(seed.key)
        if domain.startswith("*."):
            raise ValueError("DNS collection requires a concrete domain, not a wildcard")
        started_at = _render_timestamp(self._clock())
        try:
            answers = self._resolver(
                domain,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as error:
            raise ValueError(f"DNS resolution failed for {domain}: {error}") from error
        addresses: set[str] = set()
        for answer in answers:
            if len(answer) < 5:
                continue
            socket_address = answer[4]
            if not isinstance(socket_address, tuple) or not socket_address:
                continue
            try:
                addresses.add(ipaddress.ip_address(socket_address[0]).compressed)
            except ValueError:
                continue
        rendered = {
            "domain": domain,
            "addresses": sorted(
                addresses,
                key=lambda value: (
                    ipaddress.ip_address(value).version,
                    ipaddress.ip_address(value).packed,
                ),
            ),
        }
        raw_payload = (canonical_json(rendered) + "\n").encode("utf-8")
        timestamp = _render_timestamp(self._clock())
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=f"dns://{domain}",
            retrieved_at=timestamp,
            raw_sha256=hashlib.sha256(raw_payload).hexdigest(),
            properties={"answer_count": len(addresses)},
        )
        if seed.key == domain:
            domain_entity = seed
        else:
            domain_entity = Entity(
                kind="domain",
                key=domain,
                label=domain,
                properties=dict(seed.properties),
            )
        entities = tuple(
            Entity(
                kind="ip",
                key=address,
                label=address,
                properties={
                    "version": ipaddress.ip_address(address).version,
                    "public": ipaddress.ip_address(address).is_global,
                },
            )
            for address in rendered["addresses"]
        )
        relationships = tuple(
            Relationship(
                source_id=domain_entity.id,
                predicate="resolves-to",
                target_id=entity.id,
                properties={},
            )
            for entity in entities
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=domain_entity,
            observation=observation,
            entities=entities,
            relationships=relationships,
            coverage=(
                Coverage(
                    subject_id=Subject(domain_entity.kind, domain_entity.key).id,
                    capability="dns.resolve-addresses",
                    status="complete",
                    started_at=started_at,
                    finished_at=timestamp,
                    evidence_ids=(observation.id,),
                    scope={
                        "domain": domain,
                        "record_types": ("A", "AAAA"),
                        "resolver": "system-getaddrinfo",
                    },
                    gaps=(
                        "CNAME chains and DNS TTLs were not collected.",
                    ),
                    details=(
                        "The system resolver completed one bounded A/AAAA "
                        "lookup for this domain."
                    ),
                ),
            ),
            raw_payload=raw_payload,
            raw_media_type="application/json",
        )


def _render_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("collector clock must return a timezone-aware datetime")
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


__all__ = ["DNSCollector"]
