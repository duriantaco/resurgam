"""GitHub public-release metadata collector."""

from __future__ import annotations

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
    Observation,
    Relationship,
    Subject,
)


class GitHubReleaseCollector:
    metadata = CollectorMetadata(
        name="release.github",
        version="1",
        seed_kinds=("repository", "github-repository"),
        mode="passive",
        network_required=True,
        credentials_accepted=True,
        description="Collect public GitHub release and release-asset metadata.",
    )

    def __init__(
        self,
        *,
        client: BoundedHTTPClient | None = None,
        token: str | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if token is not None and ("\x00" in token or not token):
            raise ValueError("GitHub token must be non-empty and contain no NUL")
        self._client = client or BoundedHTTPClient(
            allowed_hosts=frozenset({"api.github.com"}),
        )
        self._token = token
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        if token is not None:
            self.metadata = CollectorMetadata(
                name=self.metadata.name,
                version=self.metadata.version,
                seed_kinds=self.metadata.seed_kinds,
                mode="authenticated",
                network_required=True,
                credentials_accepted=True,
                description=self.metadata.description,
            )

    def collect(self, seed: Entity) -> CollectionBatch:
        if seed.kind not in self.metadata.seed_kinds:
            raise ValueError("GitHub release collector requires a repository seed")
        repository_key = normalize_identifier("repository", seed.key)
        started_at = _render_timestamp(self._clock())
        owner, repository_name = repository_key.split("/", 1)
        endpoint = (
            "https://api.github.com/repos/"
            + quote(owner, safe="")
            + "/"
            + quote(repository_name, safe="")
            + "/releases?per_page=100"
        )
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"
        response = self._client.get(endpoint, headers=headers)
        value = response.json()
        if not isinstance(value, list):
            raise ValueError("GitHub returned a non-list release response")

        repository = (
            seed
            if seed.key == repository_key
            else Entity(
                kind="repository",
                key=repository_key,
                label=repository_key,
                properties={"provider": "github"},
            )
        )
        entities: dict[str, Entity] = {}
        relationships: dict[str, Relationship] = {}
        for release_value in value:
            if not isinstance(release_value, dict):
                continue
            tag = release_value.get("tag_name")
            html_url = release_value.get("html_url")
            release_id = release_value.get("id")
            if not isinstance(tag, str) or not tag:
                continue
            release = Entity(
                kind="release",
                key=f"github:{repository_key}:{tag}",
                label=str(release_value.get("name") or tag),
                properties={
                    "provider_id": release_id if isinstance(release_id, int) else None,
                    "tag": tag,
                    "url": html_url if isinstance(html_url, str) else None,
                    "draft": bool(release_value.get("draft", False)),
                    "prerelease": bool(release_value.get("prerelease", False)),
                    "published_at": _optional_string(
                        release_value.get("published_at")
                    ),
                    "created_at": _optional_string(release_value.get("created_at")),
                },
            )
            entities[release.id] = release
            relation = Relationship(
                source_id=repository.id,
                predicate="publishes",
                target_id=release.id,
                properties={},
            )
            relationships[relation.id] = relation
            for asset_value in _object_list(release_value.get("assets")):
                asset_url = asset_value.get("browser_download_url")
                asset_name = asset_value.get("name")
                if not isinstance(asset_url, str) or not asset_url:
                    continue
                asset = Entity(
                    kind="release-asset",
                    key=asset_url,
                    label=str(asset_name or asset_url),
                    properties={
                        "size": (
                            asset_value.get("size")
                            if isinstance(asset_value.get("size"), int)
                            else None
                        ),
                        "content_type": _optional_string(
                            asset_value.get("content_type")
                        ),
                        "digest": _optional_string(asset_value.get("digest")),
                        "download_count": (
                            asset_value.get("download_count")
                            if isinstance(asset_value.get("download_count"), int)
                            else None
                        ),
                    },
                )
                entities[asset.id] = asset
                asset_relation = Relationship(
                    source_id=release.id,
                    predicate="has-asset",
                    target_id=asset.id,
                    properties={},
                )
                relationships[asset_relation.id] = asset_relation

        finished_at = _render_timestamp(self._clock())
        observation = Observation(
            collector=self.metadata.name,
            version=self.metadata.version,
            mode=self.metadata.mode,
            source_uri=response.url,
            retrieved_at=finished_at,
            raw_sha256=response.sha256,
            properties={
                "repository": repository_key,
                "release_count": sum(
                    1 for entity in entities.values() if entity.kind == "release"
                ),
                "http_status": response.status,
            },
        )
        warnings: tuple[str, ...] = ()
        continuation: str | None = None
        link = response.headers.get("link")
        if isinstance(link, str) and 'rel="next"' in link:
            continuation = link
            warnings = (
                "GitHub returned more than 100 releases; this initial collector "
                "records the first page and retains continuation metadata",
            )
        coverage_gaps = (
            *(
                ("Additional GitHub release pages were not collected.",)
                if continuation is not None
                else ()
            ),
            "Release assets were listed but not downloaded, hashed, or signature-verified.",
        )
        return CollectionBatch(
            collector=self.metadata,
            seed=repository,
            observation=observation,
            entities=tuple(sorted(entities.values(), key=lambda item: item.id)),
            relationships=tuple(
                sorted(relationships.values(), key=lambda item: item.id)
            ),
            coverage=(
                Coverage(
                    subject_id=Subject(repository.kind, repository.key).id,
                    capability="release.github-metadata",
                    status=("partial" if continuation is not None else "complete"),
                    started_at=started_at,
                    finished_at=finished_at,
                    evidence_ids=(observation.id,),
                    scope={
                        "provider": "github",
                        "repository": repository_key,
                        "page_size": 100,
                    },
                    gaps=coverage_gaps,
                    details=(
                        "GitHub release and release-asset metadata was collected "
                        "for the returned API page."
                    ),
                ),
            ),
            raw_payload=response.body,
            raw_media_type=response.headers.get(
                "content-type",
                "application/json",
            ).split(";", 1)[0],
            warnings=warnings,
            continuation=continuation,
        )


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None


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


__all__ = ["GitHubReleaseCollector"]
