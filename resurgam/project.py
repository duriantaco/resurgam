"""On-disk project layout for reproducible reconstruction artifacts."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from resurgam import __version__
from resurgam._json import read_json, stable_digest, write_json
from resurgam.targets import TargetSpec


_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


@dataclass(frozen=True)
class Project:
    root: Path
    target_sha256: str | None = None
    configuration_digest: str | None = None

    @classmethod
    def for_target(cls, workspace: Path, target: TargetSpec) -> "Project":
        path = target.validated_path()
        safe_name = _SAFE_NAME.sub("-", path.stem).strip(".-") or "target"
        target_sha256 = target.sha256()
        configuration_digest = stable_digest(_target_configuration(target))
        target_id = (
            f"{safe_name}-{target_sha256[:12]}-{configuration_digest[:8]}"
        )
        return cls(
            workspace.expanduser().resolve() / target_id,
            target_sha256=target_sha256,
            configuration_digest=configuration_digest,
        )

    @property
    def analysis(self) -> Path:
        return self.root / "analysis"

    @property
    def generated(self) -> Path:
        return self.root / "generated"

    @property
    def observations(self) -> Path:
        return self.root / "observations.jsonl"

    @property
    def schema(self) -> Path:
        return self.root / "input-schema.json"

    @property
    def corpus(self) -> Path:
        return self.root / "corpus.jsonl"

    @property
    def evidence(self) -> Path:
        return self.root / "evidence.json"

    @property
    def ir(self) -> Path:
        return self.root / "ir.json"

    @property
    def source_map(self) -> Path:
        return self.root / "source-map.json"

    @property
    def verification(self) -> Path:
        return self.root / "verification.json"

    @contextmanager
    def lock(self) -> Iterator[None]:
        """Prevent concurrent commands from mixing artifacts in one project."""

        self._prepare_root()
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.root / ".lock", flags, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError(
                    f"project is busy in another process: {self.root}"
                ) from error
            yield
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    def initialise(self, target: TargetSpec) -> None:
        self._prepare_root()
        path = target.validated_path()
        target_sha256 = target.sha256()
        configuration = _target_configuration(target)
        configuration_digest = stable_digest(configuration)
        if self.target_sha256 is not None and target_sha256 != self.target_sha256:
            raise ValueError(
                "target digest no longer matches the selected project"
            )
        if (
            self.configuration_digest is not None
            and configuration_digest != self.configuration_digest
        ):
            raise ValueError(
                "target configuration no longer matches the selected project"
            )
        manifest = {
            "schema_version": 2,
            "resurgam_version": __version__,
            "project_identity": {
                "target_sha256": target_sha256,
                "configuration_sha256": configuration_digest,
            },
            "target": {
                "path": str(path),
                "sha256": target_sha256,
                **configuration,
            },
            "artifact_contract": hashlib.sha256(
                b"resurgam-project-schema-v2"
            ).hexdigest(),
        }
        manifest_path = self.root / "manifest.json"
        if manifest_path.exists():
            existing = read_json(manifest_path)
            if not isinstance(existing, dict):
                raise ValueError(f"invalid project manifest: {manifest_path}")
            existing_identity = existing.get("project_identity")
            if (
                isinstance(existing_identity, dict)
                and existing_identity != manifest["project_identity"]
            ):
                raise ValueError(
                    f"project manifest identity conflict: {manifest_path}"
                )
        write_json(manifest_path, manifest)

    def _prepare_root(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        status = self.root.lstat()
        if not stat.S_ISDIR(status.st_mode):
            raise ValueError(
                f"project path is not a real directory: {self.root}"
            )
        self.root.chmod(0o700, follow_symlinks=False)


def _target_configuration(target: TargetSpec) -> dict[str, object]:
    return {
        "arguments": [
            {
                "position": index,
                "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            }
            for index, value in enumerate(target.arguments)
        ],
        "environment": [
            {
                "name": name,
                "sha256": hashlib.sha256(
                    target.environment[name].encode("utf-8")
                ).hexdigest(),
            }
            for name in sorted(target.environment)
        ],
        "interface": {
            "input_transport": target.interface.input_transport.value,
            "output_json": target.interface.output_json,
            "file_name": target.interface.file_name,
            "json_newline": target.interface.json_newline,
        },
    }
