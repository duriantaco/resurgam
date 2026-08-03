from __future__ import annotations

import argparse
import json
import re
import shutil
import stat
import subprocess
import tempfile
from importlib.resources import as_file, files
from pathlib import Path

from resurgam._json import atomic_write_text
from resurgam.sandbox import SandboxError
from resurgam.sandbox.config import SANDBOX_PLATFORM, SUPPORTED_GHIDRA_VERSION


_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}\Z")
_GHIDRA_ARCHIVE_SHA256 = (
    "b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d"
)


def run(args: argparse.Namespace) -> int:
    if args.sandbox_command == "dockerfile":
        return _dockerfile(args.output)
    if args.sandbox_command == "build":
        return _build(args.tag)
    if args.sandbox_command == "ghidra-build":
        return _build_ghidra(args.tag)
    if args.sandbox_command == "ghidra-context":
        return _ghidra_context(args.output)
    raise ValueError("a sandbox command is required")


def _dockerfile(output: Path | None) -> int:
    resource = files("resurgam.resources").joinpath("sandbox.Dockerfile")
    rendered = resource.read_text(encoding="utf-8")
    if output is None:
        print(rendered, end="")
    else:
        atomic_write_text(output, rendered)
        print(output)
    return 0


def _build(tag: str) -> int:
    _validate_tag(tag)
    docker = shutil.which("docker")
    if docker is None:
        raise SandboxError("Docker is required to build the sandbox image")
    resource = files("resurgam.resources").joinpath("sandbox.Dockerfile")
    with as_file(resource) as dockerfile:
        return _build_image(
            docker,
            tag=tag,
            dockerfile=dockerfile,
            context=dockerfile.parent,
            expected_labels={},
        )


def _build_ghidra(tag: str) -> int:
    _validate_tag(tag)
    docker = shutil.which("docker")
    if docker is None:
        raise SandboxError("Docker is required to build the Ghidra image")
    with tempfile.TemporaryDirectory(prefix="resurgam-ghidra-context-") as directory:
        context = Path(directory)
        _write_ghidra_context(context)
        return _build_image(
            docker,
            tag=tag,
            dockerfile=context / "Dockerfile",
            context=context,
            expected_labels={
                "org.resurgam.ghidra.version": SUPPORTED_GHIDRA_VERSION,
                "org.resurgam.ghidra.archive.sha256": _GHIDRA_ARCHIVE_SHA256,
            },
        )


def _ghidra_context(output: Path) -> int:
    destination = Path(output).expanduser()
    try:
        status = destination.lstat()
    except FileNotFoundError:
        destination.mkdir(mode=0o700, parents=True)
    else:
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise ValueError("Ghidra context output must be a real directory")
        if any(destination.iterdir()):
            raise ValueError("Ghidra context output directory must be empty")
    _write_ghidra_context(destination)
    print(destination)
    return 0


def _write_ghidra_context(destination: Path) -> None:
    resources = files("resurgam.resources")
    atomic_write_text(
        destination / "Dockerfile",
        resources.joinpath("ghidra.Dockerfile").read_text(encoding="utf-8"),
    )
    helper = destination / "resurgam" / "resources" / "extract_ghidra_release.py"
    helper.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_text(
        helper,
        resources.joinpath("extract_ghidra_release.py").read_text(
            encoding="utf-8"
        ),
    )


def _build_image(
    docker: str,
    *,
    tag: str,
    dockerfile: Path,
    context: Path,
    expected_labels: dict[str, str],
) -> int:
    result = subprocess.run(
        [
            docker,
            "buildx",
            "build",
            "--platform",
            SANDBOX_PLATFORM,
            "--load",
            "--pull",
            "--tag",
            tag,
            "--file",
            str(dockerfile),
            str(context),
        ],
        check=False,
        shell=False,
    )
    if result.returncode != 0:
        raise SandboxError(
            f"Docker failed to build image {tag!r} "
            f"(status {result.returncode})"
        )
    try:
        inspection = subprocess.run(
            [
                docker,
                "image",
                "inspect",
                "--format",
                "{{json .}}",
                tag,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise SandboxError(
            "Docker did not respond while inspecting the built image"
        ) from error
    if inspection.returncode != 0:
        detail = inspection.stderr.decode("utf-8", errors="replace").strip()
        raise SandboxError(
            f"cannot inspect built sandbox image {tag!r}"
            + (f": {detail}" if detail else "")
        )
    try:
        metadata = json.loads(inspection.stdout)
        image_id = metadata["Id"]
        architecture = metadata["Architecture"]
        operating_system = metadata["Os"]
        labels = metadata["Config"]["Labels"] or {}
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise SandboxError("Docker returned invalid image metadata") from error
    if (operating_system, architecture) != ("linux", "amd64"):
        raise SandboxError(
            "built sandbox has the wrong platform: "
            f"{operating_system}/{architecture}"
        )
    mismatches = [
        name for name, value in expected_labels.items() if labels.get(name) != value
    ]
    if mismatches:
        raise SandboxError(
            "built image lacks expected immutable metadata: "
            + ", ".join(sorted(mismatches))
        )
    print(f"Built {tag} ({image_id}, linux/amd64)")
    return 0


def _validate_tag(tag: str) -> None:
    if not isinstance(tag, str) or not _IMAGE.fullmatch(tag):
        raise ValueError("image tag must be a safe non-empty reference")
