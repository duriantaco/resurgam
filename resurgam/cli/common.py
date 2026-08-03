from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from resurgam._json import strict_json_loads, to_jsonable
from resurgam.sandbox import ExecutionLimits, SandboxRunner
from resurgam.sandbox.config import DEFAULT_SANDBOX_IMAGE
from resurgam.targets import InputTransport, InterfaceSpec, TargetSpec


_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def add_interface_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--input-transport",
        choices=[item.value for item in InputTransport],
        default=InputTransport.STDIN_JSON.value,
        help="How JSON probes are presented to the target (default: stdin_json).",
    )
    parser.add_argument(
        "--input-file-name",
        default="input.json",
        help="Relative file name used by structured_file transport.",
    )
    parser.add_argument(
        "--target-arg",
        action="append",
        default=[],
        help="Fixed target argument; repeat for multiple arguments.",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Explicit target environment entry; host variables are never inherited.",
    )


def add_sandbox_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--backend",
        choices=("docker", "local"),
        default="docker",
        help="Execution backend; Docker is the fail-closed default.",
    )
    parser.add_argument(
        "--allow-local",
        action="store_true",
        help="Acknowledge that local execution is not an isolation boundary.",
    )
    parser.add_argument(
        "--image",
        default=DEFAULT_SANDBOX_IMAGE,
        help=f"Prebuilt Docker sandbox image (default: {DEFAULT_SANDBOX_IMAGE}).",
    )
    parser.add_argument("--timeout", type=float, default=5.0, metavar="SECONDS")
    parser.add_argument("--memory-mib", type=int, default=256)
    parser.add_argument("--cpus", type=float, default=1.0)
    parser.add_argument("--pids", type=int, default=64)
    parser.add_argument("--output-kib", type=int, default=1024)


def add_output_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print a machine-readable JSON result.",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
        help="Root for reproducible project artifacts.",
    )


def interface_from_args(args: argparse.Namespace) -> InterfaceSpec:
    return InterfaceSpec(
        input_transport=InputTransport(args.input_transport),
        output_json=True,
        file_name=args.input_file_name,
    )


def target_from_args(
    args: argparse.Namespace,
    path: Path | None = None,
) -> TargetSpec:
    target_path = path if path is not None else Path(args.target)
    return TargetSpec(
        target_path,
        interface=interface_from_args(args),
        arguments=tuple(args.target_arg),
        environment=parse_environment(args.env),
    ).pinned()


def runner_from_args(args: argparse.Namespace) -> SandboxRunner:
    limits = ExecutionLimits(
        timeout_seconds=args.timeout,
        cpu_seconds=max(1, int(args.timeout) + 1),
        memory_bytes=args.memory_mib * 1024 * 1024,
        pids=args.pids,
        max_output_bytes=args.output_kib * 1024,
        cpus=args.cpus,
    )
    return SandboxRunner(
        backend=args.backend,
        image=args.image,
        allow_local=args.allow_local,
        limits=limits,
    )


def parse_environment(values: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise ValueError(f"environment entry must be NAME=VALUE: {item!r}")
        name, value = item.split("=", 1)
        if not _ENVIRONMENT_NAME.fullmatch(name):
            raise ValueError(f"invalid environment variable name: {name!r}")
        if "\x00" in value:
            raise ValueError(
                f"environment value for {name!r} cannot contain NUL bytes"
            )
        if name in result:
            raise ValueError(f"duplicate environment variable: {name!r}")
        result[name] = value
    return result


def read_json_value(text: str, *, description: str = "JSON") -> Any:
    try:
        return strict_json_loads(text)
    except (json.JSONDecodeError, ValueError) as error:
        detail = getattr(error, "msg", str(error))
        raise ValueError(f"invalid {description}: {detail}") from error


def load_schema(path: Path) -> dict[str, Any]:
    value = read_json_value(path.read_text(encoding="utf-8"), description=str(path))
    if not isinstance(value, dict):
        raise ValueError("schema document must be a JSON object")
    return value


def print_json(value: Any) -> None:
    print(
        json.dumps(
            to_jsonable(value),
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            indent=2,
        )
    )
