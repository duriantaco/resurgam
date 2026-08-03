from __future__ import annotations

import argparse

from resurgam._json import write_json
from resurgam.cli.common import parse_environment, print_json, runner_from_args
from resurgam.sandbox import ExecutionRequest
from resurgam.targets import TargetSpec


def run(args: argparse.Namespace) -> int:
    if args.stdin is not None and args.stdin_file is not None:
        raise ValueError("provide either --stdin or --stdin-file, not both")
    stdin = (
        args.stdin_file.read_bytes()
        if args.stdin_file is not None
        else (args.stdin or "").encode("utf-8")
    )
    runner = runner_from_args(args)
    target = TargetSpec(
        args.target,
        arguments=tuple(args.target_arg),
        environment=parse_environment(args.env),
    ).pinned()
    request = ExecutionRequest(
        target=target.path,
        expected_sha256=target.expected_sha256,
        arguments=target.arguments,
        stdin=stdin,
        environment=target.environment,
    )
    observations = [runner.run(request) for _ in range(args.replay)]
    result = observations[0].to_dict()
    if args.replay > 1:
        digests = [item.stable_digest for item in observations]
        result["replay"] = {
            "runs": args.replay,
            "deterministic": len(set(digests)) == 1,
            "stable_digests": digests,
        }
    if args.output is not None:
        write_json(args.output, result)
    print_json(result)
    return 0
