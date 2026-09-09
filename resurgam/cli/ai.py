"""Configure and host the optional evidence-grounded analyst assistant."""

from __future__ import annotations

import argparse
import getpass
import os
import threading
from pathlib import Path

from resurgam._json import canonical_json
from resurgam.assistant import CredentialStore
from resurgam.dashboard.ghidra_documents import GhidraDocuments
from resurgam.dashboard.server import create_dashboard_server
from resurgam.intelligence import CaseStore


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "ai",
        help="Configure the optional evidence-grounded analyst assistant.",
    )
    commands = parser.add_subparsers(dest="ai_command", required=True)

    configure_parser = commands.add_parser(
        "configure",
        help="Store a provider API key in the operating-system keyring.",
    )
    _provider_argument(configure_parser)
    configure_parser.set_defaults(handler=run_configure)

    status_parser = commands.add_parser(
        "status",
        help="Show provider and keyring readiness without printing the key.",
    )
    _provider_argument(status_parser)
    status_parser.add_argument("--json", action="store_true")
    status_parser.set_defaults(handler=run_status)

    remove_parser = commands.add_parser(
        "remove",
        help="Remove a provider API key from the operating-system keyring.",
    )
    _provider_argument(remove_parser)
    remove_parser.set_defaults(handler=run_remove)

    serve_parser = commands.add_parser(
        "serve",
        help="Internal process-bound helper used by native Ghidra.",
    )
    serve_parser.add_argument("--case", required=True)
    serve_parser.add_argument("--workspace", type=Path, required=True)
    serve_parser.add_argument("--analysis", required=True)
    serve_parser.add_argument("--parent-pid", type=int, required=True)
    serve_parser.set_defaults(handler=run_serve)


def run_configure(args: argparse.Namespace) -> int:
    store = CredentialStore()
    if not store.available:
        raise ValueError("no usable operating-system keyring backend is available")
    print(
        "Resurgam sends bounded case context to this provider only after you "
        "submit a question. The key remains in your OS keyring."
    )
    secret = getpass.getpass(f"{args.provider} API key: ")
    store.set(args.provider, secret)
    print(f"Configured {args.provider} in {store.backend}.")
    return 0


def run_status(args: argparse.Namespace) -> int:
    store = CredentialStore()
    configured = store.available and store.configured(args.provider)
    result = {
        "schema_version": "resurgam.ai-status.v1",
        "provider": args.provider,
        "configured": configured,
        "keyring_available": store.available,
        "keyring": store.backend,
    }
    if args.json:
        print(canonical_json(result))
    else:
        print(f"Provider:   {args.provider}")
        print(f"Keyring:    {store.backend}")
        print(f"Configured: {'yes' if configured else 'no'}")
        if not configured:
            print(f"Next:       resurgam ai configure --provider {args.provider}")
    return 0


def run_remove(args: argparse.Namespace) -> int:
    store = CredentialStore()
    removed = store.delete(args.provider)
    if removed:
        print(f"Removed {args.provider} from {store.backend}.")
    else:
        print(f"No {args.provider} API key was configured.")
    return 0


def run_serve(args: argparse.Namespace) -> int:
    """Run the process-bound loopback service used by the native Ghidra panel."""

    if args.parent_pid < 1:
        raise ValueError("parent PID must be positive")
    with CaseStore.open(args.workspace, args.case) as case:
        GhidraDocuments.for_analysis(case, args.analysis)
    server = create_dashboard_server(
        args.workspace, args.case, workflow_enabled=False
    )
    monitor = threading.Thread(
        target=_stop_after_parent,
        args=(server, args.parent_pid),
        name="resurgam-assistant-parent-monitor",
        daemon=True,
    )
    monitor.start()
    print(
        canonical_json(
            {
                "schema_version": "resurgam.assistant-loopback.v1",
                "origin": server.origin,
                "token": server.token,
                "case_slug": args.case,
                "analysis_id": args.analysis,
            }
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return 0


def _stop_after_parent(server: object, parent_pid: int) -> None:
    while _pid_exists(parent_pid):
        threading.Event().wait(1.0)
    shutdown = getattr(server, "shutdown", None)
    if callable(shutdown):
        shutdown()


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _provider_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--provider", choices=("openai",), default="openai")


__all__ = [
    "configure",
    "run_configure",
    "run_remove",
    "run_serve",
    "run_status",
]
