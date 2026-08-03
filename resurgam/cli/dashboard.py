"""Launch the selected-case, read-only local analyst dashboard."""

from __future__ import annotations

import argparse
import webbrowser
from pathlib import Path

from resurgam.dashboard.server import create_dashboard_server


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "dashboard",
        help="Open a read-only local analyst dashboard for one case.",
    )
    parser.add_argument("--case", required=True)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(".resurgam"),
        help="Root containing the cases directory (default: .resurgam).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Loopback TCP port; zero selects an available port (default: 0).",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Print the launch URL without opening the system browser.",
    )
    parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    server = create_dashboard_server(
        args.workspace,
        args.case,
        port=args.port,
    )
    try:
        print(f"Dashboard: {server.launch_url}", flush=True)
        print(f"Case:      {args.case}", flush=True)
        print("Mode:      read-only local session", flush=True)
        print("Stop:      Ctrl-C", flush=True)
        if not args.no_open:
            try:
                opened = webbrowser.open(server.launch_url, new=2)
            except (OSError, webbrowser.Error):
                opened = False
            if not opened:
                print("Browser:   not opened; use the Dashboard URL above", flush=True)
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return 0


__all__ = ["configure", "run"]
