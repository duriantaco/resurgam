"""Launch the selected-case local software review dashboard."""

from __future__ import annotations

import argparse
import webbrowser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from resurgam.dashboard.server import create_dashboard_server
from resurgam.intelligence.case import CaseStore


def configure(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "dashboard",
        help="Open a local dashboard to add, inspect, and review software.",
    )
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--case", help="Open an existing case.")
    selection.add_argument(
        "--new-case", metavar="NAME", help="Create a case and open its dashboard."
    )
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
    case_slug = args.case
    if args.new_case is not None:
        with CaseStore.create(args.workspace, args.new_case) as case:
            case_slug = case.slug
    server = create_dashboard_server(
        args.workspace,
        case_slug,
        port=args.port,
    )
    try:
        launch_url = server.launch_url
        if args.new_case is not None:
            parsed = urlsplit(launch_url)
            query = [
                (key, value) for key, value in parse_qsl(parsed.query) if key != "view"
            ]
            query.append(("view", "start"))
            launch_url = urlunsplit(parsed._replace(query=urlencode(query)))
        print(f"Dashboard: {launch_url}", flush=True)
        print(f"Case:      {case_slug}", flush=True)
        print("Mode:      local intake, inspection, and review", flush=True)
        print("Stop:      Ctrl-C", flush=True)
        if not args.no_open:
            try:
                opened = webbrowser.open(launch_url, new=2)
            except (OSError, webbrowser.Error):
                opened = False
            if not opened:
                print("Browser:   not opened; use the Dashboard URL above", flush=True)
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return 0


__all__ = ["configure", "run"]
