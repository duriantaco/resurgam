from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from resurgam._json import strict_json_loads
from resurgam.cli.app import build_parser


class AiCliTests(unittest.TestCase):
    def test_configure_reads_secret_without_echo_and_stores_only_in_keyring(self) -> None:
        arguments = build_parser().parse_args(
            ["ai", "configure", "--provider", "openai"]
        )
        store = mock.Mock(available=True, backend="FixtureKeyring")
        output = io.StringIO()

        with (
            mock.patch("resurgam.cli.ai.CredentialStore", return_value=store),
            mock.patch(
                "resurgam.cli.ai.getpass.getpass",
                return_value="sk-owned-secret",
            ) as getpass,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(arguments.handler(arguments), 0)

        getpass.assert_called_once_with("openai API key: ")
        store.set.assert_called_once_with("openai", "sk-owned-secret")
        self.assertNotIn("sk-owned-secret", output.getvalue())
        self.assertIn("OS keyring", output.getvalue())

    def test_status_is_scriptable_and_never_prints_the_secret(self) -> None:
        arguments = build_parser().parse_args(
            ["ai", "status", "--provider", "openai", "--json"]
        )
        store = mock.Mock(available=True, backend="FixtureKeyring")
        store.configured.return_value = True
        output = io.StringIO()

        with (
            mock.patch("resurgam.cli.ai.CredentialStore", return_value=store),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(arguments.handler(arguments), 0)

        record = strict_json_loads(output.getvalue())
        self.assertEqual(record["schema_version"], "resurgam.ai-status.v1")
        self.assertTrue(record["configured"])
        self.assertEqual(set(record), {
            "schema_version",
            "provider",
            "configured",
            "keyring_available",
            "keyring",
        })
        self.assertNotIn("secret", output.getvalue())

    def test_process_bound_helper_requires_an_exact_analysis(self) -> None:
        with self.assertRaises(SystemExit):
            build_parser().parse_args(
                [
                    "ai",
                    "serve",
                    "--case",
                    "demo",
                    "--workspace",
                    ".resurgam",
                    "--parent-pid",
                    "123",
                ]
            )

    def test_process_bound_helper_verifies_analysis_before_readiness(self) -> None:
        analysis_id = f"entity_{'a' * 64}"
        arguments = build_parser().parse_args(
            [
                "ai",
                "serve",
                "--case",
                "demo",
                "--workspace",
                ".resurgam",
                "--analysis",
                analysis_id,
                "--parent-pid",
                "123",
            ]
        )
        case = object()
        case_context = mock.MagicMock()
        case_context.__enter__.return_value = case
        server = mock.Mock(
            origin="http://127.0.0.1:43210",
            token="A" * 43,
        )
        thread = mock.Mock()
        output = io.StringIO()

        with (
            mock.patch("resurgam.cli.ai.CaseStore.open", return_value=case_context),
            mock.patch("resurgam.cli.ai.GhidraDocuments.for_analysis") as verify,
            mock.patch("resurgam.cli.ai.create_dashboard_server", return_value=server),
            mock.patch("resurgam.cli.ai.threading.Thread", return_value=thread),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(arguments.handler(arguments), 0)

        verify.assert_called_once_with(case, analysis_id)
        thread.start.assert_called_once_with()
        server.serve_forever.assert_called_once_with(poll_interval=0.25)
        server.server_close.assert_called_once_with()
        readiness = strict_json_loads(output.getvalue())
        self.assertEqual(readiness["analysis_id"], analysis_id)
        self.assertNotIn("api_key", readiness)


if __name__ == "__main__":
    unittest.main()
