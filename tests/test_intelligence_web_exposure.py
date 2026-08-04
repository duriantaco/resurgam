from __future__ import annotations

import hashlib
import unittest

from resurgam.intelligence.web_exposure import (
    WebExposureLimits,
    inventory_html_exposure,
)


class WebExposureTests(unittest.TestCase):
    def test_resources_queries_origins_and_inline_scripts_are_bounded_evidence(
        self,
    ) -> None:
        result = inventory_html_exposure(
            b"""<!doctype html>
            <base href="https://cdn.example.net/build/">
            <meta name="generator" content="Static Forge 4">
            <link rel="stylesheet" href="app.css?token=do-not-store">
            <link rel="manifest" href="/site.webmanifest">
            <script type="module" nonce="secret" src="app.js?v=1"></script>
            <script type="application/json">{"route":"/public"}</script>
            """,
            document_url="https://example.com/start?request=secret",
            content_type="text/html; charset=utf-8",
        )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["generators"], ["Static Forge 4"])
        self.assertEqual(result["referenced_origins"], ["https://cdn.example.net"])
        self.assertEqual(len(result["resources"]), 3)
        self.assertTrue(all(item["fetched"] is False for item in result["resources"]))
        self.assertTrue(
            all(item["url"]["query_sha256"] for item in result["resources"] if item["url"]["query_present"])
        )
        rendered = repr(result)
        self.assertNotIn("do-not-store", rendered)
        self.assertNotIn("nonce", rendered)
        self.assertNotIn("secret", rendered)
        inline = result["inline_scripts"][0]
        self.assertEqual(inline["type"], "application/json")
        self.assertEqual(
            inline["decoded_sha256"],
            hashlib.sha256(b'{"route":"/public"}').hexdigest(),
        )
        self.assertFalse(inline["content_retained"])

    def test_unsafe_references_are_skipped_and_limits_are_explicit(self) -> None:
        result = inventory_html_exposure(
            b"""<script src="javascript:alert(1)"></script>
            <script src="data:text/javascript,nope"></script>
            <script src="https://user:password@example.net/a.js"></script>
            <script src="/one.js"></script>
            <script src="/two.js"></script>""",
            document_url="https://example.com/",
            content_type="text/html",
            limits=WebExposureLimits(max_resources=1),
        )

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["skipped_references"], 3)
        self.assertEqual(result["limits_hit"], ["resource-limit"])
        self.assertEqual(len(result["resources"]), 1)

    def test_non_html_body_is_not_parsed(self) -> None:
        result = inventory_html_exposure(
            b'<script src="/not-evidence.js"></script>',
            document_url="https://example.com/",
            content_type="application/json",
        )

        self.assertEqual(result["status"], "not-applicable")
        self.assertEqual(result["resources"], [])

    def test_document_paths_redact_credential_shaped_segments(self) -> None:
        result = inventory_html_exposure(
            b"<!doctype html>",
            document_url=(
                "https://example.com/token/path-secret"
                "?token=query-secret#fragment-secret"
            ),
            content_type="text/html",
        )

        self.assertEqual(
            result["document_url"]["path"],
            "/token/__redacted__",
        )
        self.assertTrue(result["document_url"]["query_present"])
        self.assertTrue(result["document_url"]["fragment_present"])
        rendered = repr(result)
        self.assertNotIn("path-secret", rendered)
        self.assertNotIn("query-secret", rendered)
        self.assertNotIn("fragment-secret", rendered)

    def test_rejects_html_bodies_over_the_standalone_limit(self) -> None:
        with self.assertRaisesRegex(ValueError, "configured byte limit"):
            inventory_html_exposure(
                b"12345",
                document_url="https://example.com/",
                content_type="text/html",
                limits=WebExposureLimits(max_body_bytes=4),
            )


if __name__ == "__main__":
    unittest.main()
