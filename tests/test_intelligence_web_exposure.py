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
        self.assertEqual(
            result["schema_version"],
            "resurgam.web-html-exposure.v2",
        )
        self.assertEqual(result["parse_failures"], 0)
        self.assertEqual(
            result["omitted"],
            {
                "resources": 0,
                "referenced_origins": 0,
                "inline_scripts": 0,
                "generators": 0,
            },
        )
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
        self.assertEqual(result["omitted"]["resources"], 1)
        self.assertEqual(len(result["resources"]), 1)

    def test_non_html_body_is_not_parsed(self) -> None:
        result = inventory_html_exposure(
            b'<script src="/not-evidence.js"></script>',
            document_url="https://example.com/",
            content_type="application/json",
        )

        self.assertEqual(result["status"], "not-applicable")
        self.assertEqual(result["resources"], [])
        self.assertEqual(result["parse_failures"], 0)
        self.assertEqual(result["omitted"]["resources"], 0)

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

    def test_declared_charset_is_used_without_replacement_decoding(self) -> None:
        body = '<script src="/app.js"></script>'.encode("utf-16le")

        result = inventory_html_exposure(
            body,
            document_url="https://example.com/",
            content_type="text/html; charset=utf-16le",
        )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["parse_failures"], 0)
        self.assertEqual(len(result["resources"]), 1)
        self.assertEqual(result["resources"][0]["url"]["path"], "/app.js")

    def test_invalid_or_unsupported_html_encoding_is_partial(self) -> None:
        invalid_utf8 = inventory_html_exposure(
            b'<script src="/app.js"></script>\xff',
            document_url="https://example.com/",
            content_type="text/html; charset=utf-8",
        )
        unsupported = inventory_html_exposure(
            b'<script src="/app.js"></script>',
            document_url="https://example.com/",
            content_type="text/html; charset=shift_jis",
        )

        for result in (invalid_utf8, unsupported):
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["parse_failures"], 1)

    def test_duplicate_generator_does_not_invent_truncation(self) -> None:
        result = inventory_html_exposure(
            (
                b'<meta name="generator" content="Forge">'
                b'<meta name="generator" content="Forge">'
            ),
            document_url="https://example.com/",
            content_type="text/html",
            limits=WebExposureLimits(max_generator_entries=1),
        )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["generators"], ["Forge"])
        self.assertEqual(result["omitted"]["generators"], 0)
        self.assertEqual(result["limits_hit"], [])

    def test_limits_and_content_type_are_type_strict(self) -> None:
        with self.assertRaisesRegex(TypeError, "limits"):
            inventory_html_exposure(
                b"",
                document_url="https://example.com/",
                content_type="text/html",
                limits=False,  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(TypeError, "content_type"):
            inventory_html_exposure(
                b"",
                document_url="https://example.com/",
                content_type=False,  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
