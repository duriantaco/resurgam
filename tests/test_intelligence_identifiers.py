from __future__ import annotations

import unittest

from resurgam.intelligence.identifiers import (
    normalize_domain,
    normalize_identifier,
    normalize_url,
)


class IntelligenceIdentifierTests(unittest.TestCase):
    def test_domains_are_idna_and_case_normalized(self) -> None:
        self.assertEqual(normalize_domain("BÜCHER.Example."), "xn--bcher-kva.example")
        self.assertEqual(normalize_domain("*.Example.COM"), "*.example.com")
        for invalid in ("", ".example.com", "example..com", "-bad.example"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_domain(invalid)

    def test_network_identifiers_are_canonical(self) -> None:
        self.assertEqual(normalize_identifier("ip", "2001:0db8::1"), "2001:db8::1")
        self.assertEqual(normalize_identifier("network", "192.0.2.9/24"), "192.0.2.0/24")
        self.assertEqual(normalize_identifier("asn", "64512"), "AS64512")

    def test_urls_drop_fragments_credentials_and_default_ports(self) -> None:
        self.assertEqual(
            normalize_url("HTTPS://Example.COM:443/path?q=1#fragment"),
            "https://example.com/path?q=1",
        )
        self.assertEqual(normalize_url("http://example.com"), "http://example.com/")
        self.assertEqual(
            normalize_url("https://[2001:0db8::1]:443/path"),
            "https://[2001:db8::1]/path",
        )
        with self.assertRaisesRegex(ValueError, "credentials"):
            normalize_url("https://user:password@example.com/")
        with self.assertRaisesRegex(ValueError, "scheme"):
            normalize_url("file:///etc/passwd")

    def test_cve_repository_mobile_package_and_artifact_identifiers(self) -> None:
        self.assertEqual(
            normalize_identifier("cve", "cve-2026-12345"),
            "CVE-2026-12345",
        )
        self.assertEqual(
            normalize_identifier("vulnerability", "go-2026-1234"),
            "GO-2026-1234",
        )
        self.assertEqual(
            normalize_identifier(
                "repository",
                "https://github.com/Example/Project.git",
            ),
            "example/project",
        )
        self.assertEqual(
            normalize_identifier("android_app", "com.example.mobile"),
            "com.example.mobile",
        )
        self.assertEqual(
            normalize_identifier("package", "pkg:pypi/requests@2.32.0"),
            "pkg:pypi/requests@2.32.0",
        )
        self.assertEqual(
            normalize_identifier("artifact", "A" * 64),
            "sha256:" + ("a" * 64),
        )

    def test_unknown_kinds_are_extensible_but_values_are_bounded(self) -> None:
        self.assertEqual(
            normalize_identifier("firmware-device", "router model 7"),
            "router model 7",
        )
        with self.assertRaises(ValueError):
            normalize_identifier("firmware-device", "bad\x00value")
        with self.assertRaises(ValueError):
            normalize_identifier("bad kind!", "value")


if __name__ == "__main__":
    unittest.main()
