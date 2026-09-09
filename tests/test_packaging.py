from __future__ import annotations

import tempfile
import unittest
from importlib.resources import files
from pathlib import Path

from resurgam import __version__
from resurgam.cli.app import main
from resurgam.sandbox.config import (
    DEFAULT_GHIDRA_IMAGE,
    DEFAULT_SANDBOX_IMAGE,
    SUPPORTED_GHIDRA_VERSION,
)


ROOT = Path(__file__).resolve().parents[1]
GHIDRA_ARCHIVE_SHA256 = (
    "b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d"
)
PYTHON_BASE_SHA256 = "9bed8554e926c07c6f908841d5ee88c33e8df9236b191526bbce81a9062ab43a"
JDK_BASE_SHA256 = "a5418a1fcf440bb273e1db3bce5b0794eb78bfc9d044ba740de76dcbe6075f50"


class PackagingResourceTests(unittest.TestCase):
    def test_isolated_native_inventory_worker_is_packaged_verbatim(self) -> None:
        packaged = (
            files("resurgam.tooling").joinpath("native_inventory_v1.py").read_bytes()
        )
        repository = (ROOT / "resurgam/tooling/native_inventory_v1.py").read_bytes()
        self.assertEqual(packaged, repository)

    def test_packaged_sandbox_dockerfile_matches_repository_copy(self) -> None:
        packaged = (
            files("resurgam.resources")
            .joinpath("sandbox.Dockerfile")
            .read_text(encoding="utf-8")
        )
        repository = (ROOT / "docker/sandbox/Dockerfile").read_text(encoding="utf-8")
        self.assertEqual(packaged, repository)
        self.assertIn("@sha256:", packaged)
        self.assertIn(
            f'org.opencontainers.image.version="{__version__}"',
            packaged,
        )
        self.assertEqual(
            DEFAULT_SANDBOX_IMAGE,
            f"resurgam-sandbox:{__version__}",
        )

    def test_packaged_ghidra_resources_match_the_reviewed_sources(self) -> None:
        packaged_dockerfile = (
            files("resurgam.resources").joinpath("ghidra.Dockerfile").read_bytes()
        )
        repository_dockerfile = (ROOT / "docker/ghidra/Dockerfile").read_bytes()
        self.assertEqual(packaged_dockerfile, repository_dockerfile)

        packaged_extractor = (
            files("resurgam.resources")
            .joinpath("extract_ghidra_release.py")
            .read_bytes()
        )
        repository_extractor = (
            ROOT / "resurgam/resources/extract_ghidra_release.py"
        ).read_bytes()
        self.assertEqual(packaged_extractor, repository_extractor)

    def test_ghidra_dockerfile_pins_every_download_and_version(self) -> None:
        rendered = (
            files("resurgam.resources")
            .joinpath("ghidra.Dockerfile")
            .read_text(encoding="utf-8")
        )

        self.assertEqual(SUPPORTED_GHIDRA_VERSION, "12.1.2")
        self.assertEqual(DEFAULT_GHIDRA_IMAGE, "resurgam-ghidra:12.1.2")
        self.assertIn(
            "python:3.12.13-bookworm@sha256:" + PYTHON_BASE_SHA256,
            rendered,
        )
        self.assertIn(
            "eclipse-temurin:21-jdk-jammy@sha256:" + JDK_BASE_SHA256,
            rendered,
        )
        self.assertEqual(rendered.count("@sha256:"), 2)
        self.assertIn(f"ADD --checksum=sha256:{GHIDRA_ARCHIVE_SHA256}", rendered)
        self.assertIn(
            "Ghidra_12.1.2_build/ghidra_12.1.2_PUBLIC_20260605.zip",
            rendered,
        )
        self.assertIn(
            f'org.resurgam.ghidra.version="{SUPPORTED_GHIDRA_VERSION}"',
            rendered,
        )
        self.assertIn(
            f'org.resurgam.ghidra.archive.sha256="{GHIDRA_ARCHIVE_SHA256}"',
            rendered,
        )
        self.assertIn(
            "COPY resurgam/resources/extract_ghidra_release.py ",
            rendered,
        )
        self.assertIn("fontconfig=2.14.1-4", rendered)
        self.assertIn("fonts-liberation=1:1.07.4-11", rendered)
        self.assertIn("RUN /usr/sbin/groupadd --gid 65532 resurgam", rendered)
        self.assertIn(
            "&& /usr/sbin/useradd --uid 65532 --gid 65532",
            rendered,
        )
        self.assertIn("--home-dir /tmp", rendered)
        self.assertNotIn("--home-dir /nonexistent", rendered)
        self.assertIn("--owner 65532 --group 65532 --mode 0700", rendered)
        self.assertIn("/opt/resurgam-output/archive", rendered)
        self.assertIn("USER 65532:65532", rendered)
        self.assertNotIn(":latest", rendered.lower())

    def test_ghidra_source_build_context_includes_the_release_extractor(
        self,
    ) -> None:
        ignore_rules = (
            (ROOT / "docker/ghidra/Dockerfile.dockerignore")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.assertEqual(
            ignore_rules,
            [
                "**",
                "!resurgam/",
                "!resurgam/resources/",
                "!resurgam/resources/extract_ghidra_release.py",
            ],
        )

    def test_native_ghidra_extension_is_packaged_as_java_not_html(self) -> None:
        packaged = files("resurgam.ghidra_extension")
        repository = ROOT / "resurgam/ghidra_extension"
        for relative in (
            "build.gradle",
            "extension.properties",
            "Module.manifest",
            "README.md",
            "src/main/java/resurgam/ghidra/AssistantClient.java",
            "src/main/java/resurgam/ghidra/ResultRow.java",
            "src/main/java/resurgam/ghidra/ResurgamAssistantPanel.java",
            "src/main/java/resurgam/ghidra/ResurgamResultsPlugin.java",
            "src/main/java/resurgam/ghidra/ResurgamResultsProvider.java",
            "src/main/java/resurgam/ghidra/ResultsPayload.java",
        ):
            self.assertEqual(
                packaged.joinpath(relative).read_bytes(),
                (repository / relative).read_bytes(),
            )

        plugin = packaged.joinpath(
            "src/main/java/resurgam/ghidra/ResurgamResultsPlugin.java"
        ).read_text(encoding="utf-8")
        provider = packaged.joinpath(
            "src/main/java/resurgam/ghidra/ResurgamResultsProvider.java"
        ).read_text(encoding="utf-8")
        assistant_client = packaged.joinpath(
            "src/main/java/resurgam/ghidra/AssistantClient.java"
        ).read_text(encoding="utf-8")
        assistant_panel = packaged.joinpath(
            "src/main/java/resurgam/ghidra/ResurgamAssistantPanel.java"
        ).read_text(encoding="utf-8")
        combined = plugin + provider + assistant_client + assistant_panel
        self.assertIn("extends ProgramPlugin", plugin)
        self.assertIn("extends ComponentProviderAdapter", provider)
        self.assertIn("GTable", provider)
        self.assertIn('putClientProperty("html.disable", Boolean.TRUE)', provider)
        self.assertIn(
            'putClientProperty("html.disable", Boolean.TRUE)', assistant_panel
        )
        self.assertIn("conversationGeneration", assistant_panel)
        self.assertIn("getExecutableSHA256", assistant_panel)
        self.assertIn("HttpClient.Redirect.NEVER", assistant_client)
        self.assertNotIn("OPENAI_API_KEY", combined)
        for browser_surface in (
            "JEditorPane",
            "WebView",
            "HttpServer",
            "localhost",
        ):
            self.assertNotIn(browser_surface, combined)

    def test_cli_exports_the_packaged_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "Dockerfile"
            status = main(
                [
                    "sandbox",
                    "dockerfile",
                    "--output",
                    str(destination),
                ]
            )
            self.assertEqual(status, 0)
            self.assertEqual(
                destination.read_text(encoding="utf-8"),
                (ROOT / "docker/sandbox/Dockerfile").read_text(encoding="utf-8"),
            )

    def test_real_ghidra_ci_gate_is_required_and_uses_the_isolated_route(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

        self.assertIn("Required isolated Ghidra ELF gate", workflow)
        self.assertIn("--file docker/ghidra/Dockerfile", workflow)
        self.assertIn("--ghidra-image resurgam-ghidra:ci", workflow)
        self.assertIn("Verify pinned Ghidra launcher as isolated user", workflow)
        self.assertIn("LaunchSupport /opt/ghidra -jdk_home -save", workflow)
        self.assertIn("Compile the native Resurgam Ghidra provider", workflow)
        self.assertIn("ResurgamResultsPlugin.class", workflow)
        self.assertIn('"ghidra-export-v2"', workflow)
        self.assertIn('entry["decompile_status"] == "complete"', workflow)
        self.assertNotIn("RESURGAM_RUN_GHIDRA_INTEGRATION", workflow)
        self.assertNotIn("continue-on-error", workflow)


if __name__ == "__main__":
    unittest.main()
