from __future__ import annotations

import hashlib
import io
import stat
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from importlib.resources import files
from pathlib import Path

from resurgam.cli.app import main
from resurgam.resources.extract_ghidra_release import extract_release


_RELEASE_ROOT = "ghidra_12.1.2_PUBLIC"


def _member(name: str, data: bytes, mode: int) -> tuple[zipfile.ZipInfo, bytes]:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = mode << 16
    if stat.S_ISDIR(mode):
        info.external_attr |= 0x10
    return info, data


def _valid_members() -> list[tuple[zipfile.ZipInfo, bytes]]:
    root = _RELEASE_ROOT
    return [
        _member(f"{root}/", b"", stat.S_IFDIR | 0o755),
        _member(f"{root}/LICENSE", b"owned licence\n", stat.S_IFREG | 0o644),
        _member(f"{root}/bom.json", b"{}\n", stat.S_IFREG | 0o644),
        _member(f"{root}/support/", b"", stat.S_IFDIR | 0o700),
        _member(
            f"{root}/support/analyzeHeadless",
            b"#!/bin/sh\nexit 0\n",
            stat.S_IFREG | 0o755,
        ),
        _member(f"{root}/Ghidra/", b"", stat.S_IFDIR | 0o755),
        _member(
            f"{root}/Ghidra/application.properties",
            b"application.version=12.1.2\n",
            stat.S_IFREG | 0o644,
        ),
        _member(f"{root}/licenses/", b"", stat.S_IFDIR | 0o755),
        _member(f"{root}/GPL/", b"", stat.S_IFDIR | 0o755),
    ]


def _write_archive(
    path: Path,
    *,
    members: list[tuple[zipfile.ZipInfo, bytes]] | None = None,
) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for info, data in members if members is not None else _valid_members():
                archive.writestr(info, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class GhidraBuildContextTests(unittest.TestCase):
    def test_cli_exports_the_complete_context_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "nested" / "ghidra-context"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                status = main(
                    [
                        "sandbox",
                        "ghidra-context",
                        "--output",
                        str(destination),
                    ]
                )

            self.assertEqual(status, 0)
            self.assertEqual(stdout.getvalue().strip(), str(destination))
            files_written = {
                path.relative_to(destination).as_posix()
                for path in destination.rglob("*")
                if path.is_file()
            }
            self.assertEqual(
                files_written,
                {
                    "Dockerfile",
                    "resurgam/resources/extract_ghidra_release.py",
                },
            )
            self.assertEqual(
                (destination / "Dockerfile").read_bytes(),
                files("resurgam.resources")
                .joinpath("ghidra.Dockerfile")
                .read_bytes(),
            )
            self.assertEqual(
                (
                    destination
                    / "resurgam/resources/extract_ghidra_release.py"
                ).read_bytes(),
                files("resurgam.resources")
                .joinpath("extract_ghidra_release.py")
                .read_bytes(),
            )

    def test_cli_context_rejects_nonempty_and_symlink_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nonempty = root / "nonempty"
            nonempty.mkdir()
            (nonempty / "owned").write_text("keep\n", encoding="utf-8")
            error = io.StringIO()
            with redirect_stderr(error):
                status = main(
                    [
                        "sandbox",
                        "ghidra-context",
                        "--output",
                        str(nonempty),
                    ]
                )
            self.assertEqual(status, 2)
            self.assertIn("must be empty", error.getvalue())

            link = root / "linked"
            try:
                link.symlink_to(nonempty, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            error = io.StringIO()
            with redirect_stderr(error):
                status = main(
                    [
                        "sandbox",
                        "ghidra-context",
                        "--output",
                        str(link),
                    ]
                )
            self.assertEqual(status, 2)
            self.assertIn("real directory", error.getvalue())


class GhidraReleaseExtractorTests(unittest.TestCase):
    def test_extracts_only_required_tree_with_normalized_modes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "ghidra.zip"
            digest = _write_archive(archive)
            destination = root / "runtime"

            extract_release(
                archive,
                destination,
                expected_sha256=digest,
                expected_root=_RELEASE_ROOT,
            )

            self.assertEqual(
                (destination / "LICENSE").read_bytes(), b"owned licence\n"
            )
            self.assertFalse((destination / "NOTICE").exists())
            self.assertEqual(
                (destination / "support/analyzeHeadless").read_bytes(),
                b"#!/bin/sh\nexit 0\n",
            )
            self.assertEqual(
                stat.S_IMODE((destination / "LICENSE").stat().st_mode),
                0o444,
            )
            self.assertEqual(
                stat.S_IMODE(
                    (destination / "support/analyzeHeadless").stat().st_mode
                ),
                0o555,
            )
            self.assertEqual(
                stat.S_IMODE((destination / "support").stat().st_mode),
                0o555,
            )
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o555)

    def test_digest_mismatch_is_rejected_before_creating_destination(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "ghidra.zip"
            _write_archive(archive)
            destination = root / "runtime"

            with self.assertRaisesRegex(ValueError, "SHA-256"):
                extract_release(
                    archive,
                    destination,
                    expected_sha256="0" * 64,
                    expected_root=_RELEASE_ROOT,
                )

            self.assertFalse(destination.exists())

    def test_required_runtime_license_and_sbom_layout_is_enforced(self) -> None:
        required = {
            "LICENSE": "required runtime, license, or SBOM files",
            "bom.json": "required runtime, license, or SBOM files",
            "support/analyzeHeadless": "required runtime, license, or SBOM files",
            "Ghidra/application.properties": (
                "required runtime, license, or SBOM files"
            ),
            "licenses/": "bundled third-party licence material",
            "GPL/": "bundled third-party licence material",
        }
        for missing, message in required.items():
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "ghidra.zip"
                member_name = f"{_RELEASE_ROOT}/{missing}"
                members = [
                    member
                    for member in _valid_members()
                    if member[0].filename != member_name
                ]
                digest = _write_archive(archive, members=members)

                with self.assertRaisesRegex(ValueError, message):
                    extract_release(
                        archive,
                        root / "runtime",
                        expected_sha256=digest,
                        expected_root=_RELEASE_ROOT,
                    )

    def test_path_traversal_is_rejected_without_writing_outside_destination(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "ghidra.zip"
            members = _valid_members()
            members.insert(
                1,
                _member(
                    f"{_RELEASE_ROOT}/../escaped",
                    b"must not escape\n",
                    stat.S_IFREG | 0o644,
                ),
            )
            digest = _write_archive(archive, members=members)

            with self.assertRaisesRegex(ValueError, "unsafe Ghidra release path"):
                extract_release(
                    archive,
                    root / "runtime",
                    expected_sha256=digest,
                    expected_root=_RELEASE_ROOT,
                )

            self.assertFalse((root / "escaped").exists())

    def test_symlink_and_other_special_file_modes_are_rejected(self) -> None:
        for label, file_type in (
            ("symlink", stat.S_IFLNK),
            ("fifo", stat.S_IFIFO),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "ghidra.zip"
                members = _valid_members()
                members.insert(
                    1,
                    _member(
                        f"{_RELEASE_ROOT}/{label}",
                        b"../outside" if label == "symlink" else b"",
                        file_type | 0o777,
                    ),
                )
                digest = _write_archive(archive, members=members)

                with self.assertRaisesRegex(
                    ValueError, "unsafe Ghidra release member type"
                ):
                    extract_release(
                        archive,
                        root / "runtime",
                        expected_sha256=digest,
                        expected_root=_RELEASE_ROOT,
                    )

    def test_duplicate_member_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "ghidra.zip"
            members = _valid_members()
            members.append(
                _member(
                    f"{_RELEASE_ROOT}/LICENSE",
                    b"replacement licence\n",
                    stat.S_IFREG | 0o644,
                )
            )
            digest = _write_archive(archive, members=members)

            with self.assertRaisesRegex(ValueError, "duplicate Ghidra release path"):
                extract_release(
                    archive,
                    root / "runtime",
                    expected_sha256=digest,
                    expected_root=_RELEASE_ROOT,
                )


if __name__ == "__main__":
    unittest.main()
