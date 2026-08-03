from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resurgam.static import StaticAnalyzer


def _elf64_with_symbols() -> bytes:
    """Return a small ELF64 image with one definition and one import."""

    string_table = b"\x00owned_function\x00puts\x00"
    owned_name = string_table.index(b"owned_function")
    puts_name = string_table.index(b"puts")
    symbols = b"".join(
        (
            bytes(24),
            struct.pack(
                "<IBBHQQ",
                owned_name,
                0x12,  # STB_GLOBAL | STT_FUNC
                0,
                0xFFF1,  # SHN_ABS: a defined symbol without a code section.
                0x401000,
                16,
            ),
            struct.pack(
                "<IBBHQQ",
                puts_name,
                0x12,
                0,
                0,  # SHN_UNDEF: an imported function.
                0,
                0,
            ),
        )
    )
    section_offset = 64
    section_count = 3
    section_size = 64
    string_offset = section_offset + (section_count * section_size)
    symbol_offset = (string_offset + len(string_table) + 7) & ~7
    identifier = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        identifier,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        0x401000,
        0,
        section_offset,
        0,
        64,
        0,
        0,
        section_size,
        section_count,
        0,
    )
    section_headers = b"".join(
        (
            bytes(section_size),
            struct.pack(
                "<IIQQQQIIQQ",
                0,
                3,  # SHT_STRTAB
                0,
                0,
                string_offset,
                len(string_table),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                0,
                2,  # SHT_SYMTAB
                0,
                0,
                symbol_offset,
                len(symbols),
                1,  # Link to the string-table section.
                1,
                8,
                24,
            ),
        )
    )
    padding = bytes(symbol_offset - string_offset - len(string_table))
    return header + section_headers + string_table + padding + symbols


class StaticAnalysisTests(unittest.TestCase):
    def test_inventory_is_stable_and_emits_complete_artifact_shape(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "fixture"
            target.write_bytes(
                b"\x7fELF"
                + bytes((2, 1, 1))
                + bytes(9)
                + b"\x02\x00\x3e\x00"
                + bytes(4)
                + (0x401000).to_bytes(8, "little")
                + bytes(32)
                + b"hello-static-world\x00"
            )
            target.chmod(0o755)
            first = root / "first"
            second = root / "second"
            source_reference = f"sha256:{hashlib.sha256(target.read_bytes()).hexdigest()}"
            report = StaticAnalyzer().analyse(
                target,
                first,
                source_reference=source_reference,
            )
            StaticAnalyzer().analyse(
                target,
                second,
                source_reference=source_reference,
            )

            self.assertEqual(report.format, "ELF")
            self.assertEqual(report.architecture, "x86-64")
            self.assertTrue(report.initial_scope_supported)
            self.assertEqual(report.path, source_reference)
            self.assertNotIn(
                str(root),
                (first / "binary.json").read_text(encoding="utf-8"),
            )
            for relative in (
                "binary.json",
                "functions.json",
                "imports.json",
                "exports.json",
                "strings.json",
                "callgraph.json",
                "cfg/index.json",
                "decompiled/index.json",
                "pcode/index.json",
            ):
                self.assertTrue((first / relative).is_file(), relative)
                left = json.loads((first / relative).read_text())
                right = json.loads((second / relative).read_text())
                self.assertEqual(left, right)
            strings = json.loads((first / "strings.json").read_text())["strings"]
            self.assertIn(
                "hello-static-world",
                [item["value"] for item in strings],
            )
            for relative in (
                "strings.json",
                "imports.json",
                "functions.json",
                "exports.json",
            ):
                document = json.loads((first / relative).read_text())
                self.assertEqual(document["generator"], "resurgam.native-inventory")
                self.assertEqual(document["status"], "complete")

    def test_fallback_has_no_host_subprocess_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "fixture"
            target.write_bytes(b"#!/bin/sh\nprintf safe\n")

            with (
                mock.patch(
                    "subprocess.Popen",
                    side_effect=AssertionError("static fallback must not spawn"),
                ) as popen,
                mock.patch(
                    "subprocess.run",
                    side_effect=AssertionError("static fallback must not spawn"),
                ) as run,
            ):
                report = StaticAnalyzer().analyse(target, root / "analysis")

            popen.assert_not_called()
            run.assert_not_called()
            self.assertEqual(report.format, "script")
            self.assertFalse(report.capabilities["symbols"])
            functions = json.loads(
                (root / "analysis" / "functions.json").read_text()
            )["functions"]
            self.assertEqual(functions, [])

    def test_giant_printable_run_is_retained_with_a_hard_prefix_bound(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "printable.bin"
            printable = b"A" * (2 * 1024 * 1024)
            target.write_bytes(printable + b"\x00")

            StaticAnalyzer(max_strings=2).analyse(target, root / "analysis")

            document = json.loads(
                (root / "analysis" / "strings.json").read_text()
            )
            self.assertEqual(len(document["strings"]), 1)
            retained = document["strings"][0]
            self.assertEqual(retained["offset"], 0)
            self.assertEqual(retained["total_length"], len(printable))
            self.assertEqual(len(retained["value"].encode("ascii")), 4096)
            self.assertTrue(retained["truncated"])
            self.assertEqual(retained["sha256"], hashlib.sha256(printable).hexdigest())
            self.assertLess(
                (root / "analysis" / "strings.json").stat().st_size,
                16 * 1024,
            )

    def test_elf_symbol_inventory_is_deterministic_without_nm(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "symbols.elf"
            target.write_bytes(_elf64_with_symbols())
            first = root / "first"
            second = root / "second"

            first_report = StaticAnalyzer().analyse(target, first)
            second_report = StaticAnalyzer().analyse(target, second)

            self.assertEqual(first_report, second_report)
            self.assertTrue(first_report.capabilities["symbols"])
            for relative in ("functions.json", "imports.json", "exports.json"):
                self.assertEqual(
                    json.loads((first / relative).read_text()),
                    json.loads((second / relative).read_text()),
                )
            functions = json.loads((first / "functions.json").read_text())["functions"]
            imports = json.loads((first / "imports.json").read_text())["imports"]
            exports = json.loads((first / "exports.json").read_text())["exports"]
            self.assertIn("owned_function", {item["name"] for item in functions})
            self.assertIn("puts", {item["name"] for item in imports})
            self.assertIn("owned_function", {item["name"] for item in exports})


if __name__ == "__main__":
    unittest.main()
