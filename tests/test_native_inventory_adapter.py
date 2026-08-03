from __future__ import annotations

import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resurgam.tooling.contracts import NativeInventoryConfiguration
from resurgam.tooling.native_inventory_v1 import (
    analyse_path,
    validate_result_document,
)


def _elf64_with_symbols() -> bytes:
    string_table = b"\x00owned_function\x00puts\x00"
    symbols = b"".join(
        (
            bytes(24),
            struct.pack(
                "<IBBHQQ",
                string_table.index(b"owned_function"),
                0x12,
                0,
                0xFFF1,
                0x401000,
                16,
            ),
            struct.pack(
                "<IBBHQQ",
                string_table.index(b"puts"),
                0x12,
                0,
                0,
                0,
                0,
            ),
        )
    )
    section_offset = 64
    section_count = 3
    section_size = 64
    string_offset = section_offset + section_count * section_size
    symbol_offset = (string_offset + len(string_table) + 7) & ~7
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8),
        2,
        62,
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
    sections = b"".join(
        (
            bytes(section_size),
            struct.pack(
                "<IIQQQQIIQQ",
                0,
                3,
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
                2,
                0,
                0,
                symbol_offset,
                len(symbols),
                1,
                1,
                8,
                24,
            ),
        )
    )
    padding = bytes(symbol_offset - string_offset - len(string_table))
    return header + sections + string_table + padding + symbols


class NativeInventoryAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "owned-fixture"
        self.target.write_bytes(_elf64_with_symbols() + b"hello-owned-binary\x00")
        self.digest = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.source_reference = f"sha256:{self.digest}"
        self.request = NativeInventoryConfiguration().request(
            source_reference=self.source_reference
        )

    def test_real_byte_parser_emits_valid_bounded_inventory(self) -> None:
        result = analyse_path(self.target, self.request)
        validated = validate_result_document(
            result,
            expected_sha256=self.digest,
            expected_size=self.target.stat().st_size,
            expected_source_reference=self.source_reference,
        )

        self.assertEqual(validated["inventory"]["format"], "ELF")
        self.assertEqual(validated["inventory"]["architecture"], "x86-64")
        self.assertEqual(
            [item["name"] for item in validated["documents"]["imports.json"]["imports"]],
            ["puts"],
        )
        self.assertEqual(
            [
                item["name"]
                for item in validated["documents"]["functions.json"]["functions"]
            ],
            ["owned_function"],
        )
        strings = validated["documents"]["strings.json"]["strings"]
        self.assertIn("hello-owned-binary", [item["value"] for item in strings])

    def test_request_rejects_unknown_fields_and_symlink_inputs(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid fields"):
            analyse_path(self.target, {**self.request, "argv": ["--unsafe"]})

        link = self.root / "link"
        try:
            link.symlink_to(self.target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable")
        with self.assertRaisesRegex(ValueError, "non-symlink"):
            analyse_path(link, self.request)

    def test_parser_enforces_aggregate_emitted_symbol_name_bytes(self) -> None:
        with mock.patch(
            "resurgam.tooling.native_inventory_v1._MAX_TOTAL_SYMBOL_NAME_BYTES",
            10,
        ):
            result = analyse_path(self.target, self.request)

        self.assertEqual(result["documents"]["imports.json"]["imports"], [])
        self.assertEqual(result["documents"]["functions.json"]["functions"], [])
        self.assertIn(
            "ELF symbol collection reached a hard count or name-byte bound",
            result["warnings"],
        )

    def test_host_validation_rechecks_symbol_name_byte_bound(self) -> None:
        result = analyse_path(self.target, self.request)
        with (
            mock.patch(
                "resurgam.tooling.native_inventory_v1._MAX_TOTAL_SYMBOL_NAME_BYTES",
                3,
            ),
            self.assertRaisesRegex(ValueError, "aggregate byte bound"),
        ):
            validate_result_document(result)

    def test_host_validation_rejects_digest_and_string_tampering(self) -> None:
        result = analyse_path(self.target, self.request)
        result["inventory"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "does not match"):
            validate_result_document(result, expected_sha256=self.digest)

        result = analyse_path(self.target, self.request)
        first = result["documents"]["strings.json"]["strings"][0]
        first["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "does not match"):
            validate_result_document(result)


if __name__ == "__main__":
    unittest.main()
