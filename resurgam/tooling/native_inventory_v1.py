"""Standalone, bounded native inventory adapter.

The module intentionally imports only the Python standard library so the exact
file can be mounted into the minimal Resurgam image and executed with ``-I``.
It parses bytes; it never executes the supplied artifact.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import struct
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any


REQUEST_SCHEMA = "resurgam.native-inventory-request.v1"
RESULT_SCHEMA = "resurgam.native-inventory-result.v1"
GENERATOR = "resurgam.native-inventory"

CONTAINER_INPUT = Path("/opt/resurgam/input")
CONTAINER_REQUEST = Path("/opt/resurgam/request.json")

_REQUEST_FIELDS = {
    "schema_version",
    "source_reference",
    "max_strings",
    "min_string_length",
}
_MAX_STRING_BYTES = 4096
_MAX_TOTAL_STRING_BYTES = 16 * 1024 * 1024
_MAX_SECTIONS = 8192
_MAX_SYMBOLS = 100_000
_MAX_TOTAL_SYMBOL_NAME_BYTES = 16 * 1024 * 1024
_MAX_STRING_TABLE_BYTES = 16 * 1024 * 1024
_READ_BYTES = 64 * 1024

_ELF_MACHINES = {
    3: "x86",
    8: "mips",
    20: "powerpc",
    21: "powerpc64",
    40: "arm",
    62: "x86-64",
    183: "aarch64",
    243: "riscv",
}
_ELF_TYPES = {
    1: "relocatable",
    2: "executable",
    3: "shared",
    4: "core",
}


def analyse_path(
    path: Path,
    request_mapping: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Analyse one stable regular file using the strict v1 request contract."""

    request = _validate_request(request_mapping)
    selected = Path(path)
    descriptor = _open_regular_file(selected)
    warnings: list[str] = []
    try:
        before = os.fstat(descriptor)
        digest = _sha256_descriptor(descriptor, before.st_size)
        header = os.pread(descriptor, 64, 0)
        metadata = _identify_header(header)
        symbols = _elf_symbols(
            descriptor,
            file_size=before.st_size,
            metadata=metadata,
            warnings=warnings,
        )
        strings, strings_limited = _extract_ascii_strings(
            descriptor,
            file_size=before.st_size,
            min_length=request["min_string_length"],
            limit=request["max_strings"],
        )
        if strings_limited:
            warnings.append("string collection reached a configured hard bound")
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after):
            raise ValueError("artifact changed while native inventory was running")
    finally:
        os.close(descriptor)

    identification = _identification_text(metadata)
    inventory = {
        "schema_version": 1,
        "path": request["source_reference"],
        "sha256": digest,
        "size": before.st_size,
        "format": metadata["format"],
        "architecture": metadata["architecture"],
        "bits": metadata["bits"],
        "byte_order": metadata["byte_order"],
        "binary_type": metadata["binary_type"],
        "entry_point": metadata["entry_point"],
        "executable": bool(before.st_mode & 0o111),
        "initial_scope_supported": (
            metadata["format"] == "ELF"
            and metadata["architecture"] == "x86-64"
            and metadata["bits"] == 64
        ),
        "identification": identification,
        "capabilities": {
            "binary_inventory": True,
            "strings": True,
            "symbols": symbols["available"],
            "ghidra": False,
            "decompiler": False,
            "pcode": False,
            "control_flow": False,
        },
    }
    documents = {
        "strings.json": _list_document("strings", strings),
        "imports.json": _list_document("imports", symbols["imports"]),
        "functions.json": _list_document("functions", symbols["functions"]),
        "exports.json": _list_document("exports", symbols["exports"]),
    }
    return {
        "schema_version": RESULT_SCHEMA,
        "generator": GENERATOR,
        "status": "complete",
        "inventory": inventory,
        "documents": documents,
        "warnings": sorted(set(warnings)),
    }


def validate_result_document(
    value: Any,
    *,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
    expected_source_reference: str | None = None,
) -> dict[str, Any]:
    """Validate an adapter result before trusted host-side publication."""

    if not isinstance(value, Mapping):
        raise ValueError("native inventory result must be an object")
    result = dict(value)
    required = {
        "schema_version",
        "generator",
        "status",
        "inventory",
        "documents",
        "warnings",
    }
    if set(result) != required:
        raise ValueError("native inventory result has invalid fields")
    if result["schema_version"] != RESULT_SCHEMA:
        raise ValueError("native inventory result has an unsupported schema")
    if result["generator"] != GENERATOR or result["status"] != "complete":
        raise ValueError("native inventory result has invalid provenance or status")
    inventory = result["inventory"]
    if not isinstance(inventory, Mapping):
        raise ValueError("native inventory result inventory must be an object")
    inventory = dict(inventory)
    inventory_fields = {
        "schema_version",
        "path",
        "sha256",
        "size",
        "format",
        "architecture",
        "bits",
        "byte_order",
        "binary_type",
        "entry_point",
        "executable",
        "initial_scope_supported",
        "identification",
        "capabilities",
    }
    if set(inventory) != inventory_fields or inventory["schema_version"] != 1:
        raise ValueError("native inventory result has an invalid inventory")
    digest = inventory["sha256"]
    if not isinstance(digest, str) or not _is_sha256(digest):
        raise ValueError("native inventory result has an invalid artifact digest")
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("native inventory result does not match the input digest")
    if (
        expected_source_reference is not None
        and inventory["path"] != expected_source_reference
    ):
        raise ValueError("native inventory result changed the source reference")
    if (
        not isinstance(inventory["size"], int)
        or isinstance(inventory["size"], bool)
        or inventory["size"] < 0
    ):
        raise ValueError("native inventory result has an invalid artifact size")
    if expected_size is not None and inventory["size"] != expected_size:
        raise ValueError("native inventory result changed the artifact size")
    _validate_inventory_values(inventory)
    documents = result["documents"]
    if not isinstance(documents, Mapping):
        raise ValueError("native inventory documents must be an object")
    documents = dict(documents)
    document_keys = {
        "strings.json": "strings",
        "imports.json": "imports",
        "functions.json": "functions",
        "exports.json": "exports",
    }
    if set(documents) != set(document_keys):
        raise ValueError("native inventory result has invalid document names")
    total_symbol_name_bytes = 0
    for name, list_name in document_keys.items():
        document = documents[name]
        if not isinstance(document, Mapping):
            raise ValueError(f"native inventory document {name} must be an object")
        document = dict(document)
        if set(document) != {
            "schema_version",
            "generator",
            "status",
            list_name,
        }:
            raise ValueError(f"native inventory document {name} has invalid fields")
        if (
            document["schema_version"] != 1
            or document["generator"] != GENERATOR
            or document["status"] != "complete"
            or not isinstance(document[list_name], list)
        ):
            raise ValueError(f"native inventory document {name} is invalid")
        values = document[list_name]
        if list_name == "strings":
            _validate_string_results(values)
        else:
            total_symbol_name_bytes += _validate_symbol_results(values)
            if total_symbol_name_bytes > _MAX_TOTAL_SYMBOL_NAME_BYTES:
                raise ValueError(
                    "native inventory symbol names exceed the aggregate byte bound"
                )
    warnings = result["warnings"]
    if not isinstance(warnings, list) or any(
        not isinstance(item, str) or not item for item in warnings
    ):
        raise ValueError("native inventory warnings must be non-empty strings")
    if len(set(warnings)) != len(warnings):
        raise ValueError("native inventory warnings cannot contain duplicates")
    for warning in warnings:
        _validate_result_text(warning, "warning", allow_empty=False)
    return result


def _validate_inventory_values(inventory: Mapping[str, Any]) -> None:
    for name in ("path", "format", "architecture"):
        _validate_result_text(inventory[name], name, allow_empty=False)
    _validate_result_text(
        inventory["identification"], "identification", allow_empty=True
    )
    bits = inventory["bits"]
    if bits is not None and bits not in {32, 64}:
        raise ValueError("native inventory result has invalid bit width")
    if inventory["byte_order"] not in {None, "little", "big"}:
        raise ValueError("native inventory result has invalid byte order")
    binary_type = inventory["binary_type"]
    if binary_type is not None:
        _validate_result_text(binary_type, "binary_type", allow_empty=False)
    entry_point = inventory["entry_point"]
    if entry_point is not None and (
        not isinstance(entry_point, int)
        or isinstance(entry_point, bool)
        or entry_point < 0
    ):
        raise ValueError("native inventory result has invalid entry point")
    for name in ("executable", "initial_scope_supported"):
        if type(inventory[name]) is not bool:
            raise ValueError(f"native inventory result has invalid {name}")
    capabilities = inventory["capabilities"]
    expected = {
        "binary_inventory",
        "strings",
        "symbols",
        "ghidra",
        "decompiler",
        "pcode",
        "control_flow",
    }
    if not isinstance(capabilities, Mapping) or set(capabilities) != expected:
        raise ValueError("native inventory result has invalid capabilities")
    if any(type(capabilities[name]) is not bool for name in expected):
        raise ValueError("native inventory capabilities must be booleans")


def _validate_string_results(values: list[Any]) -> None:
    if len(values) > 100_000:
        raise ValueError("native inventory strings exceed the hard count bound")
    total_value_bytes = 0
    for value in values:
        if not isinstance(value, Mapping) or set(value) != {
            "offset",
            "value",
            "total_length",
            "sha256",
            "truncated",
        }:
            raise ValueError("native inventory string entry is invalid")
        offset = value["offset"]
        total_length = value["total_length"]
        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
            or not isinstance(total_length, int)
            or isinstance(total_length, bool)
            or total_length < 1
        ):
            raise ValueError("native inventory string offsets are invalid")
        rendered = value["value"]
        if not isinstance(rendered, str):
            raise ValueError("native inventory string value must be text")
        try:
            encoded = rendered.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError("native inventory string value must be ASCII") from error
        if any(not (0x20 <= byte <= 0x7E or byte == 0x09) for byte in encoded):
            raise ValueError("native inventory string contains invalid bytes")
        if len(encoded) > _MAX_STRING_BYTES or total_length < len(encoded):
            raise ValueError("native inventory string exceeds its byte bounds")
        truncated = value["truncated"]
        if type(truncated) is not bool or truncated != (total_length > len(encoded)):
            raise ValueError("native inventory string truncation is inconsistent")
        digest = value["sha256"]
        if not isinstance(digest, str) or not _is_sha256(digest):
            raise ValueError("native inventory string digest is invalid")
        if not truncated and hashlib.sha256(encoded).hexdigest() != digest:
            raise ValueError("native inventory string digest does not match its value")
        total_value_bytes += len(encoded)
        if total_value_bytes > _MAX_TOTAL_STRING_BYTES:
            raise ValueError("native inventory strings exceed the aggregate byte bound")


def _validate_symbol_results(values: list[Any]) -> int:
    if len(values) > _MAX_SYMBOLS:
        raise ValueError("native inventory symbols exceed the hard count bound")
    total_name_bytes = 0
    for value in values:
        if not isinstance(value, Mapping) or set(value) != {
            "name",
            "type",
            "address",
        }:
            raise ValueError("native inventory symbol entry is invalid")
        name = value["name"]
        _validate_result_text(name, "symbol name", allow_empty=False)
        encoded_length = len(name.encode("utf-8"))
        if encoded_length > _MAX_STRING_BYTES:
            raise ValueError("native inventory symbol name exceeds its byte bound")
        total_name_bytes += encoded_length
        symbol_type = value["type"]
        if symbol_type not in {"U", "W", "T", "t"}:
            raise ValueError("native inventory symbol type is invalid")
        address = value["address"]
        if address is not None and (
            not isinstance(address, int)
            or isinstance(address, bool)
            or address < 0
        ):
            raise ValueError("native inventory symbol address is invalid")
    return total_name_bytes


def _validate_result_text(value: Any, name: str, *, allow_empty: bool) -> None:
    if not isinstance(value, str) or (not allow_empty and not value) or "\x00" in value:
        raise ValueError(f"native inventory {name} is invalid")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"native inventory {name} is invalid") from error


def _validate_request(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError("native inventory request must be an object")
    request = dict(value)
    if set(request) != _REQUEST_FIELDS:
        raise ValueError("native inventory request has invalid fields")
    if request["schema_version"] != REQUEST_SCHEMA:
        raise ValueError("native inventory request has an unsupported schema")
    source = request["source_reference"]
    if (
        not isinstance(source, str)
        or not source
        or "\x00" in source
        or any("\ud800" <= character <= "\udfff" for character in source)
    ):
        raise ValueError("source_reference must be non-empty safe text")
    limits = (("max_strings", 100_000), ("min_string_length", 65_536))
    for name, maximum in limits:
        selected = request[name]
        if (
            not isinstance(selected, int)
            or isinstance(selected, bool)
            or not 1 <= selected <= maximum
        ):
            raise ValueError(f"{name} must be between 1 and {maximum}")
    return request


def _open_regular_file(path: Path) -> int:
    try:
        status = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect native inventory input: {error}") from error
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError("native inventory input must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"cannot open native inventory input: {error}") from error
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(
        status
    ):
        os.close(descriptor)
        raise ValueError("native inventory input changed before it was opened")
    return descriptor


def _sha256_descriptor(descriptor: int, size: int) -> str:
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        chunk = os.pread(descriptor, min(1024 * 1024, size - offset), offset)
        if not chunk:
            raise ValueError("native inventory input was truncated while hashing")
        digest.update(chunk)
        offset += len(chunk)
    return digest.hexdigest()


def _identify_header(header: bytes) -> dict[str, Any]:
    unknown: dict[str, Any] = {
        "format": "unknown",
        "architecture": "unknown",
        "bits": None,
        "byte_order": None,
        "binary_type": None,
        "entry_point": None,
        "elf_class": None,
        "prefix": None,
    }
    if not header.startswith(b"\x7fELF") or len(header) < 32:
        if header.startswith((b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")):
            return {**unknown, "format": "Mach-O"}
        if header.startswith(b"MZ"):
            return {**unknown, "format": "PE"}
        if header.startswith(b"#!"):
            return {**unknown, "format": "script"}
        return unknown
    elf_class = header[4]
    data_encoding = header[5]
    if elf_class not in (1, 2) or data_encoding not in (1, 2):
        return unknown
    required = 52 if elf_class == 1 else 64
    if len(header) < required:
        return unknown
    bits = 32 if elf_class == 1 else 64
    byte_order = "little" if data_encoding == 1 else "big"
    prefix = "<" if byte_order == "little" else ">"
    binary_type, machine = struct.unpack_from(prefix + "HH", header, 16)
    entry_format = prefix + ("I" if bits == 32 else "Q")
    entry_point = struct.unpack_from(entry_format, header, 24)[0]
    return {
        "format": "ELF",
        "architecture": _ELF_MACHINES.get(machine, f"machine-{machine}"),
        "bits": bits,
        "byte_order": byte_order,
        "binary_type": _ELF_TYPES.get(binary_type, f"type-{binary_type}"),
        "entry_point": entry_point,
        "elf_class": elf_class,
        "prefix": prefix,
    }


def _identification_text(metadata: Mapping[str, Any]) -> str:
    if metadata["format"] != "ELF":
        return str(metadata["format"]) if metadata["format"] != "unknown" else ""
    order = "LSB" if metadata["byte_order"] == "little" else "MSB"
    return (
        f"ELF {metadata['bits']}-bit {order} {metadata['architecture']} "
        f"{metadata['binary_type']}"
    )


def _elf_symbols(
    descriptor: int,
    *,
    file_size: int,
    metadata: Mapping[str, Any],
    warnings: list[str],
) -> dict[str, Any]:
    empty = {"available": False, "imports": [], "functions": [], "exports": []}
    if metadata["format"] != "ELF":
        return empty
    elf_class = metadata["elf_class"]
    prefix = metadata["prefix"]
    header_size = 52 if elf_class == 1 else 64
    header = os.pread(descriptor, header_size, 0)
    if len(header) != header_size:
        warnings.append("ELF header is truncated; symbols are unavailable")
        return empty
    if elf_class == 1:
        section_offset = struct.unpack_from(prefix + "I", header, 32)[0]
        section_entry_size = struct.unpack_from(prefix + "H", header, 46)[0]
        section_count = struct.unpack_from(prefix + "H", header, 48)[0]
        section_format = prefix + "IIIIIIIIII"
        expected_section_size = 40
        symbol_format = prefix + "IIIBBH"
        expected_symbol_size = 16
    else:
        section_offset = struct.unpack_from(prefix + "Q", header, 40)[0]
        section_entry_size = struct.unpack_from(prefix + "H", header, 58)[0]
        section_count = struct.unpack_from(prefix + "H", header, 60)[0]
        section_format = prefix + "IIQQQQIIQQ"
        expected_section_size = 64
        symbol_format = prefix + "IBBHQQ"
        expected_symbol_size = 24
    if section_count == 0:
        warnings.append("ELF extended section counts are not supported")
        return empty
    if section_count > _MAX_SECTIONS:
        warnings.append("ELF section count exceeds the hard analysis bound")
        return empty
    if section_entry_size < expected_section_size or not _range_inside(
        section_offset,
        section_entry_size * section_count,
        file_size,
    ):
        warnings.append("ELF section table is malformed; symbols are unavailable")
        return empty

    sections: list[dict[str, int]] = []
    for index in range(section_count):
        offset = section_offset + index * section_entry_size
        payload = os.pread(descriptor, expected_section_size, offset)
        if len(payload) != expected_section_size:
            warnings.append("ELF section table is truncated; symbols are unavailable")
            return empty
        fields = struct.unpack(section_format, payload)
        if elf_class == 1:
            section_type = fields[1]
            data_offset, data_size = fields[4], fields[5]
            link, entry_size = fields[6], fields[9]
        else:
            section_type = fields[1]
            data_offset, data_size = fields[4], fields[5]
            link, entry_size = fields[6], fields[9]
        sections.append(
            {
                "type": section_type,
                "offset": data_offset,
                "size": data_size,
                "link": link,
                "entry_size": entry_size,
            }
        )

    imports: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    parsed_table = False
    symbols_seen = 0
    emitted_symbol_name_bytes = 0
    limit_reached = False
    for section in sections:
        if section["type"] not in {2, 11}:
            continue
        entry_size = section["entry_size"]
        if entry_size < expected_symbol_size or section["link"] >= len(sections):
            warnings.append("ELF symbol table has invalid metadata and was skipped")
            continue
        strings_section = sections[section["link"]]
        if strings_section["type"] != 3:
            warnings.append("ELF symbol table does not reference a string table")
            continue
        if not _range_inside(section["offset"], section["size"], file_size):
            warnings.append("ELF symbol table is outside the artifact")
            continue
        if not _range_inside(
            strings_section["offset"], strings_section["size"], file_size
        ):
            warnings.append("ELF symbol string table is outside the artifact")
            continue
        if strings_section["size"] > _MAX_STRING_TABLE_BYTES:
            warnings.append("ELF symbol string table exceeds the hard byte bound")
            continue
        string_table = os.pread(
            descriptor,
            strings_section["size"],
            strings_section["offset"],
        )
        if len(string_table) != strings_section["size"]:
            warnings.append("ELF symbol string table is truncated")
            continue
        parsed_table = True
        symbol_count = section["size"] // entry_size
        for index in range(symbol_count):
            if symbols_seen >= _MAX_SYMBOLS:
                limit_reached = True
                break
            payload = os.pread(
                descriptor,
                expected_symbol_size,
                section["offset"] + index * entry_size,
            )
            if len(payload) != expected_symbol_size:
                warnings.append("ELF symbol table entry is truncated")
                break
            values = struct.unpack(symbol_format, payload)
            if elf_class == 1:
                name_offset, value, _size, info, other, section_index = values
            else:
                name_offset, info, other, section_index, value, _size = values
            symbols_seen += 1
            name = _symbol_name(string_table, name_offset)
            if not name:
                continue
            binding = info >> 4
            symbol_type = info & 0x0F
            visibility = other & 0x03
            undefined = section_index == 0
            global_symbol = binding in {1, 2}
            weak_symbol = binding == 2
            emitted_entries = 0
            if undefined and global_symbol:
                emitted_entries = 1
            if not undefined and symbol_type == 2:
                emitted_entries = 1
                if global_symbol and visibility in {0, 3}:
                    emitted_entries += 1
            emitted_name_bytes = len(name.encode("utf-8")) * emitted_entries
            if (
                emitted_symbol_name_bytes + emitted_name_bytes
                > _MAX_TOTAL_SYMBOL_NAME_BYTES
            ):
                limit_reached = True
                break
            emitted_symbol_name_bytes += emitted_name_bytes
            if undefined and global_symbol:
                imports.append({"name": name, "type": "U", "address": None})
            if not undefined and symbol_type == 2:
                rendered_type = "W" if weak_symbol else ("T" if global_symbol else "t")
                entry = {
                    "name": name,
                    "type": rendered_type,
                    "address": value,
                }
                functions.append(entry)
                if global_symbol and visibility in {0, 3}:
                    exports.append(entry)
        if limit_reached:
            break
    if limit_reached:
        warnings.append(
            "ELF symbol collection reached a hard count or name-byte bound"
        )
    return {
        "available": parsed_table,
        "imports": _unique_symbols(imports),
        "functions": _unique_symbols(functions),
        "exports": _unique_symbols(exports),
    }


def _symbol_name(table: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(table):
        return ""
    end = table.find(b"\x00", offset, min(len(table), offset + 4097))
    if end < 0:
        return ""
    return table[offset:end].decode("utf-8", errors="replace")


def _unique_symbols(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[tuple[str, str, int | None], dict[str, Any]] = {}
    for value in values:
        key = (value["name"], value["type"], value["address"])
        unique[key] = value
    return sorted(
        unique.values(),
        key=lambda item: (
            item["name"],
            -1 if item["address"] is None else item["address"],
            item["type"],
        ),
    )


def _extract_ascii_strings(
    descriptor: int,
    *,
    file_size: int,
    min_length: int,
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    results: list[dict[str, Any]] = []
    retained_total = 0
    run_start: int | None = None
    run_length = 0
    prefix = bytearray()
    digest = hashlib.sha256()
    digest_buffer = bytearray()
    offset = 0
    limited = False

    def reset() -> None:
        nonlocal run_start, run_length, prefix, digest, digest_buffer
        run_start = None
        run_length = 0
        prefix = bytearray()
        digest = hashlib.sha256()
        digest_buffer = bytearray()

    def flush_digest() -> None:
        if digest_buffer:
            digest.update(digest_buffer)
            digest_buffer.clear()

    def finish() -> bool:
        nonlocal retained_total, limited
        if run_start is None or run_length < min_length:
            reset()
            return False
        flush_digest()
        results.append(
            {
                "offset": run_start,
                "value": bytes(prefix).decode("ascii"),
                "total_length": run_length,
                "sha256": digest.hexdigest(),
                "truncated": run_length > len(prefix),
            }
        )
        retained_total += len(prefix)
        reset()
        if len(results) >= limit or retained_total >= _MAX_TOTAL_STRING_BYTES:
            limited = True
            return True
        return False

    while offset < file_size:
        chunk = os.pread(descriptor, min(_READ_BYTES, file_size - offset), offset)
        if not chunk:
            raise ValueError("native inventory input was truncated while scanning")
        for index, byte in enumerate(chunk):
            absolute = offset + index
            if 0x20 <= byte <= 0x7E or byte == 0x09:
                if run_start is None:
                    run_start = absolute
                run_length += 1
                digest_buffer.append(byte)
                if len(digest_buffer) >= _READ_BYTES:
                    flush_digest()
                remaining = _MAX_TOTAL_STRING_BYTES - retained_total - len(prefix)
                if len(prefix) < _MAX_STRING_BYTES and remaining > 0:
                    prefix.append(byte)
            elif finish():
                return results, limited
        offset += len(chunk)
    finish()
    return results, limited


def _list_document(name: str, values: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generator": GENERATOR,
        "status": "complete",
        name: values,
    }


def _range_inside(offset: int, size: int, total: int) -> bool:
    return offset >= 0 and size >= 0 and offset <= total and size <= total - offset


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
    )


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def _strict_json_loads(value: bytes) -> Any:
    def reject_constant(constant: str) -> Any:
        raise ValueError(f"non-finite JSON number: {constant}")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = item
        return result

    parsed = json.loads(
        value,
        parse_constant=reject_constant,
        object_pairs_hook=reject_duplicates,
    )
    if not _finite_json(parsed):
        raise ValueError("JSON contains a non-finite number")
    return parsed


def _finite_json(value: Any) -> bool:
    if value is None or isinstance(value, (bool, int, str)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(_finite_json(item) for item in value)
    if isinstance(value, dict):
        return all(_finite_json(item) for item in value.values())
    return False


def _main() -> int:
    try:
        request = _strict_json_loads(CONTAINER_REQUEST.read_bytes())
        result = analyse_path(CONTAINER_INPUT, request)
        rendered = json.dumps(
            result,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        sys.stdout.write(rendered + "\n")
        return 0
    except Exception as error:
        sys.stderr.write(f"native inventory failed: {type(error).__name__}: {error}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = [
    "GENERATOR",
    "REQUEST_SCHEMA",
    "RESULT_SCHEMA",
    "analyse_path",
    "validate_result_document",
]
