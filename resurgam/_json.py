"""Small helpers for stable, versioned JSON artifacts."""

from __future__ import annotations

import dataclasses
import enum
import errno
import hashlib
import json
import math
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO


class StrictJSONError(ValueError):
    """A JSON document used a non-standard or ambiguous representation."""


def to_jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return {
            field.name: to_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        converted: dict[str, Any] = {}
        for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            rendered_key = str(key)
            if rendered_key in converted:
                raise ValueError(
                    f"mapping keys collide after JSON conversion: {rendered_key!r}"
                )
            converted[rendered_key] = to_jsonable(item)
        return converted
    if isinstance(value, (set, frozenset)):
        converted_items = [to_jsonable(item) for item in value]
        return sorted(converted_items, key=_json_sort_key)
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    return value


def _json_sort_key(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def canonical_json(value: Any) -> str:
    return json.dumps(
        to_jsonable(value),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def stable_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def strict_json_loads(value: str | bytes | bytearray) -> Any:
    def reject_constant(constant: str) -> Any:
        raise StrictJSONError(f"non-finite JSON number: {constant}")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise StrictJSONError(f"duplicate JSON object key: {key!r}")
            result[key] = item
        return result

    parsed = json.loads(
        value,
        parse_constant=reject_constant,
        object_pairs_hook=reject_duplicate_keys,
    )
    if not _json_numbers_are_finite(parsed):
        raise StrictJSONError("non-finite JSON number")
    if _contains_unicode_surrogate(parsed):
        raise StrictJSONError("JSON strings cannot contain unpaired surrogates")
    return parsed


def _json_numbers_are_finite(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, (int, str)):
        return True
    if isinstance(value, list):
        return all(_json_numbers_are_finite(item) for item in value)
    if isinstance(value, dict):
        return all(_json_numbers_are_finite(item) for item in value.values())
    return False


def _contains_unicode_surrogate(value: Any) -> bool:
    if isinstance(value, str):
        return any("\ud800" <= character <= "\udfff" for character in value)
    if isinstance(value, list):
        return any(_contains_unicode_surrogate(item) for item in value)
    if isinstance(value, dict):
        return any(
            _contains_unicode_surrogate(key)
            or _contains_unicode_surrogate(item)
            for key, item in value.items()
        )
    return False


@contextmanager
def atomic_text_writer(
    path: Path,
    *,
    encoding: str = "utf-8",
    mode: int = 0o600,
) -> Iterator[TextIO]:
    """Yield a same-directory writer and atomically publish it on success.

    The file contents and containing directory are synced before returning.
    A failed or interrupted write leaves the prior artifact untouched.
    """

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    final_mode = _existing_regular_mode(destination, default=mode)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
        text=True,
    )
    temporary = Path(temporary_name)
    published = False
    try:
        os.fchmod(descriptor, final_mode)
        with os.fdopen(descriptor, "w", encoding=encoding, newline="") as handle:
            descriptor = -1
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        published = True
        _sync_directory(destination.parent)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if not published:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def atomic_write_text(
    path: Path,
    value: str,
    *,
    encoding: str = "utf-8",
    mode: int = 0o600,
) -> None:
    with atomic_text_writer(path, encoding=encoding, mode=mode) as handle:
        handle.write(value)


def write_json_lines(path: Path, values: Iterable[Any]) -> None:
    with atomic_text_writer(path) as handle:
        for value in values:
            handle.write(canonical_json(value))
            handle.write("\n")


def write_json(path: Path, value: Any) -> None:
    rendered = json.dumps(
        to_jsonable(value),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        indent=2,
    )
    atomic_write_text(path, rendered + "\n")


def read_json(path: Path) -> Any:
    return strict_json_loads(path.read_text(encoding="utf-8"))


def _existing_regular_mode(path: Path, *, default: int) -> int:
    try:
        status = path.lstat()
    except FileNotFoundError:
        return default
    if stat.S_ISREG(status.st_mode):
        return stat.S_IMODE(status.st_mode)
    return default


def _sync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno in {errno.EINVAL, errno.ENOTSUP, errno.EACCES}:
            return
        raise
    try:
        try:
            os.fsync(descriptor)
        except OSError as error:
            if error.errno not in {errno.EINVAL, errno.ENOTSUP, errno.EBADF}:
                raise
    finally:
        os.close(descriptor)
