"""Explicit observable-equivalence policy and structured mismatch details."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

from resurgam._json import StrictJSONError, strict_json_loads


@dataclass(frozen=True)
class ComparisonPolicy:
    compare_stdout: bool = True
    compare_stderr: bool = True
    compare_exit: bool = True
    compare_filesystem: bool = True
    structured_json: bool = True
    require_raw_stdout_when_json: bool = False


@dataclass(frozen=True)
class FieldMismatch:
    dimension: str
    original: Any
    clone: Any
    detail: str = ""


@dataclass(frozen=True)
class ComparisonResult:
    equivalent: bool
    raw_stdout_match: bool
    structured_output_match: bool | None
    stderr_match: bool
    termination_match: bool
    filesystem_match: bool
    mismatches: tuple[FieldMismatch, ...] = field(default_factory=tuple)


def compare_observations(
    original: Any,
    clone: Any,
    policy: ComparisonPolicy | None = None,
) -> ComparisonResult:
    policy = policy or ComparisonPolicy()
    left = _observation_dict(original)
    right = _observation_dict(clone)
    left_behavior = left.get("behavior", left)
    right_behavior = right.get("behavior", right)

    left_stdout_record = left_behavior.get("stdout", b"")
    right_stdout_record = right_behavior.get("stdout", b"")
    left_stderr_record = left_behavior.get("stderr", b"")
    right_stderr_record = right_behavior.get("stderr", b"")
    left_stdout = _stream_bytes(left_stdout_record)
    right_stdout = _stream_bytes(right_stdout_record)
    left_stderr = _stream_bytes(left_stderr_record)
    right_stderr = _stream_bytes(right_stderr_record)

    raw_stdout_match = _stream_equal(left_stdout_record, right_stdout_record)
    stderr_match = _stream_equal(left_stderr_record, right_stderr_record)
    structured_match: bool | None = None
    structured_values: tuple[Any, Any] | None = None
    if (
        policy.structured_json
        and not _stream_truncated(left_stdout_record)
        and not _stream_truncated(right_stdout_record)
    ):
        try:
            structured_values = (
                strict_json_loads(left_stdout),
                strict_json_loads(right_stdout),
            )
            structured_match = _json_equal(*structured_values)
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            StrictJSONError,
        ):
            structured_match = None

    left_termination = _termination_projection(left_behavior)
    right_termination = _termination_projection(right_behavior)
    termination_match = (
        left_termination == right_termination
        and not left_termination.get("ambiguous", False)
        and not right_termination.get("ambiguous", False)
    )

    left_files = _filesystem_projection(left_behavior.get("filesystem", []))
    right_files = _filesystem_projection(right_behavior.get("filesystem", []))
    filesystem_match = left_files == right_files

    mismatches: list[FieldMismatch] = []
    if policy.compare_stdout:
        if structured_match is not None and not policy.require_raw_stdout_when_json:
            if not structured_match:
                assert structured_values is not None
                mismatches.append(
                    FieldMismatch(
                        "structured_output",
                        structured_values[0],
                        structured_values[1],
                        "Parsed JSON values differ.",
                    )
                )
        elif not raw_stdout_match:
            mismatches.append(
                FieldMismatch(
                    "stdout",
                    _display_bytes(left_stdout),
                    _display_bytes(right_stdout),
                    "Raw standard output differs.",
                )
            )
    if policy.compare_stderr and not stderr_match:
        mismatches.append(
            FieldMismatch(
                "stderr",
                _display_bytes(left_stderr),
                _display_bytes(right_stderr),
                "Raw standard error differs.",
            )
        )
    if policy.compare_exit and not termination_match:
        mismatches.append(
            FieldMismatch(
                "termination",
                left_termination,
                right_termination,
                (
                    "Termination differs or Docker reported a status that "
                    "cannot be distinguished from signal termination."
                ),
            )
        )
    if policy.compare_filesystem and not filesystem_match:
        mismatches.append(
            FieldMismatch(
                "filesystem",
                left_files,
                right_files,
                "Writable-workspace effects differ.",
            )
        )
    if (
        policy.compare_stdout
        and policy.structured_json
        and policy.require_raw_stdout_when_json
        and structured_match is False
        and not any(item.dimension == "stdout" for item in mismatches)
    ):
        mismatches.append(
            FieldMismatch(
                "structured_output",
                structured_values[0] if structured_values else None,
                structured_values[1] if structured_values else None,
            )
        )

    return ComparisonResult(
        equivalent=not mismatches,
        raw_stdout_match=raw_stdout_match,
        structured_output_match=structured_match,
        stderr_match=stderr_match,
        termination_match=termination_match,
        filesystem_match=filesystem_match,
        mismatches=tuple(mismatches),
    )


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) or isinstance(right, (int, float)):
        return (
            isinstance(left, (int, float))
            and isinstance(right, (int, float))
            and left == right
        )
    if isinstance(left, list) or isinstance(right, list):
        return (
            isinstance(left, list)
            and isinstance(right, list)
            and len(left) == len(right)
            and all(_json_equal(a, b) for a, b in zip(left, right, strict=True))
        )
    if isinstance(left, dict) or isinstance(right, dict):
        return (
            isinstance(left, dict)
            and isinstance(right, dict)
            and left.keys() == right.keys()
            and all(_json_equal(left[key], right[key]) for key in left)
        )
    return type(left) is type(right) and left == right


def _observation_dict(observation: Any) -> dict[str, Any]:
    if isinstance(observation, dict):
        return observation
    converter = getattr(observation, "to_dict", None)
    if converter is None:
        raise TypeError("observation must be a dict or expose to_dict()")
    result = converter()
    if not isinstance(result, dict):
        raise TypeError("Observation.to_dict() must return a dictionary")
    return result


def _stream_bytes(stream: Any) -> bytes:
    if isinstance(stream, bytes):
        return stream
    if isinstance(stream, str):
        return stream.encode("utf-8")
    if not isinstance(stream, dict):
        return str(stream).encode("utf-8")
    for key in ("captured_base64", "data_base64", "base64"):
        encoded = stream.get(key)
        if encoded is not None:
            try:
                return base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError):
                return b""
    text = stream.get("text")
    if isinstance(text, str):
        return text.encode("utf-8")
    data = stream.get("data")
    if isinstance(data, str):
        return data.encode("utf-8")
    return b""


def _stream_equal(left: Any, right: Any) -> bool:
    left_identity = _stream_identity(left)
    right_identity = _stream_identity(right)
    if left_identity is not None and right_identity is not None:
        return left_identity == right_identity
    return _stream_bytes(left) == _stream_bytes(right)


def _stream_identity(stream: Any) -> tuple[str, int] | None:
    if not isinstance(stream, dict):
        return None
    digest = stream.get("sha256")
    total = stream.get("total_bytes")
    if isinstance(digest, str) and isinstance(total, int):
        return digest, total
    return None


def _stream_truncated(stream: Any) -> bool:
    return isinstance(stream, dict) and bool(stream.get("truncated", False))


def _termination_projection(behavior: dict[str, Any]) -> dict[str, Any]:
    termination = behavior.get("termination")
    if isinstance(termination, dict):
        return {
            key: termination.get(key)
            for key in (
                "kind",
                "exit_code",
                "signal",
                "signal_name",
                "timed_out",
                "oom_killed",
                "ambiguous",
            )
            if key in termination
        }
    return {
        "exit_code": behavior.get("exit_code"),
        "signal": behavior.get("signal"),
        "timed_out": bool(behavior.get("timed_out", False)),
        "oom_killed": bool(behavior.get("oom_killed", False)),
    }


def _filesystem_projection(filesystem: Any) -> Any:
    if isinstance(filesystem, dict):
        effects = filesystem.get("effects", filesystem.get("changes", []))
    else:
        effects = filesystem
    if not isinstance(effects, list):
        return effects
    projected: list[dict[str, Any]] = []
    for effect in effects:
        if not isinstance(effect, dict):
            continue
        path = effect.get("path")
        if isinstance(path, str) and path.startswith(".resurgam-"):
            continue
        projected.append(
            {
                key: effect.get(key)
                for key in (
                    "path",
                    "kind",
                    "file_type",
                    "mode",
                    "before_sha256",
                    "after_sha256",
                    "before_size",
                    "after_size",
                )
                if key in effect
            }
        )
    return sorted(
        projected, key=lambda item: (str(item.get("path")), str(item.get("kind")))
    )


def _display_bytes(value: bytes) -> dict[str, str]:
    try:
        return {"text": value.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(value).decode("ascii")}
