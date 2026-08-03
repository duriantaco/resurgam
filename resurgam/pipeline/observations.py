"""Adapters for consuming versioned observation records."""

from __future__ import annotations

import base64
import json
from typing import Any

from resurgam._json import StrictJSONError, strict_json_loads


def observation_dict(observation: Any) -> dict[str, Any]:
    if isinstance(observation, dict):
        return observation
    if not hasattr(observation, "to_dict"):
        raise TypeError("observation must be a dict or expose to_dict()")
    value = observation.to_dict()
    if not isinstance(value, dict):
        raise TypeError("Observation.to_dict() must return a dictionary")
    return value


def behavior_dict(observation: Any) -> dict[str, Any]:
    value = observation_dict(observation)
    projection = value.get("behavior", value.get("behavior_projection"))
    return projection if isinstance(projection, dict) else value


def stdout_bytes(observation: Any) -> bytes:
    direct = getattr(getattr(observation, "stdout", None), "data", None)
    if isinstance(direct, bytes):
        return direct
    value = observation_dict(observation)
    capture = value.get("stdout_capture")
    if isinstance(capture, dict):
        encoded = capture.get("captured_base64")
        if isinstance(encoded, str):
            return base64.b64decode(encoded)
    behavior = behavior_dict(observation)
    stream = behavior.get("stdout")
    if isinstance(stream, dict):
        encoded = stream.get("captured_base64")
        if isinstance(encoded, str):
            return base64.b64decode(encoded)
        text = stream.get("text")
        if isinstance(text, str):
            return text.encode("utf-8")
    if isinstance(stream, str):
        return stream.encode("utf-8")
    top = value.get("stdout", "")
    return top.encode("utf-8") if isinstance(top, str) else bytes(top)


def successful_json_output(observation: Any) -> tuple[bool, Any | None, str | None]:
    behavior = behavior_dict(observation)
    termination = behavior.get("termination")
    if isinstance(termination, dict):
        if termination.get("kind") != "exit" or termination.get("exit_code") != 0:
            return False, None, f"termination:{termination.get('kind')}"
    else:
        top = observation_dict(observation)
        if top.get("exit_code") != 0:
            return False, None, f"exit_code:{top.get('exit_code')}"
    try:
        raw = stdout_bytes(observation)
        return True, strict_json_loads(raw.decode("utf-8")), None
    except UnicodeDecodeError:
        return False, None, "stdout:not_utf8"
    except (json.JSONDecodeError, StrictJSONError):
        return False, None, "stdout:not_json"
