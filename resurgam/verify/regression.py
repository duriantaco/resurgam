"""Regression corpus loading shared by verify and reconstruction loops."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from resurgam._json import StrictJSONError, strict_json_loads


def load_cases(path: Path) -> list[Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        cases: list[Any] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                value = strict_json_loads(line)
            except (json.JSONDecodeError, StrictJSONError) as error:
                detail = getattr(error, "msg", str(error))
                raise ValueError(
                    f"{path}:{line_number}: invalid JSON: {detail}"
                ) from error
            if isinstance(value, dict) and "input" in value:
                value = value["input"]
            cases.append(value)
        return cases

    try:
        value = strict_json_loads(text)
    except (json.JSONDecodeError, StrictJSONError) as error:
        detail = getattr(error, "msg", str(error))
        raise ValueError(f"{path}: invalid JSON: {detail}") from error
    if isinstance(value, dict) and "cases" in value:
        value = value["cases"]
    if not isinstance(value, list):
        raise ValueError("case file must be a JSON array or a JSONL stream")
    return [
        item.get("input") if isinstance(item, dict) and "input" in item else item
        for item in value
    ]
