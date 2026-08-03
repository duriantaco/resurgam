"""Small, dependency-free helpers for the JSON Schema subset Resurgam explores.

This is deliberately not a general JSON Schema implementation.  It implements
the structural and boundary-related keywords needed by the first exploration
loop and rejects unsupported schema shapes early.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeAlias


JSONValue: TypeAlias = (
    None | bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"]
)
PathPart: TypeAlias = str | int
JSONPath: TypeAlias = tuple[PathPart, ...]

SUPPORTED_TYPES = frozenset(
    {"object", "array", "string", "integer", "number", "boolean", "null"}
)

_SIMPLE_PROPERTY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class SchemaError(ValueError):
    """Raised when a schema is outside the supported, well-formed subset."""


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """A single instance-validation failure."""

    path: JSONPath
    message: str

    @property
    def json_path(self) -> str:
        return format_json_path(self.path)

    def __str__(self) -> str:
        return f"{self.json_path}: {self.message}"


@dataclass(frozen=True, slots=True)
class NumericField:
    """A numeric leaf found in a concrete JSON-compatible value."""

    path: JSONPath
    value: int | float

    @property
    def json_path(self) -> str:
        return format_json_path(self.path)


def format_json_path(path: Sequence[PathPart]) -> str:
    """Render a tuple path using an unambiguous, JSONPath-like notation."""

    rendered = "$"
    for part in path:
        if isinstance(part, int):
            rendered += f"[{part}]"
        elif _SIMPLE_PROPERTY.fullmatch(part):
            rendered += f".{part}"
        else:
            rendered += f"[{json.dumps(part, ensure_ascii=False)}]"
    return rendered


def validate_schema(schema: Mapping[str, Any]) -> None:
    """Validate that *schema* is in Resurgam's supported JSON Schema subset."""

    _validate_schema(schema, ())


def _validate_schema(schema: Mapping[str, Any], path: JSONPath) -> None:
    if not isinstance(schema, Mapping):
        raise SchemaError(f"{format_json_path(path)}: schema must be an object")

    schema_type = schema.get("type")
    if schema_type is not None:
        if not isinstance(schema_type, str) or schema_type not in SUPPORTED_TYPES:
            raise SchemaError(
                f"{format_json_path(path)}: unsupported type {schema_type!r}"
            )

    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not enum:
            raise SchemaError(
                f"{format_json_path(path)}: enum must be a non-empty list"
            )
        for index, value in enumerate(enum):
            if not is_json_value(value):
                raise SchemaError(
                    f"{format_json_path(path + ('enum', index))}: "
                    "enum member is not JSON-compatible"
                )
            if schema_type is not None and not _matches_type(value, schema_type):
                raise SchemaError(
                    f"{format_json_path(path + ('enum', index))}: "
                    f"enum member does not match type {schema_type!r}"
                )

    unsupported_composition = {
        "$ref",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
        "patternProperties",
    }
    present = sorted(unsupported_composition.intersection(schema))
    if present:
        raise SchemaError(
            f"{format_json_path(path)}: unsupported keyword(s): {', '.join(present)}"
        )

    if schema_type == "object":
        properties = schema.get("properties", {})
        if not isinstance(properties, Mapping):
            raise SchemaError(f"{format_json_path(path)}: properties must be an object")
        for name, child in properties.items():
            if not isinstance(name, str):
                raise SchemaError(
                    f"{format_json_path(path)}: property names must be strings"
                )
            _validate_schema(child, path + (name,))

        required = schema.get("required", [])
        if (
            not isinstance(required, list)
            or any(not isinstance(name, str) for name in required)
            or len(set(required)) != len(required)
        ):
            raise SchemaError(
                f"{format_json_path(path)}: required must contain unique strings"
            )
        unknown_required = sorted(set(required).difference(properties))
        if unknown_required:
            raise SchemaError(
                f"{format_json_path(path)}: required properties lack schemas: "
                f"{', '.join(unknown_required)}"
            )

        additional = schema.get("additionalProperties", True)
        if not isinstance(additional, (bool, Mapping)):
            raise SchemaError(
                f"{format_json_path(path)}: additionalProperties must be boolean "
                "or a schema"
            )
        if isinstance(additional, Mapping):
            _validate_schema(additional, path + ("*",))

        _validate_non_negative_integer(schema, "minProperties", path)
        _validate_non_negative_integer(schema, "maxProperties", path)
        _validate_min_max(schema, "minProperties", "maxProperties", path)

    elif schema_type == "array":
        items = schema.get("items", {})
        _validate_schema(items, path + (0,))
        _validate_non_negative_integer(schema, "minItems", path)
        _validate_non_negative_integer(schema, "maxItems", path)
        _validate_min_max(schema, "minItems", "maxItems", path)

    elif schema_type == "string":
        _validate_non_negative_integer(schema, "minLength", path)
        _validate_non_negative_integer(schema, "maxLength", path)
        _validate_min_max(schema, "minLength", "maxLength", path)

    elif schema_type in {"integer", "number"}:
        for keyword in (
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
        ):
            if keyword in schema and not _is_number(schema[keyword]):
                raise SchemaError(
                    f"{format_json_path(path)}: {keyword} must be a finite number"
                )
        lower = schema.get("exclusiveMinimum", schema.get("minimum"))
        upper = schema.get("exclusiveMaximum", schema.get("maximum"))
        if lower is not None and upper is not None and lower > upper:
            raise SchemaError(
                f"{format_json_path(path)}: lower bound exceeds upper bound"
            )
        if (
            lower is not None
            and upper is not None
            and lower == upper
            and ("exclusiveMinimum" in schema or "exclusiveMaximum" in schema)
        ):
            raise SchemaError(
                f"{format_json_path(path)}: exclusive bounds leave no values"
            )


def _validate_non_negative_integer(
    schema: Mapping[str, Any], keyword: str, path: JSONPath
) -> None:
    if keyword not in schema:
        return
    value = schema[keyword]
    if type(value) is not int or value < 0:
        raise SchemaError(
            f"{format_json_path(path)}: {keyword} must be a non-negative integer"
        )


def _validate_min_max(
    schema: Mapping[str, Any],
    minimum_keyword: str,
    maximum_keyword: str,
    path: JSONPath,
) -> None:
    minimum = schema.get(minimum_keyword)
    maximum = schema.get(maximum_keyword)
    if minimum is not None and maximum is not None and minimum > maximum:
        raise SchemaError(
            f"{format_json_path(path)}: {minimum_keyword} exceeds {maximum_keyword}"
        )


def validation_errors(
    value: Any, schema: Mapping[str, Any]
) -> tuple[ValidationIssue, ...]:
    """Return every validation issue found for *value* under *schema*."""

    validate_schema(schema)
    issues: list[ValidationIssue] = []
    _validate_value(value, schema, (), issues)
    return tuple(issues)


def validate(value: Any, schema: Mapping[str, Any]) -> tuple[ValidationIssue, ...]:
    """Alias for :func:`validation_errors` for concise call sites."""

    return validation_errors(value, schema)


def is_valid(value: Any, schema: Mapping[str, Any]) -> bool:
    """Return whether *value* satisfies the supported schema subset."""

    return not validation_errors(value, schema)


def _validate_value(
    value: Any,
    schema: Mapping[str, Any],
    path: JSONPath,
    issues: list[ValidationIssue],
) -> None:
    enum = schema.get("enum")
    if enum is not None and not any(_json_equal(value, member) for member in enum):
        issues.append(ValidationIssue(path, "value is not in enum"))

    schema_type = schema.get("type")
    if schema_type is None:
        return
    if not _matches_type(value, schema_type):
        issues.append(
            ValidationIssue(path, f"expected {schema_type}, got {_json_type(value)}")
        )
        return

    if schema_type == "object":
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for name in required:
            if name not in value:
                issues.append(
                    ValidationIssue(path + (name,), "required property is missing")
                )
        additional = schema.get("additionalProperties", True)
        for name, child_value in value.items():
            child_schema = properties.get(name)
            if child_schema is not None:
                _validate_value(child_value, child_schema, path + (name,), issues)
            elif additional is False:
                issues.append(
                    ValidationIssue(path + (name,), "additional property is forbidden")
                )
            elif isinstance(additional, Mapping):
                _validate_value(child_value, additional, path + (name,), issues)

        minimum = schema.get("minProperties")
        maximum = schema.get("maxProperties")
        if minimum is not None and len(value) < minimum:
            issues.append(
                ValidationIssue(path, f"object has fewer than {minimum} properties")
            )
        if maximum is not None and len(value) > maximum:
            issues.append(
                ValidationIssue(path, f"object has more than {maximum} properties")
            )

    elif schema_type == "array":
        minimum = schema.get("minItems")
        maximum = schema.get("maxItems")
        if minimum is not None and len(value) < minimum:
            issues.append(
                ValidationIssue(path, f"array has fewer than {minimum} items")
            )
        if maximum is not None and len(value) > maximum:
            issues.append(ValidationIssue(path, f"array has more than {maximum} items"))
        child_schema = schema.get("items", {})
        for index, child_value in enumerate(value):
            _validate_value(child_value, child_schema, path + (index,), issues)

    elif schema_type == "string":
        minimum = schema.get("minLength")
        maximum = schema.get("maxLength")
        if minimum is not None and len(value) < minimum:
            issues.append(
                ValidationIssue(path, f"string is shorter than {minimum} characters")
            )
        if maximum is not None and len(value) > maximum:
            issues.append(
                ValidationIssue(path, f"string is longer than {maximum} characters")
            )

    elif schema_type in {"integer", "number"}:
        if "minimum" in schema and value < schema["minimum"]:
            issues.append(
                ValidationIssue(path, f"value is below minimum {schema['minimum']}")
            )
        if "maximum" in schema and value > schema["maximum"]:
            issues.append(
                ValidationIssue(path, f"value is above maximum {schema['maximum']}")
            )
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            issues.append(
                ValidationIssue(
                    path,
                    f"value is not above exclusiveMinimum {schema['exclusiveMinimum']}",
                )
            )
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            issues.append(
                ValidationIssue(
                    path,
                    f"value is not below exclusiveMaximum {schema['exclusiveMaximum']}",
                )
            )


def default_value(
    schema: Mapping[str, Any], *, include_optional: bool = False
) -> JSONValue:
    """Construct a deterministic valid representative for *schema*.

    Object defaults contain required properties.  ``include_optional=True`` is
    useful to materialise every property before applying nested mutations.
    """

    validate_schema(schema)
    if "default" in schema and is_valid(schema["default"], schema):
        return copy.deepcopy(schema["default"])
    if "enum" in schema:
        return copy.deepcopy(schema["enum"][0])

    schema_type = schema.get("type")
    if schema_type is None or schema_type == "null":
        return None
    if schema_type == "boolean":
        return False
    if schema_type == "integer":
        return _default_integer(schema)
    if schema_type == "number":
        return _default_number(schema)
    if schema_type == "string":
        length = schema.get("minLength", 0)
        return "a" * length
    if schema_type == "array":
        count = schema.get("minItems", 0)
        item_schema = schema.get("items", {})
        return [
            default_value(item_schema, include_optional=include_optional)
            for _ in range(count)
        ]
    if schema_type == "object":
        properties = schema.get("properties", {})
        names = (
            sorted(properties)
            if include_optional
            else [
                name
                for name in sorted(properties)
                if name in schema.get("required", [])
            ]
        )
        return {
            name: default_value(properties[name], include_optional=include_optional)
            for name in names
        }
    raise AssertionError(f"validated but unhandled schema type: {schema_type!r}")


def _default_integer(schema: Mapping[str, Any]) -> int:
    lower = -math.inf
    upper = math.inf
    if "minimum" in schema:
        lower = math.ceil(schema["minimum"])
    if "exclusiveMinimum" in schema:
        lower = math.floor(schema["exclusiveMinimum"]) + 1
    if "maximum" in schema:
        upper = math.floor(schema["maximum"])
    if "exclusiveMaximum" in schema:
        upper = math.ceil(schema["exclusiveMaximum"]) - 1
    if lower > upper:
        raise SchemaError("$: integer bounds contain no integer")
    return int(min(max(0, lower), upper))


def _default_number(schema: Mapping[str, Any]) -> int | float:
    lower = -math.inf
    upper = math.inf
    if "minimum" in schema:
        lower = schema["minimum"]
    if "exclusiveMinimum" in schema:
        lower = math.nextafter(float(schema["exclusiveMinimum"]), math.inf)
    if "maximum" in schema:
        upper = schema["maximum"]
    if "exclusiveMaximum" in schema:
        upper = math.nextafter(float(schema["exclusiveMaximum"]), -math.inf)
    if lower > upper:
        raise SchemaError("$: number bounds contain no number")
    candidate = min(max(0, lower), upper)
    return int(candidate) if candidate == int(candidate) else float(candidate)


def iter_numeric_fields(value: JSONValue) -> tuple[NumericField, ...]:
    """Return numeric leaves in deterministic object-key/list-index order."""

    fields: list[NumericField] = []

    def visit(current: JSONValue, path: JSONPath) -> None:
        if _is_number(current):
            fields.append(NumericField(path, current))
        elif isinstance(current, list):
            for index, child in enumerate(current):
                visit(child, path + (index,))
        elif isinstance(current, dict):
            for name in sorted(current):
                visit(current[name], path + (name,))

    visit(value, ())
    return tuple(fields)


def flatten_numeric_fields(value: JSONValue) -> dict[str, int | float]:
    """Flatten concrete numeric leaves to ``{"$.path": value}``.

    Booleans are intentionally excluded even though ``bool`` subclasses ``int``
    in Python.
    """

    return {field.json_path: field.value for field in iter_numeric_fields(value)}


def is_json_value(value: Any) -> bool:
    """Return whether *value* can be represented by strict JSON."""

    if value is None or isinstance(value, (bool, str)):
        return True
    if _is_number(value):
        return True
    if isinstance(value, list):
        return all(is_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(
            isinstance(key, str) and is_json_value(item) for key, item in value.items()
        )
    return False


def _is_number(value: Any) -> bool:
    return type(value) in {int, float} and (type(value) is int or math.isfinite(value))


def _matches_type(value: Any, schema_type: str) -> bool:
    if schema_type == "null":
        return value is None
    if schema_type == "boolean":
        return type(value) is bool
    if schema_type == "integer":
        return type(value) is int
    if schema_type == "number":
        return _is_number(value)
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type == "object":
        return isinstance(value, dict) and all(isinstance(key, str) for key in value)
    return False


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if type(value) is int:
        return "integer"
    if type(value) is float:
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _json_equal(left: Any, right: Any) -> bool:
    if _json_type(left) != _json_type(right):
        # JSON Schema's number type treats 1 and 1.0 as the same mathematical
        # value, while still keeping booleans distinct.
        if _is_number(left) and _is_number(right):
            return left == right
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(left[key], right[key]) for key in left
        )
    return left == right
