"""Versioned JSON serialization for the behavioural IR."""

from __future__ import annotations

import base64
import json
import math
from collections.abc import Mapping
from typing import Any

from resurgam._json import StrictJSONError, strict_json_loads

from .expressions import (
    Binary,
    Boolean,
    Call,
    Collection,
    CollectionKind,
    Compare,
    Constant,
    Expression,
    GetItem,
    Unary,
    Variable,
)
from .program import NO_DEFAULT, Parameter, Program
from .statements import Assign, ExpressionStatement, If, Raise, Return, Statement, While


IR_SCHEMA = "resurgam.behavioural_ir"
IR_VERSION = 1


class IRSerializationError(ValueError):
    """Raised for malformed, non-JSON, or unsupported IR documents."""


def _common_to_dict(value: Any) -> dict[str, Any]:
    return {
        "id": value.node_id,
        "evidence_ids": list(value.evidence_ids),
    }


def _common_from_dict(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "node_id": value.get("id", value.get("node_id")),
        "evidence_ids": value.get("evidence_ids", ()),
    }


def _encode_constant(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return {"$constant": "float", "value": "nan"}
        if math.isinf(value):
            return {
                "$constant": "float",
                "value": "infinity" if value > 0 else "-infinity",
            }
        return value
    if isinstance(value, bytes):
        return {
            "$constant": "bytes",
            "value": base64.b64encode(value).decode("ascii"),
        }
    if isinstance(value, bytearray):
        return {
            "$constant": "bytearray",
            "value": base64.b64encode(bytes(value)).decode("ascii"),
        }
    if isinstance(value, list):
        return {
            "$constant": "list",
            "items": [_encode_constant(item) for item in value],
        }
    if isinstance(value, tuple):
        return {
            "$constant": "tuple",
            "items": [_encode_constant(item) for item in value],
        }
    if isinstance(value, (set, frozenset)):
        encoded = [_encode_constant(item) for item in value]
        encoded.sort(
            key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=False)
        )
        return {
            "$constant": "frozenset" if isinstance(value, frozenset) else "set",
            "items": encoded,
        }
    if isinstance(value, Mapping):
        return {
            "$constant": "mapping",
            "items": [
                [_encode_constant(key), _encode_constant(item)]
                for key, item in value.items()
            ],
        }
    raise IRSerializationError(
        f"unsupported constant value {value!r} ({type(value).__name__})"
    )


def _decode_constant(value: Any) -> Any:
    if not isinstance(value, Mapping) or "$constant" not in value:
        return value
    kind = value["$constant"]
    if kind == "float":
        return {
            "nan": float("nan"),
            "infinity": float("inf"),
            "-infinity": float("-inf"),
        }[value["value"]]
    if kind in {"bytes", "bytearray"}:
        decoded = base64.b64decode(value["value"], validate=True)
        return decoded if kind == "bytes" else bytearray(decoded)
    if kind in {"list", "tuple", "set", "frozenset"}:
        items = [_decode_constant(item) for item in value.get("items", ())]
        return {
            "list": list,
            "tuple": tuple,
            "set": set,
            "frozenset": frozenset,
        }[kind](items)
    if kind == "mapping":
        return {
            _decode_constant(key): _decode_constant(item)
            for key, item in value.get("items", ())
        }
    raise IRSerializationError(f"unknown encoded constant type {kind!r}")


def expression_to_dict(expression: Expression) -> dict[str, Any]:
    common = _common_to_dict(expression)
    if isinstance(expression, Constant):
        return {
            "type": "constant",
            "value": _encode_constant(expression.value),
            **common,
        }
    if isinstance(expression, Variable):
        return {"type": "variable", "name": expression.name, **common}
    if isinstance(expression, GetItem):
        return {
            "type": "get_item",
            "collection": expression_to_dict(expression.collection),
            "key": expression_to_dict(expression.key),
            **common,
        }
    if isinstance(expression, Binary):
        return {
            "type": "binary",
            "left": expression_to_dict(expression.left),
            "operator": expression.operator.value,
            "right": expression_to_dict(expression.right),
            **common,
        }
    if isinstance(expression, Compare):
        return {
            "type": "compare",
            "left": expression_to_dict(expression.left),
            "operator": expression.operator.value,
            "right": expression_to_dict(expression.right),
            **common,
        }
    if isinstance(expression, Boolean):
        return {
            "type": "boolean",
            "operator": expression.operator.value,
            "operands": [expression_to_dict(item) for item in expression.operands],
            **common,
        }
    if isinstance(expression, Unary):
        return {
            "type": "unary",
            "operator": expression.operator.value,
            "operand": expression_to_dict(expression.operand),
            **common,
        }
    if isinstance(expression, Call):
        function: str | dict[str, Any] = (
            expression.function
            if isinstance(expression.function, str)
            else expression_to_dict(expression.function)
        )
        return {
            "type": "call",
            "function": function,
            "arguments": [expression_to_dict(item) for item in expression.arguments],
            "keyword_arguments": [
                {"name": name, "value": expression_to_dict(value)}
                for name, value in expression.keyword_arguments
            ],
            **common,
        }
    if isinstance(expression, Collection):
        if expression.kind is CollectionKind.DICTIONARY:
            items = [
                {
                    "key": expression_to_dict(key),
                    "value": expression_to_dict(value),
                }
                for key, value in expression.items
            ]
        else:
            items = [expression_to_dict(item) for item in expression.items]
        return {
            "type": "collection",
            "kind": expression.kind.value,
            "items": items,
            **common,
        }
    raise TypeError(f"unsupported expression type {type(expression).__name__}")


def expression_from_dict(value: Mapping[str, Any]) -> Expression:
    if not isinstance(value, Mapping):
        raise IRSerializationError("serialized expression must be an object")
    kind = value.get("type")
    common = _common_from_dict(value)
    try:
        if kind == "constant":
            return Constant(_decode_constant(value.get("value")), **common)
        if kind == "variable":
            return Variable(value["name"], **common)
        if kind == "get_item":
            return GetItem(
                expression_from_dict(value["collection"]),
                expression_from_dict(value["key"]),
                **common,
            )
        if kind == "binary":
            return Binary(
                expression_from_dict(value["left"]),
                value["operator"],
                expression_from_dict(value["right"]),
                **common,
            )
        if kind == "compare":
            return Compare(
                expression_from_dict(value["left"]),
                value["operator"],
                expression_from_dict(value["right"]),
                **common,
            )
        if kind == "boolean":
            return Boolean(
                value["operator"],
                [expression_from_dict(item) for item in value["operands"]],
                **common,
            )
        if kind == "unary":
            return Unary(
                value["operator"], expression_from_dict(value["operand"]), **common
            )
        if kind == "call":
            function_value = value["function"]
            function = (
                expression_from_dict(function_value)
                if isinstance(function_value, Mapping)
                else function_value
            )
            return Call(
                function,
                [expression_from_dict(item) for item in value.get("arguments", ())],
                [
                    (item["name"], expression_from_dict(item["value"]))
                    for item in value.get("keyword_arguments", ())
                ],
                **common,
            )
        if kind == "collection":
            collection_kind = CollectionKind(value["kind"])
            if collection_kind is CollectionKind.DICTIONARY:
                items = [
                    (
                        expression_from_dict(item["key"]),
                        expression_from_dict(item["value"]),
                    )
                    for item in value.get("items", ())
                ]
            else:
                items = [expression_from_dict(item) for item in value.get("items", ())]
            return Collection(collection_kind, items, **common)
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, IRSerializationError):
            raise
        raise IRSerializationError(f"invalid {kind!r} expression: {exc}") from exc
    raise IRSerializationError(f"unknown expression type {kind!r}")


def _target_to_dict(target: str | Expression) -> str | dict[str, Any]:
    return target if isinstance(target, str) else expression_to_dict(target)


def _target_from_dict(target: Any) -> str | Expression:
    return expression_from_dict(target) if isinstance(target, Mapping) else target


def statement_to_dict(statement: Statement) -> dict[str, Any]:
    common = _common_to_dict(statement)
    if isinstance(statement, Assign):
        return {
            "type": "assign",
            "target": _target_to_dict(statement.target),
            "value": expression_to_dict(statement.value),
            **common,
        }
    if isinstance(statement, If):
        return {
            "type": "if",
            "condition": expression_to_dict(statement.condition),
            "then_body": [statement_to_dict(item) for item in statement.then_body],
            "else_body": [statement_to_dict(item) for item in statement.else_body],
            **common,
        }
    if isinstance(statement, While):
        return {
            "type": "while",
            "condition": expression_to_dict(statement.condition),
            "body": [statement_to_dict(item) for item in statement.body],
            **common,
        }
    if isinstance(statement, Return):
        return {
            "type": "return",
            "value": (
                expression_to_dict(statement.value)
                if statement.value is not None
                else None
            ),
            **common,
        }
    if isinstance(statement, Raise):
        return {
            "type": "raise",
            "exception": (
                expression_to_dict(statement.exception)
                if statement.exception is not None
                else None
            ),
            **common,
        }
    if isinstance(statement, ExpressionStatement):
        return {
            "type": "expression_statement",
            "expression": expression_to_dict(statement.expression),
            **common,
        }
    raise TypeError(f"unsupported statement type {type(statement).__name__}")


def statement_from_dict(value: Mapping[str, Any]) -> Statement:
    if not isinstance(value, Mapping):
        raise IRSerializationError("serialized statement must be an object")
    kind = value.get("type")
    common = _common_from_dict(value)
    try:
        if kind == "assign":
            return Assign(
                _target_from_dict(value["target"]),
                expression_from_dict(value["value"]),
                **common,
            )
        if kind == "if":
            return If(
                expression_from_dict(value["condition"]),
                [statement_from_dict(item) for item in value.get("then_body", ())],
                [statement_from_dict(item) for item in value.get("else_body", ())],
                **common,
            )
        if kind == "while":
            return While(
                expression_from_dict(value["condition"]),
                [statement_from_dict(item) for item in value.get("body", ())],
                **common,
            )
        if kind == "return":
            expression = value.get("value")
            return Return(
                expression_from_dict(expression) if expression is not None else None,
                **common,
            )
        if kind == "raise":
            exception = value.get("exception")
            return Raise(
                expression_from_dict(exception) if exception is not None else None,
                **common,
            )
        if kind == "expression_statement":
            return ExpressionStatement(
                expression_from_dict(value["expression"]), **common
            )
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, IRSerializationError):
            raise
        raise IRSerializationError(f"invalid {kind!r} statement: {exc}") from exc
    raise IRSerializationError(f"unknown statement type {kind!r}")


def parameter_to_dict(parameter: Parameter) -> dict[str, Any]:
    default = (
        None
        if parameter.default is NO_DEFAULT
        else expression_to_dict(parameter.default)
    )
    return {
        "type": "parameter",
        "name": parameter.name,
        "type_hint": parameter.type_hint,
        "has_default": parameter.default is not NO_DEFAULT,
        "default": default,
        **_common_to_dict(parameter),
    }


def parameter_from_dict(value: Mapping[str, Any]) -> Parameter:
    if not isinstance(value, Mapping) or value.get("type", "parameter") != "parameter":
        raise IRSerializationError("serialized parameter must be a parameter object")
    default = (
        expression_from_dict(value["default"])
        if value.get("has_default", False)
        else NO_DEFAULT
    )
    try:
        return Parameter(
            name=value["name"],
            type_hint=value.get("type_hint"),
            default=default,
            **_common_from_dict(value),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise IRSerializationError(f"invalid parameter: {exc}") from exc


def program_to_dict(program: Program) -> dict[str, Any]:
    return {
        "schema": IR_SCHEMA,
        "version": IR_VERSION,
        "type": "program",
        "name": program.name,
        "parameters": [parameter_to_dict(item) for item in program.parameters],
        "body": [statement_to_dict(item) for item in program.body],
        "return_type": program.return_type,
        "metadata": dict(program.metadata),
        **_common_to_dict(program),
    }


def program_from_dict(value: Mapping[str, Any]) -> Program:
    if not isinstance(value, Mapping):
        raise IRSerializationError("IR document must be an object")
    if value.get("schema") != IR_SCHEMA:
        raise IRSerializationError(
            f"unsupported IR schema {value.get('schema')!r}; expected {IR_SCHEMA!r}"
        )
    if value.get("version") != IR_VERSION:
        raise IRSerializationError(
            f"unsupported IR version {value.get('version')!r}; expected {IR_VERSION}"
        )
    if value.get("type") != "program":
        raise IRSerializationError("IR document root must have type 'program'")
    try:
        return Program(
            parameters=[
                parameter_from_dict(item) for item in value.get("parameters", ())
            ],
            body=[statement_from_dict(item) for item in value.get("body", ())],
            name=value["name"],
            return_type=value.get("return_type"),
            metadata=value.get("metadata", {}),
            **_common_from_dict(value),
        )
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, IRSerializationError):
            raise
        raise IRSerializationError(f"invalid program: {exc}") from exc


def dumps(program: Program, *, indent: int | None = 2) -> str:
    try:
        return json.dumps(
            program_to_dict(program),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        if isinstance(exc, IRSerializationError):
            raise
        raise IRSerializationError(f"IR contains a non-JSON value: {exc}") from exc


def loads(value: str | bytes | bytearray) -> Program:
    try:
        decoded = strict_json_loads(value)
    except (json.JSONDecodeError, StrictJSONError, TypeError) as exc:
        raise IRSerializationError(f"invalid IR JSON: {exc}") from exc
    return program_from_dict(decoded)


# American spelling aliases.
serialize = dumps
deserialize = loads
