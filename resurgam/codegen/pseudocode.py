"""Readable, deterministic pseudocode generation."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from typing import Any

from resurgam.ir.expressions import (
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
from resurgam.ir.program import NO_DEFAULT, Parameter, Program
from resurgam.ir.statements import (
    Assign,
    ExpressionStatement,
    If,
    Raise,
    Return,
    Statement,
    While,
)

from .formatter import GeneratedCode, LineEmitter


class PseudocodeGenerator:
    def __init__(self, *, indent: str = "    ") -> None:
        self.indent = indent

    def generate(self, program: Program) -> GeneratedCode:
        if not isinstance(program, Program):
            raise TypeError("PseudocodeGenerator.generate expects a Program")
        emitter = LineEmitter(indent=self.indent)
        parameters = ", ".join(self._parameter(item) for item in program.parameters)
        return_type = f" -> {program.return_type}" if program.return_type else ""
        emitter.emit(
            f"FUNCTION {program.name}({parameters}){return_type}",
            node=program,
            path="program",
            kind="program",
        )
        with emitter.indented():
            if program.body:
                for index, statement in enumerate(program.body):
                    self._statement(statement, emitter, f"body[{index}]")
            else:
                emitter.emit("DO NOTHING", node=program, path="body", kind="empty_body")
        emitter.emit("END FUNCTION", node=program, path="program", kind="program_end")
        return emitter.finish()

    def render(self, program: Program) -> str:
        return str(self.generate(program))

    def _parameter(self, parameter: Parameter) -> str:
        result = parameter.name
        if parameter.type_hint:
            result += f": {parameter.type_hint}"
        if parameter.default is not NO_DEFAULT:
            result += f" = {self._expression(parameter.default)}"
        return result

    def _statement(self, statement: Statement, emitter: LineEmitter, path: str) -> None:
        if isinstance(statement, Assign):
            target = (
                statement.target
                if isinstance(statement.target, str)
                else self._expression(statement.target)
            )
            emitter.emit(
                f"SET {target} = {self._expression(statement.value)}",
                node=statement,
                path=path,
            )
            return
        if isinstance(statement, If):
            emitter.emit(
                f"IF {self._expression(statement.condition)} THEN",
                node=statement,
                path=path,
            )
            with emitter.indented():
                if statement.then_body:
                    for index, child in enumerate(statement.then_body):
                        self._statement(child, emitter, f"{path}.then_body[{index}]")
                else:
                    emitter.emit(
                        "DO NOTHING",
                        node=statement,
                        path=f"{path}.then_body",
                        kind="empty_body",
                    )
            if statement.else_body:
                emitter.emit("ELSE", node=statement, path=f"{path}.else_body")
                with emitter.indented():
                    for index, child in enumerate(statement.else_body):
                        self._statement(child, emitter, f"{path}.else_body[{index}]")
            emitter.emit("END IF", node=statement, path=path, kind="if_end")
            return
        if isinstance(statement, While):
            emitter.emit(
                f"WHILE {self._expression(statement.condition)} DO",
                node=statement,
                path=path,
            )
            with emitter.indented():
                if statement.body:
                    for index, child in enumerate(statement.body):
                        self._statement(child, emitter, f"{path}.body[{index}]")
                else:
                    emitter.emit(
                        "DO NOTHING",
                        node=statement,
                        path=f"{path}.body",
                        kind="empty_body",
                    )
            emitter.emit("END WHILE", node=statement, path=path, kind="while_end")
            return
        if isinstance(statement, Return):
            text = (
                "RETURN"
                if statement.value is None
                else f"RETURN {self._expression(statement.value)}"
            )
            emitter.emit(text, node=statement, path=path)
            return
        if isinstance(statement, Raise):
            text = (
                "RAISE"
                if statement.exception is None
                else f"RAISE {self._expression(statement.exception)}"
            )
            emitter.emit(text, node=statement, path=path)
            return
        if isinstance(statement, ExpressionStatement):
            emitter.emit(
                self._expression(statement.expression), node=statement, path=path
            )
            return
        raise ValueError(f"unsupported statement type {type(statement).__name__}")

    def _expression(self, expression: Expression) -> str:
        if isinstance(expression, Constant):
            return self._literal(expression.value)
        if isinstance(expression, Variable):
            return expression.name
        if isinstance(expression, GetItem):
            return (
                f"{self._expression(expression.collection)}"
                f"[{self._expression(expression.key)}]"
            )
        if isinstance(expression, Binary):
            return (
                f"({self._expression(expression.left)} {expression.operator.value} "
                f"{self._expression(expression.right)})"
            )
        if isinstance(expression, Compare):
            return (
                f"({self._expression(expression.left)} {expression.operator.value} "
                f"{self._expression(expression.right)})"
            )
        if isinstance(expression, Boolean):
            separator = f" {expression.operator.value.upper()} "
            return f"({separator.join(self._expression(item) for item in expression.operands)})"
        if isinstance(expression, Unary):
            operator = expression.operator.value.upper()
            separator = " " if operator == "NOT" else ""
            return f"({operator}{separator}{self._expression(expression.operand)})"
        if isinstance(expression, Call):
            function = (
                expression.function
                if isinstance(expression.function, str)
                else self._expression(expression.function)
            )
            arguments = [self._expression(item) for item in expression.arguments]
            arguments.extend(
                f"{name} = {self._expression(value)}"
                for name, value in expression.keyword_arguments
            )
            return f"{function}({', '.join(arguments)})"
        if isinstance(expression, Collection):
            return self._collection(expression)
        raise ValueError(f"unsupported expression type {type(expression).__name__}")

    def _collection(self, expression: Collection) -> str:
        if expression.kind is CollectionKind.DICTIONARY:
            contents = ", ".join(
                f"{self._expression(key)}: {self._expression(value)}"
                for key, value in expression.items
            )
            return "{" + contents + "}"
        contents = ", ".join(self._expression(item) for item in expression.items)
        if expression.kind is CollectionKind.LIST:
            return f"[{contents}]"
        if expression.kind is CollectionKind.TUPLE:
            return f"({contents})"
        return f"SET({contents})"

    def _literal(self, value: Any) -> str:
        if value is None:
            return "NULL"
        if value is True:
            return "TRUE"
        if value is False:
            return "FALSE"
        if isinstance(value, str):
            return json.dumps(value, ensure_ascii=False)
        if isinstance(value, bytes):
            return repr(value)
        if isinstance(value, bytearray):
            return repr(bytes(value))
        if isinstance(value, float):
            if math.isnan(value):
                return "NAN"
            if math.isinf(value):
                return "INFINITY" if value > 0 else "-INFINITY"
        if isinstance(value, (int, float)):
            return repr(value)
        if isinstance(value, list):
            return "[" + ", ".join(self._literal(item) for item in value) + "]"
        if isinstance(value, tuple):
            return "(" + ", ".join(self._literal(item) for item in value) + ")"
        if isinstance(value, (set, frozenset)):
            return (
                "SET(" + ", ".join(sorted(self._literal(item) for item in value)) + ")"
            )
        if isinstance(value, Mapping):
            return (
                "{"
                + ", ".join(
                    f"{self._literal(key)}: {self._literal(item)}"
                    for key, item in value.items()
                )
                + "}"
            )
        raise ValueError(f"unsupported pseudocode constant {value!r}")


def generate_pseudocode(program: Program) -> GeneratedCode:
    return PseudocodeGenerator().generate(program)


def generate_pseudocode_with_source_map(program: Program) -> GeneratedCode:
    return generate_pseudocode(program)
