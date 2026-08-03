"""Deterministic Python generation from the behavioural IR."""

from __future__ import annotations

import ast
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


class CodeGenerationError(ValueError):
    """Raised when valid IR cannot be represented as compilable Python."""


class PythonGenerator:
    def __init__(self, *, indent: str = "    ") -> None:
        self.indent = indent

    def generate(self, program: Program) -> GeneratedCode:
        if not isinstance(program, Program):
            raise TypeError("PythonGenerator.generate expects a Program")
        emitter = LineEmitter(indent=self.indent)
        # Recovered type names are descriptive evidence, not necessarily
        # importable Python objects.  Deferred annotations keep the generated
        # function runnable while retaining those useful names.
        emitter.emit("from __future__ import annotations")
        emitter.emit()
        parameters = ", ".join(self._parameter(item) for item in program.parameters)
        return_annotation = (
            f" -> {self._annotation(program.return_type)}"
            if program.return_type is not None
            else ""
        )
        emitter.emit(
            f"def {program.name}({parameters}){return_annotation}:",
            node=program,
            path="program",
            kind="program",
        )
        with emitter.indented():
            if program.body:
                for index, statement in enumerate(program.body):
                    self._statement(statement, emitter, f"body[{index}]")
            else:
                emitter.emit("pass", node=program, path="body", kind="empty_body")
        result = emitter.finish()
        try:
            compile(str(result), "<resurgam-generated>", "exec")
        except SyntaxError as exc:  # Defensive: constructors already validate names.
            raise CodeGenerationError(f"generated invalid Python: {exc}") from exc
        return result

    def render(self, program: Program) -> str:
        return str(self.generate(program))

    def _annotation(self, annotation: str | None) -> str:
        if annotation is None:
            raise CodeGenerationError("annotation cannot be None here")
        annotation = annotation.strip()
        try:
            ast.parse(annotation, mode="eval")
        except SyntaxError as exc:
            raise CodeGenerationError(
                f"invalid Python type annotation {annotation!r}"
            ) from exc
        return annotation

    def _parameter(self, parameter: Parameter) -> str:
        result = parameter.name
        if parameter.type_hint is not None:
            result += f": {self._annotation(parameter.type_hint)}"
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
                f"{target} = {self._expression(statement.value)}",
                node=statement,
                path=path,
            )
            return
        if isinstance(statement, If):
            emitter.emit(
                f"if {self._expression(statement.condition)}:",
                node=statement,
                path=path,
            )
            with emitter.indented():
                if statement.then_body:
                    for index, child in enumerate(statement.then_body):
                        self._statement(child, emitter, f"{path}.then_body[{index}]")
                else:
                    emitter.emit(
                        "pass",
                        node=statement,
                        path=f"{path}.then_body",
                        kind="empty_body",
                    )
            if statement.else_body:
                emitter.emit("else:", node=statement, path=f"{path}.else_body")
                with emitter.indented():
                    for index, child in enumerate(statement.else_body):
                        self._statement(child, emitter, f"{path}.else_body[{index}]")
            return
        if isinstance(statement, While):
            emitter.emit(
                f"while {self._expression(statement.condition)}:",
                node=statement,
                path=path,
            )
            with emitter.indented():
                if statement.body:
                    for index, child in enumerate(statement.body):
                        self._statement(child, emitter, f"{path}.body[{index}]")
                else:
                    emitter.emit(
                        "pass",
                        node=statement,
                        path=f"{path}.body",
                        kind="empty_body",
                    )
            return
        if isinstance(statement, Return):
            text = (
                "return"
                if statement.value is None
                else f"return {self._expression(statement.value)}"
            )
            emitter.emit(text, node=statement, path=path)
            return
        if isinstance(statement, Raise):
            text = (
                "raise"
                if statement.exception is None
                else f"raise {self._expression(statement.exception)}"
            )
            emitter.emit(text, node=statement, path=path)
            return
        if isinstance(statement, ExpressionStatement):
            emitter.emit(
                self._expression(statement.expression), node=statement, path=path
            )
            return
        raise CodeGenerationError(
            f"unsupported statement type {type(statement).__name__}"
        )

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
            separator = f" {expression.operator.value} "
            return f"({separator.join(self._expression(item) for item in expression.operands)})"
        if isinstance(expression, Unary):
            separator = " " if expression.operator.value == "not" else ""
            return f"({expression.operator.value}{separator}{self._expression(expression.operand)})"
        if isinstance(expression, Call):
            function = (
                expression.function
                if isinstance(expression.function, str)
                else self._expression(expression.function)
            )
            arguments = [self._expression(item) for item in expression.arguments]
            arguments.extend(
                f"{name}={self._expression(value)}"
                for name, value in expression.keyword_arguments
            )
            return f"{function}({', '.join(arguments)})"
        if isinstance(expression, Collection):
            return self._collection(expression)
        raise CodeGenerationError(
            f"unsupported expression type {type(expression).__name__}"
        )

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
            if len(expression.items) == 1:
                contents += ","
            return f"({contents})"
        if expression.kind is CollectionKind.SET:
            return "set()" if not expression.items else "{" + contents + "}"
        raise CodeGenerationError(f"unsupported collection kind {expression.kind!r}")

    def _literal(self, value: Any) -> str:
        if value is None:
            return "None"
        if value is True:
            return "True"
        if value is False:
            return "False"
        if isinstance(value, (int, str, bytes, bytearray)):
            return repr(value)
        if isinstance(value, float):
            if math.isnan(value):
                return 'float("nan")'
            if math.isinf(value):
                return 'float("inf")' if value > 0 else 'float("-inf")'
            return repr(value)
        if isinstance(value, list):
            return "[" + ", ".join(self._literal(item) for item in value) + "]"
        if isinstance(value, tuple):
            contents = ", ".join(self._literal(item) for item in value)
            if len(value) == 1:
                contents += ","
            return f"({contents})"
        if isinstance(value, (set, frozenset)):
            items = sorted((self._literal(item) for item in value))
            if not items:
                return "frozenset()" if isinstance(value, frozenset) else "set()"
            contents = ", ".join(items)
            if isinstance(value, frozenset):
                return f"frozenset({{{contents}}})"
            return "{" + contents + "}"
        if isinstance(value, Mapping):
            contents = ", ".join(
                f"{self._literal(key)}: {self._literal(item)}"
                for key, item in value.items()
            )
            return "{" + contents + "}"
        raise CodeGenerationError(
            f"unsupported Python constant {value!r} ({type(value).__name__})"
        )


def generate_python(program: Program) -> GeneratedCode:
    return PythonGenerator().generate(program)


def generate_python_with_source_map(program: Program) -> GeneratedCode:
    """Explicitly named alias; :func:`generate_python` already carries a map."""

    return generate_python(program)
