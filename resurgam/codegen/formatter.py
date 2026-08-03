"""Shared deterministic formatting and source-map support."""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Mapping

from resurgam._json import strict_json_loads
from resurgam.ir.expressions import Expression
from resurgam.ir.program import NO_DEFAULT, Parameter
from resurgam.ir.statements import (
    Assign,
    ExpressionStatement,
    If,
    Raise,
    Return,
    While,
)


SOURCE_MAP_SCHEMA = "resurgam.generated_source_map"
SOURCE_MAP_VERSION = 1


@dataclass(frozen=True, slots=True)
class SourceMapEntry:
    generated_line: int
    ir_path: str
    ir_node_id: str | None = None
    ir_node_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    kind: str | None = None

    @property
    def line(self) -> int:
        return self.generated_line

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_line": self.generated_line,
            "ir_path": self.ir_path,
            "ir_node_id": self.ir_node_id,
            "ir_node_ids": list(self.ir_node_ids),
            "evidence_ids": list(self.evidence_ids),
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SourceMapEntry":
        return cls(
            generated_line=int(value["generated_line"]),
            ir_path=value["ir_path"],
            ir_node_id=value.get("ir_node_id"),
            ir_node_ids=tuple(value.get("ir_node_ids", ())),
            evidence_ids=tuple(value.get("evidence_ids", ())),
            kind=value.get("kind"),
        )


@dataclass(frozen=True, slots=True)
class SourceMap:
    entries: tuple[SourceMapEntry, ...]
    schema: str = SOURCE_MAP_SCHEMA
    version: int = SOURCE_MAP_VERSION

    def for_line(self, line: int) -> tuple[SourceMapEntry, ...]:
        return tuple(item for item in self.entries if item.generated_line == line)

    def lookup(self, line: int) -> SourceMapEntry | None:
        matches = self.for_line(line)
        return matches[0] if matches else None

    @property
    def line_map(self) -> dict[int, SourceMapEntry]:
        return {entry.generated_line: entry for entry in self.entries}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "version": self.version,
            "entries": [item.to_dict() for item in self.entries],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SourceMap":
        if value.get("schema") != SOURCE_MAP_SCHEMA:
            raise ValueError(f"unsupported source-map schema {value.get('schema')!r}")
        if value.get("version") != SOURCE_MAP_VERSION:
            raise ValueError(f"unsupported source-map version {value.get('version')!r}")
        return cls(
            entries=tuple(
                SourceMapEntry.from_dict(item) for item in value.get("entries", ())
            )
        )

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "SourceMap":
        return cls.from_dict(strict_json_loads(value))


class GeneratedCode(str):
    """Generated text which remains usable anywhere a plain string is expected."""

    def __new__(cls, code: str, source_map: SourceMap) -> "GeneratedCode":
        instance = super().__new__(cls, code)
        instance.source_map = source_map
        return instance

    @property
    def code(self) -> str:
        return str(self)

    @property
    def line_map(self) -> dict[int, SourceMapEntry]:
        return self.source_map.line_map


def _append_unique(values: list[str], additions: Any) -> None:
    for addition in additions:
        if addition not in values:
            values.append(addition)


def collect_provenance(value: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Collect IDs from a line's node and its inline expressions.

    Nested statement bodies are intentionally excluded: an ``if`` header maps
    to the ``If`` and its condition, not every statement controlled by it.
    """

    node_ids: list[str] = []
    evidence_ids: list[str] = []

    def capture(item: Any) -> None:
        node_id = getattr(item, "node_id", None)
        if node_id is not None and node_id not in node_ids:
            node_ids.append(node_id)
        _append_unique(evidence_ids, getattr(item, "evidence_ids", ()))

    def visit_expression(expression: Expression | None) -> None:
        if expression is None:
            return
        capture(expression)
        from resurgam.ir.expressions import (
            Binary,
            Boolean,
            Call,
            Collection,
            CollectionKind,
            Compare,
            GetItem,
            Unary,
        )

        if isinstance(expression, GetItem):
            visit_expression(expression.collection)
            visit_expression(expression.key)
        elif isinstance(expression, (Binary, Compare)):
            visit_expression(expression.left)
            visit_expression(expression.right)
        elif isinstance(expression, Boolean):
            for operand in expression.operands:
                visit_expression(operand)
        elif isinstance(expression, Unary):
            visit_expression(expression.operand)
        elif isinstance(expression, Call):
            if isinstance(expression.function, Expression):
                visit_expression(expression.function)
            for argument in expression.arguments:
                visit_expression(argument)
            for _, argument in expression.keyword_arguments:
                visit_expression(argument)
        elif isinstance(expression, Collection):
            if expression.kind is CollectionKind.DICTIONARY:
                for key, item in expression.items:
                    visit_expression(key)
                    visit_expression(item)
            else:
                for item in expression.items:
                    visit_expression(item)

    capture(value)
    if isinstance(value, Assign):
        if isinstance(value.target, Expression):
            visit_expression(value.target)
        visit_expression(value.value)
    elif isinstance(value, (If, While)):
        visit_expression(value.condition)
    elif isinstance(value, Return):
        visit_expression(value.value)
    elif isinstance(value, Raise):
        visit_expression(value.exception)
    elif isinstance(value, ExpressionStatement):
        visit_expression(value.expression)
    elif isinstance(value, Expression):
        visit_expression(value)
    elif isinstance(value, Parameter) and value.default is not NO_DEFAULT:
        visit_expression(value.default)
    # Program intentionally contributes only its own provenance.
    return tuple(node_ids), tuple(evidence_ids)


class LineEmitter:
    def __init__(self, *, indent: str = "    ") -> None:
        self.indent_text = indent
        self.level = 0
        self.lines: list[str] = []
        self.entries: list[SourceMapEntry] = []

    def emit(
        self,
        text: str = "",
        *,
        node: Any | None = None,
        path: str = "",
        kind: str | None = None,
    ) -> int:
        self.lines.append(f"{self.indent_text * self.level}{text}" if text else "")
        line = len(self.lines)
        if node is not None:
            node_ids, evidence_ids = collect_provenance(node)
            self.entries.append(
                SourceMapEntry(
                    generated_line=line,
                    ir_path=path,
                    ir_node_id=node_ids[0] if node_ids else None,
                    ir_node_ids=node_ids,
                    evidence_ids=evidence_ids,
                    kind=kind or type(node).__name__,
                )
            )
        return line

    @contextmanager
    def indented(self) -> Iterator[None]:
        self.level += 1
        try:
            yield
        finally:
            self.level -= 1

    def finish(self, *, trailing_newline: bool = True) -> GeneratedCode:
        code = "\n".join(self.lines)
        if trailing_newline:
            code += "\n"
        return GeneratedCode(code, SourceMap(tuple(self.entries)))
