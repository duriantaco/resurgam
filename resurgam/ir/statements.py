"""Statements in the behavioural intermediate representation."""

from __future__ import annotations

import keyword
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .expressions import (
    Expression,
    GetItem,
    Variable,
    _normalise_provenance,
    ensure_expression,
)


class Statement:
    node_id: str | None
    evidence_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        from .serialise import statement_to_dict

        return statement_to_dict(self)


def _normalise_target(value: str | Expression) -> str | Expression:
    if isinstance(value, str):
        if not value.isidentifier() or keyword.iskeyword(value):
            raise ValueError(f"invalid assignment target {value!r}")
        return value
    if isinstance(value, (Variable, GetItem)):
        return value
    raise TypeError("assignment target must be a name, Variable, or GetItem")


@dataclass(frozen=True, slots=True)
class Assign(Statement):
    target: str | Expression
    value: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", _normalise_target(self.target))
        object.__setattr__(self, "value", ensure_expression(self.value))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


Assignment = Assign


@dataclass(frozen=True, slots=True)
class If(Statement):
    condition: Expression
    then_body: tuple[Statement, ...] | Sequence[Statement]
    else_body: tuple[Statement, ...] | Sequence[Statement] = ()
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "condition", ensure_expression(self.condition))
        object.__setattr__(self, "then_body", _statement_tuple(self.then_body))
        object.__setattr__(self, "else_body", _statement_tuple(self.else_body))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class While(Statement):
    condition: Expression
    body: tuple[Statement, ...] | Sequence[Statement]
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "condition", ensure_expression(self.condition))
        object.__setattr__(self, "body", _statement_tuple(self.body))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Return(Statement):
    value: Expression | None = None
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        if self.value is not None:
            object.__setattr__(self, "value", ensure_expression(self.value))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Raise(Statement):
    exception: Expression | None = None
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        if self.exception is not None:
            object.__setattr__(self, "exception", ensure_expression(self.exception))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class ExpressionStatement(Statement):
    expression: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "expression", ensure_expression(self.expression))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


ExprStatement = ExpressionStatement


def _statement_tuple(values: Sequence[Statement]) -> tuple[Statement, ...]:
    result = tuple(values)
    if any(not isinstance(value, Statement) for value in result):
        raise TypeError("statement bodies may only contain Statement values")
    return result
