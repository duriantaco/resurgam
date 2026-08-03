"""Language-neutral expressions for Resurgam's behavioural IR."""

from __future__ import annotations

import keyword
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any


def _normalise_provenance(
    node_id: str | None, evidence_ids: Sequence[str]
) -> tuple[str | None, tuple[str, ...]]:
    if node_id is not None and (not isinstance(node_id, str) or not node_id):
        raise ValueError("IR node id must be None or a non-empty string")
    normalised = tuple(evidence_ids)
    if any(not isinstance(value, str) or not value for value in normalised):
        raise ValueError("IR evidence ids must be non-empty strings")
    return node_id, normalised


def _valid_name(value: str) -> bool:
    return (
        isinstance(value, str) and value.isidentifier() and not keyword.iskeyword(value)
    )


class Expression:
    """Marker base class for all behavioural expressions."""

    node_id: str | None
    evidence_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        from .serialise import expression_to_dict

        return expression_to_dict(self)


class BinaryOperator(str, Enum):
    ADD = "+"
    SUBTRACT = "-"
    MULTIPLY = "*"
    DIVIDE = "/"
    FLOOR_DIVIDE = "//"
    MODULO = "%"
    POWER = "**"
    BIT_AND = "&"
    BIT_OR = "|"
    BIT_XOR = "^"
    LEFT_SHIFT = "<<"
    RIGHT_SHIFT = ">>"


class ComparisonOperator(str, Enum):
    EQUAL = "=="
    NOT_EQUAL = "!="
    LESS_THAN = "<"
    LESS_EQUAL = "<="
    GREATER_THAN = ">"
    GREATER_EQUAL = ">="
    IS = "is"
    IS_NOT = "is not"
    IN = "in"
    NOT_IN = "not in"


class BooleanOperator(str, Enum):
    AND = "and"
    OR = "or"


class UnaryOperator(str, Enum):
    NOT = "not"
    NEGATIVE = "-"
    POSITIVE = "+"
    INVERT = "~"


class CollectionKind(str, Enum):
    LIST = "list"
    TUPLE = "tuple"
    SET = "set"
    DICTIONARY = "dictionary"
    DICT = "dictionary"


def _coerce_operator(
    value: str | Enum, enum_type: type[Enum], description: str
) -> Enum:
    try:
        return enum_type(value)
    except ValueError as exc:
        options = ", ".join(repr(item.value) for item in enum_type)
        raise ValueError(
            f"unsupported {description} {value!r}; expected {options}"
        ) from exc


@dataclass(frozen=True, slots=True)
class Constant(Expression):
    value: Any
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Variable(Expression):
    name: str
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        if not _valid_name(self.name):
            raise ValueError(f"invalid IR variable name {self.name!r}")
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class GetItem(Expression):
    collection: Expression
    key: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "collection", ensure_expression(self.collection))
        object.__setattr__(self, "key", ensure_expression(self.key))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Binary(Expression):
    left: Expression
    operator: BinaryOperator | str
    right: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "left", ensure_expression(self.left))
        object.__setattr__(
            self,
            "operator",
            _coerce_operator(self.operator, BinaryOperator, "binary operator"),
        )
        object.__setattr__(self, "right", ensure_expression(self.right))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Compare(Expression):
    left: Expression
    operator: ComparisonOperator | str
    right: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "left", ensure_expression(self.left))
        object.__setattr__(
            self,
            "operator",
            _coerce_operator(self.operator, ComparisonOperator, "comparison operator"),
        )
        object.__setattr__(self, "right", ensure_expression(self.right))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Boolean(Expression):
    operator: BooleanOperator | str
    operands: tuple[Expression, ...] | Sequence[Expression]
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "operator",
            _coerce_operator(self.operator, BooleanOperator, "boolean operator"),
        )
        operands = tuple(ensure_expression(value) for value in self.operands)
        if len(operands) < 2:
            raise ValueError("boolean expressions require at least two operands")
        object.__setattr__(self, "operands", operands)
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Unary(Expression):
    operator: UnaryOperator | str
    operand: Expression
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "operator",
            _coerce_operator(self.operator, UnaryOperator, "unary operator"),
        )
        object.__setattr__(self, "operand", ensure_expression(self.operand))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)


@dataclass(frozen=True, slots=True)
class Call(Expression):
    function: Expression | str
    arguments: tuple[Expression, ...] | Sequence[Expression] = ()
    keyword_arguments: (
        tuple[tuple[str, Expression], ...]
        | Sequence[tuple[str, Expression]]
        | Mapping[str, Expression]
    ) = ()
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        function = self.function
        if isinstance(function, str):
            if not function or any(
                not _valid_name(part) for part in function.split(".")
            ):
                raise ValueError(f"invalid IR callable name {function!r}")
        elif not isinstance(function, Expression):
            raise TypeError("call function must be a name or expression")
        arguments = tuple(ensure_expression(value) for value in self.arguments)
        keyword_items = (
            self.keyword_arguments.items()
            if isinstance(self.keyword_arguments, Mapping)
            else self.keyword_arguments
        )
        keywords: list[tuple[str, Expression]] = []
        seen: set[str] = set()
        for name, value in keyword_items:
            if not _valid_name(name):
                raise ValueError(f"invalid call keyword name {name!r}")
            if name in seen:
                raise ValueError(f"duplicate call keyword {name!r}")
            seen.add(name)
            keywords.append((name, ensure_expression(value)))
        object.__setattr__(self, "arguments", arguments)
        object.__setattr__(self, "keyword_arguments", tuple(keywords))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)

    @property
    def args(self) -> tuple[Expression, ...]:
        return self.arguments

    @property
    def kwargs(self) -> dict[str, Expression]:
        return dict(self.keyword_arguments)


@dataclass(frozen=True, slots=True)
class Collection(Expression):
    kind: CollectionKind | str
    items: Any
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        raw_kind = "dictionary" if self.kind == "dict" else self.kind
        try:
            kind = CollectionKind(raw_kind)
        except ValueError as exc:
            options = ", ".join(item.value for item in CollectionKind)
            raise ValueError(
                f"unsupported collection kind {self.kind!r}; expected {options}"
            ) from exc
        raw_items = self.items
        if kind is CollectionKind.DICTIONARY:
            pairs = raw_items.items() if isinstance(raw_items, Mapping) else raw_items
            items: tuple[Any, ...] = tuple(
                (ensure_expression(key), ensure_expression(value))
                for key, value in pairs
            )
        else:
            if isinstance(raw_items, (str, bytes, bytearray)) or not isinstance(
                raw_items, Sequence
            ):
                raise TypeError(f"{kind.value} collection items must be a sequence")
            items = tuple(ensure_expression(value) for value in raw_items)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "items", items)
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)

    @classmethod
    def list(cls, items: Sequence[Expression], **provenance: Any) -> "Collection":
        return cls(CollectionKind.LIST, items, **provenance)

    @classmethod
    def tuple(cls, items: Sequence[Expression], **provenance: Any) -> "Collection":
        return cls(CollectionKind.TUPLE, items, **provenance)

    @classmethod
    def set(cls, items: Sequence[Expression], **provenance: Any) -> "Collection":
        return cls(CollectionKind.SET, items, **provenance)

    @classmethod
    def dictionary(
        cls,
        items: Mapping[Any, Expression] | Sequence[tuple[Expression, Expression]],
        **provenance: Any,
    ) -> "Collection":
        return cls(CollectionKind.DICTIONARY, items, **provenance)


def ensure_expression(value: Any) -> Expression:
    """Promote a literal to :class:`Constant` for ergonomic IR construction."""

    return value if isinstance(value, Expression) else Constant(value)


def Add(left: Expression, right: Expression, **provenance: Any) -> Binary:
    return Binary(left, BinaryOperator.ADD, right, **provenance)


def Subtract(left: Expression, right: Expression, **provenance: Any) -> Binary:
    return Binary(left, BinaryOperator.SUBTRACT, right, **provenance)


def Multiply(left: Expression, right: Expression, **provenance: Any) -> Binary:
    return Binary(left, BinaryOperator.MULTIPLY, right, **provenance)


def Divide(left: Expression, right: Expression, **provenance: Any) -> Binary:
    return Binary(left, BinaryOperator.DIVIDE, right, **provenance)


def Equal(left: Expression, right: Expression, **provenance: Any) -> Compare:
    return Compare(left, ComparisonOperator.EQUAL, right, **provenance)


def GreaterEqual(left: Expression, right: Expression, **provenance: Any) -> Compare:
    return Compare(left, ComparisonOperator.GREATER_EQUAL, right, **provenance)


def LessEqual(left: Expression, right: Expression, **provenance: Any) -> Compare:
    return Compare(left, ComparisonOperator.LESS_EQUAL, right, **provenance)


def And(*operands: Expression, **provenance: Any) -> Boolean:
    return Boolean(BooleanOperator.AND, operands, **provenance)


def Or(*operands: Expression, **provenance: Any) -> Boolean:
    return Boolean(BooleanOperator.OR, operands, **provenance)


def ListLiteral(items: Sequence[Expression], **provenance: Any) -> Collection:
    return Collection.list(items, **provenance)


def TupleLiteral(items: Sequence[Expression], **provenance: Any) -> Collection:
    return Collection.tuple(items, **provenance)


def SetLiteral(items: Sequence[Expression], **provenance: Any) -> Collection:
    return Collection.set(items, **provenance)


def DictLiteral(
    items: Mapping[Any, Expression] | Sequence[tuple[Expression, Expression]],
    **provenance: Any,
) -> Collection:
    return Collection.dictionary(items, **provenance)
