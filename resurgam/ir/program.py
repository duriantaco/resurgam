"""Top-level behavioural program and parameter declarations."""

from __future__ import annotations

import keyword
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from resurgam._json import atomic_write_text

from .expressions import Expression, _normalise_provenance, ensure_expression
from .statements import Statement, _statement_tuple


class _NoDefault:
    __slots__ = ()

    def __repr__(self) -> str:
        return "NO_DEFAULT"


NO_DEFAULT = _NoDefault()


@dataclass(frozen=True, slots=True)
class Parameter:
    name: str
    type_hint: str | None = None
    default: Expression | _NoDefault = NO_DEFAULT
    node_id: str | None = None
    evidence_ids: tuple[str, ...] | Sequence[str] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name.isidentifier()
            or keyword.iskeyword(self.name)
        ):
            raise ValueError(f"invalid parameter name {self.name!r}")
        if self.type_hint is not None and (
            not isinstance(self.type_hint, str) or not self.type_hint.strip()
        ):
            raise ValueError("parameter type hint must be None or a non-empty string")
        if self.default is not NO_DEFAULT:
            object.__setattr__(self, "default", ensure_expression(self.default))
        node_id, evidence_ids = _normalise_provenance(self.node_id, self.evidence_ids)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", evidence_ids)

    def to_dict(self) -> dict[str, Any]:
        from .serialise import parameter_to_dict

        return parameter_to_dict(self)


@dataclass(frozen=True, slots=True, init=False)
class Program:
    """A single reconstructed function.

    ``inputs`` is accepted as an alias for ``parameters`` to mirror the
    architecture document's examples.
    """

    name: str
    parameters: tuple[Parameter, ...]
    body: tuple[Statement, ...]
    return_type: str | None
    node_id: str | None
    evidence_ids: tuple[str, ...]
    metadata: dict[str, Any] = field(compare=True)

    def __init__(
        self,
        parameters: Sequence[Parameter] = (),
        body: Sequence[Statement] = (),
        *,
        name: str = "reconstructed",
        inputs: Sequence[Parameter] | None = None,
        return_type: str | None = None,
        node_id: str | None = None,
        evidence_ids: Sequence[str] = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if inputs is not None:
            if parameters:
                raise ValueError("provide either parameters or inputs, not both")
            parameters = inputs
        if (
            not isinstance(name, str)
            or not name.isidentifier()
            or keyword.iskeyword(name)
        ):
            raise ValueError(f"invalid program name {name!r}")
        parameter_values = tuple(parameters)
        if any(not isinstance(value, Parameter) for value in parameter_values):
            raise TypeError("program parameters must be Parameter values")
        parameter_names = [value.name for value in parameter_values]
        if len(parameter_names) != len(set(parameter_names)):
            raise ValueError("program parameter names must be unique")
        seen_default = False
        for parameter in parameter_values:
            if parameter.default is NO_DEFAULT and seen_default:
                raise ValueError(
                    "a required parameter cannot follow a parameter with a default"
                )
            seen_default = seen_default or parameter.default is not NO_DEFAULT
        if return_type is not None and (
            not isinstance(return_type, str) or not return_type.strip()
        ):
            raise ValueError("return type must be None or a non-empty string")
        node_id, normalised_evidence = _normalise_provenance(node_id, evidence_ids)
        if metadata is not None and not isinstance(metadata, Mapping):
            raise TypeError("program metadata must be a mapping")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "parameters", parameter_values)
        object.__setattr__(self, "body", _statement_tuple(body))
        object.__setattr__(self, "return_type", return_type)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "evidence_ids", normalised_evidence)
        object.__setattr__(self, "metadata", dict(metadata or {}))

    @property
    def inputs(self) -> tuple[Parameter, ...]:
        return self.parameters

    def to_dict(self) -> dict[str, Any]:
        from .serialise import program_to_dict

        return program_to_dict(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "Program":
        from .serialise import program_from_dict

        return program_from_dict(value)

    def to_json(self, *, indent: int | None = 2) -> str:
        from .serialise import dumps

        return dumps(self, indent=indent)

    @classmethod
    def from_json(cls, value: str | bytes | bytearray) -> "Program":
        from .serialise import loads

        return loads(value)

    def write_json(self, path: str | Path, *, indent: int | None = 2) -> None:
        atomic_write_text(Path(path), self.to_json(indent=indent) + "\n")

    @classmethod
    def read_json(cls, path: str | Path) -> "Program":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))
