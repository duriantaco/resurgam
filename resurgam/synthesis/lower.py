"""Lower deterministic learned models into the language-neutral behavioural IR."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping

from resurgam.evidence import (
    BehaviourRule,
    EvidenceGraph,
    EvidenceNode,
    EvidenceStatus,
    NodeKind,
)
from resurgam.ir import (
    Add,
    Assign,
    Collection,
    Compare,
    ComparisonOperator,
    Constant,
    GetItem,
    If,
    Multiply,
    Parameter,
    Program,
    Return,
    Variable,
)
from resurgam.synthesis.learner import Example, LearnedProgram
from resurgam.synthesis.models import (
    AffineModel,
    ArrayModel,
    ConstantModel,
    DependentAffineModel,
    FeaturePath,
    Model,
    ObjectModel,
    SplitModel,
)


@dataclass(frozen=True)
class LoweredReconstruction:
    program: Program
    evidence: EvidenceGraph


class _Lowerer:
    def __init__(self) -> None:
        self.counter = 0
        self.rules: list[BehaviourRule] = []

    def lower(
        self, learned: LearnedProgram, examples: list[Example]
    ) -> LoweredReconstruction:
        evidence_nodes = [
            EvidenceNode(
                id=example.evidence_id,
                kind=NodeKind.OBSERVATION,
                label=f"Successful probe {index}",
                status=EvidenceStatus.CONFIRMED,
                attributes={
                    "input": example.input_value,
                    "output": example.output_value,
                },
            )
            for index, example in enumerate(examples)
        ]
        statements: list[Any] = []
        result = self._materialise(
            learned.root,
            statements,
            output_values={},
            path="result",
        )
        statements.append(
            Return(
                result,
                node_id="return.result",
                evidence_ids=learned.root.evidence_ids,
            )
        )
        program = Program(
            name="reconstructed",
            parameters=(Parameter("input_value", "Any"),),
            return_type="Any",
            body=tuple(statements),
            node_id="program.reconstructed",
            evidence_ids=learned.root.evidence_ids,
            metadata={
                "origin": "deterministic_resurgam_synthesis",
                "behaviour_model": learned.to_dict(),
            },
        )
        graph = EvidenceGraph(
            nodes=evidence_nodes,
            rules=self.rules,
        )
        return LoweredReconstruction(program=program, evidence=graph)

    def _materialise(
        self,
        model: Model,
        statements: list[Any],
        *,
        output_values: Mapping[str, Any],
        path: str,
    ) -> Any:
        self._record_rule(model, path)
        if isinstance(model, ConstantModel):
            return Constant(
                model.value,
                node_id=self._node_id(path, "constant"),
                evidence_ids=model.evidence_ids,
            )
        if isinstance(model, AffineModel):
            return self._affine_expression(
                tuple(model.terms.items()),
                model.intercept,
                evidence_ids=model.evidence_ids,
                path=path,
            )
        if isinstance(model, DependentAffineModel):
            return self._dependent_affine_expression(
                model,
                output_values,
                path=path,
            )
        if isinstance(model, SplitModel):
            variable_name = self._temporary("branch")
            then_body: list[Any] = []
            else_body: list[Any] = []
            then_value = self._materialise(
                model.then_model,
                then_body,
                output_values=output_values,
                path=f"{path}.then",
            )
            else_value = self._materialise(
                model.else_model,
                else_body,
                output_values=output_values,
                path=f"{path}.else",
            )
            then_body.append(
                Assign(
                    variable_name,
                    then_value,
                    node_id=self._node_id(path, "then_assign"),
                    evidence_ids=model.then_model.evidence_ids,
                )
            )
            else_body.append(
                Assign(
                    variable_name,
                    else_value,
                    node_id=self._node_id(path, "else_assign"),
                    evidence_ids=model.else_model.evidence_ids,
                )
            )
            statements.append(
                If(
                    self._condition(model, path),
                    then_body,
                    else_body,
                    node_id=self._node_id(path, "decision"),
                    evidence_ids=model.evidence_ids,
                )
            )
            return Variable(
                variable_name,
                evidence_ids=model.evidence_ids,
            )
        if isinstance(model, ObjectModel):
            fields: list[tuple[Any, Any]] = []
            local_outputs: dict[str, Any] = {}
            for index, (key, field_model) in enumerate(model.fields.items()):
                value = self._materialise(
                    field_model,
                    statements,
                    output_values=local_outputs,
                    path=f"{path}.{key}",
                )
                variable_name = self._temporary("field")
                statements.append(
                    Assign(
                        variable_name,
                        value,
                        node_id=self._node_id(f"{path}.{key}", "assign"),
                        evidence_ids=field_model.evidence_ids,
                    )
                )
                variable = Variable(
                    variable_name, evidence_ids=field_model.evidence_ids
                )
                local_outputs[key] = variable
                fields.append((Constant(key), variable))
            return Collection.dictionary(
                fields,
                node_id=self._node_id(path, "object"),
                evidence_ids=model.evidence_ids,
            )
        if isinstance(model, ArrayModel):
            items = [
                self._materialise(
                    item,
                    statements,
                    output_values=output_values,
                    path=f"{path}[{index}]",
                )
                for index, item in enumerate(model.items)
            ]
            return Collection.list(
                items,
                node_id=self._node_id(path, "array"),
                evidence_ids=model.evidence_ids,
            )
        raise TypeError(f"unsupported learned model: {type(model).__name__}")

    def _condition(self, model: SplitModel, path: str) -> Compare:
        operator = {
            "eq": ComparisonOperator.EQUAL,
            "ge": ComparisonOperator.GREATER_EQUAL,
        }[model.operator_name]
        return Compare(
            self._input_expression(model.path, model.evidence_ids),
            operator,
            Constant(model.pivot, evidence_ids=model.evidence_ids),
            node_id=self._node_id(path, "condition"),
            evidence_ids=model.evidence_ids,
        )

    def _affine_expression(
        self,
        terms: tuple[tuple[FeaturePath, Fraction], ...],
        intercept: Fraction,
        *,
        evidence_ids: tuple[str, ...],
        path: str,
    ) -> Any:
        components = [
            self._scaled(
                self._input_expression(feature_path, evidence_ids),
                coefficient,
                evidence_ids,
            )
            for feature_path, coefficient in terms
        ]
        return self._sum(
            components,
            intercept,
            evidence_ids=evidence_ids,
            path=path,
        )

    def _dependent_affine_expression(
        self,
        model: DependentAffineModel,
        output_values: Mapping[str, Any],
        *,
        path: str,
    ) -> Any:
        components = [
            self._scaled(
                self._input_expression(feature_path, model.evidence_ids),
                coefficient,
                model.evidence_ids,
            )
            for feature_path, coefficient in model.input_terms
        ]
        for key, coefficient in model.output_terms:
            if key not in output_values:
                raise ValueError(
                    f"dependent output {path!r} references unavailable field {key!r}"
                )
            components.append(
                self._scaled(
                    output_values[key],
                    coefficient,
                    model.evidence_ids,
                )
            )
        return self._sum(
            components,
            model.intercept,
            evidence_ids=model.evidence_ids,
            path=path,
        )

    @staticmethod
    def _scaled(
        value: Any, coefficient: Fraction, evidence_ids: tuple[str, ...]
    ) -> Any:
        if coefficient == 1:
            return value
        return Multiply(
            Constant(_number(coefficient), evidence_ids=evidence_ids),
            value,
            evidence_ids=evidence_ids,
        )

    def _sum(
        self,
        components: list[Any],
        intercept: Fraction,
        *,
        evidence_ids: tuple[str, ...],
        path: str,
    ) -> Any:
        if intercept or not components:
            result: Any = Constant(
                _number(intercept),
                evidence_ids=evidence_ids,
            )
        else:
            result = components.pop(0)
        for component in components:
            result = Add(
                result,
                component,
                node_id=self._node_id(path, "arithmetic"),
                evidence_ids=evidence_ids,
            )
        return result

    @staticmethod
    def _input_expression(
        path: FeaturePath,
        evidence_ids: tuple[str, ...],
    ) -> Any:
        expression: Any = Variable("input_value", evidence_ids=evidence_ids)
        for part in path:
            expression = GetItem(
                expression,
                Constant(part, evidence_ids=evidence_ids),
                evidence_ids=evidence_ids,
            )
        return expression

    def _record_rule(self, model: Model, path: str) -> None:
        if not model.evidence_ids:
            raise ValueError(f"learned rule {path!r} has no supporting evidence")
        confidence = len(set(model.evidence_ids)) / (len(set(model.evidence_ids)) + 1)
        self.rules.append(
            BehaviourRule(
                id=self._node_id(path, "rule"),
                condition=(
                    {
                        "feature_path": list(model.path),
                        "operator": model.operator_name,
                        "pivot": model.pivot,
                    }
                    if isinstance(model, SplitModel)
                    else None
                ),
                effects=[
                    {
                        "output_path": path,
                        "model_kind": type(model).__name__,
                    }
                ],
                evidence_ids=model.evidence_ids,
                confidence=confidence,
                verified_inputs=model.evidence_ids,
                counterexamples=(),
                status=EvidenceStatus.INFERRED,
                metadata={
                    "confidence_basis": "n_supporting_probes/(n_supporting_probes+1)"
                },
            )
        )

    def _temporary(self, prefix: str) -> str:
        self.counter += 1
        return f"_resurgam_{prefix}_{self.counter}"

    @staticmethod
    def _node_id(path: str, kind: str) -> str:
        safe = "".join(character if character.isalnum() else "_" for character in path)
        return f"ir.{safe}.{kind}"


def lower_to_ir(
    learned: LearnedProgram,
    examples: list[Example],
) -> LoweredReconstruction:
    return _Lowerer().lower(learned, examples)


def _number(value: Fraction) -> int | float:
    return value.numerator if value.denominator == 1 else float(value)
