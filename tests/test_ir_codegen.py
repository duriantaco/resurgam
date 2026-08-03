from __future__ import annotations

import unittest

from resurgam.codegen import (
    SourceMap,
    generate_pseudocode,
    generate_python,
)
from resurgam.ir import (
    And,
    Assign,
    Binary,
    BinaryOperator,
    Call,
    Collection,
    Compare,
    ComparisonOperator,
    Constant,
    DictLiteral,
    ExpressionStatement,
    GetItem,
    If,
    Parameter,
    Program,
    Raise,
    Return,
    Variable,
    While,
)


class IRAndCodeGenerationTests(unittest.TestCase):
    def make_program(self) -> Program:
        return Program(
            name="summarise",
            inputs=[Parameter("values", "list[int]")],
            return_type="dict",
            node_id="program.summarise",
            body=[
                Assign("index", Constant(0), node_id="init.index"),
                Assign("total", Constant(0), node_id="init.total"),
                While(
                    Compare(
                        Variable("index"),
                        ComparisonOperator.LESS_THAN,
                        Call("len", [Variable("values")]),
                    ),
                    [
                        Assign(
                            "total",
                            Binary(
                                Variable("total"),
                                BinaryOperator.ADD,
                                GetItem(Variable("values"), Variable("index")),
                            ),
                            node_id="loop.add",
                            evidence_ids=("trace:sum",),
                        ),
                        Assign(
                            "index",
                            Binary(
                                Variable("index"),
                                BinaryOperator.ADD,
                                Constant(1),
                            ),
                        ),
                    ],
                    node_id="loop.values",
                ),
                If(
                    And(
                        Compare(
                            Variable("total"),
                            ComparisonOperator.GREATER_EQUAL,
                            Constant(0),
                        ),
                        Compare(
                            Call("len", [Variable("values")]),
                            ComparisonOperator.GREATER_EQUAL,
                            Constant(0),
                        ),
                    ),
                    [
                        ExpressionStatement(
                            Call("abs", [Variable("total")]),
                            node_id="observe.absolute",
                        )
                    ],
                ),
                Return(
                    DictLiteral(
                        {
                            "total": Variable("total"),
                            "values": Collection.list([Variable("total")]),
                        }
                    ),
                    node_id="return.summary",
                    evidence_ids=("probe:summary",),
                ),
            ],
        )

    def test_versioned_ir_round_trip(self) -> None:
        program = self.make_program()
        encoded = program.to_json()
        decoded = Program.from_json(encoded)

        self.assertEqual(decoded, program)
        self.assertEqual(decoded.to_json(), encoded)
        self.assertIn('"schema": "resurgam.behavioural_ir"', encoded)
        self.assertIn('"version": 1', encoded)

    def test_python_is_deterministic_compilable_and_executable(self) -> None:
        program = self.make_program()
        first = generate_python(program)
        second = generate_python(Program.from_json(program.to_json()))

        self.assertEqual(first, second)
        compile(first, "<test-generated>", "exec")
        namespace: dict[str, object] = {}
        exec(first, namespace)
        self.assertEqual(
            namespace["summarise"]([1, 2, 3]),
            {"total": 6, "values": [6]},
        )

    def test_source_map_links_lines_to_ir_and_evidence(self) -> None:
        generated = generate_python(self.make_program())
        mapped = [
            entry
            for entry in generated.source_map.entries
            if entry.ir_node_id == "loop.add"
        ]

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0].evidence_ids, ("trace:sum",))
        self.assertIn("total =", generated.splitlines()[mapped[0].line - 1])
        self.assertEqual(
            SourceMap.from_json(generated.source_map.to_json()),
            generated.source_map,
        )

    def test_readable_pseudocode_covers_control_flow(self) -> None:
        pseudocode = generate_pseudocode(self.make_program())
        self.assertIn("FUNCTION summarise(values: list[int]) -> dict", pseudocode)
        self.assertIn("WHILE", pseudocode)
        self.assertIn("IF", pseudocode)
        self.assertIn("RETURN", pseudocode)
        self.assertIn("END FUNCTION", pseudocode)

    def test_raise_statement_generates_compilable_python(self) -> None:
        program = Program(
            name="fail",
            body=[
                Raise(
                    Call("ValueError", [Constant("invalid")]),
                    evidence_ids=("probe:error",),
                )
            ],
        )
        generated = generate_python(program)
        namespace: dict[str, object] = {}
        exec(generated, namespace)
        with self.assertRaisesRegex(ValueError, "invalid"):
            namespace["fail"]()


if __name__ == "__main__":
    unittest.main()
