from __future__ import annotations

import json
import unittest

from resurgam.evidence import (
    BehaviourRule,
    EdgeRelation,
    EvidenceEdge,
    EvidenceGraph,
    EvidenceNode,
    EvidenceStatus,
    EvidenceValidationError,
    NodeKind,
    combine_confidences,
)


class EvidenceGraphTests(unittest.TestCase):
    def make_graph(self) -> EvidenceGraph:
        input_node = EvidenceNode(
            "input.total",
            NodeKind.INPUT_FIELD,
            "order total",
            EvidenceStatus.CONFIRMED,
            {"json_path": "$.total"},
        )
        comparison = EvidenceNode(
            "comparison.free_shipping",
            NodeKind.COMPARISON,
            "total >= 100",
            EvidenceStatus.CONFIRMED,
        )
        edge = EvidenceEdge(
            "edge.total_threshold",
            input_node.id,
            comparison.id,
            EdgeRelation.DEPENDS_ON,
            EvidenceStatus.CONFIRMED,
        )
        rule = BehaviourRule(
            id="rule.free_shipping",
            condition={"operator": ">=", "left": "total", "right": 100},
            effects=[{"assign": {"shipping": 0}}],
            evidence_ids=(comparison.id, edge.id),
            confidence=0.99,
            verified_inputs=("probe:99", "probe:100"),
            status=EvidenceStatus.CONFIRMED,
        )
        return EvidenceGraph([comparison, input_node], [edge], [rule])

    def test_versioned_json_round_trip_is_stable(self) -> None:
        graph = self.make_graph()
        encoded = graph.to_json()
        decoded = EvidenceGraph.from_json(encoded)

        self.assertEqual(graph, decoded)
        self.assertEqual(encoded, decoded.to_json())
        document = json.loads(encoded)
        self.assertEqual(document["version"], 1)
        self.assertEqual(
            [node["id"] for node in document["nodes"]],
            ["comparison.free_shipping", "input.total"],
        )
        self.assertIs(decoded.nodes["input.total"].status, EvidenceStatus.CONFIRMED)

    def test_dangling_edge_is_rejected(self) -> None:
        graph = EvidenceGraph([EvidenceNode("one", "custom")])
        with self.assertRaisesRegex(EvidenceValidationError, "dangling"):
            graph.add_edge(EvidenceEdge("bad", "one", "missing", "depends_on"))

    def test_dangling_rule_evidence_is_rejected(self) -> None:
        graph = EvidenceGraph([EvidenceNode("one", "custom")])
        with self.assertRaisesRegex(EvidenceValidationError, "dangling"):
            graph.add_rule(
                BehaviourRule(
                    "rule",
                    condition=None,
                    effects=["return 1"],
                    evidence_ids=("missing",),
                    confidence=0.4,
                )
            )

    def test_rule_must_always_have_evidence(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires at least one evidence"):
            BehaviourRule(
                "unsupported",
                condition=None,
                effects=["return 1"],
                evidence_ids=(),
                confidence=0.2,
            )

    def test_confidence_combination_is_deterministic(self) -> None:
        self.assertAlmostEqual(combine_confidences([0.5, 0.5]), 0.75)
        self.assertEqual(combine_confidences([]), 0.0)


if __name__ == "__main__":
    unittest.main()
