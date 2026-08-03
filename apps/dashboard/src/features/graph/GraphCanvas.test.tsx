import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { EntityRecord, RelationshipRecord } from "../../api/types";
import { GraphCanvas } from "./GraphCanvas";
import { GRAPH_NODE_LIMIT, selectGraphNodes } from "./graphSelection";

const NODE: EntityRecord = {
  id: `entity_${"a".repeat(64)}`,
  kind: "function",
  key: "ram:0x1000",
  label: "main",
};

describe("GraphCanvas", () => {
  it("lets keyboard users focus a visible graph node", () => {
    const onSelect = vi.fn();
    render(<GraphCanvas nodes={[NODE]} edges={[]} selectedId={null} onSelect={onSelect} />);

    fireEvent.keyDown(screen.getByRole("button", { name: "Focus function main" }), {
      key: "Enter",
    });

    expect(onSelect).toHaveBeenCalledWith(NODE.id);
  });

  it("keeps a digest-sorted hub and its meaningful relationships in a bounded map", () => {
    const root = entity("f".repeat(64), "artifact", "resurgam wheel");
    const analysis = entity("e".repeat(64), "analysis", "Static analysis");
    const decomposition = entity("d".repeat(64), "decomposition", "Recursive decomposition");
    const children = Array.from({ length: 117 }, (_, index) =>
      entity(`1${index.toString(16).padStart(63, "0")}`, "artifact", `wheel member ${index}`),
    );
    const edges = [
      relationship("analysis", root, "analysed-by", analysis),
      relationship("decomposition", root, "analysed-by", decomposition),
      ...children.map((child, index) =>
        relationship(`contains-${index.toString().padStart(3, "0")}`, root, "contains", child),
      ),
    ];
    const digestSortedNodes = [...children, decomposition, analysis, root].sort((left, right) =>
      left.id.localeCompare(right.id),
    );

    render(
      <GraphCanvas nodes={digestSortedNodes} edges={edges} selectedId={null} onSelect={vi.fn()} />,
    );

    expect(
      screen.getByRole("img", {
        name: `Relationship map with ${GRAPH_NODE_LIMIT} nodes and 41 visible edges`,
      }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Focus artifact resurgam wheel" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Focus analysis Static analysis" })).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Focus decomposition Recursive decomposition" }),
    ).toBeVisible();
    expect(screen.getByText(/prioritizes connected entities/)).toBeVisible();
  });

  it("selects the same connected neighborhood regardless of API record order", () => {
    const hub = entity("f".repeat(64), "artifact", "hub");
    const analysis = entity("e".repeat(64), "analysis", "analysis");
    const child = entity("a".repeat(64), "artifact", "child");
    const isolated = entity("0".repeat(64), "domain", "isolated");
    const edges = [
      relationship("2", hub, "contains", child),
      relationship("1", hub, "analysed-by", analysis),
    ];

    const forward = selectGraphNodes([isolated, child, analysis, hub], edges, 3);
    const reversed = selectGraphNodes([hub, analysis, child, isolated], [...edges].reverse(), 3);

    expect(forward.map((node) => node.id)).toEqual(reversed.map((node) => node.id));
    expect(forward.map((node) => node.label)).toEqual(["hub", "child", "analysis"]);
  });

  it("retains an explicitly focused node inside the visual bound", () => {
    const hub = entity("f".repeat(64), "artifact", "hub");
    const focused = entity("0".repeat(64), "domain", "focused isolate");
    const leaves = Array.from({ length: GRAPH_NODE_LIMIT }, (_, index) =>
      entity(`1${index.toString(16).padStart(63, "0")}`, "artifact", `leaf ${index}`),
    );
    const edges = leaves.map((leaf, index) => relationship(String(index), hub, "contains", leaf));

    const selected = selectGraphNodes(
      [focused, hub, ...leaves],
      edges,
      GRAPH_NODE_LIMIT,
      focused.id,
    );

    expect(selected).toContainEqual(focused);
    expect(selected).toHaveLength(GRAPH_NODE_LIMIT);
  });
});

function entity(idSuffix: string, kind: string, label: string): EntityRecord {
  return {
    id: `entity_${idSuffix.padStart(64, "0")}`,
    kind,
    key: label,
    label,
  };
}

function relationship(
  idSuffix: string,
  source: EntityRecord,
  predicate: string,
  target: EntityRecord,
): RelationshipRecord {
  return {
    id: `relationship_${idSuffix.padStart(64, "0")}`,
    source_id: source.id,
    predicate,
    target_id: target.id,
  };
}
