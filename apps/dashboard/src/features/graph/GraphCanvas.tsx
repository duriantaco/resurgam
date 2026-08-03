import { useMemo } from "react";
import type { EntityRecord, RelationshipRecord } from "../../api/types";
import { GRAPH_NODE_LIMIT, selectGraphNodes } from "./graphSelection";

interface PositionedNode {
  readonly node: EntityRecord;
  readonly x: number;
  readonly y: number;
}

export interface GraphCanvasProps {
  readonly nodes: readonly EntityRecord[];
  readonly edges: readonly RelationshipRecord[];
  readonly selectedId: string | null;
  readonly onSelect: (id: string) => void;
}

export function GraphCanvas({ nodes, edges, selectedId, onSelect }: GraphCanvasProps) {
  const displayedNodes = useMemo(
    () => selectGraphNodes(nodes, edges, GRAPH_NODE_LIMIT, selectedId),
    [nodes, edges, selectedId],
  );
  const positions = useMemo(() => positionNodes(displayedNodes), [displayedNodes]);
  const byId = useMemo(() => new Map(positions.map((item) => [item.node.id, item])), [positions]);
  const displayedEdges = edges.filter(
    (edge) => byId.has(edge.source_id) && byId.has(edge.target_id),
  );

  return (
    <div className="graph-canvas">
      <svg
        viewBox="0 0 900 480"
        role="img"
        aria-label={`Relationship map with ${displayedNodes.length} nodes and ${displayedEdges.length} visible edges`}
      >
        <title>Case relationship map</title>
        <g className="graph-canvas__edges">
          {displayedEdges.map((edge) => {
            const source = byId.get(edge.source_id);
            const target = byId.get(edge.target_id);
            if (source === undefined || target === undefined) return null;
            return <line key={edge.id} x1={source.x} y1={source.y} x2={target.x} y2={target.y} />;
          })}
        </g>
        <g className="graph-canvas__nodes">
          {positions.map(({ node, x, y }) => {
            const selected = node.id === selectedId;
            return (
              <g key={node.id}>
                <g
                  className={selected ? "graph-node is-selected" : "graph-node"}
                  transform={`translate(${x} ${y})`}
                >
                  <circle r={selected ? 14 : 10} />
                  <text y={-18} textAnchor="middle">
                    {shortLabel(node.label)}
                  </text>
                </g>
                <foreignObject
                  className="graph-node-control"
                  x={x - 16}
                  y={y - 16}
                  width="32"
                  height="32"
                >
                  <button
                    className="graph-node-button"
                    type="button"
                    aria-label={`Focus ${node.kind} ${node.label}`}
                    aria-pressed={selected}
                    onClick={() => onSelect(node.id)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        onSelect(node.id);
                      }
                    }}
                  />
                </foreignObject>
              </g>
            );
          })}
        </g>
      </svg>
      {nodes.length > displayedNodes.length ? (
        <p className="graph-canvas__limit">
          Map prioritizes connected entities and is limited to {GRAPH_NODE_LIMIT} nodes. Use search
          or focus to narrow the view.
        </p>
      ) : null}
    </div>
  );
}

function positionNodes(nodes: readonly EntityRecord[]): readonly PositionedNode[] {
  const centerX = 450;
  const centerY = 240;
  const hub = nodes[0];
  if (hub === undefined) return [];
  const positioned: PositionedNode[] = [{ node: hub, x: centerX, y: centerY }];
  positioned.push(
    ...nodes.slice(1).map((node, index) => {
      const ring = Math.floor(index / 14);
      const ringStart = ring * 14;
      const ringCount = Math.min(14, nodes.length - 1 - ringStart);
      const angle = ((index - ringStart) / ringCount) * Math.PI * 2 - Math.PI / 2;
      const radiusX = 150 + ring * 115;
      const radiusY = 88 + ring * 58;
      return {
        node,
        x: centerX + Math.cos(angle) * radiusX,
        y: centerY + Math.sin(angle) * radiusY,
      };
    }),
  );
  return positioned;
}

function shortLabel(label: string): string {
  return label.length > 18 ? `${label.slice(0, 17)}…` : label;
}
