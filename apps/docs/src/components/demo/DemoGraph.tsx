import { useMemo, useState } from "react";
import type {
  EvidenceRecord,
  GraphEdgeRecord,
  GraphNodeRecord,
} from "./types";
import styles from "./DemoWorkbench.module.css";

interface DemoGraphProps {
  readonly nodes: readonly GraphNodeRecord[];
  readonly edges: readonly GraphEdgeRecord[];
  readonly evidence: readonly EvidenceRecord[];
}

export function DemoGraph({ nodes, edges, evidence }: DemoGraphProps) {
  const [selectedId, setSelectedId] = useState(nodes[0]?.id ?? "");
  const selected = nodes.find((node) => node.id === selectedId) ?? nodes[0];
  const nodeMap = useMemo(
    () => new Map(nodes.map((node) => [node.id, node])),
    [nodes],
  );
  const evidenceMap = useMemo(
    () => new Map(evidence.map((item) => [item.id, item])),
    [evidence],
  );

  return (
    <div className={styles.graphLayout}>
      <div className={styles.graphCanvas}>
        <svg
          className={styles.graph}
          viewBox="0 0 650 330"
          role="img"
          aria-labelledby="demo-graph-title demo-graph-description"
        >
          <title id="demo-graph-title">Public evidence graph projection</title>
          <desc id="demo-graph-description">
            A visual projection of cited entities and relationships. Use the
            node controls after the diagram to inspect each entity.
          </desc>
          <defs>
            <marker
              id="demo-arrow"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
            >
              <path d="M0,0 L8,4 L0,8 z" className={styles.graphArrow} />
            </marker>
          </defs>
          {edges.map((edge) => {
            const source = nodeMap.get(edge.source);
            const target = nodeMap.get(edge.target);
            if (!source || !target) {
              return null;
            }
            const middleX = (source.x + target.x) / 2;
            const middleY = (source.y + target.y) / 2;
            return (
              <g key={`${edge.source}-${edge.predicate}-${edge.target}`}>
                <line
                  x1={source.x + 68}
                  y1={source.y}
                  x2={target.x - 68}
                  y2={target.y}
                  className={styles.graphEdge}
                  markerEnd="url(#demo-arrow)"
                />
                <text
                  x={middleX}
                  y={middleY - 8}
                  textAnchor="middle"
                  className={styles.graphEdgeLabel}
                >
                  {edge.predicate}
                </text>
              </g>
            );
          })}
          {nodes.map((node) => {
            const selectedNode = node.id === selected?.id;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x - 68} ${node.y - 25})`}
                className={selectedNode ? styles.graphNodeSelected : styles.graphNode}
              >
                <rect width="136" height="50" rx="10" />
                <text x="68" y="21" textAnchor="middle" className={styles.nodeLabel}>
                  {node.label}
                </text>
                <text x="68" y="38" textAnchor="middle" className={styles.nodeKind}>
                  {node.kind}
                </text>
              </g>
            );
          })}
        </svg>
        <div className={styles.graphNodeControls} aria-label="Evidence graph nodes">
          {nodes.map((node) => (
            <button
              type="button"
              key={node.id}
              aria-label={`${node.label}, ${node.kind}`}
              aria-pressed={node.id === selected?.id}
              onClick={() => setSelectedId(node.id)}
            >
              {node.label} <span>{node.kind}</span>
            </button>
          ))}
        </div>
      </div>
      {selected ? (
        <aside className={styles.graphInspector} aria-live="polite">
          <span className={styles.eyebrow}>{selected.kind}</span>
          <h3>{selected.label}</h3>
          <p>{selected.detail}</p>
          <h4>Supporting evidence</h4>
          <ul>
            {selected.evidenceIds.map((id) => {
              const record = evidenceMap.get(id);
              return (
                <li key={id}>
                  <code>{record?.collector ?? id}</code>
                  {record ? ` — ${record.summary}` : ""}
                </li>
              );
            })}
          </ul>
        </aside>
      ) : null}
    </div>
  );
}
