import type { EntityRecord, RelationshipRecord } from "../../api/types";
import { compactId } from "../../lib/display";

export interface RelationshipListProps {
  readonly nodes: readonly EntityRecord[];
  readonly edges: readonly RelationshipRecord[];
  readonly onSelect: (id: string) => void;
}

export function RelationshipList({ nodes, edges, onSelect }: RelationshipListProps) {
  const nodesById = new Map(nodes.map((node) => [node.id, node]));
  return (
    <section className="panel relationship-panel" aria-labelledby="relationship-list-title">
      <div className="panel__header">
        <h2 id="relationship-list-title">Relationships</h2>
        <span>{edges.length} loaded</span>
      </div>
      {edges.length === 0 ? (
        <p className="muted-copy">No relationships connect the nodes on this page.</p>
      ) : (
        <ul className="relationship-list">
          {edges.map((edge) => {
            const source = nodesById.get(edge.source_id);
            const target = nodesById.get(edge.target_id);
            return (
              <li key={edge.id}>
                <button type="button" onClick={() => onSelect(edge.source_id)}>
                  {source?.label ?? compactId(edge.source_id)}
                </button>
                <span>{edge.predicate}</span>
                <button type="button" onClick={() => onSelect(edge.target_id)}>
                  {target?.label ?? compactId(edge.target_id)}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
