import type { EntityRecord, RelationshipRecord } from "../../api/types";

export const GRAPH_NODE_LIMIT = 42;

interface CandidateScore {
  readonly node: EntityRecord;
  readonly connectedEdgeCount: number;
  readonly introducesPredicate: boolean;
  readonly newPredicateCount: number;
  readonly rarestNewPredicateFrequency: number;
  readonly rarestConnectedPredicateFrequency: number;
  readonly degree: number;
  readonly predicateCount: number;
}

/**
 * Select a deterministic, bounded graph neighborhood for the canvas.
 *
 * The API's node order is an integrity-friendly ID order, not a useful visual
 * order. Starting from the strongest hub and growing across incident edges
 * keeps the bounded canvas connected. Relationship diversity is used before
 * ID tie-breaking so a low-frequency edge such as `analysed-by` is not hidden
 * behind dozens of otherwise equivalent `contains` leaves.
 */
export function selectGraphNodes(
  nodes: readonly EntityRecord[],
  edges: readonly RelationshipRecord[],
  limit = GRAPH_NODE_LIMIT,
  preferredId: string | null = null,
): readonly EntityRecord[] {
  if (!Number.isInteger(limit) || limit <= 0 || nodes.length === 0) return [];

  const orderedNodes = [...nodes].sort(compareNodeIds);
  const nodeById = new Map(orderedNodes.map((node) => [node.id, node]));
  const boundedLimit = Math.min(limit, nodeById.size);
  const incidentEdges = new Map<string, RelationshipRecord[]>(
    orderedNodes.map((node) => [node.id, []]),
  );
  const predicateFrequency = new Map<string, number>();
  const usableEdges = edges
    .filter((edge) => nodeById.has(edge.source_id) && nodeById.has(edge.target_id))
    .sort(compareEdges);

  for (const edge of usableEdges) {
    incidentEdges.get(edge.source_id)?.push(edge);
    if (edge.target_id !== edge.source_id) incidentEdges.get(edge.target_id)?.push(edge);
    predicateFrequency.set(edge.predicate, (predicateFrequency.get(edge.predicate) ?? 0) + 1);
  }

  const selectedIds = new Set<string>();
  if (preferredId !== null && nodeById.has(preferredId)) selectedIds.add(preferredId);

  while (selectedIds.size < boundedLimit) {
    const representedPredicates = visiblePredicates(usableEdges, selectedIds);
    const candidates = orderedNodes
      .filter((node) => !selectedIds.has(node.id))
      .map((node) =>
        scoreCandidate(
          node,
          incidentEdges.get(node.id) ?? [],
          selectedIds,
          representedPredicates,
          predicateFrequency,
        ),
      )
      .sort(compareCandidates);
    const next = candidates[0];
    if (next === undefined) break;
    selectedIds.add(next.node.id);
  }

  return [...selectedIds].map((id) => nodeById.get(id)).filter(isEntityRecord);
}

function scoreCandidate(
  node: EntityRecord,
  incident: readonly RelationshipRecord[],
  selectedIds: ReadonlySet<string>,
  representedPredicates: ReadonlySet<string>,
  predicateFrequency: ReadonlyMap<string, number>,
): CandidateScore {
  const connectedEdges = incident.filter((edge) => {
    const otherId = edge.source_id === node.id ? edge.target_id : edge.source_id;
    return selectedIds.has(otherId);
  });
  const predicates = new Set(incident.map((edge) => edge.predicate));
  const newPredicates = new Set(
    connectedEdges
      .map((edge) => edge.predicate)
      .filter((predicate) => !representedPredicates.has(predicate)),
  );
  const rarestNewPredicateFrequency = Math.min(
    ...[...newPredicates].map(
      (predicate) => predicateFrequency.get(predicate) ?? Number.MAX_SAFE_INTEGER,
    ),
    Number.MAX_SAFE_INTEGER,
  );
  const rarestConnectedPredicateFrequency = Math.min(
    ...connectedEdges.map(
      (edge) => predicateFrequency.get(edge.predicate) ?? Number.MAX_SAFE_INTEGER,
    ),
    Number.MAX_SAFE_INTEGER,
  );
  return {
    node,
    connectedEdgeCount: connectedEdges.length,
    introducesPredicate: newPredicates.size > 0,
    newPredicateCount: newPredicates.size,
    rarestNewPredicateFrequency,
    rarestConnectedPredicateFrequency,
    degree: incident.length,
    predicateCount: predicates.size,
  };
}

function compareCandidates(left: CandidateScore, right: CandidateScore): number {
  const leftConnected = left.connectedEdgeCount > 0;
  const rightConnected = right.connectedEdgeCount > 0;
  if (leftConnected !== rightConnected) return leftConnected ? -1 : 1;
  if (left.introducesPredicate !== right.introducesPredicate) {
    return left.introducesPredicate ? -1 : 1;
  }
  if (left.newPredicateCount !== right.newPredicateCount) {
    return right.newPredicateCount - left.newPredicateCount;
  }
  if (left.connectedEdgeCount !== right.connectedEdgeCount) {
    return right.connectedEdgeCount - left.connectedEdgeCount;
  }
  if (left.rarestNewPredicateFrequency !== right.rarestNewPredicateFrequency) {
    return left.rarestNewPredicateFrequency - right.rarestNewPredicateFrequency;
  }
  if (left.rarestConnectedPredicateFrequency !== right.rarestConnectedPredicateFrequency) {
    return left.rarestConnectedPredicateFrequency - right.rarestConnectedPredicateFrequency;
  }
  if (left.degree !== right.degree) return right.degree - left.degree;
  if (left.predicateCount !== right.predicateCount) {
    return right.predicateCount - left.predicateCount;
  }
  return left.node.id.localeCompare(right.node.id);
}

function visiblePredicates(
  edges: readonly RelationshipRecord[],
  selectedIds: ReadonlySet<string>,
): ReadonlySet<string> {
  return new Set(
    edges
      .filter((edge) => selectedIds.has(edge.source_id) && selectedIds.has(edge.target_id))
      .map((edge) => edge.predicate),
  );
}

function compareNodeIds(left: EntityRecord, right: EntityRecord): number {
  return left.id.localeCompare(right.id);
}

function compareEdges(left: RelationshipRecord, right: RelationshipRecord): number {
  return left.id.localeCompare(right.id);
}

function isEntityRecord(node: EntityRecord | undefined): node is EntityRecord {
  return node !== undefined;
}
