import { useCallback, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  GhidraCallEdge,
  GhidraImport,
  GhidraString,
  OffsetPageMetadata,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { ErrorPanel, LoadingPanel } from "../../components/ResourceState";

type ReferenceKind = "imports" | "strings" | "callgraph";
const PAGE_SIZE = 50;

interface ReferencePage {
  readonly rows: readonly ReferenceRow[];
  readonly page: OffsetPageMetadata;
}

interface ReferenceRow {
  readonly id: string;
  readonly primary: string;
  readonly secondary: string;
  readonly detail: string;
}

export function GhidraReferencePanel({
  analysisId,
  kind,
}: {
  readonly analysisId: string;
  readonly kind: ReferenceKind;
}) {
  const [offset, setOffset] = useState(0);
  const load = useCallback(
    async (client: ApiClient, signal: AbortSignal): Promise<ReferencePage> => {
      if (kind === "imports") {
        const response = await client.getGhidraImports(
          analysisId,
          { offset, limit: PAGE_SIZE },
          signal,
        );
        return { page: response.page, rows: response.items.map(importRow) };
      }
      if (kind === "strings") {
        const response = await client.getGhidraStrings(
          analysisId,
          { offset, limit: PAGE_SIZE },
          signal,
        );
        return { page: response.page, rows: response.items.map(stringRow) };
      }
      const response = await client.getGhidraCallgraph(
        analysisId,
        { offset, limit: PAGE_SIZE },
        signal,
      );
      return { page: response.page, rows: response.items.map(callRow) };
    },
    [analysisId, kind, offset],
  );
  const resource = useApiResource(load, `${analysisId}:${kind}:${offset}`);

  if (resource.status === "loading") return <LoadingPanel label={`Verifying Ghidra ${kind}`} />;
  if (resource.status === "error")
    return <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  return (
    <div className="reference-panel">
      {resource.data.rows.length === 0 ? (
        <p className="muted-copy">No {kind === "callgraph" ? "call edges" : kind} were recorded.</p>
      ) : (
        <ul className="reference-list">
          {resource.data.rows.map((row) => (
            <li key={row.id}>
              <strong>{row.primary}</strong>
              <code>{row.secondary}</code>
              <span>{row.detail}</span>
            </li>
          ))}
        </ul>
      )}
      <div className="offset-pagination">
        <span>
          {resource.data.page.returned} of {resource.data.page.total} records
        </span>
        <button
          className="button button--secondary"
          type="button"
          disabled={resource.data.page.offset === 0}
          onClick={() => setOffset(Math.max(0, resource.data.page.offset - PAGE_SIZE))}
        >
          Previous
        </button>
        <button
          className="button button--secondary"
          type="button"
          disabled={resource.data.page.next_offset === null}
          onClick={() => {
            const next = resource.data.page.next_offset;
            if (next !== null) setOffset(next);
          }}
        >
          Next
        </button>
      </div>
    </div>
  );
}

function importRow(value: GhidraImport): ReferenceRow {
  return {
    id: `${value.library}:${value.qualified_name}:${value.address ?? "external"}`,
    primary: value.qualified_name,
    secondary: value.address ?? "external",
    detail: `${value.library} · ${value.symbol_type}`,
  };
}

function stringRow(value: GhidraString): ReferenceRow {
  const preview = value.value.length > 512 ? `${value.value.slice(0, 512)}…` : value.value;
  return {
    id: `${value.address}:${value.length}`,
    primary: preview || "[empty string]",
    secondary: value.address,
    detail: `${value.data_type} · ${value.length} units`,
  };
}

function callRow(value: GhidraCallEdge): ReferenceRow {
  return {
    id: `${value.source}:${value.target}:${value.target_entry}`,
    primary: value.target_name,
    secondary: `${value.source_entry} → ${value.target_entry}`,
    detail: value.target_external ? "External call" : "Internal call",
  };
}
