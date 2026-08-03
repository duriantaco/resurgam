import { useCallback, useState } from "react";
import type { ApiClient } from "../../api/client";
import type { ObservationMode } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { useCursor } from "../../hooks/useCursor";
import { ObservationCard } from "./ObservationCard";
import { ToolRunCard } from "./ToolRunCard";

type EvidenceTab = "observations" | "tool-runs";
const PAGE_SIZE = 40;

export function EvidenceView() {
  const [tab, setTab] = useState<EvidenceTab>("observations");
  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Provenance trail"
        title="Evidence & tool runs"
        description="Trace how information entered the case and inspect the bounded receipts produced by analyzer execution."
      />
      <div className="segmented-control" role="tablist" aria-label="Evidence type">
        <button
          id="observations-tab"
          role="tab"
          aria-controls="observations-panel"
          aria-selected={tab === "observations"}
          tabIndex={tab === "observations" ? 0 : -1}
          type="button"
          onClick={() => setTab("observations")}
        >
          Observations
        </button>
        <button
          id="tool-runs-tab"
          role="tab"
          aria-controls="tool-runs-panel"
          aria-selected={tab === "tool-runs"}
          tabIndex={tab === "tool-runs" ? 0 : -1}
          type="button"
          onClick={() => setTab("tool-runs")}
        >
          Tool runs
        </button>
      </div>
      {tab === "observations" ? <ObservationsPanel /> : <ToolRunsPanel />}
    </div>
  );
}

function ObservationsPanel() {
  const pagination = useCursor();
  const [mode, setMode] = useState<ObservationMode | "">("");
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getObservations({ limit: PAGE_SIZE, cursor: pagination.cursor, mode }, signal),
    [mode, pagination.cursor],
  );
  const resource = useApiResource(load, `${pagination.cursor ?? "first"}:${mode}`);
  return (
    <section
      id="observations-panel"
      role="tabpanel"
      aria-labelledby="observations-tab"
      className="view-stack"
    >
      <div className="toolbar toolbar--filters">
        <label>
          <span>Evidence mode</span>
          <select
            value={mode}
            onChange={(event) => {
              setMode(event.target.value as ObservationMode | "");
              pagination.reset();
            }}
          >
            <option value="">All modes</option>
            <option value="passive">Passive</option>
            <option value="authenticated">Authenticated</option>
            <option value="active">Active</option>
            <option value="supplied">Supplied</option>
            <option value="derived">Derived</option>
          </select>
        </label>
      </div>
      {resource.status === "loading" ? <LoadingPanel label="Loading observations" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title="No observations match">
          Change the evidence mode or collect evidence from the CLI.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="record-grid">
            {resource.data.items.map((item) => (
              <ObservationCard key={item.id} observation={item} />
            ))}
          </div>
          <EvidencePagination resource={resource.data} pagination={pagination} />
        </>
      ) : null}
    </section>
  );
}

function ToolRunsPanel() {
  const pagination = useCursor();
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getReceipts({ limit: PAGE_SIZE, cursor: pagination.cursor }, signal),
    [pagination.cursor],
  );
  const resource = useApiResource(load, pagination.cursor ?? "first");
  return (
    <section
      id="tool-runs-panel"
      role="tabpanel"
      aria-labelledby="tool-runs-tab"
      className="view-stack"
    >
      {resource.status === "loading" ? <LoadingPanel label="Loading tool receipts" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title="No tool runs recorded">
          Analyze an attached artifact to create an evidence-linked execution receipt.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="record-grid">
            {resource.data.items.map((item) => (
              <ToolRunCard key={item.id} receipt={item} />
            ))}
          </div>
          <EvidencePagination resource={resource.data} pagination={pagination} />
        </>
      ) : null}
    </section>
  );
}

function EvidencePagination({
  resource,
  pagination,
}: {
  readonly resource: {
    readonly items: readonly unknown[];
    readonly page: { readonly next_cursor: string | null };
  };
  readonly pagination: ReturnType<typeof useCursor>;
}) {
  return (
    <Pagination
      itemCount={resource.items.length}
      canGoBack={pagination.canGoBack}
      canGoForward={resource.page.next_cursor !== null}
      onBack={pagination.goBack}
      onForward={() => {
        if (resource.page.next_cursor !== null) pagination.goForward(resource.page.next_cursor);
      }}
    />
  );
}
