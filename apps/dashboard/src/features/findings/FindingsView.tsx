import { useCallback, useState } from "react";
import type { ApiClient } from "../../api/client";
import type { FindingSeverity, FindingStatus } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { useCursor } from "../../hooks/useCursor";
import { FindingCard } from "./FindingCard";

const PAGE_SIZE = 40;

export function FindingsView() {
  const pagination = useCursor();
  const [status, setStatus] = useState<FindingStatus | "">("");
  const [severity, setSeverity] = useState<FindingSeverity | "">("");
  const loadFindings = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getFindings({ limit: PAGE_SIZE, cursor: pagination.cursor, status, severity }, signal),
    [pagination.cursor, severity, status],
  );
  const resource = useApiResource(
    loadFindings,
    `${pagination.cursor ?? "first"}:${status}:${severity}`,
  );

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Assessed claims"
        title="Findings"
        description="Review claims separately from raw evidence, with explicit status, severity, and provenance links."
      />
      <div className="toolbar toolbar--filters">
        <label>
          <span>Status</span>
          <select
            value={status}
            onChange={(event) => {
              setStatus(event.target.value as FindingStatus | "");
              pagination.reset();
            }}
          >
            <option value="">All statuses</option>
            <option value="candidate">Candidate</option>
            <option value="confirmed">Confirmed</option>
            <option value="rejected">Rejected</option>
            <option value="resolved">Resolved</option>
          </select>
        </label>
        <label>
          <span>Severity</span>
          <select
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value as FindingSeverity | "");
              pagination.reset();
            }}
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </label>
      </div>

      {resource.status === "loading" ? <LoadingPanel label="Loading assessed findings" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title="No findings match">
          No assessed claims currently match these filters.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="finding-list">
            {resource.data.items.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
          <Pagination
            itemCount={resource.data.items.length}
            canGoBack={pagination.canGoBack}
            canGoForward={resource.data.page.next_cursor !== null}
            onBack={pagination.goBack}
            onForward={() => {
              if (resource.data.page.next_cursor !== null)
                pagination.goForward(resource.data.page.next_cursor);
            }}
          />
        </>
      ) : null}
    </div>
  );
}
