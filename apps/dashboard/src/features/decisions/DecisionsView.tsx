import { useCallback } from "react";
import type { ApiClient } from "../../api/client";
import { useApiResource } from "../../api/useApiResource";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { useCursor } from "../../hooks/useCursor";
import { ComparisonCard } from "./ComparisonCard";

const PAGE_SIZE = 10;

export function DecisionsView() {
  const pagination = useCursor();
  const loadComparisons = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getComparisons({ limit: PAGE_SIZE, cursor: pagination.cursor }, signal),
    [pagination.cursor],
  );
  const resource = useApiResource(loadComparisons, pagination.cursor ?? "first");

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Evidence-bound comparisons"
        title="Release comparisons"
        description="Compare exact baseline and candidate artifacts, inspect observed field deltas, and see which conclusions remain outside the recorded scope."
        actions={<span className="schema-label">Read-only publications</span>}
      />

      <aside className="decision-principle">
        <strong>The review question is context, not an automatically answered policy.</strong>
        <p>
          The recorded outcome summarizes fields in the declared comparison scope. No observed delta
          means only that those fields matched; it does not mean safe, equivalent, or approved.
          Unexamined behavior remains unknown.
        </p>
      </aside>

      {resource.status === "loading" ? <LoadingPanel label="Loading release comparisons" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title="No release comparison has been published">
          A missing comparison is not a clean result. Compare two case-attached artifacts with the
          CLI, then reopen this read-only view.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="comparison-list">
            {resource.data.items.map((comparison) => (
              <ComparisonCard key={comparison.id} comparison={comparison} />
            ))}
          </div>
          <Pagination
            itemCount={resource.data.items.length}
            canGoBack={pagination.canGoBack}
            canGoForward={resource.data.page.next_cursor !== null}
            onBack={pagination.goBack}
            onForward={() => {
              if (resource.data.page.next_cursor !== null) {
                pagination.goForward(resource.data.page.next_cursor);
              }
            }}
          />
        </>
      ) : null}
    </div>
  );
}
