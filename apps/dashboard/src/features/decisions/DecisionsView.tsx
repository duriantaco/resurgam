import { useCallback, useEffect, useState } from "react";
import type { ApiClient } from "../../api/client";
import { useApi } from "../../api/context";
import type { ArtifactRecord } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { type ViewKey, viewHref } from "../../app/routes";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { useCursor } from "../../hooks/useCursor";
import { ComparisonCard } from "./ComparisonCard";

const PAGE_SIZE = 10;

export function DecisionsView({
  onNavigate,
  artifacts = [],
}: {
  readonly onNavigate?: (view: ViewKey) => void;
  readonly artifacts?: readonly ArtifactRecord[];
}) {
  const client = useApi();
  const pagination = useCursor();
  const loadComparisons = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getComparisons({ limit: PAGE_SIZE, cursor: pagination.cursor }, signal),
    [pagination.cursor],
  );
  const resource = useApiResource(loadComparisons, pagination.cursor ?? "first");
  const loadWorkflow = useCallback(
    async (client: ApiClient, signal: AbortSignal) => client.getWorkflow(signal),
    [],
  );
  const workflow = useApiResource(loadWorkflow, "comparison-imports");
  const [notice, setNotice] = useState<string | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: Import notices belong to the current case and comparison page.
  useEffect(() => setNotice(null), [client, pagination.cursor]);

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Understand an update"
        title="Release comparisons"
        description="See what changed between two versions, which evidence supports the changes, and what remains untested."
        actions={
          <a
            className="button button--secondary"
            href={viewHref("start")}
            onClick={(event) => {
              if (
                onNavigate &&
                !(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
              ) {
                event.preventDefault();
                onNavigate("start");
              }
            }}
          >
            Start a comparison
          </a>
        }
      />

      <p className="muted-copy">
        Start with the changes relevant to your use, inspect their evidence, then check the supplied
        compatibility results. Recorded differences are grouped by type; their count does not
        measure importance.
      </p>
      {notice ? <p role="status">{notice}</p> : null}
      {workflow.status === "error" ? (
        <aside className="decision-principle">
          <p>Comparisons remain available. Import availability could not be loaded.</p>
          <button className="button button--secondary" type="button" onClick={workflow.reload}>
            Retry import availability
          </button>
        </aside>
      ) : null}

      {resource.status === "loading" ? <LoadingPanel label="Loading release comparisons" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title="No release comparison has been published">
          A missing comparison is not a clean result. Open Start &amp; review, choose Review version
          changes, and analyze both files before running a comparison.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="comparison-list">
            {resource.data.items.map((comparison) => (
              <ComparisonCard
                key={comparison.id}
                comparison={comparison}
                importEnabled={workflow.status === "success" && workflow.data.enabled}
                onImported={() => {
                  setNotice(`Compatibility report attached to ${comparison.label}.`);
                  resource.reload();
                }}
                baselineName={
                  artifacts.find(
                    (item) =>
                      item.id === comparison.baseline.artifact_id &&
                      item.sha256 === comparison.baseline.sha256,
                  )?.label
                }
                candidateName={
                  artifacts.find(
                    (item) =>
                      item.id === comparison.candidate.artifact_id &&
                      item.sha256 === comparison.candidate.sha256,
                  )?.label
                }
              />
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
