import { type ReactNode, useCallback } from "react";
import type { ApiClient } from "../../api/client";
import type { AnalysisRecord, PageEnvelope } from "../../api/types";
import { type ApiResource, useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { type CursorController, useCursor } from "../../hooks/useCursor";
import { AnalysisCard } from "./AnalysisCard";
import { ArtifactCard } from "./ArtifactCard";

const PAGE_SIZE = 30;

export function ArtifactsView({
  caseSlug,
  onNavigate,
  selectedArtifactId,
  onSelectArtifact,
  onOpenCodeAnalysis,
}: {
  readonly caseSlug: string;
  readonly onNavigate: (view: ViewKey) => void;
  readonly selectedArtifactId?: string | null;
  readonly onSelectArtifact?: (id: string) => void;
  readonly onOpenCodeAnalysis?: (analysis: AnalysisRecord) => void;
}) {
  const artifactPages = useCursor();
  const analysisPages = useCursor();
  const loadArtifacts = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getArtifacts({ limit: PAGE_SIZE, cursor: artifactPages.cursor }, signal),
    [artifactPages.cursor],
  );
  const loadAnalyses = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getAnalyses({ limit: PAGE_SIZE, cursor: analysisPages.cursor }, signal),
    [analysisPages.cursor],
  );
  const artifacts = useApiResource(loadArtifacts, artifactPages.cursor ?? "first");
  const analyses = useApiResource(loadAnalyses, analysisPages.cursor ?? "first");

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Supporting evidence"
        title="Files & saved analyses"
        description="Browse files across this case. Choose a file to read its explanation, or expand its saved technical evidence."
        actions={
          <button type="button" className="button" onClick={() => onNavigate("start")}>
            Add a file
          </button>
        }
      />
      <PagedRecordSection
        title="Artifacts"
        resource={artifacts}
        empty="No artifacts are attached to this case."
        pagination={artifactPages}
      >
        {artifacts.data?.items.map((artifact) => (
          <div key={artifact.id} className="view-stack">
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                onSelectArtifact?.(artifact.id);
                onNavigate("overview");
              }}
            >
              {artifact.id === selectedArtifactId
                ? "Read selected software summary"
                : `Understand ${artifact.label}`}
            </button>
            <ArtifactCard artifact={artifact} />
          </div>
        ))}
      </PagedRecordSection>
      <PagedRecordSection
        title="Analysis runs"
        resource={analyses}
        empty="No artifact analyses have been published."
        pagination={analysisPages}
      >
        {analyses.data?.items.map((analysis) => (
          <AnalysisCard
            key={analysis.id}
            analysis={analysis}
            caseSlug={caseSlug}
            onOpenCode={() => {
              if (onOpenCodeAnalysis !== undefined) {
                onOpenCodeAnalysis(analysis);
              } else {
                if (analysis.artifact_id !== null) onSelectArtifact?.(analysis.artifact_id);
                onNavigate("code");
              }
            }}
          />
        ))}
      </PagedRecordSection>
    </div>
  );
}

interface PagedRecordSectionProps<T> {
  readonly title: string;
  readonly empty: string;
  readonly resource: ApiResource<PageEnvelope<T>>;
  readonly pagination: CursorController;
  readonly children: ReactNode;
}

function PagedRecordSection<T>({
  title,
  empty,
  resource,
  pagination,
  children,
}: PagedRecordSectionProps<T>) {
  return (
    <section
      className="record-section"
      aria-labelledby={`${title.toLowerCase().replaceAll(" ", "-")}-title`}
    >
      <div className="section-heading">
        <h2 id={`${title.toLowerCase().replaceAll(" ", "-")}-title`}>{title}</h2>
      </div>
      {resource.status === "loading" ? (
        <LoadingPanel label={`Loading ${title.toLowerCase()}`} />
      ) : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.items.length === 0 ? (
        <EmptyState title={empty}>
          Run the corresponding case command in the CLI to add evidence.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.items.length > 0 ? (
        <>
          <div className="record-grid">{children}</div>
          <Pagination
            itemCount={resource.data.items.length}
            canGoBack={pagination.canGoBack}
            canGoForward={resource.data.page.next_cursor !== null}
            onBack={pagination.goBack}
            onForward={() => {
              if (
                resource.data?.page.next_cursor !== null &&
                resource.data?.page.next_cursor !== undefined
              ) {
                pagination.goForward(resource.data.page.next_cursor);
              }
            }}
          />
        </>
      ) : null}
    </section>
  );
}
