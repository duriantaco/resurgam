import { useCallback, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import { loadRecordPages } from "../../api/pagination";
import type { AnalysisRecord, ArtifactRecord, CaseSummary, FindingRecord } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { Badge, toneForStatus } from "../../components/Badge";
import { PageHeader } from "../../components/PageHeader";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { ExplanationCard } from "./ExplanationCard";
import { analysisMatchesArtifact, presentSoftware } from "./presentation";
import { UnderstandingPanel } from "./UnderstandingPanel";

export interface OverviewViewProps {
  readonly summary: CaseSummary;
  readonly onNavigate?: (view: ViewKey) => void;
  readonly selectedArtifactId?: string | null;
  readonly selectedArtifact?: ArtifactRecord | null;
  readonly onSelectArtifact?: (id: string) => void;
  readonly onOpenCodeAnalysis?: (analysis: AnalysisRecord) => void;
  readonly onOpenWorkflow?: (step: "notes" | "checks") => void;
  readonly preferredAnalysisId?: string | null;
  readonly onSelectAnalysis?: (id: string) => void;
  readonly goal?: "understand" | "compare" | "review";
  readonly refreshKey?: number;
}

export function OverviewView({
  summary,
  onNavigate = () => undefined,
  selectedArtifactId,
  selectedArtifact,
  onSelectArtifact,
  onOpenCodeAnalysis,
  onOpenWorkflow,
  preferredAnalysisId,
  onSelectAnalysis,
  goal = "understand",
  refreshKey = 0,
}: OverviewViewProps) {
  const [localArtifactId, setLocalArtifactId] = useState<string | null>(null);
  const [localAnalysisId, setLocalAnalysisId] = useState<string | null>(null);
  const loadArtifacts = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getArtifacts({ limit: 100 }, signal),
    [],
  );
  const loadAnalyses = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      loadRecordPages<AnalysisRecord>(
        (query, requestSignal) => client.getAnalyses(query, requestSignal),
        signal,
      ),
    [],
  );
  const loadFindings = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getFindings({ limit: 100 }, signal),
    [],
  );
  const artifacts = useApiResource(loadArtifacts, `review-artifacts:${refreshKey}`);
  const analyses = useApiResource(loadAnalyses, `review-analyses:${refreshKey}`);
  const findings = useApiResource(loadFindings, `review-findings:${refreshKey}`);
  const requestedId = selectedArtifactId === undefined ? localArtifactId : selectedArtifactId;
  const target =
    selectedArtifact !== undefined
      ? selectedArtifact
      : requestedId === null
        ? (artifacts.data?.items[0] ?? null)
        : (artifacts.data?.items.find((item) => item.id === requestedId) ?? null);
  const matchingAnalyses = useMemo(
    () =>
      target === null
        ? []
        : (analyses.data?.items ?? []).filter((item) => analysisMatchesArtifact(item, target)),
    [analyses.data, target],
  );
  const requestedAnalysisId = preferredAnalysisId ?? localAnalysisId;
  const selectedAnalysis =
    matchingAnalyses.find((item) => item.id === requestedAnalysisId) ??
    (preferredAnalysisId == null ? (matchingAnalyses[0] ?? null) : null);
  const unavailableAnalysis = preferredAnalysisId != null && selectedAnalysis === null;
  const presentation = target === null ? null : presentSoftware(target, selectedAnalysis);
  const rankedFindings = useMemo(
    () =>
      [...(findings.data?.items ?? [])]
        .filter((item) => item.status === "candidate" || item.status === "confirmed")
        .sort(compareFindings),
    [findings.data],
  );
  const navigateToEvidence = (view: ViewKey) => {
    if (view === "code" && selectedAnalysis !== null && onOpenCodeAnalysis !== undefined) {
      onOpenCodeAnalysis(selectedAnalysis);
    } else onNavigate(view);
  };
  const analysisState =
    analyses.status !== "success"
      ? analyses.status
      : unavailableAnalysis
        ? "unavailable"
        : analyses.data.truncated
          ? "partial-list"
          : "ready";
  const partialList = artifacts.data?.page.next_cursor != null;

  return (
    <div className="view-stack review-home">
      <PageHeader
        eyebrow="Understand this file"
        title={target?.label ?? summary.case_slug}
        description={
          presentation?.description ?? "Add a file to see what its saved checks can tell you."
        }
        actions={
          <div className="review-header-actions">
            {target === null ? (
              <button className="button" type="button" onClick={() => onNavigate("start")}>
                Start a review
              </button>
            ) : (
              <button
                className="button button--secondary"
                type="button"
                onClick={() => onNavigate("integrations")}
              >
                Components &amp; capabilities
              </button>
            )}
          </div>
        }
      />
      {target === null ? null : (
        <p className="understanding-identity">
          <strong>{presentation?.label}</strong>
          <span>
            {goal === "compare"
              ? "Your goal: compare releases"
              : goal === "review"
                ? "Your goal: review a finding"
                : "Your goal: understand this software"}
          </span>
        </p>
      )}
      {onSelectArtifact !== undefined || (artifacts.data?.items.length ?? 0) < 2 ? null : (
        <label className="review-selection">
          Software in this review
          <select
            value={target?.id ?? ""}
            onChange={(event) => setLocalArtifactId(event.target.value)}
          >
            <option value="" disabled>
              Choose software
            </option>
            {artifacts.data?.items.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label}
              </option>
            ))}
          </select>
        </label>
      )}
      {target === null && artifacts.status === "loading" ? (
        <LoadingPanel label="Loading your software" />
      ) : null}
      {artifacts.status === "error" ? (
        <ErrorPanel error={artifacts.error} onRetry={artifacts.reload} />
      ) : null}
      {analyses.status === "error" ? (
        <ErrorPanel error={analyses.error} onRetry={analyses.reload} />
      ) : null}
      {target === null && artifacts.status === "success" ? (
        <EmptyState title={requestedId !== null ? "Choose software" : "Bring software to begin"}>
          {requestedId !== null
            ? "The selected file is not available in the loaded inventory. Choose a listed file or start a review."
            : "Start a review to add a file and see the checks available for it."}
        </EmptyState>
      ) : null}
      {target === null ? null : (
        <>
          <UnderstandingPanel
            key={target.id}
            artifact={target}
            analysis={selectedAnalysis}
            analysisState={analysisState}
            goal={goal}
            refreshKey={refreshKey}
            onNavigate={navigateToEvidence}
            {...(onOpenWorkflow === undefined ? {} : { onOpenWorkflow })}
          />
          <details className="review-details" key={`details:${target.id}`}>
            <summary>Supporting checks and technical details</summary>
            <div className="review-details__body">
              <p className="review-scope">
                These saved records explain where the summary came from. File fingerprints identify
                the exact bytes; they do not establish who made the file or whether it is safe.
              </p>
              <section
                className="software-explanations"
                aria-labelledby="software-explanations-title"
              >
                <div className="software-explanations__heading">
                  <h2 id="software-explanations-title">Saved checks for this file</h2>
                  {matchingAnalyses.length === 0 ||
                  (matchingAnalyses.length < 2 && !unavailableAnalysis) ? null : (
                    <label className="review-selection">
                      Saved analysis
                      <select
                        value={selectedAnalysis?.id ?? ""}
                        onChange={(event) => {
                          if (onSelectAnalysis === undefined)
                            setLocalAnalysisId(event.target.value);
                          else onSelectAnalysis(event.target.value);
                        }}
                      >
                        {selectedAnalysis === null ? (
                          <option value="" disabled>
                            Choose a saved analysis
                          </option>
                        ) : null}
                        {matchingAnalyses.map((item, index) => (
                          <option key={item.id} value={item.id}>
                            {index + 1}. {item.label} · {item.status}
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                </div>
                {selectedAnalysis !== null ? (
                  <p className="review-scope">
                    Showing {selectedAnalysis.label}. Imported reports in the summary are saved
                    separately for this file.
                  </p>
                ) : null}
                {analyses.status === "success" && unavailableAnalysis ? (
                  <p className="review-notice">
                    The selected analysis was not found for this file in the loaded records. Choose
                    a saved analysis to see its explanation.
                  </p>
                ) : null}
                {analyses.status === "success" && matchingAnalyses.length === 0 ? (
                  <p className="review-notice">
                    No analysis for this file was found in the loaded records.
                  </p>
                ) : null}
                <div className="explanation-grid">
                  {presentation?.cards.map((card) => (
                    <ExplanationCard
                      key={card.id}
                      explanation={card}
                      onNavigate={navigateToEvidence}
                    />
                  ))}
                </div>
              </section>
            </div>
          </details>
        </>
      )}
      <details className="review-details">
        <summary>Findings across the whole case</summary>
        <div className="review-details__body">
          <p className="review-scope">
            These findings can relate to other files. They are not an assessment of the selected
            software.
          </p>
          {findings.status === "error" ? (
            <ErrorPanel error={findings.error} onRetry={findings.reload} />
          ) : null}
          {findings.status === "loading" ? <LoadingPanel label="Loading case findings" /> : null}
          {findings.status === "success" && rankedFindings.length === 0 ? (
            <p>
              No candidate or confirmed findings in the loaded records. An empty list does not
              establish that the software is safe.
            </p>
          ) : (
            <ol className="review-finding-list">
              {rankedFindings.slice(0, 5).map((finding) => (
                <li key={finding.id}>
                  <div>
                    <Badge tone={toneForStatus(finding.severity)}>{finding.severity}</Badge>
                    <Badge tone={toneForStatus(finding.status)}>
                      {finding.status === "candidate" ? "Needs review" : "Confirmed"}
                    </Badge>
                  </div>
                  <strong>{finding.title}</strong>
                  <p>{finding.details}</p>
                  <span>
                    {finding.evidence_ids.length} supporting records
                    {target !== null && finding.entity_ids.includes(target.id)
                      ? " · Directly linked to this file"
                      : " · Case finding"}
                  </span>
                  <details className="review-finding-evidence">
                    <summary>Show evidence references</summary>
                    <code>{finding.id}</code>
                    {finding.evidence_ids.map((id) => (
                      <code key={id}>{id}</code>
                    ))}
                    {finding.details_truncated ? (
                      <p>The saved description is shortened in this preview.</p>
                    ) : null}
                  </details>
                </li>
              ))}
            </ol>
          )}
          <button
            className="button button--secondary"
            type="button"
            onClick={() => onNavigate("findings")}
          >
            Review case findings
          </button>
        </div>
      </details>
      {partialList || analyses.data?.truncated || findings.data?.page.next_cursor ? (
        <p className="review-scope" role="status">
          Some saved records are not included in this page. Open the detailed views to review
          additional files, checks, or case findings.
        </p>
      ) : null}
    </div>
  );
}

const severityRank: Readonly<Record<FindingRecord["severity"], number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};
function compareFindings(left: FindingRecord, right: FindingRecord): number {
  return (
    severityRank[left.severity] - severityRank[right.severity] || left.id.localeCompare(right.id)
  );
}
