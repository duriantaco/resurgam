import { type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import type { ApiClient } from "./api/client";
import { type LoadedRecords, loadRecordPages } from "./api/pagination";
import type {
  AnalysisRecord,
  ArtifactRecord,
  AssistantContextDescriptor,
  CaseSummary,
} from "./api/types";
import { useApiResource } from "./api/useApiResource";
import { DashboardShell } from "./app/DashboardShell";
import { type ReviewGoal, useWorkbenchRoute, type ViewKey, type WorkflowStep } from "./app/routes";
import { ErrorPanel, LoadingPanel } from "./components/ResourceState";
import { ArtifactsView } from "./features/artifacts/ArtifactsView";
import { CodeEvidenceView } from "./features/code/CodeEvidenceView";
import { DecisionsView } from "./features/decisions/DecisionsView";
import { EvidenceView } from "./features/evidence/EvidenceView";
import { FindingsView } from "./features/findings/FindingsView";
import { GraphView } from "./features/graph/GraphView";
import { IntegrationsView } from "./features/integrations/IntegrationsView";
import { InvestigationView } from "./features/investigation/InvestigationView";
import { OverviewView } from "./features/overview/OverviewView";
import { analysisMatchesArtifact } from "./features/overview/presentation";
import { WorkflowView } from "./features/workflow/WorkflowView";

export interface AppProps {
  readonly caseSlug: string;
}

export function App({ caseSlug }: AppProps) {
  const {
    view,
    navigate,
    artifactId,
    analysisId,
    goal,
    workflowStep,
    selectArtifact,
    setGoal,
    update,
  } = useWorkbenchRoute();
  const [revision, setRevision] = useState(0);
  const [codeContext, setCodeContext] = useState<AssistantContextDescriptor | null>(null);
  const loadCase = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getCase(signal),
    [],
  );
  const resource = useApiResource(loadCase, `${caseSlug}:${revision}`);
  const [lastSummary, setLastSummary] = useState<CaseSummary | null>(null);
  const [lastInventory, setLastInventory] = useState<LoadedRecords<ArtifactRecord> | null>(null);
  const loadArtifacts = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      loadRecordPages((query, requestSignal) => client.getArtifacts(query, requestSignal), signal),
    [],
  );
  const inventory = useApiResource(loadArtifacts, `${caseSlug}:${revision}`);
  useEffect(() => {
    if (resource.data !== null) setLastSummary(resource.data.case);
  }, [resource.data]);
  useEffect(() => {
    if (inventory.data !== null) setLastInventory(inventory.data);
  }, [inventory.data]);
  const summary = resource.data?.case ?? lastSummary;
  const records = inventory.data ?? lastInventory;
  const selectedArtifact = records?.items.find((artifact) => artifact.id === artifactId) ?? null;
  const refresh = useCallback(() => setRevision((value) => value + 1), []);
  const openCodeAnalysis = useCallback(
    (analysis: AnalysisRecord) => {
      const artifact = records?.items.find((item) => analysisMatchesArtifact(analysis, item));
      update({
        view: "code",
        artifactId: artifact?.id ?? analysis.artifact_id ?? artifactId,
        analysisId: analysis.id,
      });
    },
    [artifactId, records, update],
  );
  const selectCodeAnalysis = useCallback((id: string) => update({ analysisId: id }), [update]);
  const openWorkflow = useCallback(
    (step: WorkflowStep) => update({ view: "start", workflowStep: step }),
    [update],
  );

  useEffect(() => {
    if (artifactId === null && inventory.status === "success" && inventory.data.items[0]) {
      update({ artifactId: inventory.data.items[0].id }, true);
    }
  }, [artifactId, inventory, update]);

  useEffect(() => {
    document.title = `${caseSlug} · Resurgam`;
  }, [caseSlug]);

  useEffect(() => {
    setCodeContext((current) =>
      view !== "code" ||
      current?.artifact_id !== artifactId ||
      (analysisId !== null && current?.analysis_id !== analysisId)
        ? null
        : current,
    );
  }, [view, artifactId, analysisId]);

  const assistantContext = useMemo(() => {
    const selectedCode =
      view === "code" &&
      codeContext?.artifact_id === artifactId &&
      (analysisId === null || codeContext.analysis_id === analysisId)
        ? codeContext
        : null;
    return selectedCode ?? contextForView(view, artifactId);
  }, [codeContext, view, artifactId, analysisId]);

  let content: ReactNode;
  if (resource.status === "error") {
    content = <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  } else if (inventory.status === "error") {
    content = <ErrorPanel error={inventory.error} onRetry={inventory.reload} />;
  } else if (summary === null || records === null) {
    content = <LoadingPanel label="Opening case" />;
  } else {
    content = (
      <ActiveView
        view={view}
        summary={summary}
        caseSlug={caseSlug}
        onNavigate={navigate}
        onAssistantContext={setCodeContext}
        selectedArtifactId={artifactId}
        selectedArtifact={selectedArtifact}
        selectedAnalysisId={analysisId}
        onOpenCodeAnalysis={openCodeAnalysis}
        onSelectCodeAnalysis={selectCodeAnalysis}
        onOpenWorkflow={openWorkflow}
        workflowStep={workflowStep}
        artifacts={records.items}
        onSelectArtifact={selectArtifact}
        goal={goal}
        onGoalChange={setGoal}
        onRefresh={refresh}
        revision={revision}
      />
    );
  }

  return (
    <DashboardShell
      activeView={view}
      caseSlug={caseSlug}
      summary={summary}
      onNavigate={navigate}
      assistantContext={assistantContext}
      artifacts={records?.items ?? []}
      selectedArtifactId={artifactId}
      onSelectArtifact={selectArtifact}
      inventoryTruncated={records?.truncated ?? false}
      goal={goal}
    >
      {content}
    </DashboardShell>
  );
}

function ActiveView({
  view,
  summary,
  caseSlug,
  onNavigate,
  onAssistantContext,
  selectedArtifactId,
  selectedArtifact,
  selectedAnalysisId,
  onOpenCodeAnalysis,
  onSelectCodeAnalysis,
  onOpenWorkflow,
  workflowStep,
  artifacts,
  onSelectArtifact,
  goal,
  onGoalChange,
  onRefresh,
  revision,
}: {
  readonly view: ViewKey;
  readonly summary: CaseSummary;
  readonly caseSlug: string;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onAssistantContext: (context: AssistantContextDescriptor) => void;
  readonly selectedArtifactId: string | null;
  readonly selectedArtifact: ArtifactRecord | null;
  readonly selectedAnalysisId: string | null;
  readonly onOpenCodeAnalysis: (analysis: AnalysisRecord) => void;
  readonly onSelectCodeAnalysis: (id: string) => void;
  readonly onOpenWorkflow: (step: WorkflowStep) => void;
  readonly workflowStep: WorkflowStep | null;
  readonly artifacts: readonly ArtifactRecord[];
  readonly onSelectArtifact: (id: string) => void;
  readonly goal: ReviewGoal;
  readonly onGoalChange: (goal: ReviewGoal) => void;
  readonly onRefresh: () => void;
  readonly revision: number;
}) {
  switch (view) {
    case "start":
      return (
        <WorkflowView
          caseSlug={caseSlug}
          artifacts={artifacts}
          selectedArtifactId={selectedArtifactId}
          onSelectArtifact={onSelectArtifact}
          onNavigate={onNavigate}
          onRefresh={onRefresh}
          goal={goal}
          onGoalChange={onGoalChange}
          requestedStep={workflowStep}
        />
      );
    case "investigation":
      return <InvestigationView />;
    case "integrations":
      return (
        <IntegrationsView
          selectedArtifact={selectedArtifact}
          onNavigate={onNavigate}
          onRefresh={onRefresh}
        />
      );
    case "comparisons":
      return <DecisionsView onNavigate={onNavigate} artifacts={artifacts} />;
    case "graph":
      return <GraphView />;
    case "artifacts":
      return (
        <ArtifactsView
          caseSlug={caseSlug}
          onNavigate={onNavigate}
          selectedArtifactId={selectedArtifactId}
          onSelectArtifact={onSelectArtifact}
          onOpenCodeAnalysis={onOpenCodeAnalysis}
        />
      );
    case "code":
      return (
        <CodeEvidenceView
          caseSlug={caseSlug}
          onNavigate={onNavigate}
          onAssistantContext={onAssistantContext}
          selectedArtifactId={selectedArtifactId}
          selectedArtifact={selectedArtifact}
          preferredAnalysisId={selectedAnalysisId}
          onSelectAnalysis={onSelectCodeAnalysis}
        />
      );
    case "findings":
      return <FindingsView />;
    case "evidence":
      return <EvidenceView />;
    case "overview":
      return (
        <OverviewView
          summary={summary}
          onNavigate={onNavigate}
          selectedArtifactId={selectedArtifactId}
          selectedArtifact={selectedArtifact}
          onSelectArtifact={onSelectArtifact}
          goal={goal}
          refreshKey={revision}
          onOpenCodeAnalysis={onOpenCodeAnalysis}
          preferredAnalysisId={selectedAnalysisId}
          onSelectAnalysis={onSelectCodeAnalysis}
          onOpenWorkflow={onOpenWorkflow}
        />
      );
  }
}

function contextForView(view: ViewKey, artifactId: string | null): AssistantContextDescriptor {
  const mapping = {
    start: "software",
    overview: "review",
    integrations: "integrations",
    investigation: "next-steps",
    comparisons: "changes",
    graph: "relationships",
    artifacts: "software",
    code: "code",
    findings: "findings",
    evidence: "evidence",
  } as const;
  if (artifactId !== null && ["start", "overview", "code", "integrations"].includes(view)) {
    return { view: mapping[view], artifact_id: artifactId };
  }
  return { view: mapping[view] };
}
