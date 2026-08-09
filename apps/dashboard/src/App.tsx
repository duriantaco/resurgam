import { type ReactNode, useCallback, useEffect } from "react";
import type { ApiClient } from "./api/client";
import type { CaseSummary } from "./api/types";
import { useApiResource } from "./api/useApiResource";
import { DashboardShell } from "./app/DashboardShell";
import { useViewRoute, type ViewKey } from "./app/routes";
import { ErrorPanel, LoadingPanel } from "./components/ResourceState";
import { ArtifactsView } from "./features/artifacts/ArtifactsView";
import { DecisionsView } from "./features/decisions/DecisionsView";
import { EvidenceView } from "./features/evidence/EvidenceView";
import { FindingsView } from "./features/findings/FindingsView";
import { GraphView } from "./features/graph/GraphView";
import { InvestigationView } from "./features/investigation/InvestigationView";
import { OverviewView } from "./features/overview/OverviewView";

export interface AppProps {
  readonly caseSlug: string;
}

export function App({ caseSlug }: AppProps) {
  const [view, navigate] = useViewRoute();
  const loadCase = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getCase(signal),
    [],
  );
  const resource = useApiResource(loadCase, caseSlug);

  useEffect(() => {
    document.title = `${caseSlug} · Resurgam`;
  }, [caseSlug]);

  let content: ReactNode;
  if (resource.status === "loading") {
    content = <LoadingPanel label="Opening case" />;
  } else if (resource.status === "error") {
    content = <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  } else {
    content = <ActiveView view={view} summary={resource.data.case} />;
  }

  return (
    <DashboardShell
      activeView={view}
      caseSlug={caseSlug}
      summary={resource.data?.case ?? null}
      onNavigate={navigate}
    >
      {content}
    </DashboardShell>
  );
}

function ActiveView({ view, summary }: { readonly view: ViewKey; readonly summary: CaseSummary }) {
  switch (view) {
    case "investigation":
      return <InvestigationView />;
    case "comparisons":
      return <DecisionsView />;
    case "graph":
      return <GraphView />;
    case "artifacts":
      return <ArtifactsView />;
    case "findings":
      return <FindingsView />;
    case "evidence":
      return <EvidenceView />;
    case "overview":
      return <OverviewView summary={summary} />;
  }
}
