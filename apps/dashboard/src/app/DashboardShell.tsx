import { type ReactNode, useState } from "react";
import type { ArtifactRecord, AssistantContextDescriptor, CaseSummary } from "../api/types";
import { AssistantPanel } from "../features/assistant/AssistantPanel";
import type { ReviewGoal, ViewKey } from "./routes";
import { viewHref } from "./routes";

interface NavigationItem {
  readonly key: ViewKey;
  readonly label: string;
  readonly shortLabel: string;
  readonly count?: number | undefined;
}

export interface DashboardShellProps {
  readonly activeView: ViewKey;
  readonly caseSlug: string;
  readonly summary: CaseSummary | null;
  readonly onNavigate: (view: ViewKey) => void;
  readonly assistantContext: AssistantContextDescriptor;
  readonly children: ReactNode;
  readonly artifacts?: readonly ArtifactRecord[];
  readonly selectedArtifactId?: string | null;
  readonly onSelectArtifact?: (id: string) => void;
  readonly inventoryTruncated?: boolean;
  readonly goal?: ReviewGoal;
}

export function DashboardShell({
  activeView,
  caseSlug,
  summary,
  onNavigate,
  assistantContext,
  children,
  artifacts = [],
  selectedArtifactId = null,
  onSelectArtifact = () => undefined,
  inventoryTruncated = false,
  goal = "understand",
}: DashboardShellProps) {
  const [assistantVisible, setAssistantVisible] = useState(false);
  const [assistantOpened, setAssistantOpened] = useState(false);
  const advancedViews: readonly ViewKey[] = ["code", "graph", "artifacts", "evidence"];
  const caseWide = [
    "findings",
    "investigation",
    "comparisons",
    "graph",
    "artifacts",
    "evidence",
  ].includes(activeView);
  const navigation: readonly NavigationItem[] = [
    { key: "start", label: "Start & review", shortLabel: "Start" },
    { key: "overview", label: "Understand this software", shortLabel: "Summary" },
    { key: "integrations", label: "Components & capabilities", shortLabel: "Components" },
    {
      key: "findings",
      label: "What needs attention",
      shortLabel: "Findings",
      count: summary?.counts.findings,
    },
    { key: "code", label: "Inspect code", shortLabel: "Code" },
    { key: "investigation", label: "What to do next", shortLabel: "Next" },
    { key: "comparisons", label: "What changed", shortLabel: "Changes" },
    {
      key: "graph",
      label: "Software relationships",
      shortLabel: "Relationships",
      count: summary?.counts.entities,
    },
    { key: "artifacts", label: "Software & analyses", shortLabel: "Software" },
    {
      key: "evidence",
      label: "Evidence & tool runs",
      shortLabel: "Evidence",
      count: summary?.counts.observations,
    },
  ];

  return (
    <div className="dashboard-shell">
      <a className="skip-link" href="#main-content">
        Skip to case content
      </a>
      <aside className="sidebar" aria-label="Case navigation">
        <div className="brand">
          <div>
            <strong>Resurgam</strong>
            <span>Analyst workbench</span>
          </div>
        </div>

        <div className="case-chip">
          <span>Software review</span>
          <strong title={caseSlug}>{caseSlug}</strong>
        </div>

        <nav className="primary-nav">
          {navigation
            .filter((item) => !advancedViews.includes(item.key))
            .map((item) => {
              const active = item.key === activeView;
              const className = navigationClassName(active);
              const ariaCurrent = navigationAriaCurrent(active);
              return (
                <a
                  key={item.key}
                  href={viewHref(item.key)}
                  className={className}
                  aria-current={ariaCurrent}
                  onClick={(event) => {
                    if (!(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) {
                      event.preventDefault();
                      onNavigate(item.key);
                    }
                  }}
                >
                  <span>{item.label}</span>
                  <NavigationCount count={item.count} />
                </a>
              );
            })}
          <details
            className="technical-navigation"
            open={advancedViews.includes(activeView) || undefined}
          >
            <summary>Explore supporting evidence</summary>
            {navigation
              .filter((item) => advancedViews.includes(item.key))
              .map((item) => (
                <a
                  key={item.key}
                  href={viewHref(item.key)}
                  className={navigationClassName(item.key === activeView)}
                  aria-current={navigationAriaCurrent(item.key === activeView)}
                  onClick={(event) => {
                    if (!(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) {
                      event.preventDefault();
                      onNavigate(item.key);
                    }
                  }}
                >
                  {item.label}
                </a>
              ))}
          </details>
        </nav>

        <div className="session-notice">
          <div>
            <strong>Local review session</strong>
            <span>AI sends data only when you ask</span>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="mobile-header">
          <div className="brand brand--compact">
            <strong>Resurgam</strong>
          </div>
          <span className="mobile-header__case">{caseSlug}</span>
        </header>
        <nav className="mobile-nav" aria-label="Case sections">
          {navigation.map((item) => {
            const ariaCurrent = navigationAriaCurrent(item.key === activeView);
            return (
              <a
                key={item.key}
                href={viewHref(item.key)}
                aria-current={ariaCurrent}
                onClick={(event) => {
                  event.preventDefault();
                  onNavigate(item.key);
                }}
              >
                {item.shortLabel}
              </a>
            );
          })}
        </nav>
        <section className="selection-toolbar" aria-label="Review context">
          <div className="software-selection">
            <label className="software-selection-label" htmlFor="selected-software">
              Selected software
            </label>
            <select
              id="selected-software"
              value={selectedArtifactId ?? ""}
              onChange={(event) => onSelectArtifact(event.target.value)}
              disabled={artifacts.length === 0}
            >
              {selectedArtifactId === null ? (
                <option value="">
                  {artifacts.length ? "Choose software" : "Add a file to begin"}
                </option>
              ) : null}
              {selectedArtifactId !== null &&
              !artifacts.some((artifact) => artifact.id === selectedArtifactId) ? (
                <option value={selectedArtifactId}>Selected software is not available</option>
              ) : null}
              {artifacts.map((artifact) => (
                <option key={artifact.id} value={artifact.id}>
                  {artifact.label}
                </option>
              ))}
            </select>
          </div>
          <div className="selection-scope">
            <span>
              {goal === "compare"
                ? "Compare versions"
                : goal === "review"
                  ? "Review findings"
                  : "Understand software"}
            </span>
            <small>
              {caseWide
                ? "This page shows the whole case"
                : "This page follows your software selection"}
            </small>
            {inventoryTruncated ? <small>Software list is limited to 2,000 records.</small> : null}
          </div>
          <button
            type="button"
            className="button button--secondary"
            aria-expanded={assistantVisible}
            aria-controls="assistant-drawer"
            onClick={() => {
              setAssistantOpened(true);
              setAssistantVisible((value) => !value);
            }}
          >
            {assistantVisible ? "Hide assistant" : "Ask about this page"}
          </button>
        </section>
        <div className={`workspace-body${assistantVisible ? " has-assistant" : ""}`}>
          <main id="main-content" className="main-content" tabIndex={-1}>
            {children}
          </main>
          <div id="assistant-drawer" className="assistant-drawer" hidden={!assistantVisible}>
            {assistantOpened ? (
              <AssistantPanel context={assistantContext} onNavigate={onNavigate} />
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}

function navigationClassName(active: boolean): string {
  if (active) {
    return "primary-nav__link is-active";
  }
  return "primary-nav__link";
}

function navigationAriaCurrent(active: boolean): "page" | undefined {
  if (active) {
    return "page";
  }
  return undefined;
}

function NavigationCount({ count }: { readonly count: number | undefined }) {
  if (count === undefined) {
    return null;
  }
  return <span className="primary-nav__count">{count}</span>;
}
