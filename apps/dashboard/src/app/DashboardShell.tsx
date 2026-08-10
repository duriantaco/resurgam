import type { ReactNode } from "react";
import type { CaseSummary } from "../api/types";
import type { ViewKey } from "./routes";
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
  readonly children: ReactNode;
}

export function DashboardShell({
  activeView,
  caseSlug,
  summary,
  onNavigate,
  children,
}: DashboardShellProps) {
  const navigation: readonly NavigationItem[] = [
    { key: "overview", label: "Case overview", shortLabel: "Overview" },
    { key: "investigation", label: "Investigation", shortLabel: "Investigate" },
    { key: "comparisons", label: "Release comparisons", shortLabel: "Comparisons" },
    {
      key: "graph",
      label: "Knowledge graph",
      shortLabel: "Graph",
      count: summary?.counts.entities,
    },
    { key: "artifacts", label: "Artifacts & analysis", shortLabel: "Artifacts" },
    {
      key: "findings",
      label: "Assessed findings",
      shortLabel: "Findings",
      count: summary?.counts.findings,
    },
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
          <span className="brand__mark" aria-hidden="true">
            R
          </span>
          <div>
            <strong>RESURGAM</strong>
            <span>Analyst workbench</span>
          </div>
        </div>

        <div className="case-chip">
          <span>Open case</span>
          <strong title={caseSlug}>{caseSlug}</strong>
        </div>

        <nav className="primary-nav">
          {navigation.map((item) => {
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
        </nav>

        <div className="session-notice">
          <span className="session-notice__dot" aria-hidden="true" />
          <div>
            <strong>Read-only session</strong>
            <span>Local evidence only</span>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="mobile-header">
          <div className="brand brand--compact">
            <span className="brand__mark" aria-hidden="true">
              R
            </span>
            <strong>RESURGAM</strong>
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
        <main id="main-content" className="main-content" tabIndex={-1}>
          {children}
        </main>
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
