import { useEffect, useRef, useState } from "react";
import { AnalystBriefView } from "./AnalystBriefView";
import { EvidenceView } from "./EvidenceView";
import { GraphView } from "./GraphView";
import { InvestigationPlanView } from "./InvestigationPlanView";
import { ReleaseArchiveView } from "./ReleaseArchiveView";
import { ReproduceView } from "./ReproduceView";
import { WebSurfaceView } from "./WebSurfaceView";
import type { DemoCase, DemoTab } from "./types";
import styles from "./DemoWorkbench.module.css";

const tabs: readonly { id: DemoTab; label: string }[] = [
  { id: "brief", label: "Analyst brief" },
  { id: "investigation-plan", label: "Investigation plan" },
  { id: "web-surface", label: "Web surface" },
  { id: "release-artifact", label: "Release + archive" },
  { id: "graph", label: "Evidence graph" },
  { id: "evidence", label: "Receipts" },
  { id: "reproduce", label: "Reproduce" },
];

interface DemoWorkbenchProps {
  readonly investigation: DemoCase;
}

function Metric({
  index,
  label,
  value,
}: {
  readonly index: string;
  readonly label: string;
  readonly value: string;
}) {
  return (
    <div className={styles.metric}>
      <span>{index}</span>
      <strong>{value}</strong>
      <small>{label}</small>
    </div>
  );
}

export function DemoWorkbench({ investigation }: DemoWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<DemoTab>("brief");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(
    null,
  );
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const evidenceRefs = useRef(new Map<string, HTMLElement>());

  useEffect(() => {
    if (activeTab === "evidence" && selectedEvidenceId) {
      evidenceRefs.current.get(selectedEvidenceId)?.focus();
    }
  }, [activeTab, selectedEvidenceId]);

  const showEvidence = (id: string) => {
    setSelectedEvidenceId(id);
    setActiveTab("evidence");
  };

  const moveTabFocus = (index: number) => {
    const nextTab = tabs[index];
    setActiveTab(nextTab.id);
    tabRefs.current[index]?.focus();
  };

  const unresolvedClaims = investigation.claims.filter(
    (claim) => claim.strength === "unresolved",
  ).length;

  const renderTabContent = (tab: DemoTab) => {
    switch (tab) {
      case "brief":
        return (
          <AnalystBriefView
            investigation={investigation}
            onEvidence={showEvidence}
          />
        );
      case "investigation-plan":
        return <InvestigationPlanView investigation={investigation} />;
      case "web-surface":
        return (
          <WebSurfaceView
            investigation={investigation}
            onEvidence={showEvidence}
          />
        );
      case "release-artifact":
        return (
          <ReleaseArchiveView
            investigation={investigation}
            onEvidence={showEvidence}
          />
        );
      case "graph":
        return (
          <GraphView
            investigation={investigation}
            onEvidence={showEvidence}
          />
        );
      case "evidence":
        return (
          <EvidenceView
            investigation={investigation}
            selectedEvidenceId={selectedEvidenceId}
            evidenceRefs={evidenceRefs}
          />
        );
      case "reproduce":
        return <ReproduceView investigation={investigation} />;
    }
  };

  return (
    <section className={styles.workbench} data-demo="public-investigation-demo">
      <div className={styles.scopeBanner}>
        <div>
          <span>Interactive replay</span>
          <strong>Real capture / zero browser requests</strong>
        </div>
        <p>
          Snapshot{" "}
          {new Date(investigation.capturedAt).toLocaleString("en", {
            dateStyle: "medium",
            timeStyle: "short",
            timeZone: "UTC",
          })}{" "}
          UTC
        </p>
      </div>

      <header className={styles.caseHeader}>
        <div className={styles.caseIdentity}>
          <span className={styles.eyebrow}>Case / {investigation.caseSlug}</span>
          <h2>{investigation.title}</h2>
          <div className={styles.caseQuestion}>
            <span>Investigation question</span>
            <p>{investigation.question}</p>
          </div>
        </div>
        <aside className={styles.disposition} aria-label="Analyst disposition">
          <span>Disposition</span>
          <strong>Scoped baseline retained</strong>
          <p>Useful with explicit limits</p>
        </aside>
      </header>

      <section className={styles.verdict} aria-labelledby="verdict-heading">
        <span>Bottom line</span>
        <h3 id="verdict-heading">{investigation.verdict}</h3>
        <p>{investigation.answer}</p>
      </section>

      <section className={styles.inputSection} aria-labelledby="inputs-heading">
        <div className={styles.inputSectionHeading}>
          <div>
            <span className={styles.eyebrow}>Scope map</span>
            <h3 id="inputs-heading">Three inputs. Three bounded tool routes.</h3>
          </div>
          <p>No relationship is assumed merely because the names look related.</p>
        </div>
        <div className={styles.inputRail}>
          {investigation.scopedInputs.map((input, index) => (
            <article key={input.id} className={styles.inputCard}>
              <div className={styles.inputIndex}>
                {String(index + 1).padStart(2, "0")}
              </div>
              <span>{input.type}</span>
              <h4>{input.value}</h4>
              <dl>
                <div>
                  <dt>Route</dt>
                  <dd>{input.route}</dd>
                </div>
                <div>
                  <dt>Contact</dt>
                  <dd>{input.contact}</dd>
                </div>
                <div>
                  <dt>Produced</dt>
                  <dd>{input.yielded}</dd>
                </div>
              </dl>
              <div className={styles.evidenceLinks} aria-label="Input receipts">
                {input.evidenceIds.map((id, evidenceIndex) => (
                  <button
                    type="button"
                    key={id}
                    aria-label={`View receipt ${evidenceIndex + 1} for ${input.value}`}
                    onClick={() => showEvidence(id)}
                  >
                    Receipt {String(evidenceIndex + 1).padStart(2, "0")} ↗
                  </button>
                ))}
              </div>
            </article>
          ))}
        </div>
      </section>

      <div className={styles.metrics} aria-label="Meaningful case totals">
        <Metric
          index="01"
          label="Public IPs observed"
          value={String(investigation.web.addresses.length)}
        />
        <Metric
          index="02"
          label="Selected release asset records"
          value={String(investigation.release.selectedReleaseAssetCount)}
        />
        <Metric
          index="03"
          label="Archive occurrences"
          value={investigation.artifact.memberOccurrences.toLocaleString()}
        />
        <Metric
          index="04"
          label="Unresolved joins"
          value={String(unresolvedClaims)}
        />
      </div>

      <div className={styles.tabList} role="tablist" aria-label="Investigation views">
        {tabs.map((tab, index) => {
          const active = activeTab === tab.id;
          const tabIndex = tabButtonIndex(active);
          const className = tabButtonClassName(active);
          return (
            <button
              type="button"
              role="tab"
              key={tab.id}
              id={"investigation-tab-" + tab.id}
              aria-controls={"investigation-panel-" + tab.id}
              aria-selected={active}
              tabIndex={tabIndex}
              className={className}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(event) => {
                if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) {
                  return;
                }
                event.preventDefault();
                if (event.key === "Home") {
                  moveTabFocus(0);
                } else if (event.key === "End") {
                  moveTabFocus(tabs.length - 1);
                } else {
                  let direction = -1;
                  if (event.key === "ArrowRight") {
                    direction = 1;
                  }
                  moveTabFocus((index + direction + tabs.length) % tabs.length);
                }
              }}
              ref={(node) => {
                tabRefs.current[index] = node;
              }}
            >
              <span>{String(index + 1).padStart(2, "0")}</span>
              {tab.label}
            </button>
          );
        })}
      </div>

      {tabs.map((tab) => {
        const active = activeTab === tab.id;
        const tabIndex = tabPanelIndex(active);
        return (
          <div
            className={styles.tabPanel}
            role="tabpanel"
            id={"investigation-panel-" + tab.id}
            aria-labelledby={"investigation-tab-" + tab.id}
            tabIndex={tabIndex}
            hidden={!active}
            key={tab.id}
          >
            {renderTabContent(tab.id)}
          </div>
        );
      })}
    </section>
  );
}

function tabButtonIndex(active: boolean): 0 | -1 {
  if (active) {
    return 0;
  }
  return -1;
}

function tabPanelIndex(active: boolean): 0 | undefined {
  if (active) {
    return 0;
  }
  return undefined;
}

function tabButtonClassName(active: boolean): string | undefined {
  if (active) {
    return styles.activeTab;
  }
  return undefined;
}
