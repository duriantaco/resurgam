import { useRef, useState } from "react";
import type {
  ReleaseArtifactRecord,
  ReleaseChangeStatus,
  ReleaseCoverageStatus,
  ReleaseDecisionCase,
} from "./urllib3ReleaseDecision";
import styles from "./ReleaseDecisionView.module.css";

type DecisionTab = "decision" | "changes" | "coverage";

const tabs: readonly { id: DecisionTab; label: string }[] = [
  { id: "decision", label: "Review" },
  { id: "changes", label: "Observed changes" },
  { id: "coverage", label: "Coverage + gaps" },
];

const changeLabels: Readonly<Record<ReleaseChangeStatus, string>> = {
  changed: "Changed",
  "no-observed-change": "No observed change",
  "not-compared": "Not compared",
};

const coverageLabels: Readonly<Record<ReleaseCoverageStatus, string>> = {
  complete: "Complete",
  partial: "Partial",
  "not-applicable": "Not applicable",
  unavailable: "Unavailable",
};

interface ReleaseDecisionViewProps {
  readonly comparison: ReleaseDecisionCase;
}

export function ReleaseDecisionView({ comparison }: ReleaseDecisionViewProps) {
  const [activeTab, setActiveTab] = useState<DecisionTab>("decision");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const moveTabFocus = (index: number) => {
    setActiveTab(tabs[index].id);
    tabRefs.current[index]?.focus();
  };

  return (
    <section className={styles.workbench} data-demo="release-decision-demo">
      <div className={styles.scopeBanner}>
        <div>
          <span>Frozen comparison</span>
          <strong>Exact PyPI wheels / no code execution</strong>
        </div>
        <p>
          Status <strong>{comparison.status}</strong>
        </p>
      </div>

      <header className={styles.header}>
        <div>
          <span className={styles.eyebrow}>Release review / urllib3</span>
          <h2>
            2.6.3 <span aria-hidden="true">→</span> 2.7.0
          </h2>
          <p>
            <strong>Review context · not automatically adjudicated:</strong>{" "}
            {comparison.question}
          </p>
        </div>
        <aside className={styles.headerDecision} aria-label="Observed comparison outcome">
          <span>Engine outcome</span>
          <strong>{comparison.dispositionLabel}</strong>
          <p>
            {comparison.engineOutcome.retainedChanges} retained of{" "}
            {comparison.engineOutcome.observedChanges} observed ·{" "}
            {comparison.engineOutcome.addedChanges} added ·{" "}
            {comparison.engineOutcome.removedChanges} removed ·{" "}
            {comparison.engineOutcome.modifiedChanges} modified
          </p>
          <dl className={styles.reportAnchor}>
            <div>
              <dt>Comparison report SHA-256</dt>
              <dd>
                <code>{comparison.engineOutcome.reportSha256}</code>
              </dd>
            </div>
            <div>
              <dt>Comparison observation</dt>
              <dd>
                <code>{comparison.engineOutcome.observationId}</code>
              </dd>
            </div>
          </dl>
        </aside>
      </header>

      <section className={styles.artifactPair} aria-label="Exact compared artifacts">
        <ArtifactCard artifact={comparison.baseline} />
        <div className={styles.pairArrow} aria-hidden="true">
          <span>compare</span>
          <strong>→</strong>
        </div>
        <ArtifactCard artifact={comparison.candidate} />
      </section>

      <div className={styles.tabList} role="tablist" aria-label="Release comparison views">
        {tabs.map((tab, index) => (
          <button
            type="button"
            role="tab"
            id={`release-tab-${tab.id}`}
            aria-controls={`release-panel-${tab.id}`}
            aria-selected={activeTab === tab.id}
            tabIndex={activeTab === tab.id ? 0 : -1}
            className={activeTab === tab.id ? styles.activeTab : undefined}
            key={tab.id}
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
                const direction = event.key === "ArrowRight" ? 1 : -1;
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
        ))}
      </div>

      {tabs.map((tab) => {
        const active = activeTab === tab.id;
        return (
          <div
            className={styles.tabPanel}
            role="tabpanel"
            id={`release-panel-${tab.id}`}
            aria-labelledby={`release-tab-${tab.id}`}
            tabIndex={active ? 0 : undefined}
            hidden={!active}
            key={tab.id}
          >
            {tab.id === "decision" ? <Decision comparison={comparison} /> : null}
            {tab.id === "changes" ? <Changes comparison={comparison} /> : null}
            {tab.id === "coverage" ? <Coverage comparison={comparison} /> : null}
          </div>
        );
      })}
    </section>
  );
}

function ArtifactCard({ artifact }: { readonly artifact: ReleaseArtifactRecord }) {
  return (
    <article className={styles.artifact} aria-label={`${artifact.role} artifact`}>
      <div>
        <span>{artifact.role}</span>
        <strong>
          {artifact.name} {artifact.version}
        </strong>
      </div>
      <dl>
        <div>
          <dt>SHA-256</dt>
          <dd>
            <code>{artifact.sha256}</code>
          </dd>
        </div>
        <div>
          <dt>Exact size</dt>
          <dd>{artifact.size.toLocaleString("en-US")} bytes</dd>
        </div>
      </dl>
      <section className={styles.analysisAnchor} aria-label={`${artifact.role} analysis anchors`}>
        <span>Generated analysis anchors</span>
        <dl>
          <div>
            <dt>Result SHA-256</dt>
            <dd>
              <code>{artifact.analysis.resultSha256}</code>
            </dd>
          </div>
          <div>
            <dt>Observation</dt>
            <dd>
              <code>{artifact.analysis.observationId}</code>
            </dd>
          </div>
          <div>
            <dt>Decomposition observation</dt>
            <dd>
              <code>{artifact.analysis.decompositionObservationId}</code>
            </dd>
          </div>
        </dl>
      </section>
    </article>
  );
}

function Decision({ comparison }: { readonly comparison: ReleaseDecisionCase }) {
  return (
    <div className={styles.viewStack}>
      <section className={styles.decisionBanner} aria-labelledby="release-decision-heading">
        <span>{comparison.analystInterpretation.label}</span>
        <h3 id="release-decision-heading">{comparison.analystInterpretation.headline}</h3>
        <p>{comparison.analystInterpretation.summary}</p>
        <small>
          This recommendation was written by an analyst for this public demo. It is not an engine
          verdict. {comparison.caveat}
        </small>
      </section>

      <section className={styles.reviewGrid} aria-label="Review interpretation">
        <article>
          <span>Engine-observed scope</span>
          <h3>{comparison.engineOutcome.modifiedChanges} modified fields</h3>
          <p>{comparison.engineOutcome.summary}</p>
        </article>
        <article>
          <span>What remains unknown</span>
          <h3>No runtime or security verdict</h3>
          <p>
            Member bytes were compared, but Python semantics, vulnerability applicability,
            reachability, and runtime behaviour were not. Independent verification was not run.
          </p>
        </article>
        <article className={styles.nextAction}>
          <span>Analyst-authored next step</span>
          <h3>{comparison.analystInterpretation.nextAction.title}</h3>
          <p>{comparison.analystInterpretation.nextAction.action}</p>
          <small>{comparison.analystInterpretation.nextAction.reason}</small>
        </article>
      </section>

      <section className={styles.valueStrip} aria-labelledby="review-value-heading">
        <div>
          <span className={styles.eyebrow}>Why this is useful</span>
          <h3 id="review-value-heading">A review-ready answer, not two tool dumps.</h3>
        </div>
        <ol>
          <li>
            <span>01</span>
            <strong>Bind the decision to exact bytes</strong>
          </li>
          <li>
            <span>02</span>
            <strong>Surface the change that requires policy review</strong>
          </li>
          <li>
            <span>03</span>
            <strong>Turn unknowns into a targeted next check</strong>
          </li>
        </ol>
      </section>
    </div>
  );
}

function Changes({ comparison }: { readonly comparison: ReleaseDecisionCase }) {
  return (
    <div className={styles.viewStack}>
      <header className={styles.viewHeading}>
        <div>
          <span className={styles.eyebrow}>Evidence-linked delta</span>
          <h3>
            {comparison.engineOutcome.modifiedChanges} modifications. No noisy add/remove
            cascade.
          </h3>
        </div>
        <dl aria-label="Change totals">
          <div>
            <dt>Added</dt>
            <dd>{comparison.engineOutcome.addedChanges}</dd>
          </div>
          <div>
            <dt>Removed</dt>
            <dd>{comparison.engineOutcome.removedChanges}</dd>
          </div>
          <div>
            <dt>Modified</dt>
            <dd>{comparison.engineOutcome.modifiedChanges}</dd>
          </div>
        </dl>
      </header>

      <ol className={styles.changeList}>
        {comparison.changes.map((change, index) => (
          <li key={change.id}>
            <header>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <div>
                <small>{change.dimension}</small>
                <h3>{change.subject}</h3>
              </div>
              <strong>Modified</strong>
            </header>
            <div className={styles.beforeAfter}>
              <div>
                <span>Before</span>
                <code>{change.before}</code>
              </div>
              <div>
                <span>After</span>
                <code>{change.after}</code>
              </div>
            </div>
            <p>{change.consequence}</p>
          </li>
        ))}
      </ol>

      <p className={styles.suppressedNote}>
        <strong>
          {comparison.unchangedSuppressed.members} unchanged shipped members and{" "}
          {comparison.unchangedSuppressed.dependencyDeclarations} unchanged dependency
          declarations
        </strong>{" "}
        were matched and suppressed so the reviewer sees observed deltas first.
      </p>
    </div>
  );
}

function Coverage({ comparison }: { readonly comparison: ReleaseDecisionCase }) {
  return (
    <div className={styles.viewStack}>
      <header className={styles.viewHeading}>
        <div>
          <span className={styles.eyebrow}>Comparison gates</span>
          <h3>Green only means complete inside the declared scope.</h3>
        </div>
        <p>
          Not applicable and not compared are kept separate. Neither is silently converted into
          “clean”.
        </p>
      </header>

      <div className={styles.dimensionGrid}>
        {comparison.dimensions.map((dimension) => (
          <article key={dimension.id}>
            <header>
              <span className={`${styles.status} ${styles[`coverage_${dimension.coverage}`]}`}>
                {coverageLabels[dimension.coverage]}
              </span>
              <span className={`${styles.status} ${styles[`change_${dimension.change}`]}`}>
                {changeLabels[dimension.change]}
              </span>
            </header>
            <h3>{dimension.label}</h3>
            <small>
              Method: {dimension.methodology.status}
              {dimension.methodology.analyzers.length > 0
                ? ` · ${dimension.methodology.analyzers.join(", ")}`
                : ""}
            </small>
            <p>{dimension.explanation}</p>
            <small>{dimension.modified} modified</small>
          </article>
        ))}
      </div>

      <section className={styles.verification} aria-labelledby="verification-heading">
        <div>
          <span className={styles.eyebrow}>Independent behaviour gate</span>
          <h3 id="verification-heading">Independent verification not run</h3>
        </div>
        <strong>verification: null</strong>
        <p>
          Static agreement cannot prove behavioural equivalence. These wheels are not directly
          runnable verification targets, so Resurgam requires an owned entry point or a
          target-specific harness before it can offer a behavior command.
        </p>
      </section>
    </div>
  );
}
