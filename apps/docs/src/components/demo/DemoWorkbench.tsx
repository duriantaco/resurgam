import { useEffect, useRef, useState } from "react";
import { DemoGraph } from "./DemoGraph";
import type {
  ClaimRecord,
  ClaimStrength,
  DemoCase,
  DemoTab,
} from "./types";
import styles from "./DemoWorkbench.module.css";

const tabs: readonly { id: DemoTab; label: string }[] = [
  { id: "web-surface", label: "Web surface" },
  { id: "release-artifact", label: "Release & source archive" },
  { id: "graph", label: "Evidence graph" },
  { id: "evidence", label: "Evidence receipts" },
  { id: "reproduce", label: "Reproduce" },
];

const strengthLabels: Record<ClaimStrength, string> = {
  observed: "Observed",
  inferred: "Inferred",
  unresolved: "Not proven",
};

interface DemoWorkbenchProps {
  readonly investigation: DemoCase;
}

function Claim({ claim, onEvidence }: {
  readonly claim: ClaimRecord;
  readonly onEvidence: (id: string) => void;
}) {
  return (
    <article className={styles.claim}>
      <div className={styles.claimHeading}>
        <h3>{claim.title}</h3>
        <span className={`${styles.badge} ${styles[claim.strength]}`}>
          {strengthLabels[claim.strength]}
        </span>
      </div>
      <p>{claim.detail}</p>
      <div className={styles.evidenceLinks} aria-label="Supporting evidence">
        {claim.evidenceIds.map((id) => (
          <button
            type="button"
            key={id}
            aria-label={`View evidence for ${claim.title}`}
            onClick={() => onEvidence(id)}
          >
            View evidence
          </button>
        ))}
      </div>
    </article>
  );
}

function Metric({ label, value }: { readonly label: string; readonly value: string }) {
  return (
    <div className={styles.metric}>
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

export function DemoWorkbench({ investigation }: DemoWorkbenchProps) {
  const [activeTab, setActiveTab] = useState<DemoTab>("web-surface");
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

  return (
    <section className={styles.workbench} data-demo="public-investigation-demo">
      <div className={styles.scopeBanner}>
        <div>
          <span className={styles.liveDot} aria-hidden="true" />
          Real public evidence snapshot
        </div>
        <p>
          Captured {new Date(investigation.capturedAt).toLocaleString("en", {
            dateStyle: "medium",
            timeStyle: "short",
            timeZone: "UTC",
          })} UTC. This browser replay performs no requests to the target.
        </p>
      </div>

      <header className={styles.caseHeader}>
        <div>
          <span className={styles.eyebrow}>Case: {investigation.caseSlug}</span>
          <h2>{investigation.question}</h2>
          <p>{investigation.answer}</p>
        </div>
        <div className={styles.caseTarget}>
          <span>Target</span>
          <strong>{investigation.target}</strong>
        </div>
      </header>

      <div className={styles.metrics} aria-label="Captured case counts">
        <Metric label="Entities" value={String(investigation.counts.entities)} />
        <Metric
          label="Relationships"
          value={String(investigation.counts.relationships)}
        />
        <Metric
          label="Observations"
          value={String(investigation.counts.observations)}
        />
        <Metric label="Findings" value={String(investigation.counts.findings)} />
      </div>

      <div className={styles.tabList} role="tablist" aria-label="Investigation views">
        {tabs.map((tab, index) => (
          <button
            type="button"
            role="tab"
            key={tab.id}
            id={`investigation-tab-${tab.id}`}
            aria-controls={`investigation-panel-${tab.id}`}
            aria-selected={activeTab === tab.id}
            tabIndex={activeTab === tab.id ? 0 : -1}
            className={activeTab === tab.id ? styles.activeTab : undefined}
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
            {tab.label}
          </button>
        ))}
      </div>

      <div
        className={styles.tabPanel}
        role="tabpanel"
        id={`investigation-panel-${activeTab}`}
        aria-labelledby={`investigation-tab-${activeTab}`}
        tabIndex={0}
      >
        {activeTab === "web-surface" ? (
          <div className={styles.viewStack}>
            <div className={styles.sectionHeading}>
              <div>
                <span className={styles.eyebrow}>One bounded HTTPS capture</span>
                <h2>What the public delivery surface exposed</h2>
              </div>
              <span className={styles.statusCode}>HTTP {investigation.web.status}</span>
            </div>

            <div className={styles.factGrid}>
              <article>
                <span>DNS</span>
                <strong>{investigation.web.addresses.join(", ")}</strong>
                <p>System-resolver snapshot; not permanent ownership proof.</p>
              </article>
              <article>
                <span>Delivery edge</span>
                <strong>{investigation.web.server}</strong>
                <p>Direct response-header signal, not private-origin proof.</p>
              </article>
              <article>
                <span>TLS leaf</span>
                <strong>{investigation.web.tls.subject}</strong>
                <p>
                  {investigation.web.tls.issuer}; valid{" "}
                  {investigation.web.tls.validFrom.slice(0, 10)} to{" "}
                  {investigation.web.tls.validUntil.slice(0, 10)}.
                </p>
                <p>SANs: {investigation.web.tls.sans.join(", ")}</p>
                <p className={styles.monoBreak}>
                  SHA-256 {investigation.web.tls.sha256}
                </p>
              </article>
              <article>
                <span>Response body</span>
                <strong>{investigation.web.bodyBytes.toLocaleString()} bytes</strong>
                <p className={styles.monoBreak}>{investigation.web.bodySha256}</p>
              </article>
            </div>

            <div className={styles.splitPanel}>
              <section>
                <h3>Selected retained response headers</h3>
                <dl className={styles.signalList}>
                  {investigation.web.selectedHeaders.map((header) => (
                    <div key={header.name}>
                      <dt>{header.name}</dt>
                      <dd>{header.value}</dd>
                    </div>
                  ))}
                </dl>
              </section>
              <section>
                <h3>Technology inference</h3>
                {investigation.web.technologies.length > 0 ? (
                  <div className={styles.technologyList}>
                    {investigation.web.technologies.map((technology) => (
                      <article key={technology.name}>
                        <div>
                          <strong>{technology.name}</strong>
                          <span>{technology.confidence} confidence</span>
                        </div>
                        <p>
                          {technology.category}: {technology.indicators.join(", ")}
                        </p>
                      </article>
                    ))}
                  </div>
                ) : (
                  <p className={styles.caveat}>
                    No framework or platform technology signal met the
                    collector&apos;s rules in this response.
                  </p>
                )}
                <p className={styles.caveat}>
                  Zero signals means no inference was emitted. It does not prove
                  that the site uses no framework or platform.
                </p>
              </section>
            </div>

            <div className={styles.claimGrid}>
              {investigation.claims
                .filter((claim) => claim.section === "web")
                .map((claim) => (
                  <Claim key={claim.id} claim={claim} onEvidence={showEvidence} />
                ))}
            </div>
            <div className={styles.boundaryBox}>
              <h3>Finding boundary</h3>
              <p>{investigation.findingContext}</p>
            </div>
          </div>
        ) : null}

        {activeTab === "release-artifact" ? (
          <div className={styles.viewStack}>
            <div className={styles.sectionHeading}>
              <div>
                <span className={styles.eyebrow}>Two independent public sources</span>
                <h2>Release metadata versus supplied source bytes</h2>
              </div>
            </div>
            <div className={styles.releaseFlow}>
              <article>
                <span className={styles.eyebrow}>GitHub</span>
                <h3>{investigation.release.repository}</h3>
                <dl>
                  <div><dt>First-page releases</dt><dd>{investigation.release.releaseCount}</dd></div>
                  <div><dt>First-page assets</dt><dd>{investigation.release.pageAssetCount.toLocaleString()}</dd></div>
                  <div><dt>Selected tag</dt><dd>{investigation.release.tag}</dd></div>
                  <div><dt>Published</dt><dd>{investigation.release.publishedAt}</dd></div>
                  <div><dt>Selected-release assets</dt><dd>{investigation.release.selectedReleaseAssetCount}</dd></div>
                </dl>
                <a href={investigation.release.releaseUrl} target="_blank" rel="noreferrer">
                  Open public release ↗
                </a>
              </article>
              <div className={styles.unprovenLink}>
                <span>?</span>
                <strong>No commit-digest edge</strong>
                <p>The archive URL names the tag, but this capture does not bind it to one commit.</p>
              </div>
              <article>
                <span className={styles.eyebrow}>Captured tag archive</span>
                <h3>{investigation.artifact.filename}</h3>
                <dl>
                  <div><dt>Bytes</dt><dd>{investigation.artifact.size.toLocaleString()}</dd></div>
                  <div><dt>SHA-256</dt><dd className={styles.monoBreak}>{investigation.artifact.sha256}</dd></div>
                  <div><dt>Format</dt><dd>{investigation.artifact.format}</dd></div>
                  <div><dt>Expanded bytes</dt><dd>{investigation.artifact.expandedBytes.toLocaleString()}</dd></div>
                </dl>
                <a href={investigation.artifact.sourceUrl} target="_blank" rel="noreferrer">
                  Open tag archive URL ↗
                </a>
              </article>
            </div>

            <div className={styles.decompositionPanel}>
              <div>
                <span>{investigation.artifact.memberOccurrences}</span>
                <p>archive-member occurrences</p>
              </div>
              <div>
                <span>{investigation.artifact.uniqueMembers}</span>
                <p>unique content digests</p>
              </div>
              <div>
                <span>{investigation.artifact.duplicateOccurrences}</span>
                <p>duplicate-content occurrences</p>
              </div>
              <div>
                <span>{investigation.artifact.skippedMembers}</span>
                <p>members skipped</p>
              </div>
            </div>

            <div className={styles.claimGrid}>
              {investigation.claims
                .filter((claim) => claim.section === "release")
                .map((claim) => (
                  <Claim key={claim.id} claim={claim} onEvidence={showEvidence} />
                ))}
            </div>
          </div>
        ) : null}

        {activeTab === "graph" ? (
          <div className={styles.viewStack}>
            <div className={styles.sectionHeading}>
              <div>
                <span className={styles.eyebrow}>Small cited projection</span>
                <h2>Follow only the relationships the evidence supports</h2>
              </div>
            </div>
            <DemoGraph
              nodes={investigation.graphNodes}
              edges={investigation.graphEdges}
              evidence={investigation.evidence}
            />
            <p className={styles.caveat}>
              The documentation site and source archive are deliberately
              disconnected from the repository where the evidence does not
              support provenance edges.
            </p>
          </div>
        ) : null}

        {activeTab === "evidence" ? (
          <div className={styles.viewStack}>
            <div className={styles.sectionHeading}>
              <div>
                <span className={styles.eyebrow}>Provenance receipts</span>
                <h2>Every displayed claim points back to a capture</h2>
              </div>
            </div>
            <div className={styles.evidenceList}>
              {investigation.evidence.map((record) => (
                <article
                  key={record.id}
                  ref={(node) => {
                    if (node) {
                      evidenceRefs.current.set(record.id, node);
                    } else {
                      evidenceRefs.current.delete(record.id);
                    }
                  }}
                  tabIndex={selectedEvidenceId === record.id ? -1 : undefined}
                  className={selectedEvidenceId === record.id ? styles.selectedEvidence : undefined}
                >
                  <div>
                    <span className={styles.badge}>{record.mode}</span>
                    <code>{record.collector}</code>
                  </div>
                  <h3>{record.summary}</h3>
                  <dl>
                    <div><dt>Captured</dt><dd>{record.capturedAt}</dd></div>
                    <div><dt>Source</dt><dd className={styles.monoBreak}>{record.sourceUri}</dd></div>
                    <div><dt>Raw SHA-256</dt><dd className={styles.monoBreak}>{record.rawSha256}</dd></div>
                  </dl>
                </article>
              ))}
            </div>
          </div>
        ) : null}

        {activeTab === "reproduce" ? (
          <div className={styles.viewStack}>
            <div className={styles.sectionHeading}>
              <div>
                <span className={styles.eyebrow}>Run it yourself</span>
                <h2>Rebuild the case from public inputs</h2>
              </div>
            </div>
            <p>
              Run only against targets you own or are authorised to assess. The
              web-surface collector contacts the domain directly with a bounded
              HTTPS-root fetch. DNS, TLS and release counts may change; the pinned
              source-archive digest belongs to this capture. Stop if a fresh
              download does not match it.
            </p>
            <div className={styles.commandList}>
              {investigation.commands.map((command, index) => (
                <div key={command}>
                  <span>{String(index + 1).padStart(2, "0")}</span>
                  <code>{command}</code>
                </div>
              ))}
            </div>
            <div className={styles.boundaryBox}>
              <h3>What this run still cannot establish</h3>
              <ul>
                <li>The deployment internals behind the public documentation response.</li>
                <li>That the documentation domain is owned by or deployed from the repository.</li>
                <li>That the tag archive is bound to one exact Git commit.</li>
                <li>
                  Any vulnerability: OWASP&apos;s intentionally insecure project
                  attribution is external context, not a Resurgam finding.
                </li>
              </ul>
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
