import type { MutableRefObject } from "react";
import type { DemoCase } from "./types";
import styles from "./DemoWorkbench.module.css";

export function EvidenceView({
  investigation,
  selectedEvidenceId,
  evidenceRefs,
}: {
  readonly investigation: DemoCase;
  readonly selectedEvidenceId: string | null;
  readonly evidenceRefs: MutableRefObject<Map<string, HTMLElement>>;
}) {
  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>Chain of custody</span>
          <h2>Every positive observation shown here resolves to a receipt.</h2>
        </div>
        <p>
          Missing joins and untested questions remain explicit analytical gaps;
          contact type is explicit because “passive” alone is not a safety boundary.
        </p>
      </div>
      <div className={styles.evidenceList}>
        {investigation.evidence.map((record, index) => (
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
            className={
              selectedEvidenceId === record.id ? styles.selectedEvidence : undefined
            }
          >
            <div className={styles.receiptHeading}>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <div>
                <code>{record.collector}</code>
                <strong>{record.summary}</strong>
              </div>
              <span className={styles.badge}>{record.mode}</span>
            </div>
            <dl>
              <div>
                <dt>Contact</dt>
                <dd>{record.contact}</dd>
              </div>
              <div>
                <dt>Captured</dt>
                <dd>{record.capturedAt}</dd>
              </div>
              <div>
                <dt>Source</dt>
                <dd className={styles.monoBreak}>{record.sourceUri}</dd>
              </div>
              <div>
                <dt>Raw SHA-256</dt>
                <dd className={styles.monoBreak}>{record.rawSha256}</dd>
              </div>
            </dl>
          </article>
        ))}
      </div>
    </div>
  );
}
