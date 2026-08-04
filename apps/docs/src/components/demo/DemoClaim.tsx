import type { ClaimRecord, ClaimStrength } from "./types";
import styles from "./DemoWorkbench.module.css";

const strengthLabels: Record<ClaimStrength, string> = {
  observed: "Observed",
  inferred: "Inferred",
  unresolved: "Not proven",
};

export interface EvidenceNavigationProps {
  readonly onEvidence: (id: string) => void;
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1_000_000_000) {
    return (bytes / 1_000_000_000).toFixed(2) + " GB";
  }
  if (bytes >= 1_000_000) {
    return (bytes / 1_000_000).toFixed(1) + " MB";
  }
  if (bytes >= 1_000) {
    return (bytes / 1_000).toFixed(1) + " kB";
  }
  return String(bytes) + " B";
}

export function Claim({
  claim,
  onEvidence,
}: {
  readonly claim: ClaimRecord;
  readonly onEvidence: (id: string) => void;
}) {
  return (
    <article className={styles.claim}>
      <div className={styles.claimHeading}>
        <h3>{claim.title}</h3>
        <span className={[styles.badge, styles[claim.strength]].join(" ")}>
          {strengthLabels[claim.strength]}
        </span>
      </div>
      <p>{claim.detail}</p>
      <div className={styles.evidenceLinks} aria-label="Supporting evidence">
        {claim.evidenceIds.map((id, index) => (
          <button
            type="button"
            key={id}
            aria-label={"View evidence " + (index + 1) + " for " + claim.title}
            onClick={() => onEvidence(id)}
          >
            Receipt {String(index + 1).padStart(2, "0")} ↗
          </button>
        ))}
      </div>
    </article>
  );
}
