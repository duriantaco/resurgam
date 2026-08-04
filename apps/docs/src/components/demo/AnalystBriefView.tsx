import type {
  AssessmentRecord,
  AssessmentStatus,
  DemoCase,
} from "./types";
import type { EvidenceNavigationProps } from "./DemoClaim";
import styles from "./DemoWorkbench.module.css";

const assessmentLabels: Record<AssessmentStatus, string> = {
  verified: "Established",
  unresolved: "Unresolved",
  "not-tested": "Not tested",
};

const assessmentClassNames: Record<AssessmentStatus, string> = {
  verified: "assessmentVerified",
  unresolved: "assessmentUnresolved",
  "not-tested": "assessmentNotTested",
};

function Assessment({
  assessment,
  onEvidence,
}: {
  readonly assessment: AssessmentRecord;
  readonly onEvidence: (id: string) => void;
}) {
  return (
    <article
      className={[
        styles.assessment,
        styles[assessmentClassNames[assessment.status]],
      ].join(" ")}
    >
      <span className={styles.assessmentState}>
        {assessmentLabels[assessment.status]}
      </span>
      <h3>{assessment.title}</h3>
      <p>{assessment.detail}</p>
      {assessment.evidenceIds.length > 0 ? (
        <div className={styles.evidenceLinks} aria-label="Supporting evidence">
          {assessment.evidenceIds.map((id, index) => (
            <button
              type="button"
              key={id}
              aria-label={
                "View evidence " + (index + 1) + " for " + assessment.title
              }
              onClick={() => onEvidence(id)}
            >
              Receipt {String(index + 1).padStart(2, "0")} ↗
            </button>
          ))}
        </div>
      ) : (
        <span className={styles.noReceipt}>No analysis receipt exists</span>
      )}
    </article>
  );
}

export function AnalystBriefView({
  investigation,
  onEvidence,
}: {
  readonly investigation: DemoCase;
} & EvidenceNavigationProps) {
  const assessmentsByStatus = (status: AssessmentStatus) =>
    investigation.assessments.filter(
      (assessment) => assessment.status === status,
    );

  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>Assessment</span>
          <h2>What did the analyst actually learn?</h2>
        </div>
        <p>Conclusions are separated from gaps and work that never ran.</p>
      </div>

      <div className={styles.assessmentColumns}>
        {(["verified", "unresolved", "not-tested"] as const).map((status) => (
          <section key={status} className={styles.assessmentColumn}>
            <header>
              <span>{assessmentLabels[status]}</span>
              <strong>{assessmentsByStatus(status).length}</strong>
            </header>
            <div>
              {assessmentsByStatus(status).map((assessment) => (
                <Assessment
                  key={assessment.id}
                  assessment={assessment}
                  onEvidence={onEvidence}
                />
              ))}
            </div>
          </section>
        ))}
      </div>

      <section className={styles.decisionPanel} aria-labelledby="decision-heading">
        <div>
          <span className={styles.eyebrow}>Analyst decision</span>
          <h2 id="decision-heading">Keep the baseline. Narrow the next question.</h2>
          <p>{investigation.decision}</p>
        </div>
        <div className={styles.nextSteps}>
          {investigation.nextSteps.map((step, index) => (
            <article key={step.objective}>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <div>
                <h3>{step.objective}</h3>
                <p>{step.action}</p>
                <small>{step.currentGap}</small>
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}
