import type {
  AssessmentRecord,
  EvidenceRecord,
  GraphNodeRecord,
  ScopeInputRecord,
  SubjectFactRecord,
} from "./types";
import styles from "./DemoWorkbench.module.css";

interface SubjectDossierProps {
  readonly subject: GraphNodeRecord;
  readonly evidence: readonly EvidenceRecord[];
  readonly scopes: readonly ScopeInputRecord[];
  readonly assessments: readonly AssessmentRecord[];
  readonly onEvidence: (id: string) => void;
}

export function SubjectDossier({
  subject,
  evidence,
  scopes,
  assessments,
  onEvidence,
}: SubjectDossierProps) {
  const evidenceById = new Map(evidence.map((record) => [record.id, record]));
  const linkedEvidence = subject.evidenceIds
    .map((id) => evidenceById.get(id))
    .filter((record): record is EvidenceRecord => record !== undefined)
    .sort(compareEvidenceNewestFirst);
  const linkedScopes = scopes.filter((scope) =>
    scope.evidenceIds.some((id) => subject.evidenceIds.includes(id)),
  );
  const assessmentsById = new Map(
    assessments.map((record) => [record.id, record]),
  );
  const gaps = subject.gapAssessmentIds
    .map((id) => assessmentsById.get(id))
    .filter((record): record is AssessmentRecord => record !== undefined);
  const latestObservedAt = linkedEvidence[0]?.capturedAt ?? null;

  return (
    <aside className={styles.subjectDossier} aria-live="polite">
      <header className={styles.subjectDossierHeader}>
        <span className={styles.eyebrow}>Selected subject</span>
        <h3>{subject.label}</h3>
        <p>{subject.detail}</p>
      </header>

      <section
        className={styles.subjectIdentity}
        aria-labelledby="demo-subject-identity"
      >
        <div className={styles.subjectSectionHeading}>
          <h4 id="demo-subject-identity">Stable subject identity</h4>
          <span>{subject.kind}</span>
        </div>
        <dl>
          <div>
            <dt>Canonical key</dt>
            <dd>
              <code>{subject.subjectKey}</code>
            </dd>
          </div>
          <div>
            <dt>Identity basis</dt>
            <dd>{subject.identityBasis}</dd>
          </div>
          <div>
            <dt>Linked evidence</dt>
            <dd>{linkedEvidence.length} records</dd>
          </div>
        </dl>
      </section>

      <section
        className={styles.subjectSection}
        aria-labelledby="demo-latest-observed"
      >
        <div className={styles.subjectSectionHeading}>
          <h4 id="demo-latest-observed">Latest observed facts</h4>
          <span>
            {latestObservedAt === null
              ? "No timestamp"
              : formatCapturedAt(latestObservedAt)}
          </span>
        </div>
        {subject.latestFacts.length === 0 ? (
          <p className={styles.subjectEmpty}>
            No fact is projected here — this does not mean the subject lacks
            that property.
          </p>
        ) : (
          <ul className={styles.subjectFactList}>
            {subject.latestFacts.map((fact) => (
              <SubjectFact
                key={fact.id}
                fact={fact}
                evidenceById={evidenceById}
                onEvidence={onEvidence}
              />
            ))}
          </ul>
        )}
      </section>

      <section
        className={styles.subjectSection}
        aria-labelledby="demo-collection-scope"
      >
        <div className={styles.subjectSectionHeading}>
          <h4 id="demo-collection-scope">Declared collection scope</h4>
          <span>{linkedScopes.length} routes</span>
        </div>
        {linkedScopes.length === 0 ? (
          <p className={styles.subjectEmpty}>
            No collection scope is linked in this replay.
          </p>
        ) : (
          <div className={styles.subjectScopeList}>
            {linkedScopes.map((scope) => (
              <article key={scope.id}>
                <strong>{scope.type}</strong>
                <code>{scope.value}</code>
                <dl>
                  <div>
                    <dt>Route</dt>
                    <dd>{scope.route}</dd>
                  </div>
                  <div>
                    <dt>Contact</dt>
                    <dd>{scope.contact}</dd>
                  </div>
                </dl>
              </article>
            ))}
          </div>
        )}
      </section>

      <section
        className={styles.subjectSection}
        aria-labelledby="demo-evidence-timeline"
      >
        <div className={styles.subjectSectionHeading}>
          <h4 id="demo-evidence-timeline">Evidence timeline</h4>
          <span>{linkedEvidence.length} receipts</span>
        </div>
        {linkedEvidence.length === 0 ? (
          <p className={styles.subjectEmpty}>
            No evidence timeline is linked in this replay.
          </p>
        ) : (
          <ol className={styles.subjectTimeline}>
            {linkedEvidence.map((record) => (
              <li key={record.id}>
                <div>
                  <strong>{record.collector}</strong>
                  <span>{record.mode}</span>
                </div>
                <time dateTime={record.capturedAt}>{formatCapturedAt(record.capturedAt)}</time>
                <code>{record.id}</code>
                <button
                  type="button"
                  aria-label={`Open ${record.collector} receipt`}
                  onClick={() => onEvidence(record.id)}
                >
                  Open receipt ↗
                </button>
              </li>
            ))}
          </ol>
        )}
      </section>

      <section
        className={styles.subjectSection}
        aria-labelledby="demo-subject-gaps"
      >
        <div className={styles.subjectSectionHeading}>
          <h4 id="demo-subject-gaps">Explicit gaps</h4>
          <span>{gaps.length} open gaps</span>
        </div>
        {gaps.length === 0 ? (
          <p className={styles.subjectEmpty}>
            No gap is mapped here — this does not establish completeness.
          </p>
        ) : (
          <ul className={styles.subjectGapList}>
            {gaps.map((gap) => (
              <li key={gap.id}>
                <span>
                  {gap.status === "not-tested" ? "Not tested" : "Unresolved"}
                </span>
                <strong>{gap.title}</strong>
                <p>{gap.detail}</p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className={styles.subjectUnknown}>
        <strong>Change state: unknown</strong>
        <p>
          This frozen replay has one capture per collection route, so it cannot
          establish a before/after change. A changed value would be a difference
          between captures; unknown or untested is not evidence that something
          is absent.
        </p>
      </div>
    </aside>
  );
}

function SubjectFact({
  fact,
  evidenceById,
  onEvidence,
}: {
  readonly fact: SubjectFactRecord;
  readonly evidenceById: ReadonlyMap<string, EvidenceRecord>;
  readonly onEvidence: (id: string) => void;
}) {
  const receipts = fact.evidenceIds
    .map((id) => evidenceById.get(id))
    .filter((record): record is EvidenceRecord => record !== undefined)
    .sort(compareEvidenceNewestFirst);
  return (
    <li>
      <div className={styles.subjectFactHeading}>
        <strong>{fact.predicate}</strong>
        {receipts[0] ? (
          <time dateTime={receipts[0].capturedAt}>
            {formatCapturedAt(receipts[0].capturedAt)}
          </time>
        ) : null}
      </div>
      <code>{fact.value}</code>
      <div
        className={styles.subjectReceiptButtons}
        aria-label={`Evidence for ${fact.predicate}`}
      >
        {receipts.map((record, index) => (
          <button
            type="button"
            key={record.id}
            aria-label={`Open evidence ${index + 1} for ${fact.predicate}`}
            onClick={() => onEvidence(record.id)}
          >
            Receipt {String(index + 1).padStart(2, "0")} ↗
          </button>
        ))}
      </div>
    </li>
  );
}

function compareEvidenceNewestFirst(
  left: EvidenceRecord,
  right: EvidenceRecord,
): number {
  return (
    Date.parse(right.capturedAt) - Date.parse(left.capturedAt) ||
    left.id.localeCompare(right.id)
  );
}

function formatCapturedAt(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return `${parsed.toLocaleString("en", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "UTC",
  })} UTC`;
}
