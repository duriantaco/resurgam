import type {
  ComparisonArtifactReference,
  ComparisonChangeRecord,
  ComparisonChangeStatus,
  ComparisonDimensionRecord,
  ComparisonDispositionStatus,
  ComparisonMethodologySide,
  ComparisonMethodologyStatus,
  ComparisonRecord,
} from "../../api/types";
import { Badge, type BadgeTone, toneForStatus } from "../../components/Badge";
import { compactId, formatBytes, formatInteger, formatTimestamp } from "../../lib/display";
import { CompatibilityPanel } from "./CompatibilityPanel";
import { compatibilityOutcome, groupChanges } from "./explanations";

const dispositionLabels: Readonly<Record<ComparisonDispositionStatus, string>> = {
  "observed-field-delta": "Observed scoped field delta",
  "no-observed-field-delta": "No scoped field delta observed",
  inconclusive: "Observed outcome is inconclusive",
  failed: "Comparison failed",
};

const changeLabels: Readonly<Record<ComparisonChangeStatus, string>> = {
  changed: "Changed",
  "no-observed-change": "No observed change",
  "not-compared": "Not compared",
  failed: "Failed",
};

const methodologyLabels: Readonly<Record<ComparisonMethodologyStatus, string>> = {
  comparable: "Comparable methodology",
  incompatible: "Incompatible methodology",
  unavailable: "Methodology unavailable",
  "not-applicable": "Methodology not applicable",
  "not-run": "Methodology not run",
  direct: "Direct artifact fields",
};

export function ComparisonCard({
  comparison,
  baselineName,
  candidateName,
  importEnabled = false,
  onImported = () => {},
}: {
  readonly comparison: ComparisonRecord;
  readonly baselineName?: string | undefined;
  readonly candidateName?: string | undefined;
  readonly importEnabled?: boolean;
  readonly onImported?: () => void;
}) {
  const groups = groupChanges(comparison.changes);
  const differencesReported = compatibilityOutcome(comparison.verification) === "differences";
  const compatibility = (
    <CompatibilityPanel
      comparisonId={comparison.id}
      verification={comparison.verification}
      importEnabled={importEnabled}
      onImported={onImported}
    />
  );
  return (
    <article className="comparison-card" aria-labelledby={`comparison-${comparison.id}`}>
      <header className="comparison-card__header">
        <div>
          <span className="record-card__kicker">Version review</span>
          <h2 id={`comparison-${comparison.id}`}>
            {baselineName && candidateName
              ? `${baselineName} → ${candidateName}`
              : comparison.label}
          </h2>
          <p className="comparison-question">
            <strong>Your review question</strong>
            {comparison.question}
          </p>
          <p className="muted-copy">
            Use the changes and test results below to assess this question.
          </p>
        </div>
        <div className="comparison-card__run-status">
          <Badge tone={toneForStatus(comparison.status)}>{`${comparison.status} analysis`}</Badge>
          <time dateTime={comparison.created_at}>{formatTimestamp(comparison.created_at)}</time>
        </div>
      </header>

      {differencesReported ? compatibility : null}

      <section aria-labelledby={`changes-${comparison.id}`}>
        <div className="comparison-section__heading">
          <h3 id={`changes-${comparison.id}`}>What changed and what to check</h3>
          <span>{formatInteger(comparison.changes.length)} recorded differences shown</span>
        </div>
        {groups.length === 0 ? (
          <p className="muted-copy">
            {comparison.disposition.status === "no-observed-field-delta"
              ? "The compared fields matched. Compatibility still depends on the behavior your application uses."
              : "No field differences are available in this preview. Check the recorded scope and gaps before drawing a conclusion."}
          </p>
        ) : (
          <div className="comparison-explanations">
            {groups.map((group) => (
              <article className="comparison-explanation" key={group.dimension}>
                <h4>{group.title}</h4>
                <p>{group.meaning}</p>
                <p className="comparison-affected">
                  <strong>Affected records:</strong>{" "}
                  {group.changes
                    .slice(0, 3)
                    .map((change) => change.subject.label)
                    .join(" · ")}
                  {group.changes.length > 3
                    ? ` · and ${formatInteger(group.changes.length - 3)} more`
                    : ""}
                </p>
                <p>
                  <strong>What to check:</strong> {group.check}
                </p>
                <details className="comparison-details">
                  <summary>
                    Before, after, and evidence · {formatInteger(group.changes.length)}{" "}
                    {group.changes.length === 1 ? "record" : "records"}
                  </summary>
                  <ol className="comparison-change-list">
                    {group.changes.map((change) => (
                      <Change key={change.id} change={change} />
                    ))}
                  </ol>
                </details>
              </article>
            ))}
          </div>
        )}
        {comparison.change_counts.observed > comparison.change_counts.retained ? (
          <p className="comparison-truncation">
            The comparison retained {formatInteger(comparison.change_counts.retained)} of{" "}
            {formatInteger(comparison.change_counts.observed)} observed changes
            {comparison.change_counts.retained_serialized_bytes === null
              ? ""
              : ` (${formatBytes(comparison.change_counts.retained_serialized_bytes)} serialized)`}
            ; additional changes were omitted by its report bounds. This preview cannot establish
            every relevant change.
          </p>
        ) : null}
        {comparison.change_counts.retained > comparison.changes.length ? (
          <p className="comparison-truncation">
            This dashboard shows {formatInteger(comparison.changes.length)} of{" "}
            {formatInteger(comparison.change_counts.retained)} retained changes. Inspect the
            immutable case receipt for every retained row.
          </p>
        ) : null}
        {comparison.truncated.changes &&
        comparison.change_counts.observed === comparison.change_counts.retained &&
        comparison.change_counts.retained === comparison.changes.length ? (
          <p className="comparison-truncation">
            Additional change detail was omitted by the dashboard response bound.
          </p>
        ) : null}
        {comparison.truncated.dimensions || comparison.truncated.next_steps ? (
          <p className="comparison-truncation">
            Additional comparison scope or next-step detail was omitted by the dashboard response
            bound. Inspect the immutable case receipt for the complete record.
          </p>
        ) : null}
      </section>

      {differencesReported ? null : compatibility}

      <details className="comparison-details comparison-record-details">
        <summary>Compared files, analysis scope, and publication details</summary>
        <section className="comparison-targets" aria-label="Compared artifacts">
          <ArtifactReference label="Baseline" artifact={comparison.baseline} name={baselineName} />
          <span className="comparison-targets__arrow" aria-hidden="true">
            →
          </span>
          <ArtifactReference
            label="Candidate"
            artifact={comparison.candidate}
            name={candidateName}
          />
        </section>
        <section className="comparison-identifiers" aria-label="Immutable comparison identifiers">
          <span>Immutable publication anchors</span>
          <dl>
            <div className="comparison-identifier-row">
              <dt>Report SHA-256</dt>
              <dd>
                {comparison.report_sha256 === null ? (
                  "Not recorded"
                ) : (
                  <code className="comparison-exact-id">{comparison.report_sha256}</code>
                )}
              </dd>
            </div>
            <div className="comparison-identifier-row">
              <dt>Comparison entity</dt>
              <dd>
                <code className="comparison-exact-id">{comparison.id}</code>
              </dd>
            </div>
          </dl>
          <small>Exact identifiers are selectable for copy and case-record lookup.</small>
        </section>
        <section
          className={`comparison-disposition comparison-disposition--${comparison.disposition.status}`}
          aria-labelledby={`disposition-${comparison.id}`}
        >
          <span>Recorded field comparison outcome</span>
          <h3 id={`disposition-${comparison.id}`}>
            {dispositionLabels[comparison.disposition.status]}
          </h3>
          <p>{comparison.disposition.summary}</p>
          <small>{comparison.disposition.caveat}</small>
          <small className="comparison-question-caveat">
            This outcome summarizes observed fields. It does not answer the free-text review context
            or approve the candidate automatically.
          </small>
        </section>
        <section className="comparison-section" aria-labelledby={`dimensions-${comparison.id}`}>
          <div className="comparison-section__heading">
            <h3 id={`dimensions-${comparison.id}`}>What was actually compared?</h3>
            <span>{comparison.dimensions.length} dimensions</span>
          </div>
          {comparison.dimensions.length === 0 ? (
            <p className="comparison-empty-warning">
              No comparison dimensions were published. No change conclusion can be drawn.
            </p>
          ) : (
            <div className="comparison-dimension-list">
              {comparison.dimensions.map((dimension) => (
                <Dimension key={dimension.id} dimension={dimension} />
              ))}
            </div>
          )}
        </section>
        <section className="comparison-section" aria-labelledby={`next-steps-${comparison.id}`}>
          <h3 id={`next-steps-${comparison.id}`}>Recorded follow-up suggestions</h3>
          {comparison.next_steps.length === 0 ? (
            <p className="muted-copy">No next action was recorded with this comparison.</p>
          ) : (
            <ol className="comparison-next-steps">
              {comparison.next_steps.map((step, index) => (
                <li key={`${step.capability}:${step.command}`}>
                  <span>{String(index + 1).padStart(2, "0")}</span>
                  <div>
                    <strong>{step.capability}</strong>
                    <p>{step.reason}</p>
                    <code>{step.command}</code>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </details>
    </article>
  );
}

function ArtifactReference({
  label,
  artifact,
  name,
}: {
  readonly label: string;
  readonly artifact: ComparisonArtifactReference;
  readonly name?: string | undefined;
}) {
  return (
    <section className="comparison-target" aria-label={`${label} artifact`}>
      <span>{label}</span>
      <strong>{name ?? artifact.label}</strong>
      <dl>
        <div>
          <dt>Artifact SHA-256</dt>
          <dd>
            <code title={artifact.sha256}>{compactId(artifact.sha256, 12)}</code>
          </dd>
        </div>
        <div>
          <dt>Analysis result</dt>
          <dd>
            <code title={artifact.result_sha256}>{compactId(artifact.result_sha256, 12)}</code>
          </dd>
        </div>
        <div>
          <dt>Observed</dt>
          <dd>{artifact.observed_at ? formatTimestamp(artifact.observed_at) : "Not recorded"}</dd>
        </div>
        <div>
          <dt>Evidence records</dt>
          <dd>{formatInteger(artifact.evidence_ids.length)}</dd>
        </div>
      </dl>
      <EvidenceIds values={artifact.evidence_ids} label={`${label} evidence IDs`} />
    </section>
  );
}

function Dimension({ dimension }: { readonly dimension: ComparisonDimensionRecord }) {
  const totalChanges =
    dimension.counts.added + dimension.counts.removed + dimension.counts.modified;
  return (
    <article className="comparison-dimension">
      <div className="comparison-dimension__heading">
        <strong>{dimension.label}</strong>
        <div>
          <Badge tone={toneForChange(dimension.change_status)}>
            {changeLabels[dimension.change_status]}
          </Badge>
          <Badge tone={toneForStatus(dimension.coverage_status)}>
            {`${dimension.coverage_status} coverage`}
          </Badge>
        </div>
      </div>
      <dl className="comparison-change-counts">
        <div>
          <dt>Added</dt>
          <dd>{formatInteger(dimension.counts.added)}</dd>
        </div>
        <div>
          <dt>Removed</dt>
          <dd>{formatInteger(dimension.counts.removed)}</dd>
        </div>
        <div>
          <dt>Modified</dt>
          <dd>{formatInteger(dimension.counts.modified)}</dd>
        </div>
      </dl>
      <Methodology dimension={dimension} />
      {dimension.change_status === "no-observed-change" ? (
        <p className="comparison-scope-caveat">
          Zero observed changes across this declared scope; this is not a safety claim.
        </p>
      ) : null}
      {dimension.change_status === "not-compared" ? (
        <p className="comparison-scope-caveat">
          This capability produced no comparison result, so the dimension remains unknown.
        </p>
      ) : null}
      {totalChanges > 0 || dimension.evidence_ids.length > 0 ? (
        <p className="comparison-evidence-count">
          {formatInteger(totalChanges)} changes · {formatInteger(dimension.evidence_ids.length)}
          {" evidence records"}
        </p>
      ) : null}
      <EvidenceIds values={dimension.evidence_ids} label="Dimension evidence IDs" />
      {dimension.gaps.length > 0 ? (
        <div className="comparison-gaps">
          <strong>Known gaps</strong>
          <ul>
            {dimension.gaps.map((gap) => (
              <li key={gap}>{gap}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </article>
  );
}

function Methodology({ dimension }: { readonly dimension: ComparisonDimensionRecord }) {
  const { methodology } = dimension;
  return (
    <div className="comparison-methodology">
      <div>
        <strong>Methodology</strong>
        <Badge tone={toneForMethodology(methodology.status)}>
          {methodologyLabels[methodology.status]}
        </Badge>
      </div>
      <dl>
        <div>
          <dt>Baseline tools</dt>
          <dd>{methodologyToolNames(methodology.baseline, methodology.status)}</dd>
        </div>
        <div>
          <dt>Candidate tools</dt>
          <dd>{methodologyToolNames(methodology.candidate, methodology.status)}</dd>
        </div>
      </dl>
    </div>
  );
}

function methodologyToolNames(
  side: ComparisonMethodologySide | null,
  status: ComparisonMethodologyStatus,
): string {
  if (status === "direct") return "Direct artifact fields";
  if (side === null) return "No analyzer summary recorded";
  if (side.analyzers.length === 0) return "No named analyzers recorded";
  const names = side.analyzers.map((analyzer) =>
    analyzer.version ? `${analyzer.name} ${analyzer.version}` : analyzer.name,
  );
  if (side.truncated) names.push("additional analyzers omitted");
  return names.join(" · ");
}

function Change({ change }: { readonly change: ComparisonChangeRecord }) {
  return (
    <li className="comparison-change">
      <header>
        <div>
          <Badge tone={toneForChangeKind(change.kind)}>{change.kind}</Badge>
          <span>{change.dimension}</span>
        </div>
        <strong>{change.subject.label}</strong>
        <code title={change.subject.key}>{compactId(change.subject.key, 18)}</code>
      </header>
      <div className="comparison-before-after">
        <Value label="Before" value={change.before} emptyLabel="Not present in baseline" />
        <Value label="After" value={change.after} emptyLabel="Not present in candidate" />
      </div>
      <EvidenceIds values={change.evidence_ids} label="Change evidence IDs" />
    </li>
  );
}

function Value({
  label,
  value,
  emptyLabel,
}: {
  readonly label: string;
  readonly value: unknown | null;
  readonly emptyLabel: string;
}) {
  return (
    <div>
      <span>{label}</span>
      {value === null ? <em>{emptyLabel}</em> : <code>{safeJsonText(value)}</code>}
    </div>
  );
}

function EvidenceIds({
  values,
  label,
}: {
  readonly values: readonly string[];
  readonly label: string;
}) {
  if (values.length === 0) {
    return (
      <p className="comparison-evidence-ids">
        <span>{label}</span>No evidence identifiers published.
      </p>
    );
  }
  return (
    <div className="comparison-evidence-ids">
      <span>{label}</span>
      {values.map((value) => (
        <code className="comparison-exact-id" key={value}>
          {value}
        </code>
      ))}
    </div>
  );
}

function toneForChange(status: ComparisonChangeStatus): BadgeTone {
  if (status === "failed") return "danger";
  if (status === "changed") return "warning";
  if (status === "no-observed-change") return "info";
  return "neutral";
}

function toneForChangeKind(kind: ComparisonChangeRecord["kind"]): BadgeTone {
  if (kind === "removed") return "danger";
  if (kind === "added") return "success";
  return "warning";
}

function toneForMethodology(status: ComparisonMethodologyStatus): BadgeTone {
  if (status === "incompatible") return "danger";
  if (status === "unavailable" || status === "not-run") return "warning";
  if (status === "comparable") return "success";
  if (status === "direct") return "info";
  return "neutral";
}

export function safeJsonText(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2) ?? "Not recorded";
  } catch {
    return "[unavailable value]";
  }
}
