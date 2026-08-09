import type {
  CapabilityCallPreview,
  DemoCase,
  InvestigationWorkPreview,
} from "./types";
import styles from "./InvestigationPlanView.module.css";

function Fingerprint({
  label,
  value,
}: {
  readonly label: string;
  readonly value: string | null;
}) {
  let className: string;
  let renderedValue: string;
  if (value === null) {
    className = styles.notCaptured;
    renderedValue = "Not captured";
  } else {
    className = styles.monoBreak;
    renderedValue = `sha256:${value}`;
  }
  return (
    <div>
      <dt>{label}</dt>
      <dd className={className}>{renderedValue}</dd>
    </div>
  );
}

function WorkColumn({
  label,
  records,
  empty,
  tone,
}: {
  readonly label: string;
  readonly records: readonly InvestigationWorkPreview[];
  readonly empty: string;
  readonly tone: "complete" | "blocked" | "unresolved";
}) {
  const headingId = `investigation-work-${tone}`;
  return (
    <section className={styles.workColumn} data-tone={tone} aria-labelledby={headingId}>
      <header>
        <h3 id={headingId}>{label}</h3>
        <strong aria-label={`${records.length} ${label.toLowerCase()} items`}>
          {records.length}
        </strong>
      </header>
      <EmptyWork records={records} message={empty} />
      {records.map((record) => (
        <article key={`${record.capability ?? "unrouted"}-${record.title}`}>
          <span>{record.capability ?? "No registered route"}</span>
          <h4>{record.title}</h4>
          <p>{record.detail}</p>
        </article>
      ))}
    </section>
  );
}

function EmptyWork({
  records,
  message,
}: {
  readonly records: readonly InvestigationWorkPreview[];
  readonly message: string;
}) {
  if (records.length > 0) {
    return null;
  }
  return <p className={styles.emptyWork}>{message}</p>;
}

function PolicyFlag({
  label,
  value,
  warning = false,
}: {
  readonly label: string;
  readonly value: string;
  readonly warning?: boolean;
}) {
  let className: string | undefined;
  if (warning) {
    className = styles.warningFlag;
  }
  return (
    <div className={className}>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function NextAction({ action }: { readonly action: CapabilityCallPreview }) {
  return (
    <article className={styles.nextAction}>
      <div className={styles.actionOrder}>
        <span>Next</span>
        <strong>{String(action.order).padStart(2, "0")}</strong>
      </div>
      <div className={styles.actionBody}>
        <header>
          <div>
            <span className={styles.capability}>{action.capability}</span>
            <h3>{action.title}</h3>
          </div>
          <span className={styles.providerKind}>{action.providerKind}</span>
        </header>

        <p>{action.rationale}</p>

        <dl className={styles.callFacts}>
          <PolicyFlag
            label="Provider"
            value={`${action.provider} · ${action.toolName} ${action.toolVersion}`}
          />
          <PolicyFlag label="Mode" value={action.mode} />
          <PolicyFlag label="Risk" value={action.riskClass} />
          <PolicyFlag label="Contact" value={action.contact} />
          <PolicyFlag
            label="Network"
            value={networkRequirementLabel(action.networkRequired)}
            warning={action.networkRequired}
          />
          <PolicyFlag
            label="Approval"
            value={approvalRequirementLabel(action.approvalRequired)}
            warning={action.approvalRequired}
          />
          <PolicyFlag label="Retry" value={action.retryPolicy} />
          <PolicyFlag label="Limits" value={action.limitSummary.join(" · ")} />
        </dl>

        <div className={styles.commandBlock}>
          <span>Proposed command</span>
          <code>{action.command}</code>
        </div>

        <dl className={styles.actionFingerprints}>
          <Fingerprint label="Definition fingerprint" value={action.definitionSha256} />
          <Fingerprint label="Execution fingerprint" value={action.executionSha256} />
        </dl>
        <ProviderExecutionBoundary providerKind={action.providerKind} />
      </div>
    </article>
  );
}

function ProviderExecutionBoundary({
  providerKind,
}: {
  readonly providerKind: CapabilityCallPreview["providerKind"];
}) {
  if (providerKind === "collector") {
    return (
      <p className={styles.deferNote}>
        When the coordinator executes a registered collector, resurgam investigate run recomputes
        the plan and requires its digest. This preview is not that approval. The separate resurgam
        collect command remains an explicit direct-collection path outside the coordinator.
      </p>
    );
  }
  return (
    <p className={styles.deferNote}>
      The current coordinator binds this analyzer proposal into its plan but does not execute it.
      The printed command is a separate offline CLI action; run it directly, then re-plan from the
      updated case.
    </p>
  );
}

export function InvestigationPlanView({
  investigation,
}: {
  readonly investigation: DemoCase;
}) {
  const preview = investigation.coordinatorPreview;
  const policy = preview.request.policy;

  return (
    <div className={styles.viewStack}>
      <header className={styles.heading}>
        <div>
          <span className={styles.eyebrow}>Investigation control</span>
          <h2>Turn the frozen case into one bounded next action.</h2>
        </div>
        <span className={styles.previewBadge}>Preview · not executed</span>
      </header>

      <section className={styles.previewNotice} aria-labelledby="preview-notice">
        <strong id="preview-notice">Preview only—not a captured coordinator run.</strong>
        <p>{preview.notice}</p>
      </section>

      <section className={styles.requestPanel} aria-labelledby="request-heading">
        <div className={styles.requestQuestion}>
          <span className={styles.eyebrow}>Investigation request</span>
          <h3 id="request-heading">{preview.request.goal}</h3>
          <dl>
            <div>
              <dt>Exact target kind</dt>
              <dd>{preview.request.targetKind}</dd>
            </div>
            <div>
              <dt>Exact target key</dt>
              <dd className={styles.monoBreak}>{preview.request.targetKey}</dd>
            </div>
          </dl>
        </div>
        <div className={styles.policyPanel}>
          <span className={styles.eyebrow}>Bounded policy</span>
          <dl>
            <PolicyFlag label="Plan budget" value={`${policy.maxSteps} step`} />
            <PolicyFlag
              label="Network budget"
              value={`${policy.maxNetworkSteps} steps · ${policy.networkPolicy}`}
            />
            <PolicyFlag label="Active work" value={activeWorkLabel(policy.allowActive)} />
            <PolicyFlag
              label="Capability allowlist"
              value={policy.allowedCapabilities.join(", ")}
            />
            <PolicyFlag
              label="Provider kinds"
              value={policy.allowedProviderKinds.join(", ")}
            />
            <PolicyFlag label="Risk classes" value={policy.allowedRiskClasses.join(", ")} />
          </dl>
        </div>
      </section>

      <section className={styles.fingerprintPanel} aria-labelledby="fingerprints">
        <div>
          <span className={styles.eyebrow}>Approval boundary</span>
          <h3 id="fingerprints">No captured digest, no approved coordinator run.</h3>
          <p>
            A real plan fingerprints the case graph, complete coverage snapshot, ledger, request,
            and ordered calls. This historical replay has none of those coordinator records; it
            does not prevent the separately printed offline analyzer command from being run
            directly.
          </p>
        </div>
        <dl>
          <Fingerprint label="Graph fingerprint" value={preview.provenance.graphSha256} />
          <Fingerprint label="Coverage snapshot" value={preview.provenance.coverageSha256} />
          <Fingerprint label="Ledger digest" value={preview.provenance.ledgerDigest} />
          <Fingerprint label="Request digest" value={preview.provenance.requestDigest} />
          <Fingerprint label="Plan digest" value={preview.provenance.planDigest} />
        </dl>
      </section>

      <section aria-labelledby="work-heading">
        <header className={styles.sectionHeading}>
          <div>
            <span className={styles.eyebrow}>Case state</span>
            <h2 id="work-heading">What is done, blocked, or still unresolved?</h2>
          </div>
          <p>
            Completed items came from the capture. Empty and unresolved buckets stay visible so
            missing routes or prerequisites are not mistaken for coverage.
          </p>
        </header>
        <div className={styles.workGrid}>
          <WorkColumn
            label="Completed"
            records={preview.work.completed}
            empty="No completed work was retained."
            tone="complete"
          />
          <WorkColumn
            label="Blocked"
            records={preview.work.blocked}
            empty="No blocked provider outcome was captured; the coordinator did not run."
            tone="blocked"
          />
          <WorkColumn
            label="Unresolved / unrouted"
            records={preview.work.unresolved}
            empty="No unresolved or unrouted work was identified."
            tone="unresolved"
          />
        </div>
      </section>

      <section aria-labelledby="next-action-heading">
        <header className={styles.sectionHeading}>
          <div>
            <span className={styles.eyebrow}>Ordered plan</span>
            <h2 id="next-action-heading">The cheapest useful action comes first.</h2>
          </div>
          <p>Every field is registry-bound; a planner does not invent tools or limits.</p>
        </header>
        <div className={styles.actionList}>
          {preview.nextActions.map((action) => (
            <NextAction action={action} key={`${action.order}-${action.capability}`} />
          ))}
        </div>
      </section>

      <section className={styles.unknownPanel} aria-labelledby="unknown-heading">
        <div>
          <span className={styles.eyebrow}>Still unknown</span>
          <h2 id="unknown-heading">This next action narrows the case. It does not finish it.</h2>
        </div>
        <ol>
          {preview.remainingUnknowns.map((unknown) => (
            <li key={unknown}>{unknown}</li>
          ))}
        </ol>
      </section>

      <section className={styles.realPlan} aria-labelledby="real-plan-heading">
        <div>
          <span className={styles.eyebrow}>Generate real fingerprints</span>
          <h2 id="real-plan-heading">Run this against a case you created locally.</h2>
          <p>
            The resulting JSON supplies the genuine graph and coverage-snapshot identities, request
            and plan digests, definition fingerprint, scope, and limits for approval.
          </p>
        </div>
        <code>{preview.generatePlanCommand}</code>
      </section>
    </div>
  );
}

function networkRequirementLabel(required: boolean): string {
  if (required) {
    return "Required";
  }
  return "Denied / not required";
}

function approvalRequirementLabel(required: boolean): string {
  if (required) {
    return "Required";
  }
  return "Not required";
}

function activeWorkLabel(allowed: boolean): string {
  if (allowed) {
    return "Allowed";
  }
  return "Denied";
}
