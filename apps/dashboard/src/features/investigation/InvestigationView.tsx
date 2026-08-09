import { useCallback } from "react";
import type { ApiClient } from "../../api/client";
import type {
  InvestigationAction,
  InvestigationAnswer,
  InvestigationCapability,
  InvestigationResponse,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { MetricCard } from "../../components/MetricCard";
import { PageHeader } from "../../components/PageHeader";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { compactId, formatInteger } from "../../lib/display";

type AnnotatedCapability = InvestigationCapability & {
  readonly note?: string | null;
};

const CAPABILITY_ACRONYMS: Readonly<Record<string, string>> = {
  cve: "CVE",
  dns: "DNS",
  ghsa: "GHSA",
  http: "HTTP",
  https: "HTTPS",
  osv: "OSV",
  sbom: "SBOM",
  tls: "TLS",
};

export function InvestigationView() {
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getInvestigation(signal),
    [],
  );
  const resource = useApiResource(load, "current-case-investigation");

  if (resource.status === "loading") {
    return <LoadingPanel label="Building investigation posture" />;
  }
  if (resource.status === "error") {
    return <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  }
  return <InvestigationReport report={resource.data} />;
}

function InvestigationReport({ report }: { readonly report: InvestigationResponse }) {
  const unresolved =
    report.summary.open_capabilities +
    report.summary.failed_capabilities +
    report.summary.unavailable_capabilities +
    report.summary.blocked_capabilities +
    report.summary.unsupported_capabilities;
  const showUnresolved =
    unresolved > report.summary.open_capabilities || report.questions.unrouted.length > 0;
  const isTruncated = Object.values(report.truncated).some(Boolean);
  const networkPolicyClass = warningBadgeClass(report.policy.network_policy !== "deny");
  const activePolicyClass = dangerBadgeClass(report.policy.allow_active);
  const activePolicyLabel = activeWorkLabel(report.policy.allow_active);

  return (
    <div className="view-stack investigation-view">
      <PageHeader
        eyebrow="Investigation posture"
        title="What do we know, and what should happen next?"
        description="A read-only, case-wide view of answered questions, explicit unknowns, failed or unavailable checks, and the ordered work the current planner recommends."
        actions={<span className="schema-label">Read-only plan</span>}
      />

      <section className="investigation-target panel" aria-labelledby="investigation-target-title">
        <div className="panel__header">
          <div>
            <span>Current target</span>
            <h2 id="investigation-target-title">{report.target.label}</h2>
          </div>
          <span>{formatInteger(report.summary.routed_subjects)} routed subjects</span>
        </div>
        <p>
          <strong>Goal:</strong> {report.goal}
        </p>
        <div className="badge-row">
          <span className="badge">Scope: {report.target.scope}</span>
          <span className={networkPolicyClass}>Network: {report.policy.network_policy}</span>
          <span className={activePolicyClass}>Active work: {activePolicyLabel}</span>
          <span className="badge">
            Budget: {formatInteger(report.policy.max_steps)} steps /{" "}
            {formatInteger(report.policy.max_network_steps)} network
          </span>
        </div>
        <ul className="investigation-target__kinds" aria-label="Entity types in target">
          {Object.entries(report.target.entity_counts).map(([kind, count]) => (
            <li key={kind}>
              <span>{kind}</span>
              <strong>{formatInteger(count)}</strong>
            </li>
          ))}
        </ul>
        <EntityKindsOmitted count={report.target.entity_kinds_omitted} />
      </section>

      <section className="metric-grid" aria-label="Investigation totals">
        <MetricCard
          label="Answered"
          value={formatInteger(report.summary.answered_capabilities)}
          detail={`${formatInteger(report.summary.fully_covered_subjects)} subjects fully covered`}
          accent="green"
        />
        <MetricCard
          label="Open questions"
          value={formatInteger(report.summary.open_capabilities)}
          detail="Ready registry-bound calls"
          accent="amber"
        />
        <MetricCard
          label="Blocked / unavailable"
          value={formatInteger(
            report.summary.blocked_capabilities + report.summary.unavailable_capabilities,
          )}
          detail={`${formatInteger(report.summary.failed_capabilities)} retryable failures`}
          accent="violet"
        />
        <MetricCard
          label="Unsupported / unrouted"
          value={formatInteger(
            report.summary.unsupported_capabilities + report.summary.unrouted_kinds,
          )}
          detail="Visible gaps with no current call"
        />
      </section>

      <section className="panel investigation-actions" aria-labelledby="next-actions-title">
        <div className="panel__header">
          <div>
            <span>Ordered work queue</span>
            <h2 id="next-actions-title">Next actions</h2>
          </div>
          <span>{formatInteger(report.summary.next_actions)} proposed</span>
        </div>
        <ActionQueue actions={report.next_actions.steps} />
      </section>

      <div className="two-column-grid investigation-question-grid">
        <QuestionPanel
          title="Questions still open"
          eyebrow={`${formatInteger(report.summary.open_capabilities)} unresolved`}
          items={report.questions.open}
          empty="No registered capability is currently ready to run."
        />
        <AnsweredPanel
          items={report.questions.answered}
          total={report.summary.answered_capabilities}
        />
      </div>

      <UnresolvedPanel report={report} visible={showUnresolved} />

      <section className="panel" aria-labelledby="coverage-gaps-title">
        <div className="panel__header">
          <div>
            <span>Limits stated by completed work</span>
            <h2 id="coverage-gaps-title">Recorded coverage gaps</h2>
          </div>
          <span>{formatInteger(report.summary.recorded_gaps)} recorded</span>
        </div>
        <RecordedGapList gaps={report.questions.recorded_gaps} />
      </section>

      <PlanIdentity report={report} isTruncated={isTruncated} />
    </div>
  );
}

function EntityKindsOmitted({ count }: { readonly count: number }) {
  if (count === 0) {
    return null;
  }
  return (
    <p className="investigation-target__omitted">
      {formatInteger(count)} additional entity kinds were omitted from this bounded projection.
    </p>
  );
}

function ActionQueue({ actions }: { readonly actions: readonly InvestigationAction[] }) {
  if (actions.length === 0) {
    return (
      <EmptyState title="No action is currently planned">
        This means the registered routes produced no executable next step. Review unavailable and
        unrouted items before treating the investigation as complete.
      </EmptyState>
    );
  }
  return (
    <ol className="investigation-action-list">
      {actions.map((action) => (
        <ActionCard key={`${action.subject_id}:${action.capability}`} action={action} />
      ))}
    </ol>
  );
}

function UnresolvedPanel({
  report,
  visible,
}: {
  readonly report: InvestigationResponse;
  readonly visible: boolean;
}) {
  if (!visible) {
    return null;
  }
  return (
    <section className="panel" aria-labelledby="blocked-title">
      <div className="panel__header">
        <div>
          <span>Do not mistake these for clean results</span>
          <h2 id="blocked-title">Retryable, blocked, unavailable, and unsupported</h2>
        </div>
      </div>
      <div className="investigation-blocker-grid">
        <CapabilityGroup
          label="Retryable failures"
          items={report.questions.failed}
          empty="No failed call is currently eligible for a bounded retry."
          tone="danger"
        />
        <CapabilityGroup
          label="Blocked checks"
          items={report.questions.blocked}
          empty="No fixed-profile call is blocked."
          tone="warning"
        />
        <CapabilityGroup
          label="Unavailable checks"
          items={report.questions.unavailable}
          empty="No unavailable checks are recorded."
          tone="warning"
        />
        <CapabilityGroup
          label="Unsupported targets"
          items={report.questions.unsupported}
          empty="No target is unsupported by its registered provider."
          tone="warning"
        />
        <UnroutedGroup report={report} />
      </div>
    </section>
  );
}

function RecordedGapList({
  gaps,
}: {
  readonly gaps: InvestigationResponse["questions"]["recorded_gaps"];
}) {
  if (gaps.length === 0) {
    return <p className="investigation-empty-copy">No coverage gap text has been recorded.</p>;
  }
  return (
    <ul className="investigation-gap-list">
      {gaps.map((gap) => (
        <li key={`${gap.subject_id}:${gap.capability}:${gap.coverage_ids.join(",")}:${gap.gap}`}>
          <span className="badge">{gap.status}</span>
          <div>
            <strong>{humanizeCapability(gap.capability)}</strong>
            <p>{gap.gap}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

function PlanIdentity({
  report,
  isTruncated,
}: {
  readonly report: InvestigationResponse;
  readonly isTruncated: boolean;
}) {
  const plannerName = report.next_actions.planner ?? "unknown planner";
  const plannerVersion = optionalSuffix(report.next_actions.planner_version);
  const omittedTotal =
    report.next_actions.omitted_by_policy +
    report.next_actions.omitted_by_planner +
    report.next_actions.omitted_by_budget;
  return (
    <aside className="investigation-plan-note" aria-label="Investigation plan identity">
      <div>
        <strong>Current plan identity</strong>
        <span>
          {plannerName}
          {plannerVersion}
        </span>
      </div>
      <div className="badge-row">
        <DigestLabel
          value={report.provenance.coverage_sha256}
          missing="No coverage snapshot"
          prefix="coverage"
        />
        <DigestLabel
          value={report.next_actions.request_digest}
          missing="No request digest"
          prefix="request"
        />
        <DigestLabel value={report.provenance.plan_digest} missing="No plan digest" prefix="plan" />
      </div>
      <PlanOmissions report={report} total={omittedTotal} />
      <ProjectionTruncation visible={isTruncated} />
    </aside>
  );
}

function DigestLabel({
  value,
  missing,
  prefix,
}: {
  readonly value: string | null;
  readonly missing: string;
  readonly prefix: string;
}) {
  if (value === null) {
    return <code>{missing}</code>;
  }
  return (
    <code title={value}>
      {prefix} sha256:{compactId(value, 12)}
    </code>
  );
}

function PlanOmissions({
  report,
  total,
}: {
  readonly report: InvestigationResponse;
  readonly total: number;
}) {
  if (total === 0) {
    return null;
  }
  return (
    <p>
      Omitted: {formatInteger(report.next_actions.omitted_by_policy)} by policy,{" "}
      {formatInteger(report.next_actions.omitted_by_planner)} by planner,{" "}
      {formatInteger(report.next_actions.omitted_by_budget)} by budget.
    </p>
  );
}

function ProjectionTruncation({ visible }: { readonly visible: boolean }) {
  if (!visible) {
    return null;
  }
  return <p>Some case records were omitted from this bounded browser projection.</p>;
}

function ActionCard({ action }: { readonly action: InvestigationAction }) {
  const networkClass = warningBadgeClass(action.network_required);
  const networkLabel = contactLabel(action.network_required);
  const approvalClass = warningBadgeClass(action.approval_required);
  const approvalLabel = approvalRequirementLabel(action.approval_required);
  return (
    <li className="investigation-action">
      <span className="investigation-action__ordinal" aria-hidden="true">
        {action.ordinal}
      </span>
      <div className="investigation-action__body">
        <header>
          <div>
            <span>{action.subject_kind}</span>
            <h3 title={action.subject_key}>{action.subject_key}</h3>
          </div>
          <div className="badge-row">
            <span className="badge badge--info">{action.provider || "unknown provider"}</span>
            <span className={networkClass}>{networkLabel}</span>
            <RiskBadge riskClass={action.risk_class} />
            <span className={approvalClass}>{approvalLabel}</span>
          </div>
        </header>
        <p className="investigation-action__question">
          Can {humanizeCapability(action.capability).toLowerCase()} be established for this target?
        </p>
        <dl className="investigation-action__metadata">
          <div>
            <dt>Why now</dt>
            <dd>{action.reason || action.status}</dd>
          </div>
          <div>
            <dt>Tool type</dt>
            <dd>{action.provider_kind}</dd>
          </div>
          <div>
            <dt>Exact tool profile</dt>
            <dd>
              {action.tool_name} {action.tool_version} · {action.mode}
            </dd>
          </div>
          <div>
            <dt>Retry policy</dt>
            <dd>{action.retry_policy ?? "unspecified"}</dd>
          </div>
          <div>
            <dt>Call fingerprint</dt>
            <dd>
              <DigestValue value={action.execution_sha256} />
            </dd>
          </div>
        </dl>
        <ActionGapList gaps={action.gaps} />
        <OptionalCommand command={action.command} />
        <OptionalActionDetail label="Scope" value={action.scope} />
        <OptionalActionDetail label="Limits" value={action.limits} />
      </div>
    </li>
  );
}

function RiskBadge({ riskClass }: { readonly riskClass: string | null }) {
  if (riskClass === null) {
    return null;
  }
  return <span className="badge badge--warning">Risk: {riskClass}</span>;
}

function DigestValue({ value }: { readonly value: string | null }) {
  if (value === null) {
    return <>not available</>;
  }
  return <span title={value}>sha256:{compactId(value, 12)}</span>;
}

function ActionGapList({ gaps }: { readonly gaps: readonly string[] }) {
  if (gaps.length === 0) {
    return null;
  }
  return (
    <div className="investigation-action__gap">
      <strong>Previous gaps</strong>
      <ul>
        {gaps.map((gap) => (
          <li key={gap}>{gap}</li>
        ))}
      </ul>
    </div>
  );
}

function OptionalCommand({ command }: { readonly command: string | null }) {
  if (command === null) {
    return null;
  }
  return <code title={command}>{command}</code>;
}

function OptionalActionDetail({
  label,
  value,
}: {
  readonly label: string;
  readonly value: string | null;
}) {
  if (value === null) {
    return null;
  }
  return (
    <small className="investigation-action__detail">
      <strong>{label}:</strong> <code title={value}>{value}</code>
    </small>
  );
}

function QuestionPanel({
  title,
  eyebrow,
  items,
  empty,
}: {
  readonly title: string;
  readonly eyebrow: string;
  readonly items: readonly InvestigationCapability[];
  readonly empty: string;
}) {
  let body = <p className="investigation-empty-copy">{empty}</p>;
  if (items.length > 0) {
    body = (
      <ul className="investigation-question-list">
        {items.map((item) => (
          <li key={`${item.subject_id}:${item.capability}`}>
            <div>
              <strong>{humanizeCapability(item.capability)}</strong>
              <span title={item.subject_key}>{item.subject_key}</span>
              <CapabilityDetailMessages item={item} />
            </div>
            <span className={statusBadgeClass(item.status)}>{item.status}</span>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <section className="panel" aria-labelledby="open-questions-title">
      <div className="panel__header">
        <div>
          <span>{eyebrow}</span>
          <h2 id="open-questions-title">{title}</h2>
        </div>
      </div>
      {body}
    </section>
  );
}

function AnsweredPanel({
  items,
  total,
}: {
  readonly items: readonly InvestigationAnswer[];
  readonly total: number;
}) {
  let body = <p className="investigation-empty-copy">No capability is recorded as complete.</p>;
  if (items.length > 0) {
    body = (
      <ul className="investigation-question-list">
        {items.map((item) => (
          <li key={`${item.subject_id}:${item.capability}`}>
            <div>
              <strong>{humanizeCapability(item.capability)}</strong>
              <span title={item.subject_key}>{item.subject_key}</span>
            </div>
            <span className="badge badge--success">Answered</span>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <section className="panel" aria-labelledby="answered-questions-title">
      <div className="panel__header">
        <div>
          <span>{formatInteger(total)} answered</span>
          <h2 id="answered-questions-title">Established coverage</h2>
        </div>
      </div>
      {body}
    </section>
  );
}

function CapabilityGroup({
  label,
  items,
  empty,
  tone,
}: {
  readonly label: string;
  readonly items: readonly AnnotatedCapability[];
  readonly empty: string;
  readonly tone: "danger" | "warning";
}) {
  let body = <p>{empty}</p>;
  if (items.length > 0) {
    body = (
      <ul>
        {items.map((item) => (
          <li key={`${item.subject_id}:${item.capability}`}>
            <span className={`badge badge--${tone}`}>{item.status}</span>
            <div>
              <strong>{humanizeCapability(item.capability)}</strong>
              <span title={item.subject_key}>{item.subject_key}</span>
              <CapabilityDetailMessages item={item} />
              <CapabilityLastRun item={item} />
            </div>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <div className="investigation-blocker-group">
      <h3>{label}</h3>
      {body}
    </div>
  );
}

function CapabilityDetailMessages({ item }: { readonly item: AnnotatedCapability }) {
  const messages = capabilityMessages(item);
  if (messages.length === 0) {
    return null;
  }
  return (
    <ul className="investigation-capability__details">
      {messages.map((message) => (
        <li key={message}>{message}</li>
      ))}
    </ul>
  );
}

function CapabilityLastRun({ item }: { readonly item: InvestigationCapability }) {
  if (item.last_finished_at === null) {
    return null;
  }
  return (
    <small>
      Last compatible run: <time dateTime={item.last_finished_at}>{item.last_finished_at}</time> ({" "}
      {item.temporal_basis ?? "unknown basis"})
    </small>
  );
}

function UnroutedGroup({ report }: { readonly report: InvestigationResponse }) {
  let body = <p>Every projected entity type has a registered route.</p>;
  if (report.questions.unrouted.length > 0) {
    body = (
      <ul>
        {report.questions.unrouted.map((item) => (
          <li key={item.kind}>
            <span className="badge">Unrouted</span>
            <div>
              <strong>{item.kind}</strong>
              <span>
                {formatInteger(item.entity_count)} entities · {formatInteger(item.subject_count)}{" "}
                subjects
              </span>
              <OptionalMessage message={item.note} />
            </div>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <div className="investigation-blocker-group">
      <h3>Unrouted entity types</h3>
      {body}
    </div>
  );
}

function OptionalMessage({ message }: { readonly message: string | null }) {
  if (message === null) {
    return null;
  }
  return <small>{message}</small>;
}

function capabilityMessages(item: AnnotatedCapability): readonly string[] {
  const messages: string[] = [];
  const candidates = [item.blocked_reason, item.note, ...item.gaps];
  for (const candidate of candidates) {
    if (candidate !== null && candidate !== undefined && !messages.includes(candidate)) {
      messages.push(candidate);
    }
  }
  return messages;
}

function warningBadgeClass(warning: boolean): string {
  if (warning) {
    return "badge badge--warning";
  }
  return "badge";
}

function dangerBadgeClass(danger: boolean): string {
  if (danger) {
    return "badge badge--danger";
  }
  return "badge";
}

function statusBadgeClass(status: InvestigationCapability["status"]): string {
  if (status === "partial") {
    return "badge badge--warning";
  }
  return "badge";
}

function activeWorkLabel(allowed: boolean): string {
  if (allowed) {
    return "allowed";
  }
  return "denied";
}

function contactLabel(networkRequired: boolean): string {
  if (networkRequired) {
    return "Network contact";
  }
  return "Offline";
}

function approvalRequirementLabel(required: boolean): string {
  if (required) {
    return "Approval required";
  }
  return "No approval required";
}

function optionalSuffix(value: string | null): string {
  if (value === null) {
    return "";
  }
  return ` ${value}`;
}

function humanizeCapability(value: string): string {
  const words = value.split(/[.-]/u).filter(Boolean);
  if (words.length === 0) {
    return "Unknown capability";
  }
  return words
    .map((word, index) => {
      const acronym = CAPABILITY_ACRONYMS[word.toLowerCase()];
      if (acronym !== undefined) {
        return acronym;
      }
      if (index === 0) {
        return `${word.charAt(0).toUpperCase()}${word.slice(1)}`;
      }
      return word;
    })
    .join(" ");
}
