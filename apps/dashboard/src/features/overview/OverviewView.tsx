import type { CaseSummary } from "../../api/types";
import { MetricCard } from "../../components/MetricCard";
import { PageHeader } from "../../components/PageHeader";
import { formatInteger } from "../../lib/display";
import { BreakdownList } from "./BreakdownList";

export interface OverviewViewProps {
  readonly summary: CaseSummary;
}

export function OverviewView({ summary }: OverviewViewProps) {
  const evidenceLinks =
    summary.counts.entity_evidence_links +
    summary.counts.relationship_evidence_links +
    summary.counts.finding_evidence_links +
    summary.counts.claim_evidence_links +
    summary.counts.coverage_evidence_links;

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Case intelligence"
        title={summary.case_slug}
        description="A read-only view of the entities, evidence, analyses, and assessed claims stored in this case."
        actions={<span className="schema-label">Case schema v{summary.schema_version}</span>}
      />

      <section className="metric-grid" aria-label="Case totals">
        <MetricCard
          label="Stable subjects"
          value={formatInteger(summary.counts.subjects)}
          detail={`${formatInteger(summary.counts.entities)} evidence snapshots`}
        />
        <MetricCard
          label="Evidence"
          value={formatInteger(summary.counts.observations)}
          detail={`${formatInteger(evidenceLinks)} provenance links`}
          accent="green"
        />
        <MetricCard
          label="Evidence claims"
          value={formatInteger(summary.counts.claims)}
          detail="Timestamped and traceable"
          accent="amber"
        />
        <MetricCard
          label="Coverage records"
          value={formatInteger(summary.counts.coverage)}
          detail={`${formatInteger(summary.coverage_statuses.partial ?? 0)} partial · ${formatInteger(summary.coverage_statuses.failed ?? 0)} failed`}
          accent="violet"
        />
      </section>

      <div className="two-column-grid">
        <BreakdownList
          title="Stable subject types"
          values={summary.subject_kinds}
          emptyLabel="No stable subjects have been recorded."
        />
        <BreakdownList
          title="Evidence modes"
          values={summary.observation_modes}
          emptyLabel="No evidence has been collected."
        />
        <BreakdownList
          title="Relationship types"
          values={summary.relationship_predicates}
          emptyLabel="No relationships have been recorded."
        />
        <BreakdownList
          title="Coverage status"
          values={summary.coverage_statuses}
          emptyLabel="No bounded coverage has been recorded."
        />
        <BreakdownList
          title="Executed capabilities"
          values={summary.coverage_capabilities}
          emptyLabel="No collector or analyser coverage has been recorded."
        />
      </div>

      <aside className="integrity-note">
        <span aria-hidden="true">i</span>
        <div>
          <strong>Evidence stays authoritative</strong>
          <p>
            This workbench renders bounded projections from the case API. Raw artifact bytes,
            private paths, and arbitrary analyzer files are not exposed to the browser.
          </p>
        </div>
      </aside>
    </div>
  );
}
