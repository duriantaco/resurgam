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
    summary.counts.finding_evidence_links;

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
          label="Entities"
          value={formatInteger(summary.counts.entities)}
          detail={`${formatInteger(summary.counts.relationships)} relationships`}
        />
        <MetricCard
          label="Evidence"
          value={formatInteger(summary.counts.observations)}
          detail={`${formatInteger(evidenceLinks)} provenance links`}
          accent="green"
        />
        <MetricCard
          label="Findings"
          value={formatInteger(summary.counts.findings)}
          detail={`${formatInteger(summary.finding_statuses.confirmed ?? 0)} confirmed`}
          accent="amber"
        />
        <MetricCard
          label="Artifact nodes"
          value={formatInteger(summary.entity_kinds.artifact ?? 0)}
          detail="Content-addressed inputs"
          accent="violet"
        />
      </section>

      <div className="two-column-grid">
        <BreakdownList
          title="Entity types"
          values={summary.entity_kinds}
          emptyLabel="No entities have been recorded."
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
          title="Finding severity"
          values={summary.finding_severities}
          emptyLabel="No findings have been assessed."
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
