import type {
  InfrastructureCoverageRecord,
  InfrastructureSourceState,
  RecoveredInfrastructureLead,
  RecoveredInfrastructureSummary,
} from "../../api/types";
import { Badge, type BadgeTone, toneForStatus } from "../../components/Badge";

export type {
  InfrastructureCollectionState,
  InfrastructureCollectionSummary,
  InfrastructureCoverageRecord,
  InfrastructureLeadKind,
  InfrastructureLeadSource,
  InfrastructureLeadStatus,
  InfrastructureLink,
  InfrastructureLinkKind,
  InfrastructureLinkPredicate,
  InfrastructureSourceState,
  RecoveredInfrastructureLead,
  RecoveredInfrastructureSummary,
} from "../../api/types";

export function RecoveredInfrastructure({
  summary,
}: {
  readonly summary: RecoveredInfrastructureSummary;
}) {
  const leadCount = `${summary.leads.length} ${pluralized(summary.leads.length, "lead", "leads")}`;
  return (
    <section
      className="target-profile infrastructure-summary"
      aria-label="Recovered infrastructure"
    >
      <div className="target-profile__heading">
        <div>
          <p className="record-card__kicker">Artifact pivots</p>
          <h4>Recovered infrastructure</h4>
        </div>
        <Badge tone={summaryTone(summary)}>{leadCount}</Badge>
      </div>

      <p className="availability-note">
        Domains and URLs recovered from supplied software are investigation leads. A reference does
        not prove ownership, current deployment, or successful communication.
      </p>

      <SourceCoverage state={summary.source_state} />
      <SummaryGaps gaps={summary.gaps} />
      <InfrastructureLeadList summary={summary} />
      <SummaryOmission count={summary.omitted} />
      <PlannedCommand command={summary.planned_command} />
    </section>
  );
}

function SummaryGaps({ gaps }: { readonly gaps: readonly string[] }) {
  if (gaps.length === 0) {
    return null;
  }
  return (
    <div className="infrastructure-summary__gaps" role="note">
      <strong>Bounded-view gaps</strong>
      <ul>
        {gaps.map((gap) => (
          <li key={gap}>{gap}</li>
        ))}
      </ul>
    </div>
  );
}

function InfrastructureLeadList({ summary }: { readonly summary: RecoveredInfrastructureSummary }) {
  if (summary.leads.length === 0) {
    return <EmptyInfrastructureSummary summary={summary} />;
  }
  return (
    <ul className="infrastructure-lead-list">
      {summary.leads.map((lead) => (
        <InfrastructureLead key={lead.id} lead={lead} />
      ))}
    </ul>
  );
}

function SummaryOmission({ count }: { readonly count: number }) {
  if (count === 0) {
    return null;
  }
  return (
    <p className="truncation-note">
      {count} additional infrastructure {pluralized(count, "lead was", "leads were")} omitted from
      this bounded view.
    </p>
  );
}

function PlannedCommand({ command }: { readonly command: string | null }) {
  if (command === null) {
    return null;
  }
  return (
    <div className="infrastructure-summary__plan">
      <strong>Plan DNS collection for all current leads</strong>
      <code title={command}>{command}</code>
      <p>
        This creates one artifact-wide DNS A/AAAA plan from the current case state. It is not scoped
        to an individual row, does not contact the target web server, and does not run collection.
      </p>
    </div>
  );
}

function SourceCoverage({ state }: { readonly state: InfrastructureSourceState }) {
  const copy = sourceStateCopy(state);
  return (
    <div className={`infrastructure-source-state infrastructure-source-state--${state}`}>
      <div>
        <strong>Network-lead source</strong>
        <Badge tone={copy.tone}>{copy.label}</Badge>
      </div>
      <p>{copy.description}</p>
    </div>
  );
}

function EmptyInfrastructureSummary({
  summary,
}: {
  readonly summary: RecoveredInfrastructureSummary;
}) {
  if (summary.source_state === "not-analyzed") {
    return (
      <p className="muted-copy">
        This artifact has not been analyzed for supported network-lead sources. No conclusion can be
        drawn about whether it contains endpoints.
      </p>
    );
  }
  if (summary.source_state === "unsupported") {
    return (
      <p className="muted-copy">
        Recorded analysis did not publish a supported network-lead source. This is not evidence that
        the artifact contains no endpoints.
      </p>
    );
  }
  if (summary.truncated) {
    return (
      <p className="muted-copy">
        No leads are visible in this bounded projection. Additional leads may exist; review the
        bounded-view gaps above.
      </p>
    );
  }
  if (summary.gaps.length > 0) {
    return (
      <p className="muted-copy">
        Infrastructure extraction did not produce a complete result. Review the bounded-view gaps
        above.
      </p>
    );
  }
  return (
    <p className="muted-copy">
      No network infrastructure leads were recovered within the completed extraction bounds.
    </p>
  );
}

function InfrastructureLead({ lead }: { readonly lead: RecoveredInfrastructureLead }) {
  return (
    <li className="infrastructure-lead">
      <header>
        <div>
          <Badge>{lead.kind}</Badge>
          <code title={lead.value}>{lead.value}</code>
        </div>
        <Badge tone="warning">{lead.status}</Badge>
      </header>

      <dl className="definition-list definition-list--grid">
        <div>
          <dt>Recovered from</dt>
          <dd>{lead.source.label}</dd>
        </div>
        <div>
          <dt>Source location</dt>
          <dd>
            <code title={lead.source.location}>{lead.source.location}</code>
          </dd>
        </div>
        <div>
          <dt>Domain collection</dt>
          <dd>{collectionLabel(lead)}</dd>
        </div>
        <div>
          <dt>Linked records</dt>
          <dd>{linkedRecordLabel(lead)}</dd>
        </div>
      </dl>

      <CollectionCoverage lead={lead} />

      <p className="infrastructure-lead__uncertainty">
        <strong>Uncertainty</strong>
        {lead.uncertainty}
      </p>

      <LinkedInfrastructure lead={lead} />
    </li>
  );
}

function CollectionCoverage({ lead }: { readonly lead: RecoveredInfrastructureLead }) {
  if (lead.collection.records.length === 0) {
    return (
      <div className="infrastructure-coverage__empty">
        <strong>Collection coverage</strong>
        <p>{emptyCollectionCopy(lead)}</p>
        <CollectionGaps lead={lead} />
      </div>
    );
  }
  return (
    <div className="infrastructure-coverage">
      <strong>Recorded collection coverage</strong>
      <ul className="infrastructure-coverage-list">
        {lead.collection.records.map((record) => (
          <CoverageRecord key={record.id} record={record} />
        ))}
      </ul>
      <CollectionGaps lead={lead} />
    </div>
  );
}

function CoverageRecord({ record }: { readonly record: InfrastructureCoverageRecord }) {
  const evidenceLabel = pluralized(record.evidence_count, "record", "records");
  return (
    <li>
      <header>
        <code>{record.capability}</code>
        <Badge tone={toneForStatus(record.status)}>{record.status}</Badge>
      </header>
      <p>
        Started <time dateTime={record.started_at}>{record.started_at}</time> · Finished{" "}
        <time dateTime={record.finished_at}>{record.finished_at}</time> · {record.evidence_count}{" "}
        linked evidence {evidenceLabel}
      </p>
      <RecordGaps record={record} />
    </li>
  );
}

function RecordGaps({ record }: { readonly record: InfrastructureCoverageRecord }) {
  if (record.gaps.length === 0 && record.gaps_omitted === 0) {
    return null;
  }
  return (
    <div>
      <strong>Declared gaps</strong>
      <OptionalGapList gaps={record.gaps} />
      <OmittedGapCount count={record.gaps_omitted} />
    </div>
  );
}

function OptionalGapList({ gaps }: { readonly gaps: readonly string[] }) {
  if (gaps.length === 0) {
    return null;
  }
  return (
    <ul>
      {gaps.map((gap) => (
        <li key={gap}>{gap}</li>
      ))}
    </ul>
  );
}

function OmittedGapCount({ count }: { readonly count: number }) {
  if (count === 0) {
    return null;
  }
  return (
    <p>
      {count} additional declared {pluralized(count, "gap was", "gaps were")} omitted.
    </p>
  );
}

function CollectionGaps({ lead }: { readonly lead: RecoveredInfrastructureLead }) {
  const collection = lead.collection;
  if (collection.gaps.length === 0 && collection.records_omitted === 0 && !collection.truncated) {
    return null;
  }
  return (
    <div className="infrastructure-coverage__projection" role="note">
      <strong>Collection projection limits</strong>
      <OptionalGapList gaps={collection.gaps} />
      <OmittedRecordCount count={collection.records_omitted} />
      <CollectionTruncation visible={collection.truncated} />
    </div>
  );
}

function OmittedRecordCount({ count }: { readonly count: number }) {
  if (count === 0) {
    return null;
  }
  return (
    <p>
      {count} additional collection {pluralized(count, "record was", "records were")} omitted.
    </p>
  );
}

function CollectionTruncation({ visible }: { readonly visible: boolean }) {
  if (!visible) {
    return null;
  }
  return <p>Collection history is truncated; additional records may exist.</p>;
}

function LinkedInfrastructure({ lead }: { readonly lead: RecoveredInfrastructureLead }) {
  if (lead.links.length === 0) {
    if (lead.links_omitted > 0) {
      return <LinkedOmissions count={lead.links_omitted} />;
    }
    if (lead.collection.state === "recorded") {
      return (
        <p className="infrastructure-links__empty">
          Coverage records exist, but no qualifying linked IP, service, or certificate result is
          present in this bounded graph projection.
        </p>
      );
    }
    return null;
  }
  return (
    <>
      <ul
        className="infrastructure-link-list"
        aria-label={`Linked infrastructure for ${lead.value}`}
      >
        {lead.links.map((link) => (
          <li key={`${link.predicate}:${link.id}`}>
            <code className="infrastructure-link__predicate">{link.predicate}</code>
            <span aria-hidden="true">→</span>
            <Badge>{link.kind}</Badge>
            <code title={link.label}>{link.label}</code>
          </li>
        ))}
      </ul>
      <LinkedOmissions count={lead.links_omitted} />
    </>
  );
}

function LinkedOmissions({ count }: { readonly count: number }) {
  if (count === 0) {
    return null;
  }
  return (
    <p className="truncation-note">
      {count} additional linked {pluralized(count, "relationship was", "relationships were")}{" "}
      omitted for this lead.
    </p>
  );
}

function summaryTone(summary: RecoveredInfrastructureSummary): BadgeTone {
  if (summary.truncated) {
    return "warning";
  }
  if (summary.leads.length === 0) {
    return "neutral";
  }
  return "info";
}

function linkedRecordLabel(lead: RecoveredInfrastructureLead): string {
  if (lead.links_omitted === 0) {
    return String(lead.links.length);
  }
  return `${lead.links.length} shown; ${lead.links_omitted} omitted`;
}

function emptyCollectionCopy(lead: RecoveredInfrastructureLead): string {
  if (lead.collection.state === "unknown") {
    return "Coverage history is unavailable in this bounded projection.";
  }
  return "No matching domain collection coverage record is present. This does not establish that collection never occurred.";
}

function collectionLabel(lead: RecoveredInfrastructureLead): string {
  if (lead.collection.state === "unknown") {
    return "Coverage history unknown";
  }
  if (lead.collection.state === "not-recorded") {
    return "No matching coverage record";
  }
  const recordNoun = pluralized(lead.collection.records.length, "record", "records");
  return `${lead.collection.records.length} coverage ${recordNoun} shown`;
}

function pluralized(count: number, singular: string, plural: string): string {
  if (count === 1) {
    return singular;
  }
  return plural;
}

function sourceStateCopy(state: InfrastructureSourceState): {
  readonly label: string;
  readonly description: string;
  readonly tone: BadgeTone;
} {
  if (state === "available") {
    return {
      label: "supported source examined",
      description:
        "The bounded extractor examined at least one supported native-string or iOS ATS source.",
      tone: "success",
    };
  }
  if (state === "not-analyzed") {
    return {
      label: "not analyzed",
      description:
        "No artifact analysis or supported network-lead source is attached to this artifact.",
      tone: "warning",
    };
  }
  return {
    label: "unsupported source",
    description:
      "Analysis is attached, but it did not publish a source this network-lead extractor supports.",
    tone: "warning",
  };
}
