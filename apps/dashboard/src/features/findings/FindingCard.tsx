import type { FindingRecord } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";
import { compactId } from "../../lib/display";

export function FindingCard({ finding }: { readonly finding: FindingRecord }) {
  return (
    <article className={`finding-card finding-card--${finding.severity}`}>
      <header>
        <div className="badge-row">
          <Badge tone={toneForStatus(finding.severity)}>{finding.severity}</Badge>
          <Badge tone={toneForStatus(finding.status)}>{finding.status}</Badge>
          <span>{finding.category}</span>
        </div>
        <h2>{finding.title}</h2>
      </header>
      <p className="finding-card__details">{finding.details}</p>
      {finding.details_truncated ? (
        <p className="truncation-note">
          Details were truncated by the bounded dashboard projection.
        </p>
      ) : null}
      <div className="finding-card__links">
        <details>
          <summary>{finding.entity_ids.length} linked entities</summary>
          <ul className="id-list">
            {finding.entity_ids.map((id) => (
              <li key={id}>
                <code title={id}>{compactId(id, 12)}</code>
              </li>
            ))}
          </ul>
        </details>
        <details>
          <summary>{finding.evidence_ids.length} evidence records</summary>
          <ul className="id-list">
            {finding.evidence_ids.map((id) => (
              <li key={id}>
                <code title={id}>{compactId(id, 12)}</code>
              </li>
            ))}
          </ul>
        </details>
      </div>
    </article>
  );
}
