import type { ObservationRecord } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";
import { compactId, formatTimestamp } from "../../lib/display";

export function ObservationCard({ observation }: { readonly observation: ObservationRecord }) {
  return (
    <article className="record-card evidence-card">
      <header className="record-card__header">
        <div>
          <span className="record-card__kicker">Observation</span>
          <h3>{observation.collector}</h3>
        </div>
        <Badge tone={toneForStatus(observation.mode)}>{observation.mode}</Badge>
      </header>
      <dl className="definition-list">
        <div>
          <dt>Collector version</dt>
          <dd>{observation.version}</dd>
        </div>
        <div>
          <dt>Retrieved</dt>
          <dd>
            <time dateTime={observation.retrieved_at}>
              {formatTimestamp(observation.retrieved_at)}
            </time>
          </dd>
        </div>
        <div>
          <dt>Source</dt>
          <dd>
            <code>{observation.source_uri}</code>
          </dd>
        </div>
        <div>
          <dt>Raw evidence digest</dt>
          <dd>
            <code title={observation.raw_sha256}>{compactId(observation.raw_sha256, 12)}</code>
          </dd>
        </div>
      </dl>
    </article>
  );
}
