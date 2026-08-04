import { useCallback } from "react";
import type { ApiClient } from "../../api/client";
import type {
  EntityRecord,
  SubjectClaimRecord,
  SubjectCoverageRecord,
  SubjectDossierResponse,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { Badge, toneForStatus } from "../../components/Badge";
import { compactId, formatTimestamp } from "../../lib/display";

export function SubjectInspector({ node }: { readonly node: EntityRecord | null }) {
  return (
    <aside className="panel subject-inspector" aria-labelledby="subject-inspector-title">
      <div className="panel__header">
        <h2 id="subject-inspector-title">Subject dossier</h2>
      </div>
      {node === null ? (
        <p className="muted-copy">
          Select a node to load its stable subject identity, observed facts, coverage, and evidence
          history.
        </p>
      ) : (
        <LoadedSubjectInspector key={node.id} node={node} />
      )}
    </aside>
  );
}

function LoadedSubjectInspector({ node }: { readonly node: EntityRecord }) {
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getSubjectDossier(node.id, signal),
    [node.id],
  );
  const resource = useApiResource(load, node.id);

  return (
    <div className="subject-inspector__body">
      <ImmediateIdentity node={node} />
      {resource.status === "loading" ? (
        <p className="subject-inspector__status" role="status">
          Loading evidence-linked dossier…
        </p>
      ) : null}
      {resource.status === "error" ? (
        <div className="subject-inspector__error" role="alert">
          <strong>Dossier unavailable</strong>
          <p>{resource.error.message}</p>
          <button className="button button--secondary" type="button" onClick={resource.reload}>
            Retry
          </button>
        </div>
      ) : null}
      {resource.status === "success" ? <Dossier dossier={resource.data} /> : null}
    </div>
  );
}

function ImmediateIdentity({ node }: { readonly node: EntityRecord }) {
  return (
    <section className="subject-inspector__identity" aria-label="Selected graph entity">
      <div>
        <Badge>{node.kind}</Badge>
        <strong>{node.label}</strong>
      </div>
      <dl className="definition-list">
        <div>
          <dt>Canonical key</dt>
          <dd>
            <code>{node.key}</code>
          </dd>
        </div>
        <div>
          <dt>Selected entity snapshot</dt>
          <dd>
            <code title={node.id}>{compactId(node.id, 12)}</code>
          </dd>
        </div>
      </dl>
    </section>
  );
}

function Dossier({ dossier }: { readonly dossier: SubjectDossierResponse }) {
  const changedClaims = dossier.claims.filter((claim) => claim.changed);
  return (
    <div className="subject-dossier">
      <section className="subject-dossier__summary" aria-labelledby="stable-subject-title">
        <div className="subject-dossier__section-heading">
          <h3 id="stable-subject-title">Stable subject</h3>
          <span>{dossier.subject.snapshot_count} snapshots</span>
        </div>
        <p>
          Exact identity <code title={dossier.subject.id}>{compactId(dossier.subject.id, 12)}</code>
          {dossier.subject.labels.length === 0
            ? null
            : ` · ${dossier.subject.labels.length} recorded labels`}
        </p>
        {dossier.truncated.subject_snapshots ? (
          <p className="subject-dossier__truncation">
            Additional entity snapshot identifiers were omitted by the API bound.
          </p>
        ) : null}
      </section>

      <section className="subject-dossier__section" aria-labelledby="latest-observed-title">
        <div className="subject-dossier__section-heading">
          <h3 id="latest-observed-title">Latest observed facts</h3>
          <span>{dossier.counts.claims} recorded</span>
        </div>
        <p className="subject-dossier__timestamp">
          {dossier.latest_observed_at === null ? (
            "No observation timestamp recorded"
          ) : (
            <>
              Latest observed{" "}
              <time dateTime={dossier.latest_observed_at}>
                {formatTimestamp(dossier.latest_observed_at)}
              </time>
            </>
          )}
        </p>
        {dossier.claims.length === 0 ? (
          <p className="muted-copy">No bounded facts are projected for this subject.</p>
        ) : (
          <ul className="subject-claim-list">
            {dossier.claims.map((claim) => (
              <Claim key={claim.id} claim={claim} />
            ))}
          </ul>
        )}
        {dossier.truncated.claims ? (
          <p className="subject-dossier__truncation">
            Additional facts were omitted by the API bound.
          </p>
        ) : null}
        {dossier.counts.redacted_claims > 0 ? (
          <p className="subject-dossier__timestamp">
            {dossier.counts.redacted_claims} non-display-safe fact records remain in the local
            <code> --with-knowledge</code> export.
          </p>
        ) : null}
      </section>

      <section className="subject-dossier__section" aria-labelledby="observed-changes-title">
        <div className="subject-dossier__section-heading">
          <h3 id="observed-changes-title">Observed changes</h3>
          <span>{dossier.counts.changed_claims} recorded</span>
        </div>
        <p className="subject-dossier__caveat">
          A value differing across captures is an observed change, not automatically a
          contradiction.
        </p>
        {changedClaims.length === 0 ? (
          <p className="muted-copy">No changed facts are present in this bounded projection.</p>
        ) : (
          <ul className="subject-change-list">
            {changedClaims.map((claim) => (
              <li key={claim.id}>
                <strong>{claim.predicate}</strong>
                <span>Changed across recorded evidence</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="subject-dossier__section" aria-labelledby="coverage-title">
        <div className="subject-dossier__section-heading">
          <h3 id="coverage-title">Coverage &amp; known gaps</h3>
          <span>{dossier.counts.coverage_records} records</span>
        </div>
        {dossier.coverage.length === 0 ? (
          <p className="subject-dossier__coverage-empty">
            <strong>No coverage recorded — this does not mean absent</strong>
          </p>
        ) : (
          <ul className="subject-coverage-list">
            {dossier.coverage.map((record) => (
              <Coverage key={record.id} record={record} />
            ))}
          </ul>
        )}
        {dossier.truncated.coverage ? (
          <p className="subject-dossier__truncation">
            Additional coverage records were omitted by the API bound.
          </p>
        ) : null}
      </section>

      <section className="subject-dossier__section" aria-labelledby="evidence-timeline-title">
        <div className="subject-dossier__section-heading">
          <h3 id="evidence-timeline-title">Evidence timeline</h3>
          <span>{dossier.counts.evidence} records</span>
        </div>
        {dossier.history.length === 0 ? (
          <p className="muted-copy">No linked observations are present.</p>
        ) : (
          <ol className="subject-history-list">
            {dossier.history.map((record) => (
              <li key={record.observation_id}>
                <div>
                  <strong>{record.collector}</strong>
                  <Badge tone={toneForStatus(record.mode)}>{record.mode}</Badge>
                </div>
                <time dateTime={record.retrieved_at}>{formatTimestamp(record.retrieved_at)}</time>
                <code title={record.observation_id}>{compactId(record.observation_id, 12)}</code>
              </li>
            ))}
          </ol>
        )}
        {dossier.truncated.history ? (
          <p className="subject-dossier__truncation">
            Earlier evidence was omitted by the API bound.
          </p>
        ) : null}
      </section>
    </div>
  );
}

function Claim({ claim }: { readonly claim: SubjectClaimRecord }) {
  return (
    <li className="subject-claim">
      <div className="subject-claim__heading">
        <strong>{claim.predicate}</strong>
        {claim.changed ? <Badge tone="warning">changed</Badge> : null}
      </div>
      <code className="inline-json subject-claim__value">{safeJsonText(claim.value)}</code>
      <div className="subject-claim__metadata">
        <span>Basis: {claim.basis}</span>
        {claim.observed_at === null ? null : (
          <time dateTime={claim.observed_at}>{formatTimestamp(claim.observed_at)}</time>
        )}
        <span>{claim.evidence_ids.length} evidence records</span>
      </div>
    </li>
  );
}

function Coverage({ record }: { readonly record: SubjectCoverageRecord }) {
  return (
    <li className="subject-coverage">
      <div className="subject-coverage__heading">
        <strong>{record.capability}</strong>
        <Badge tone={toneForStatus(record.status)}>{record.status}</Badge>
      </div>
      {record.details ? <p>{record.details}</p> : null}
      <p>{record.evidence_ids.length} linked evidence records</p>
      <div className="subject-coverage__scope">
        <strong>Declared scope</strong>
        <code className="inline-json">{safeJsonText(record.scope)}</code>
      </div>
      {record.started_at === null && record.finished_at === null ? null : (
        <p className="subject-coverage__time">
          {record.started_at === null ? null : (
            <>
              Started <time dateTime={record.started_at}>{formatTimestamp(record.started_at)}</time>
            </>
          )}
          {record.started_at === null || record.finished_at === null ? null : " · "}
          {record.finished_at === null ? null : (
            <>
              Finished{" "}
              <time dateTime={record.finished_at}>{formatTimestamp(record.finished_at)}</time>
            </>
          )}
        </p>
      )}
      {record.gaps.length === 0 ? null : (
        <div className="subject-coverage__gaps">
          <strong>Known gaps</strong>
          <ul>
            {record.gaps.map((gap) => (
              <li key={gap}>{gap}</li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

export function safeJsonText(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2) ?? "null";
  } catch {
    return "[unavailable value]";
  }
}
