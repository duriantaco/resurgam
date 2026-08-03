import type { StreamSummary, ToolReceiptRecord } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";
import { compactId, formatBytes } from "../../lib/display";

export function ToolRunCard({ receipt }: { readonly receipt: ToolReceiptRecord }) {
  return (
    <article className="record-card evidence-card">
      <header className="record-card__header">
        <div>
          <span className="record-card__kicker">
            Tool run · {receipt.execution_kind ?? "execution kind unavailable"}
          </span>
          <h3>{receipt.tool}</h3>
        </div>
        <Badge tone={toneForStatus(receipt.status)}>{receipt.status}</Badge>
      </header>
      <dl className="definition-list definition-list--grid">
        <div>
          <dt>Tool version</dt>
          <dd>{receipt.version ?? "Not recorded"}</dd>
        </div>
        <div>
          <dt>Isolation</dt>
          <dd>{receipt.isolation.isolated ? "Isolated" : "Native"}</dd>
        </div>
        <div>
          <dt>Network disabled</dt>
          <dd>{receipt.isolation.network_disabled ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Read-only root</dt>
          <dd>{receipt.isolation.read_only_root ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Return code</dt>
          <dd>{receipt.returncode ?? "Not recorded"}</dd>
        </div>
        <div>
          <dt>Timed out</dt>
          <dd>{receipt.timed_out ? "Yes" : "No"}</dd>
        </div>
        <div>
          <dt>Receipt SHA-256</dt>
          <dd>
            {receipt.receipt_sha256 === null ? (
              "Not recorded"
            ) : (
              <code title={receipt.receipt_sha256}>{compactId(receipt.receipt_sha256, 12)}</code>
            )}
          </dd>
        </div>
        <div>
          <dt>Receipt available</dt>
          <dd>{receipt.receipt_available ? "Yes" : "No"}</dd>
        </div>
      </dl>
      {receipt.isolation.backend === null && receipt.isolation.profile === null ? null : (
        <p className="container-label">
          <span>Isolation profile</span>
          <code>
            {[receipt.isolation.backend, receipt.isolation.profile].filter(Boolean).join(" · ")}
          </code>
        </p>
      )}
      {receipt.stdout === null && receipt.stderr === null ? null : (
        <section className="stream-grid" aria-label="Bounded stream summaries">
          <StreamCard label="stdout" stream={receipt.stdout} />
          <StreamCard label="stderr" stream={receipt.stderr} />
        </section>
      )}
      {receipt.warnings.length === 0 ? null : (
        <ul className="warning-list">
          {receipt.warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      )}
    </article>
  );
}

function StreamCard({
  label,
  stream,
}: {
  readonly label: string;
  readonly stream: StreamSummary | null;
}) {
  if (stream === null) return null;
  return (
    <div>
      <strong>{label}</strong>
      <span>
        {stream.captured_bytes === null ? "Unknown size" : formatBytes(stream.captured_bytes)}{" "}
        captured
      </span>
      {stream.total_bytes === null ? null : <span>{formatBytes(stream.total_bytes)} total</span>}
      {stream.truncated ? <Badge tone="warning">truncated</Badge> : null}
    </div>
  );
}
