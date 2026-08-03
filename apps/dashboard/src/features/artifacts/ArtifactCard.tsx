import type { ArtifactRecord } from "../../api/types";
import { Badge } from "../../components/Badge";
import { compactId, formatBytes } from "../../lib/display";

export function ArtifactCard({ artifact }: { readonly artifact: ArtifactRecord }) {
  return (
    <article className="record-card">
      <header className="record-card__header">
        <div>
          <span className="record-card__kicker">Artifact</span>
          <h3>{artifact.label}</h3>
        </div>
        <Badge tone="info">{artifact.format ?? "unknown"}</Badge>
      </header>
      <dl className="definition-list definition-list--grid">
        <div>
          <dt>SHA-256</dt>
          <dd>
            {artifact.sha256 === null ? (
              "Not recorded"
            ) : (
              <code title={artifact.sha256}>{compactId(artifact.sha256, 12)}</code>
            )}
          </dd>
        </div>
        <div>
          <dt>Size</dt>
          <dd>{artifact.size === null ? "Not recorded" : formatBytes(artifact.size)}</dd>
        </div>
        <div>
          <dt>Architecture</dt>
          <dd>{artifact.architecture ?? "Not identified"}</dd>
        </div>
      </dl>
    </article>
  );
}
