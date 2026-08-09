import type { ArtifactRecord } from "../../api/types";
import { Badge } from "../../components/Badge";
import { compactId, formatBytes } from "../../lib/display";
import { RecoveredInfrastructure } from "./RecoveredInfrastructure";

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
            <ArtifactDigest sha256={artifact.sha256} />
          </dd>
        </div>
        <div>
          <dt>Size</dt>
          <dd>{artifactSize(artifact.size)}</dd>
        </div>
        <div>
          <dt>Architecture</dt>
          <dd>{artifact.architecture ?? "Not identified"}</dd>
        </div>
      </dl>
      <RecoveredInfrastructure summary={artifact.infrastructure} />
    </article>
  );
}

function ArtifactDigest({ sha256 }: { readonly sha256: string | null }) {
  if (sha256 === null) {
    return <>Not recorded</>;
  }
  return <code title={sha256}>{compactId(sha256, 12)}</code>;
}

function artifactSize(size: number | null): string {
  if (size === null) {
    return "Not recorded";
  }
  return formatBytes(size);
}
