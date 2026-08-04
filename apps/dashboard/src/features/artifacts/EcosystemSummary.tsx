import type { EcosystemSummary as EcosystemSummaryRecord } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";

export function EcosystemSummary({ summary }: { readonly summary: EcosystemSummaryRecord }) {
  const anyTruncated = Object.values(summary.truncated).some(Boolean);

  return (
    <section className="ecosystem-summary" aria-label="Declared package metadata">
      <div className="ecosystem-summary__heading">
        <div>
          <p className="record-card__kicker">Supplied package evidence</p>
          <h4>Declared package metadata</h4>
        </div>
        <Badge tone={toneForStatus(summary.status)}>{summary.status}</Badge>
      </div>

      {!summary.applicable ? (
        <p className="muted-copy">
          No supported npm or Python manifest was found in these supplied bytes.
        </p>
      ) : (
        <>
          <dl className="ecosystem-metrics">
            <Metric label="Manifests" value={summary.counts.manifests_emitted ?? 0} />
            <Metric
              label="Declared dependencies"
              value={summary.counts.dependency_declarations ?? 0}
            />
            <Metric label="Locked packages" value={summary.counts.locked_packages ?? 0} />
            <Metric label="Technology signals" value={summary.counts.technology_signals ?? 0} />
          </dl>

          {summary.packages.length === 0 ? null : (
            <div className="ecosystem-block">
              <h5>Packages described by the manifests</h5>
              <ul className="ecosystem-package-list">
                {summary.packages.map((item) => (
                  <li key={`${item.manifest_id}:${item.purl}`}>
                    <strong>{item.name}</strong>
                    <code>{item.version ?? "version not declared"}</code>
                    <span>{item.ecosystem}</span>
                    {item.requires_runtime === null ? null : (
                      <small>runtime {item.requires_runtime}</small>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {summary.technologies.length === 0 ? null : (
            <div className="ecosystem-block">
              <h5>Technology signals</h5>
              <ul className="ecosystem-signal-list">
                {summary.technologies.map((item) => (
                  <li
                    key={`${item.manifest_id}:${item.technology}:${item.basis}:${item.scope ?? ""}`}
                  >
                    <strong>{item.technology}</strong>
                    <span>{item.category}</span>
                    <small>
                      {humanize(item.basis)}
                      {item.scope === null ? "" : ` · ${item.scope}`}
                      {item.declaration === null ? "" : ` · ${item.declaration}`}
                    </small>
                  </li>
                ))}
              </ul>
              <p className="availability-note">
                These are declarations found in manifests—not proof that a framework was loaded or
                reachable at runtime.
              </p>
            </div>
          )}

          {summary.dependencies.length === 0 ? null : (
            <div className="ecosystem-block">
              <h5>Direct dependency declarations</h5>
              <ul className="ecosystem-dependency-list">
                {summary.dependencies.map((item) => (
                  <li
                    key={`${item.manifest_id}:${item.purl}:${item.scope}:${item.declaration ?? ""}`}
                  >
                    <strong>{item.name}</strong>
                    <Badge tone="neutral">{item.scope}</Badge>
                    <code>{item.declaration ?? "constraint not declared"}</code>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {summary.locked_packages.length === 0 ? null : (
            <div className="ecosystem-block">
              <h5>Exact versions recorded by the lockfile</h5>
              <ul className="ecosystem-locked-list">
                {summary.locked_packages.map((item) => (
                  <li key={`${item.manifest_id}:${item.install_path}:${item.name}`}>
                    <strong>{item.name}</strong>
                    <code>{item.version ?? "version not recorded"}</code>
                    <small>{item.install_path}</small>
                  </li>
                ))}
              </ul>
              <p className="availability-note">
                A lockfile record is not proof that the package was installed, loaded, or reachable.
              </p>
            </div>
          )}

          {summary.scripts.length === 0 && summary.entry_points.length === 0 ? null : (
            <div className="ecosystem-block">
              <h5>Declared commands and entry points</h5>
              <ul className="ecosystem-command-list">
                {summary.scripts.map((item) => (
                  <li key={`${item.manifest_id}:script:${item.name}`}>
                    <strong>{item.name}</strong>
                    <code>{item.target}</code>
                  </li>
                ))}
                {summary.entry_points.map((item) => (
                  <li key={`${item.manifest_id}:${item.group}:${item.name}`}>
                    <strong>
                      {item.group}:{item.name}
                    </strong>
                    <code>{item.target}</code>
                  </li>
                ))}
              </ul>
              <p className="availability-note">
                Commands are displayed as inert text and were not run.
              </p>
            </div>
          )}

          <div className="ecosystem-block">
            <h5>Manifest evidence</h5>
            <ul className="ecosystem-manifest-list">
              {summary.manifests.map((item) => (
                <li key={item.id}>
                  <code>{item.path}</code>
                  <span>{humanize(item.kind)}</span>
                  <Badge tone={toneForStatus(item.status)}>{item.status}</Badge>
                </li>
              ))}
            </ul>
          </div>
        </>
      )}

      {summary.warnings.length === 0 && summary.stop_reason === null ? null : (
        <ul className="warning-list">
          {summary.warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
          {summary.stop_reason === null ? null : <li>Stopped: {summary.stop_reason}</li>}
        </ul>
      )}
      {anyTruncated ? (
        <p className="availability-note">
          This card is a bounded preview. The immutable analysis output retains the full bounded
          inventory.
        </p>
      ) : null}
    </section>
  );
}

function Metric({ label, value }: { readonly label: string; readonly value: number }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value.toLocaleString()}</dd>
    </div>
  );
}

function humanize(value: string) {
  return value.replaceAll("-", " ");
}
