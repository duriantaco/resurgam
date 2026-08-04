import type { ContainerSummary, MobileSummary } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";

export function ContainerProfile({ summary }: { readonly summary: ContainerSummary }) {
  return (
    <section className="target-profile" aria-label="Container image metadata">
      <ProfileHeading title="Container image" status={summary.status} />
      <p className="availability-note">
        Declared image and runtime configuration only. Layers were not mounted or executed.
        Environment values are omitted and recognised secret-shaped command arguments are redacted
        here; protect the raw artifact and other case outputs because they can still contain the
        originals.
      </p>
      <dl className="definition-list definition-list--grid">
        <Metric label="Images" value={summary.counts.images ?? 0} />
        <Metric label="Layers" value={summary.counts.layers ?? 0} />
        <Metric label="Environment keys" value={summary.counts.environment_keys ?? 0} />
      </dl>
      {summary.images.map((image) => (
        <article className="target-profile__record" key={image.id}>
          <h5>{image.references[0] ?? image.image_digest ?? "Unlabelled image"}</h5>
          <p>
            {[image.os, image.architecture, image.variant].filter(Boolean).join(" / ") ||
              "Platform not declared"}
            {image.platform_basis === null ? "" : ` · basis: ${image.platform_basis}`}
          </p>
          <OptionalFact label="Layout" value={image.layout} />
          <OptionalFact label="Image digest" value={image.image_digest} code />
          <OptionalFact label="Digest basis" value={image.digest_basis} />
          <OptionalFact label="Config digest" value={image.config_digest} code />
          <OptionalFact label="Created" value={image.created} />
          <Definition label="Entrypoint" values={image.entrypoint} />
          <Definition label="Command" values={image.cmd} />
          <OptionalFact label="Working directory" value={image.working_dir} code />
          <OptionalFact label="User" value={image.user} code />
          <Definition label="Exposed ports" values={image.ports} />
          <Definition label="Declared volumes" values={image.volumes} />
          <Definition label="Environment keys" values={image.env_keys} />
          <p className="muted-copy">
            {image.layers.length} retained layer records; descriptor/config digests are not proof of
            extracted layer contents.
          </p>
        </article>
      ))}
      <AnalysisLimits
        limits={summary.limits_hit}
        warnings={summary.warnings}
        stopReason={summary.stop_reason}
      />
      {summary.diagnostics.length === 0 ? null : (
        <div className="target-profile__paths">
          <h5>Diagnostics</h5>
          <ul>
            {summary.diagnostics.map((diagnostic) => (
              <li key={`${diagnostic.code}:${diagnostic.location}:${diagnostic.message}`}>
                <strong>{diagnostic.code.replaceAll("-", " ")}</strong> at{" "}
                <code>{diagnostic.location}</code>: {diagnostic.message}
              </li>
            ))}
          </ul>
        </div>
      )}
      <GapList values={summary.gaps} />
    </section>
  );
}

export function MobileProfile({ summary }: { readonly summary: MobileSummary }) {
  const app = summary.application;
  return (
    <section className="target-profile" aria-label="Mobile application metadata">
      <ProfileHeading title="Mobile application" status={summary.status} />
      <p className="availability-note">
        Package metadata and embedded-file evidence only. No app code was launched.
      </p>
      <dl className="definition-list definition-list--grid">
        <Metric label="Platform" value={summary.platform ?? "Unknown"} />
        <Metric label="Packaging" value={summary.packaging ?? "Unknown"} />
        <Metric label="Bundle ID" value={app.bundle_id ?? "Not recovered"} />
        <Metric label="Name" value={app.name ?? "Not recovered"} />
        <Metric label="Version" value={app.version ?? "Not recovered"} />
        <Metric label="Build" value={app.build_version ?? "Not recovered"} />
        <Metric label="Minimum OS" value={app.minimum_os ?? "Not recovered"} />
        <Metric label="Executable" value={app.executable ?? "Not recovered"} />
        <Metric label="ATS" value={app.ats_status ?? "Not recovered"} />
        <Metric label="Frameworks" value={summary.counts.frameworks ?? 0} />
        <Metric label="Native libraries" value={summary.counts.native_libraries ?? 0} />
        <Metric label="DEX files" value={summary.counts.dex_files ?? 0} />
        <Metric label="Extensions" value={summary.counts.extensions ?? 0} />
      </dl>
      <div className="target-profile__record">
        <h5>Security posture</h5>
        <p>
          Signing evidence: {summary.security.signing_status ?? "unknown"}; validation:{" "}
          {summary.security.signing_validation ?? "not performed"}. Main executable encryption:{" "}
          {summary.security.main_executable_encryption ?? "unknown"}.
        </p>
        <Definition label="Usage-description keys" values={app.permission_keys} />
        <Definition label="URL schemes" values={app.url_schemes} />
        <Definition label="Background modes" values={app.background_modes} />
      </div>
      <PathGroup label="Framework paths" values={summary.frameworks} />
      <PathGroup label="Native library paths" values={summary.native_libraries} />
      <PathGroup label="DEX paths" values={summary.dex_files} />
      <PathGroup label="Extension paths" values={summary.extensions} />
      <AnalysisLimits
        limits={summary.limits_hit}
        warnings={summary.warnings}
        stopReason={summary.stop_reason}
        omitted={summary.skipped_records_omitted}
      />
      <GapList values={summary.gaps} />
    </section>
  );
}

function ProfileHeading({ title, status }: { readonly title: string; readonly status: string }) {
  return (
    <div className="target-profile__heading">
      <h4>{title}</h4>
      <Badge tone={toneForStatus(status)}>{status}</Badge>
    </div>
  );
}

function Metric({ label, value }: { readonly label: string; readonly value: string | number }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function Definition({
  label,
  values,
}: {
  readonly label: string;
  readonly values: readonly string[];
}) {
  if (values.length === 0) return null;
  return (
    <p>
      <strong>{label}:</strong> <code>{values.join(" ")}</code>
    </p>
  );
}

function OptionalFact({
  label,
  value,
  code = false,
}: {
  readonly label: string;
  readonly value: string | null;
  readonly code?: boolean;
}) {
  if (value === null) return null;
  return (
    <p>
      <strong>{label}:</strong> {code ? <code>{value}</code> : value}
    </p>
  );
}

function PathGroup({
  label,
  values,
}: {
  readonly label: string;
  readonly values: readonly string[];
}) {
  if (values.length === 0) return null;
  return (
    <div className="target-profile__paths">
      <h5>{label}</h5>
      <ul>
        {values.map((value) => (
          <li key={value}>
            <code>{value}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

function GapList({ values }: { readonly values: readonly string[] }) {
  if (values.length === 0) return null;
  return (
    <details className="target-profile__gaps">
      <summary>Known gaps ({values.length})</summary>
      <ul>
        {values.map((value) => (
          <li key={value}>{value.replaceAll("-", " ")}</li>
        ))}
      </ul>
    </details>
  );
}

function AnalysisLimits({
  limits,
  warnings,
  stopReason,
  omitted = 0,
}: {
  readonly limits: readonly string[];
  readonly warnings: readonly string[];
  readonly stopReason: string | null;
  readonly omitted?: number;
}) {
  if (limits.length === 0 && warnings.length === 0 && stopReason === null && omitted === 0) {
    return null;
  }
  return (
    <div className="availability-note">
      <strong>Incomplete or bounded evidence.</strong>
      {stopReason === null ? null : <p>Stop reason: {stopReason}</p>}
      {limits.length === 0 ? null : <p>Limits hit: {limits.join(", ")}</p>}
      {omitted === 0 ? null : <p>{omitted} skipped records omitted.</p>}
      {warnings.length === 0 ? null : (
        <ul className="warning-list">
          {warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
