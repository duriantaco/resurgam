import { Claim } from "./DemoClaim";
import type { EvidenceNavigationProps } from "./DemoClaim";
import type { DemoCase } from "./types";
import styles from "./DemoWorkbench.module.css";

export function WebSurfaceView({
  investigation,
  onEvidence,
}: {
  readonly investigation: DemoCase;
} & EvidenceNavigationProps) {
  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>
            One HTTPS-root retrieval + separate TLS probe
          </span>
          <h2>A delivery snapshot—not a backend fingerprint.</h2>
        </div>
        <span className={styles.statusCode}>HTTP {investigation.web.status}</span>
      </div>

      <div className={styles.meaningStrip}>
        <span>Analyst use</span>
        <p>
          Pin a public delivery state for later drift comparison and retain
          auditable DNS, header, body-digest, and separately probed TLS facts.
          The TLS leaf is not cryptographically or session-bound to the HTTP
          response. This does not identify the private origin or application
          framework.
        </p>
      </div>

      <div className={styles.factGrid}>
        <article>
          <span>DNS snapshot</span>
          <strong>{investigation.web.addresses.length} IPv4 answers</strong>
          <p>{investigation.web.addresses.join(" · ")}</p>
        </article>
        <article>
          <span>Delivery signal</span>
          <strong>{investigation.web.server}</strong>
          <p>Observed response header; not proof of a private origin.</p>
        </article>
        <article>
          <span>Separate TLS probe</span>
          <strong>{investigation.web.tls.subject}</strong>
          <p>
            {investigation.web.tls.issuer}; valid{" "}
            {investigation.web.tls.validFrom.slice(0, 10)} to{" "}
            {investigation.web.tls.validUntil.slice(0, 10)}. Not bound to the
            HTTP session.
          </p>
        </article>
        <article>
          <span>Response identity</span>
          <strong>{investigation.web.bodyBytes.toLocaleString()} bytes</strong>
          <p className={styles.monoBreak}>
            Body SHA-256 {investigation.web.bodySha256}
          </p>
        </article>
      </div>

      <div className={styles.splitPanel}>
        <section>
          <h3>Retained response headers</h3>
          <dl className={styles.signalList}>
            {investigation.web.selectedHeaders.map((header) => (
              <div key={header.name}>
                <dt>{header.name}</dt>
                <dd>{header.value}</dd>
              </div>
            ))}
          </dl>
        </section>
        <section>
          <h3>Inconclusive technology detection</h3>
          <strong className={styles.largeZero}>0 signals</strong>
          <p className={styles.caveat}>
            No supported framework or platform rule matched this one response.
            That is an inconclusive result—not evidence that no framework exists.
          </p>
          <details className={styles.hashDetails}>
            <summary>TLS fingerprint and SANs</summary>
            <p className={styles.monoBreak}>
              SHA-256 {investigation.web.tls.sha256}
            </p>
            <p>{investigation.web.tls.sans.join(", ")}</p>
          </details>
        </section>
      </div>

      <div className={styles.claimGrid}>
        {investigation.claims
          .filter((claim) => claim.section === "web")
          .map((claim) => (
            <Claim key={claim.id} claim={claim} onEvidence={onEvidence} />
          ))}
      </div>
      <div className={styles.boundaryBox}>
        <span>Security interpretation</span>
        <h3>Zero findings does not mean clean.</h3>
        <p>{investigation.findingContext}</p>
      </div>
    </div>
  );
}
