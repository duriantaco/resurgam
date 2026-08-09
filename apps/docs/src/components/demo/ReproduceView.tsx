import type { DemoCase } from "./types";
import styles from "./DemoWorkbench.module.css";

export function ReproduceView({
  investigation,
}: {
  readonly investigation: DemoCase;
}) {
  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>Local tutorial</span>
          <h2>Rebuild the same bounded case.</h2>
        </div>
        <p>
          Expected result: a baseline and explicit unknowns—not a vulnerability
          report.
        </p>
      </div>
      <div className={styles.contactWarning}>
        <strong>Network contact warning</strong>
        <p>
          The domain command resolves the hostname, performs one direct
          HTTPS-root retrieval that may follow bounded same-origin redirects,
          and performs a separate verified TLS probe whose leaf is not
          cryptographically or session-bound to the HTTP response. Resolution
          can disclose the name to the configured resolver. The repository
          command contacts GitHub&apos;s API. Run only with appropriate
          authorisation and stop if the pinned archive digest does not match.
        </p>
      </div>
      <ol className={styles.commandList}>
        {investigation.commands.map((command, index) => (
          <li key={command}>
            <span>{String(index + 1).padStart(2, "0")}</span>
            <code>{command}</code>
          </li>
        ))}
      </ol>
      <div className={styles.reproduceResult}>
        <section>
          <span>Expect to see</span>
          <ul>
            <li>
              Five evidence receipts covering DNS, HTTPS, releases, supplied
              bytes, and decomposition.
            </li>
            <li>
              Exact archive identity plus member and duplicate-content inventory.
            </li>
            <li>
              Missing site-to-repository and archive-to-commit provenance edges.
            </li>
          </ul>
        </section>
        <section>
          <span>Do not conclude</span>
          <ul>
            <li>The public HTTPS response reveals the private backend.</li>
            <li>The supplied archive is bound to one exact commit.</li>
            <li>Zero findings means zero vulnerabilities.</li>
          </ul>
        </section>
      </div>
    </div>
  );
}
