import Link from "@docusaurus/Link";
import Heading from "@theme/Heading";
import { capabilityRoutes } from "./capabilityRoutes";
import styles from "./CapabilityMap.module.css";

interface CapabilityMapProps {
  readonly idPrefix: string;
  readonly eyebrow?: string;
  readonly title?: string;
  readonly introduction?: string;
}

export function CapabilityMap({
  idPrefix,
  eyebrow = "Current capability map",
  title = "The subject is not the input. The input determines the depth.",
  introduction =
    "A website, server, app, package, or device can be the subject of a case. Resurgam only analyses the concrete public identifier, supplied bytes, or executable you give it—and each route stops at a different evidence boundary.",
}: CapabilityMapProps) {
  const headingId = `${idPrefix}-capability-heading`;

  return (
    <section className={styles.capabilityMap} aria-labelledby={headingId}>
      <header className={styles.intro}>
        <div>
          <p className={styles.eyebrow}>{eyebrow}</p>
          <Heading as="h2" id={headingId}>
            {title}
          </Heading>
        </div>
        <p>{introduction}</p>
      </header>

      <div className={styles.model} aria-label="How Resurgam chooses analysis depth">
        <div>
          <span>01 / Subject</span>
          <strong>What are you investigating?</strong>
        </div>
        <i aria-hidden="true">→</i>
        <div>
          <span>02 / Evidence input</span>
          <strong>What did you actually supply?</strong>
        </div>
        <i aria-hidden="true">→</i>
        <div>
          <span>03 / Bounded result</span>
          <strong>How deep can the claim go?</strong>
        </div>
      </div>

      <div className={styles.columnLabels} aria-hidden="true">
        <span>Subject + state</span>
        <span>Accepted evidence</span>
        <span>Current output</span>
        <span>Explicit stop</span>
      </div>

      <div className={styles.routes}>
        {capabilityRoutes.map((route, index) => (
          <article className={styles.route} key={route.id}>
            <div className={styles.subjectCell}>
              <span className={styles.index}>
                {String(index + 1).padStart(2, "0")}
              </span>
              <div>
                <Heading as="h3">{route.subject}</Heading>
                <span
                  className={styles.state}
                  data-state={route.state.toLowerCase().replace(" ", "-")}
                >
                  {route.state}
                </span>
              </div>
            </div>

            <div className={styles.inputCell}>
              <span>Accepted input</span>
              <p>{route.acceptedInput}</p>
              <strong data-depth={route.depth}>{route.depthLabel}</strong>
            </div>

            <div className={styles.outputCell}>
              <span>Produces now</span>
              <ul>
                {route.outputs.map((output) => (
                  <li key={output}>{output}</li>
                ))}
              </ul>
            </div>

            <div className={styles.gapCell}>
              <span>Does not establish</span>
              <ul>
                {route.gaps.map((gap) => (
                  <li key={gap}>{gap}</li>
                ))}
              </ul>
              <details>
                <summary>Exact route</summary>
                <code>{route.command}</code>
                <Link to={route.docsPath}>Read route documentation →</Link>
              </details>
            </div>
          </article>
        ))}
      </div>

      <footer className={styles.footerNote}>
        <strong>Depth is composable, not automatic.</strong>
        <p>
          A domain observation does not reveal a private server. A package manifest
          does not prove runtime behaviour. A native decompile does not prove which
          code path executed. Add another authorised evidence surface when the case
          needs a deeper answer.
        </p>
      </footer>
    </section>
  );
}
