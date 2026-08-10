import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import useBaseUrl from "@docusaurus/useBaseUrl";
import Heading from "@theme/Heading";
import Layout from "@theme/Layout";
import { CapabilityMap } from "../components/capabilities/CapabilityMap";
import styles from "./index.module.css";

const surfaces = [
  {
    eyebrow: "Start from shipped bytes",
    title: "Map what the software contains",
    body: "Identify and decompose an authorised artifact, route the applicable package, mobile, container, native, or Ghidra analysis, and keep the result attached to the exact bytes.",
  },
  {
    eyebrow: "Follow technical leads",
    title: "Connect internals to external context",
    body: "Move from packages, versions, URLs, domains, repositories, and vulnerability identifiers found during analysis to bounded public technical context without inventing deployment or runtime joins.",
  },
  {
    eyebrow: "Investigation control",
    title: "See what to inspect next",
    body: "Scope a target and goal, review completed, blocked, and unavailable capabilities, approve the exact allowed actions, and retain the remaining work as part of the case.",
  },
] as const;

export default function Home(): ReactNode {
  const logoUrl = useBaseUrl("/img/logo.png");

  return (
    <Layout
      title="Automated reverse engineering and technical reconnaissance"
      description="A local platform that coordinates bounded specialist tools for authorised software investigations."
    >
      <main>
        <section className={styles.hero}>
          <div className={styles.heroInner}>
            <div className={styles.heroCopy}>
              <p className={styles.kicker}>
                Automated reverse engineering and technical reconnaissance
              </p>
              <Heading as="h1">Understand unfamiliar software across layers.</Heading>
              <p className={styles.lede}>
                Give Resurgam authorised software bytes or a technical lead. It
                inventories what is there, selects bounded specialist tools,
                connects discoveries across code, packages, infrastructure,
                vulnerabilities, and releases, and shows the next reviewable
                action.
              </p>
              <div className={styles.actions}>
                <a className="button button--primary button--lg" href="#capabilities">
                  See exactly what it can analyse
                </a>
                <Link
                  className="button button--secondary button--lg"
                  to="/demo"
                >
                  Explore real investigation replays
                </Link>
              </div>
            </div>
            <div className={styles.brandPanel}>
              <img
                className={styles.brandLogo}
                src={logoUrl}
                alt="Resurgam phoenix logo"
              />
            </div>
          </div>
        </section>

        <section className={styles.capabilitySection} id="capabilities">
          <CapabilityMap idPrefix="home" />
        </section>

        <section className={styles.surfaceSection} aria-labelledby="surfaces-heading">
          <div className={styles.sectionIntro}>
            <p className={styles.kicker}>What it is for</p>
            <Heading as="h2" id="surfaces-heading">
              Turn software and technical leads into one navigable case.
            </Heading>
            <p>
              Start from one scoped target and question, route bounded
              analysis, inspect the connected software map, and decide the
              next action without mistaking a candidate lead for a conclusion.
            </p>
          </div>
          <div className={styles.grid}>
            {surfaces.map((surface) => (
              <article className={styles.card} key={surface.title}>
                <span>{surface.eyebrow}</span>
                <Heading as="h3">{surface.title}</Heading>
                <p>{surface.body}</p>
              </article>
            ))}
          </div>
        </section>

        <section className={styles.boundary} aria-labelledby="boundary-heading">
          <div>
            <p className={styles.kicker}>Honest boundary</p>
            <Heading as="h2" id="boundary-heading">
              Alpha software, intentionally narrow claims.
            </Heading>
          </div>
          <p>
            Resurgam is not currently an arbitrary website crawler, network
            scanner, malware sandbox, automatic artifact-to-CVE applicability
            engine, or zero-day detector. The deterministic investigation
            harness can plan and run registered collector work. Analyser
            execution remains deferred, and artifact pivots retain their
            dedicated digest-approval flow even though both paths share one
            immutable capability contract. The executable reconstruction engine
            remains a separate, narrow workflow.
          </p>
          <Link to="/docs">Read what Resurgam is and is not →</Link>
        </section>
      </main>
    </Layout>
  );
}
