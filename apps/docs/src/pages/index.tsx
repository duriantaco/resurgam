import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import useBaseUrl from "@docusaurus/useBaseUrl";
import Heading from "@theme/Heading";
import Layout from "@theme/Layout";
import styles from "./index.module.css";

const surfaces = [
  {
    eyebrow: "Evidence",
    title: "Cases, not loose output",
    body: "Keep supplied bytes, public-source responses, observations, findings, tool receipts, and graph relationships together.",
  },
  {
    eyebrow: "Reverse engineering",
    title: "Typed artifact analysis",
    body: "Identify and safely decompose supported containers, plan applicable tools, and retain bounded results with provenance.",
  },
  {
    eyebrow: "Reconstruction",
    title: "Verify behaviour",
    body: "For a narrow deterministic JSON CLI, generate a Python replacement and compare it with the original over executed cases.",
  },
] as const;

const targets = [
  {
    name: "Public websites",
    route: "A domain seed: DNS plus an explicit, bounded HTTPS-root fetch for TLS, headers and web-stack signals",
  },
  {
    name: "Repositories and CVEs",
    route: "Public releases and attributed vulnerability records",
  },
  {
    name: "Supplied software artifacts",
    route: "Packages, archives, binaries, mobile bundles, firmware and containers",
  },
  {
    name: "Narrow executable CLIs",
    route: "Behavioural reconstruction and differential verification",
  },
] as const;

export default function Home(): ReactNode {
  const logoUrl = useBaseUrl("/img/logo.png");

  return (
    <Layout
      title="Technical OSINT and reverse engineering"
      description="A local workbench for authorised technical OSINT, artifact reverse engineering, and verified reconstruction."
    >
      <main>
        <section className={styles.hero}>
          <div className={styles.heroInner}>
            <div className={styles.heroCopy}>
              <p className={styles.kicker}>Case-based technical investigation</p>
              <Heading as="h1">Investigate software with evidence attached.</Heading>
              <p className={styles.lede}>
                Resurgam is a local workbench for authorised technical OSINT,
                artifact reverse engineering, and narrow behaviourally verified
                software reconstruction.
              </p>
              <div className={styles.actions}>
                <Link
                  className="button button--primary button--lg"
                  to="/demo"
                >
                  Explore the live Juice Shop case
                </Link>
                <Link
                  className="button button--secondary button--lg"
                  to="/docs/getting-started"
                >
                  Reproduce it locally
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

        <section className={styles.targetSection} aria-labelledby="targets-heading">
          <div className={styles.sectionIntro}>
            <p className={styles.kicker}>What can be a target?</p>
            <Heading as="h2" id="targets-heading">
              Websites and software artifacts—not whole devices or servers.
            </Heading>
            <p>
              Resurgam routes public identifiers and supplied bytes to different
              tools. A domain can receive an explicit web-surface fetch; a
              native binary may receive Ghidra analysis. A server or device is
              not scanned as a whole.
            </p>
          </div>
          <div className={styles.targetGrid}>
            {targets.map((target) => (
              <article key={target.name}>
                <Heading as="h3">{target.name}</Heading>
                <p>{target.route}</p>
              </article>
            ))}
          </div>
          <p className={styles.targetBoundary}>
            A server or device is in scope only through a public website it
            exposes, or through firmware, an app, or a binary that you supply.
            Resurgam does not currently port-scan hosts, inspect live devices,
            access accounts, crawl arbitrary pages, exploit systems, or discover
            zero-days.
          </p>
        </section>

        <section className={styles.surfaceSection} aria-labelledby="surfaces-heading">
          <div className={styles.sectionIntro}>
            <p className={styles.kicker}>What it is for</p>
            <Heading as="h2" id="surfaces-heading">
              Turn software and technical leads into a cited case.
            </Heading>
            <p>
              Preserve exact evidence, route bounded analysis, inspect the
              provenance graph, and decide the next experiment without
              pretending a lead is proof.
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
            engine, or zero-day detector. Case-bound reconstruction is planning
            only; the executable reconstruction engine remains a separate,
            narrow workflow.
          </p>
          <Link to="/docs">Read what Resurgam is and is not →</Link>
        </section>
      </main>
    </Layout>
  );
}
