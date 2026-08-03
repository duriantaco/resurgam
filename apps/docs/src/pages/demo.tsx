import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import Heading from "@theme/Heading";
import Layout from "@theme/Layout";
import { DemoWorkbench } from "../components/demo/DemoWorkbench";
import { juiceShopCase } from "../components/demo/juiceShopCase";
import styles from "./demo.module.css";

const targetRows = [
  {
    target: "Public website",
    route: "A domain seed: DNS and an explicit, bounded HTTPS-root fetch for TLS, HTTP and web-stack signals",
    example: "juice-shop.github.io",
  },
  {
    target: "Repository or CVE",
    route: "Public releases or attributed vulnerability records",
    example: "juice-shop/juice-shop, CVE-2021-44228",
  },
  {
    target: "Supplied artifact",
    route: "Identification, decomposition and applicable static/native tools",
    example: "source archive, ELF, APK, IPA, JAR, firmware, container archive",
  },
  {
    target: "Narrow executable CLI",
    route: "Behavioural exploration, reconstruction and differential verification",
    example: "Deterministic Linux x86-64 JSON command",
  },
] as const;

export default function DemoPage(): ReactNode {
  return (
    <Layout
      title="Live OWASP Juice Shop investigation"
      description="Explore a real, evidence-backed Resurgam investigation of the OWASP Juice Shop documentation site, public releases, and a pinned source archive."
    >
      <main>
        <section className={styles.hero}>
          <div className={styles.heroInner}>
            <p className={styles.kicker}>Interactive public case</p>
            <Heading as="h1">See what Resurgam can actually establish.</Heading>
            <p>
              Explore a real captured investigation of the OWASP Juice Shop
              documentation site, its public GitHub releases, and the official
              v20.1.1 source archive. Every conclusion is labelled observed,
              inferred, or not proven.
            </p>
            <div className={styles.heroActions}>
              <a className="button button--primary button--lg" href="#workbench">
                Open the investigation
              </a>
              <Link className="button button--secondary button--lg" to="/docs/getting-started">
                Reproduce it locally
              </Link>
            </div>
          </div>
        </section>

        <section className={styles.targetSection} aria-labelledby="target-heading">
          <div className={styles.sectionIntro}>
            <p className={styles.kicker}>Target model</p>
            <Heading as="h2" id="target-heading">
              Websites and software artifacts—not whole devices or servers.
            </Heading>
            <p>
              The primary live target is a public domain. Resurgam can observe its
              DNS and, only when you select the web collector, make a bounded
              fetch from its HTTPS root. Deeper reverse engineering starts from
              an artifact you supply; it does not silently inspect the underlying
              server or device.
            </p>
          </div>
          <div className={styles.targetTable} role="table" aria-label="Supported target routes">
            {targetRows.map((row) => (
              <div className={styles.targetRow} role="row" key={row.target}>
                <strong role="cell">{row.target}</strong>
                <span role="cell">{row.route}</span>
                <code role="cell">{row.example}</code>
              </div>
            ))}
          </div>
          <p className={styles.notTargets}>
            A server or device is in scope only through a public website it
            exposes, or through firmware, an app, or a binary that you supply.
            Not current targets: port scanning, live network-device inspection,
            phones, cloud accounts, arbitrary crawling, exploitation, or zero-day
            discovery.
          </p>
        </section>

        <section className={styles.demoSection} id="workbench" aria-labelledby="demo-heading">
          <div className={styles.sectionIntro}>
            <p className={styles.kicker}>Real example</p>
            <Heading as="h2" id="demo-heading">
              Investigate the public OWASP Juice Shop software surface.
            </Heading>
            <p>
              This is a static replay of real public evidence so GitHub Pages does
              not contact the target from your browser. Use the Reproduce view to
              run the same bounded collection locally.
            </p>
            <p>
              The public{" "}
              <a
                href="https://github.com/juice-shop/juice-shop"
                target="_blank"
                rel="noreferrer"
              >
                OWASP Juice Shop repository
              </a>{" "}
              identifies the project as MIT-licensed. That permission is external
              repository context, not an artifact fact derived by Resurgam in this
              capture.
            </p>
          </div>
          <DemoWorkbench investigation={juiceShopCase} />
        </section>
      </main>
    </Layout>
  );
}
