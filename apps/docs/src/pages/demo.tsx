import type { ReactNode } from "react";
import Heading from "@theme/Heading";
import Layout from "@theme/Layout";
import { CapabilityMap } from "../components/capabilities/CapabilityMap";
import { DemoWorkbench } from "../components/demo/DemoWorkbench";
import { juiceShopCase } from "../components/demo/juiceShopCase";
import styles from "./demo.module.css";

const caseSignals = [
  {
    index: "01",
    value: String(juiceShopCase.web.addresses.length),
    label: "public IPs observed",
  },
  {
    index: "02",
    value: String(juiceShopCase.release.selectedReleaseAssetCount),
    label: "release asset records",
  },
  {
    index: "03",
    value: juiceShopCase.artifact.memberOccurrences.toLocaleString(),
    label: "archive occurrences",
  },
  {
    index: "04",
    value: String(
      juiceShopCase.claims.filter((claim) => claim.strength === "unresolved")
        .length,
    ),
    label: "missing provenance joins",
  },
] as const;

export default function DemoPage(): ReactNode {
  return (
    <Layout
      title="Interactive OWASP Juice Shop case replay"
      description="Follow a real Resurgam capture from scoped public inputs to verified results, unresolved claims, an analyst decision, and reproducible next steps."
    >
      <main className={styles.page}>
        <section className={styles.hero}>
          <div className={styles.heroInner}>
            <div className={styles.heroMeta}>
              <span>Frozen evidence replay / 001</span>
              <span>Captured 03 Aug 2026 / no live browser requests</span>
            </div>
            <div className={styles.heroGrid}>
              <div>
                <p className={styles.kicker}>OWASP Juice Shop v20.1.1</p>
                <Heading as="h1">
                  A verified public baseline.
                  <br />
                  Not a security assessment.
                </Heading>
              </div>
              <div className={styles.heroCopy}>
                <p>
                  <strong>Bottom line:</strong> the capture pins public delivery,
                  release metadata, and exact source-archive structure. It does
                  not bind the public root to the repository or the archive to one
                  exact commit.
                </p>
                <p className={styles.heroBoundary}>
                  Backend architecture, vulnerability applicability, source
                  semantics, and runtime behaviour were not tested.
                </p>
                <div className={styles.heroActions}>
                  <a className="button button--primary button--lg" href="#case">
                    Audit the conclusion
                  </a>
                  <a
                    className="button button--secondary button--lg"
                    href="#all-capabilities"
                  >
                    Compare every route
                  </a>
                </div>
              </div>
            </div>
            <div className={styles.resultStrip} aria-label="Case results at a glance">
              {caseSignals.map((signal) => (
                <div key={signal.index}>
                  <span>{signal.index}</span>
                  <strong>{signal.value}</strong>
                  <small>{signal.label}</small>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className={styles.demoSection} id="case" aria-labelledby="case-heading">
          <div className={styles.sectionIntro}>
            <div>
              <p className={styles.kicker}>Interactive replay of a real capture</p>
              <Heading as="h2" id="case-heading">
                Read the result first. Audit the receipts second.
              </Heading>
            </div>
            <p>
              The browser contacts no target. Open each investigation view to
              move from the analyst brief into delivery facts, release and archive
              structure, graph provenance, exact receipts, and reproducible commands.
            </p>
          </div>
          <DemoWorkbench investigation={juiceShopCase} />
          <p className={styles.permissionNote}>
            Demo subject: the public{" "}
            <a
              href="https://github.com/juice-shop/juice-shop"
              target="_blank"
              rel="noreferrer"
            >
              OWASP Juice Shop repository
            </a>
            , identified there as MIT-licensed. That permission is external
            context, not a fact inferred from the supplied archive.
          </p>
        </section>

        <section className={styles.capabilitySection} id="all-capabilities">
          <CapabilityMap
            idPrefix="demo"
            eyebrow="Beyond this frozen replay"
            title="Different evidence opens different analysis."
            introduction="This August 2026 replay did not execute ecosystem-manifest analysis. Current builds can additionally turn supplied npm and Python manifests into package, dependency, lock, script, entry-point, and declared-technology graph evidence. The map below separates that current capability from what this older capture actually proved."
          />
        </section>
      </main>
    </Layout>
  );
}
