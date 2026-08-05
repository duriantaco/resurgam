import type { ReactNode } from "react";
import Heading from "@theme/Heading";
import Layout from "@theme/Layout";
import { CapabilityMap } from "../components/capabilities/CapabilityMap";
import { DemoWorkbench } from "../components/demo/DemoWorkbench";
import { ReleaseDecisionView } from "../components/demo/ReleaseDecisionView";
import { juiceShopCase } from "../components/demo/juiceShopCase";
import {
  releaseSuppressionMetric,
  urllib3ReleaseDecision,
} from "../components/demo/urllib3ReleaseDecision";
import styles from "./demo.module.css";

const suppressionMetric = releaseSuppressionMetric(
  urllib3ReleaseDecision.unchangedSuppressed,
);

const caseSignals = [
  {
    index: "01",
    value: "2",
    label: "exact artifacts bound by SHA-256",
  },
  {
    index: "02",
    value: String(urllib3ReleaseDecision.changes.length),
    label: "observed field modifications surfaced",
  },
  {
    index: "03",
    value: suppressionMetric.value,
    label: suppressionMetric.label,
  },
  {
    index: "04",
    value: "3",
    label: "decision gates kept unknown",
  },
] as const;

export default function DemoPage(): ReactNode {
  return (
    <Layout
      title="Interactive release and OSINT case replays"
      description="Inspect a real release comparison and a public technical-OSINT case from exact evidence through observed field deltas, explicit unknowns, and defensible next steps."
    >
      <main className={styles.page}>
        <section className={styles.hero}>
          <div className={styles.heroInner}>
            <div className={styles.heroMeta}>
              <span>Frozen evidence replays / 002</span>
              <span>Release comparison + public technical OSINT</span>
            </div>
            <div className={styles.heroGrid}>
              <div>
                <p className={styles.kicker}>Real evidence / review-ready answers</p>
                <Heading as="h1">
                  Know what changed.
                  <br />
                  Know what remains unknown.
                </Heading>
              </div>
              <div className={styles.heroCopy}>
                <p>
                  <strong>Bottom line:</strong> the urllib3 replay turns two exact
                  wheels into approval-relevant review input: the candidate
                  raises its Python floor from 3.9 to 3.10.
                </p>
                <p className={styles.heroBoundary}>
                  It does not pretend that static comparison proved safety,
                  reachability, vulnerability applicability, or runtime behaviour.
                </p>
                <div className={styles.heroActions}>
                  <a
                    className="button button--primary button--lg"
                    href="#release-comparison"
                  >
                    Review the release comparison
                  </a>
                  <a
                    className="button button--secondary button--lg"
                    href="#case"
                  >
                    Explore the OSINT case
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

        <section
          className={styles.demoSection}
          id="release-comparison"
          aria-labelledby="release-comparison-section-heading"
        >
          <div className={styles.sectionIntro}>
            <div>
              <p className={styles.kicker}>Case 01 / Exact artifact comparison</p>
              <Heading as="h2" id="release-comparison-section-heading">
                Start with the evidence. Drill into the delta.
              </Heading>
            </div>
            <p>
              This frozen replay compares two real urllib3 wheels. Move from the
              observed outcome into 21 scoped field deltas—including 18 exact
              shipped-member changes—then inspect which analysis gates were complete,
              inapplicable, or never run.
            </p>
          </div>
          <ReleaseDecisionView comparison={urllib3ReleaseDecision} />
          <p className={styles.permissionNote}>
            Demo subject: published{" "}
            <a
              href="https://pypi.org/project/urllib3/"
              target="_blank"
              rel="noreferrer"
            >
              urllib3 wheels on PyPI
            </a>
            . The replay is pinned to the displayed SHA-256 digests and makes no
            browser request to PyPI.
          </p>
        </section>

        <section className={styles.demoSection} id="case" aria-labelledby="case-heading">
          <div className={styles.sectionIntro}>
            <div>
              <p className={styles.kicker}>Case 02 / Public technical OSINT</p>
              <Heading as="h2" id="case-heading">
                Establish a public baseline without inventing joins.
              </Heading>
            </div>
            <p>
              The OWASP Juice Shop replay preserves the existing delivery,
              release, archive, graph, receipt, and reproduction views. It shows
              a different job: bounding what public evidence can actually prove.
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
            introduction="The urllib3 replay demonstrates exact release comparison; the August 2026 Juice Shop replay demonstrates public-surface collection and evidence boundaries. Current builds can also turn supplied npm and Python manifests into package, dependency, lock, script, entry-point, and declared-technology graph evidence. The map below separates current capability from what each frozen case actually proved."
          />
        </section>
      </main>
    </Layout>
  );
}
