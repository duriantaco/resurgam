import { DemoGraph } from "./DemoGraph";
import type { EvidenceNavigationProps } from "./DemoClaim";
import type { DemoCase } from "./types";
import styles from "./DemoWorkbench.module.css";

export function GraphView({
  investigation,
  onEvidence,
}: { readonly investigation: DemoCase } & EvidenceNavigationProps) {
  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>Provenance model</span>
          <h2>Follow the edges. Notice the missing ones.</h2>
        </div>
        <p>
          Select a subject to inspect its cited facts, collection scope,
          evidence timeline, and explicit gaps.
        </p>
      </div>
      <DemoGraph
        nodes={investigation.graphNodes}
        edges={investigation.graphEdges}
        evidence={investigation.evidence}
        scopes={investigation.scopedInputs}
        assessments={investigation.assessments}
        onEvidence={onEvidence}
      />
      <div className={styles.graphInventory}>
        <section>
          <header>
            <h3>{investigation.counts.entities.toLocaleString()} entities</h3>
            <span>Why the total is large</span>
          </header>
          <dl>
            {investigation.graphInventory.entityKinds.map((entry) => (
              <div key={entry.label}>
                <dt>{entry.label}</dt>
                <dd>{entry.count.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        </section>
        <section>
          <header>
            <h3>
              {investigation.counts.relationships.toLocaleString()} relationships
            </h3>
            <span>Mostly assets and archive members</span>
          </header>
          <dl>
            {investigation.graphInventory.relationshipKinds.map((entry) => (
              <div key={entry.label}>
                <dt>{entry.label}</dt>
                <dd>{entry.count.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
      <p className={styles.caveat}>
        The public domain and source archive remain disconnected from the
        repository wherever the capture cannot support a provenance edge.
      </p>
    </div>
  );
}
