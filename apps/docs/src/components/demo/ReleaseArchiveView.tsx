import { Claim, formatBytes } from "./DemoClaim";
import type { EvidenceNavigationProps } from "./DemoClaim";
import type { DemoCase } from "./types";
import styles from "./DemoWorkbench.module.css";

export function ReleaseArchiveView({
  investigation,
  onEvidence,
}: {
  readonly investigation: DemoCase;
} & EvidenceNavigationProps) {
  const maxPathFiles = Math.max(
    ...investigation.artifact.pathInventory.map((entry) => entry.files),
  );

  return (
    <div className={styles.viewStack}>
      <div className={styles.sectionHeading}>
        <div>
          <span className={styles.eyebrow}>Supply-chain view</span>
          <h2>Published metadata versus bytes we actually verified.</h2>
        </div>
        <p>The distinction controls what can be claimed.</p>
      </div>

      <div className={styles.releaseFlow}>
        <article>
          <span className={styles.eyebrow}>Public API metadata</span>
          <h3>{investigation.release.repository}</h3>
          <dl>
            <div>
              <dt>First-page releases</dt>
              <dd>{investigation.release.releaseCount}</dd>
            </div>
            <div>
              <dt>First-page assets</dt>
              <dd>{investigation.release.pageAssetCount.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Selected tag</dt>
              <dd>{investigation.release.tag}</dd>
            </div>
            <div>
              <dt>Selected assets</dt>
              <dd>{investigation.release.selectedReleaseAssetCount}</dd>
            </div>
          </dl>
          <a href={investigation.release.releaseUrl} target="_blank" rel="noreferrer">
            Inspect public release ↗
          </a>
        </article>
        <div className={styles.unprovenLink}>
          <span>Missing edge</span>
          <strong>No commit digest</strong>
          <p>Matching names are not cryptographic provenance.</p>
        </div>
        <article>
          <span className={styles.eyebrow}>Locally verified bytes</span>
          <h3>{investigation.artifact.filename}</h3>
          <dl>
            <div>
              <dt>Stored size</dt>
              <dd>{formatBytes(investigation.artifact.size)}</dd>
            </div>
            <div>
              <dt>Format</dt>
              <dd>{investigation.artifact.format}</dd>
            </div>
            <div>
              <dt>Expanded</dt>
              <dd>{formatBytes(investigation.artifact.expandedBytes)}</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd className={styles.monoBreak}>{investigation.artifact.sha256}</dd>
            </div>
          </dl>
          <a href={investigation.artifact.sourceUrl} target="_blank" rel="noreferrer">
            Inspect captured archive URL ↗
          </a>
        </article>
      </div>

      <section className={styles.assetMatrix} aria-labelledby="asset-matrix-heading">
        <div>
          <span className={styles.eyebrow}>v20.1.1 distribution signal</span>
          <h3 id="asset-matrix-heading">What the 18 published asset names reveal</h3>
          <p>
            Nine non-checksum asset records are named like x64 distribution
            archives across three runtime labels and three platform labels; nine
            32-byte MD5 sidecar records accompany them.
          </p>
          <small>
            GitHub API metadata only. These 18 assets were not downloaded or
            rehashed in this case.
          </small>
        </div>
        <div className={styles.assetMatrixFacts}>
          <div>
            <strong>
              {investigation.release.selectedAssetSummary.distributionArchiveRecords}
            </strong>
            <span>distribution archive records</span>
          </div>
          <div>
            <strong>{investigation.release.selectedAssetSummary.checksumSidecars}</strong>
            <span>MD5 sidecars</span>
          </div>
          <div>
            <strong>
              {formatBytes(investigation.release.selectedAssetSummary.publishedBytes)}
            </strong>
            <span>published asset sizes</span>
          </div>
        </div>
        <div className={styles.assetLabels}>
          <div>
            <span>Runtime labels</span>
            <p>{investigation.release.selectedAssetSummary.filenameRuntimes.join(" / ")}</p>
          </div>
          <div>
            <span>Platform labels</span>
            <p>{investigation.release.selectedAssetSummary.filenamePlatforms.join(" / ")}</p>
          </div>
        </div>
      </section>

      <div className={styles.decompositionPanel}>
        <div>
          <span>{investigation.artifact.memberOccurrences.toLocaleString()}</span>
          <p>member occurrences</p>
        </div>
        <div>
          <span>{investigation.artifact.uniqueMembers.toLocaleString()}</span>
          <p>unique content digests</p>
        </div>
        <div>
          <span>{investigation.artifact.duplicateOccurrences}</span>
          <p>duplicate occurrences</p>
        </div>
        <div>
          <span>{investigation.artifact.skippedMembers}</span>
          <p>members skipped</p>
        </div>
      </div>

      <section className={styles.sourceInventory} aria-labelledby="source-inventory-heading">
        <div className={styles.sourceInventoryIntro}>
          <span className={styles.eyebrow}>Derived archive-path inventory</span>
          <h3 id="source-inventory-heading">Where deeper source analysis should begin</h3>
          <p>
            The chart shows the top {investigation.artifact.pathInventory.length} of{" "}
            {investigation.artifact.pathInventoryTotalGroups} path groups from
            member paths and declared sizes. It omits{" "}
            {investigation.artifact.pathInventoryOmittedOccurrences} occurrences
            across the remaining groups. These describe source-tree shape; this
            frozen capture parsed no manifest or source semantics.
          </p>
        </div>
        <div className={styles.pathInventory}>
          {investigation.artifact.pathInventory.map((entry) => (
            <div key={entry.path}>
              <code>{entry.path}</code>
              <div>
                <span
                  style={{
                    width: Math.max(3, (entry.files / maxPathFiles) * 100) + "%",
                  }}
                />
              </div>
              <strong>{entry.files}</strong>
              <small>{formatBytes(entry.bytes)}</small>
            </div>
          ))}
        </div>
        <div className={styles.fileSignals}>
          {investigation.artifact.fileSignals.map((signal) => (
            <article key={signal.label}>
              <strong>{signal.count}</strong>
              <span>{signal.label}</span>
              <p>{signal.detail}</p>
            </article>
          ))}
        </div>
        <div className={styles.notablePaths}>
          <span>High-value paths to inspect next</span>
          <div>
            {investigation.artifact.notablePaths.map((path) => (
              <code key={path}>{path}</code>
            ))}
          </div>
        </div>
      </section>

      <div className={styles.claimGrid}>
        {investigation.claims
          .filter((claim) => claim.section === "release")
          .map((claim) => (
            <Claim key={claim.id} claim={claim} onEvidence={onEvidence} />
          ))}
      </div>
    </div>
  );
}
