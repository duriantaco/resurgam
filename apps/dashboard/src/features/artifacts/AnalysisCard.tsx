import type { AnalysisRecord, AnalyzerSummary } from "../../api/types";
import { Badge, toneForStatus } from "../../components/Badge";
import { compactId } from "../../lib/display";
import { EcosystemSummary } from "./EcosystemSummary";
import { GhidraExplorer } from "./GhidraExplorer";
import { ContainerProfile, MobileProfile } from "./TargetProfileSummary";

export function AnalysisCard({ analysis }: { readonly analysis: AnalysisRecord }) {
  return (
    <article className="record-card">
      <header className="record-card__header">
        <div>
          <span className="record-card__kicker">Analysis</span>
          <h3>{analysis.label}</h3>
        </div>
        <Badge tone={toneForStatus(analysis.status)}>{analysis.status}</Badge>
      </header>
      <dl className="definition-list definition-list--grid">
        <div>
          <dt>Artifact</dt>
          <dd>
            <Digest value={analysis.artifact_sha256} />
          </dd>
        </div>
        <div>
          <dt>Result</dt>
          <dd>
            <Digest value={analysis.result_sha256} />
          </dd>
        </div>
        <div>
          <dt>Output</dt>
          <dd>
            <Digest value={analysis.output_sha256} />
          </dd>
        </div>
      </dl>

      <section className="analysis-section" aria-label="Analyzer results">
        <h4>Analyzer results</h4>
        {analysis.analyzers.length === 0 ? (
          <p className="muted-copy">No analyzer summaries were recorded.</p>
        ) : (
          <ul className="analyzer-list">
            {analysis.analyzers.map((analyzer) => (
              <AnalyzerRow
                key={`${analyzer.name}:${analyzer.version ?? "unknown"}`}
                analyzer={analyzer}
              />
            ))}
          </ul>
        )}
      </section>

      {analysis.ecosystem === null ? null : <EcosystemSummary summary={analysis.ecosystem} />}
      {analysis.container === null ? null : <ContainerProfile summary={analysis.container} />}
      {analysis.mobile === null ? null : <MobileProfile summary={analysis.mobile} />}

      <section className="ghidra-summary" aria-label="Ghidra status">
        <div className="ghidra-summary__heading">
          <h4>Ghidra</h4>
          <Badge
            tone={
              analysis.ghidra.status === null ? "neutral" : toneForStatus(analysis.ghidra.status)
            }
          >
            {analysis.ghidra.selected ? (analysis.ghidra.status ?? "selected") : "not selected"}
          </Badge>
        </div>
        {!analysis.ghidra.selected ? (
          <p>Ghidra was not requested for this analysis.</p>
        ) : (
          <>
            <dl className="definition-list definition-list--grid">
              <div>
                <dt>Available</dt>
                <dd>{analysis.ghidra.available ? "Yes" : "No"}</dd>
              </div>
              <div>
                <dt>Version</dt>
                <dd>{analysis.ghidra.version ?? "Not recorded"}</dd>
              </div>
              <div>
                <dt>Receipt</dt>
                <dd>
                  <Digest value={analysis.ghidra.receipt_sha256} />
                </dd>
              </div>
            </dl>
            {analysis.ghidra.warnings.length === 0 ? null : (
              <ul className="warning-list">
                {analysis.ghidra.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            )}
          </>
        )}
        {analysis.ghidra.selected && analysis.ghidra.available ? (
          <GhidraExplorer analysisId={analysis.id} />
        ) : (
          <p className="availability-note">
            Semantic Ghidra documents become available here only after a completed, verified Ghidra
            publication is attached to this analysis.
          </p>
        )}
      </section>
    </article>
  );
}

function Digest({ value }: { readonly value: string | null }) {
  return value === null ? "Not recorded" : <code title={value}>{compactId(value, 12)}</code>;
}

function AnalyzerRow({ analyzer }: { readonly analyzer: AnalyzerSummary }) {
  return (
    <li>
      <div>
        <strong>{analyzer.name}</strong>
        <span>{analyzer.version === null ? "Version not recorded" : `v${analyzer.version}`}</span>
      </div>
      <Badge tone={toneForStatus(analyzer.status)}>{analyzer.status}</Badge>
      <span>
        {analyzer.completed_capabilities.length}/{analyzer.requested_capabilities.length}{" "}
        capabilities
      </span>
      {analyzer.warnings.length === 0 ? null : <p>{analyzer.warnings.join(" · ")}</p>}
    </li>
  );
}
