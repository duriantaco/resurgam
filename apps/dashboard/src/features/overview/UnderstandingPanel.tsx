import { useCallback } from "react";
import type { ApiClient } from "../../api/client";
import type { AnalysisRecord, ArtifactRecord } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { buildUnderstanding, type UnderstandingInput } from "./understanding";

export function UnderstandingPanel({
  artifact,
  analysis,
  analysisState,
  goal,
  refreshKey,
  onNavigate,
  onOpenWorkflow,
}: {
  readonly artifact: ArtifactRecord;
  readonly analysis: AnalysisRecord | null;
  readonly analysisState: UnderstandingInput["analysisState"];
  readonly goal: UnderstandingInput["goal"];
  readonly refreshKey: number;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onOpenWorkflow?: (step: "notes" | "checks") => void;
}) {
  const loadInventory = useCallback(
    (client: ApiClient, signal: AbortSignal) => client.getIntegrations(artifact.id, signal),
    [artifact.id],
  );
  const inventory = useApiResource(loadInventory, `understanding:${artifact.id}:${refreshKey}`);
  const summary = buildUnderstanding({
    artifact,
    analysis,
    analysisState,
    integrations: inventory.data,
    integrationState: inventory.status === "success" ? "ready" : inventory.status,
    goal,
  });

  return (
    <section className="understanding" aria-label="Your file explained">
      <div className="understanding-status" role="status">
        <strong>{summary.status.label}</strong>
        <p>{summary.status.description}</p>
      </div>
      <div className="understanding-results">
        <div className="understanding-takeaways">
          <h2>What we learned</h2>
          {summary.takeaways.length === 0 ? (
            <p className="understanding-empty">
              There is not enough saved information to explain this file’s contents yet.
            </p>
          ) : (
            <ol>
              {summary.takeaways.map((item) => (
                <li key={item.id}>
                  <article aria-labelledby={`takeaway-${item.id}`}>
                    <span className="understanding-source">{item.sourceLabel}</span>
                    <h3 id={`takeaway-${item.id}`}>{item.title}</h3>
                    <p>{item.found}</p>
                    <p>{item.meaning}</p>
                    <p className="understanding-relevance">
                      <strong>Why it matters: </strong>
                      {item.relevance}
                    </p>
                    {summary.unknowns.includes(item.unknown) ? null : (
                      <p className="understanding-caution">{item.unknown}</p>
                    )}
                    <details className="understanding-evidence">
                      <summary>View supporting evidence</summary>
                      <dl>
                        {item.evidence.map((evidence) => (
                          <div key={`${evidence.label}:${evidence.value}`}>
                            <dt>{evidence.label}</dt>
                            <dd>{evidence.value}</dd>
                          </div>
                        ))}
                      </dl>
                      {item.action ? (
                        <button
                          className="button button--secondary"
                          type="button"
                          onClick={() => {
                            if (item.action) onNavigate(item.action.view);
                          }}
                        >
                          {item.action.label}
                        </button>
                      ) : null}
                    </details>
                  </article>
                </li>
              ))}
            </ol>
          )}
          {summary.moreCount > 0 ? (
            <p className="review-scope">
              {summary.moreCount} more saved topic{summary.moreCount === 1 ? " is" : "s are"}{" "}
              available in the supporting details and component list.
            </p>
          ) : null}
        </div>
        <div className="understanding-guidance">
          <section className="understanding-unknowns" aria-labelledby="unknowns-heading">
            <h2 id="unknowns-heading">What we still don’t know</h2>
            <ul>
              {summary.unknowns.map((unknown) => (
                <li key={unknown}>{unknown}</li>
              ))}
            </ul>
            {inventory.status === "error" ? (
              <button className="button button--secondary" type="button" onClick={inventory.reload}>
                Retry loading tool reports
              </button>
            ) : null}
          </section>
          <section className="understanding-next" aria-labelledby="understanding-next-heading">
            <span className="understanding-source">Recommended next step</span>
            <h2 id="understanding-next-heading">{summary.nextStep.label}</h2>
            <p>{summary.nextStep.reason}</p>
            <button
              className="button"
              type="button"
              onClick={() => {
                if (summary.nextStep.workflowStep && onOpenWorkflow) {
                  onOpenWorkflow(summary.nextStep.workflowStep);
                } else onNavigate(summary.nextStep.view);
              }}
            >
              {summary.nextStep.label}
            </button>
          </section>
        </div>
      </div>
    </section>
  );
}
