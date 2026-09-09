import type { ViewKey } from "../../app/routes";
import type { Explanation } from "./presentation";

export function ExplanationCard({
  explanation,
  onNavigate,
}: {
  readonly explanation: Explanation;
  readonly onNavigate: (view: ViewKey) => void;
}) {
  return (
    <article className="explanation-card" aria-labelledby={`explanation-${explanation.id}`}>
      <header>
        <span className="explanation-card__eyebrow">From saved evidence</span>
        <h3 id={`explanation-${explanation.id}`}>{explanation.title}</h3>
      </header>
      <dl className="explanation-card__body">
        <div>
          <dt>What was found</dt>
          <dd>{explanation.found}</dd>
        </div>
        <div>
          <dt>What it means</dt>
          <dd>{explanation.meaning}</dd>
        </div>
        <div>
          <dt>Why it matters</dt>
          <dd>{explanation.relevance}</dd>
        </div>
        <div className="explanation-card__unknown">
          <dt>Still unknown</dt>
          <dd>{explanation.unknown}</dd>
        </div>
      </dl>
      <details className="explanation-card__evidence">
        <summary>Show supporting evidence</summary>
        <dl>
          {explanation.evidence.map((item) => (
            <div key={`${item.label}:${item.value}`}>
              <dt>{item.label}</dt>
              <dd>
                <code>{item.value}</code>
              </dd>
            </div>
          ))}
        </dl>
        {explanation.action === undefined ? null : (
          <button
            className="button button--secondary"
            type="button"
            onClick={() => {
              if (explanation.action !== undefined) onNavigate(explanation.action.view);
            }}
          >
            {explanation.action.label}
          </button>
        )}
      </details>
    </article>
  );
}
