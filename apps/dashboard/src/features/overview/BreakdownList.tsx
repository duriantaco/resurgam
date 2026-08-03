import { formatInteger } from "../../lib/display";

export interface BreakdownListProps {
  readonly title: string;
  readonly values: Readonly<Record<string, number>>;
  readonly emptyLabel: string;
}

export function BreakdownList({ title, values, emptyLabel }: BreakdownListProps) {
  const entries = Object.entries(values).sort(
    (left, right) => right[1] - left[1] || left[0].localeCompare(right[0]),
  );
  const maximum = Math.max(...entries.map(([, count]) => count), 1);

  return (
    <section className="panel breakdown-panel">
      <div className="panel__header">
        <h2>{title}</h2>
        <span>{formatInteger(entries.reduce((sum, [, count]) => sum + count, 0))} total</span>
      </div>
      {entries.length === 0 ? (
        <p className="muted-copy">{emptyLabel}</p>
      ) : (
        <ol className="breakdown-list">
          {entries.map(([label, count]) => (
            <li key={label}>
              <div className="breakdown-list__labels">
                <span>{label}</span>
                <strong>{formatInteger(count)}</strong>
              </div>
              <meter className="breakdown-list__track" min={0} max={maximum} value={count}>
                {count} of {maximum}
              </meter>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
