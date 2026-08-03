export interface MetricCardProps {
  readonly label: string;
  readonly value: string;
  readonly detail?: string;
  readonly accent?: "cyan" | "green" | "amber" | "violet";
}

export function MetricCard({ label, value, detail, accent = "cyan" }: MetricCardProps) {
  return (
    <article className={`metric-card metric-card--${accent}`}>
      <span className="metric-card__label">{label}</span>
      <strong className="metric-card__value">{value}</strong>
      {detail === undefined ? null : <span className="metric-card__detail">{detail}</span>}
    </article>
  );
}
