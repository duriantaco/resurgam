export type BadgeTone = "neutral" | "info" | "success" | "warning" | "danger";

export interface BadgeProps {
  readonly children: string;
  readonly tone?: BadgeTone;
}

export function Badge({ children, tone = "neutral" }: BadgeProps) {
  return <span className={`badge badge--${tone}`}>{children}</span>;
}

const DANGER_VALUES = new Set(["critical", "high", "failed", "error", "timed-out"]);
const WARNING_VALUES = new Set(["medium", "candidate", "partial", "unavailable", "warning"]);
const SUCCESS_VALUES = new Set(["confirmed", "complete", "completed", "success", "resolved"]);
const INFO_VALUES = new Set(["low", "informational", "passive", "supplied", "derived"]);

export function toneForStatus(value: string): BadgeTone {
  const normalized = value.toLowerCase();
  if (DANGER_VALUES.has(normalized)) return "danger";
  if (WARNING_VALUES.has(normalized)) return "warning";
  if (SUCCESS_VALUES.has(normalized)) return "success";
  if (INFO_VALUES.has(normalized)) return "info";
  return "neutral";
}
