import type { ReactNode } from "react";

export function LoadingPanel({ label = "Loading evidence" }: { readonly label?: string }) {
  return (
    <div className="state-panel" role="status" aria-live="polite">
      <span className="loading-indicator" aria-hidden="true" />
      <div>
        <strong>{label}</strong>
        <p>Reading the local case store…</p>
      </div>
    </div>
  );
}

export interface ErrorPanelProps {
  readonly error: Error;
  readonly onRetry?: () => void;
}

export function ErrorPanel({ error, onRetry }: ErrorPanelProps) {
  return (
    <div className="state-panel state-panel--error" role="alert">
      <span className="state-panel__symbol" aria-hidden="true">
        !
      </span>
      <div>
        <strong>Could not load this evidence</strong>
        <p>{error.message}</p>
        {onRetry === undefined ? null : (
          <button className="button button--secondary" type="button" onClick={onRetry}>
            Try again
          </button>
        )}
      </div>
    </div>
  );
}

export interface EmptyStateProps {
  readonly title: string;
  readonly children: ReactNode;
}

export function EmptyState({ title, children }: EmptyStateProps) {
  return (
    <div className="state-panel state-panel--empty">
      <span className="state-panel__symbol" aria-hidden="true">
        ∅
      </span>
      <div>
        <strong>{title}</strong>
        <p>{children}</p>
      </div>
    </div>
  );
}
