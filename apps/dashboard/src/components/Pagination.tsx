export interface PaginationProps {
  readonly itemCount: number;
  readonly canGoBack: boolean;
  readonly canGoForward: boolean;
  readonly onBack: () => void;
  readonly onForward: () => void;
}

export function Pagination({
  itemCount,
  canGoBack,
  canGoForward,
  onBack,
  onForward,
}: PaginationProps) {
  return (
    <nav className="pagination" aria-label="Results pages">
      <span>{itemCount} shown on this page</span>
      <div className="button-group">
        <button
          className="button button--secondary"
          type="button"
          disabled={!canGoBack}
          onClick={onBack}
        >
          Previous
        </button>
        <button
          className="button button--secondary"
          type="button"
          disabled={!canGoForward}
          onClick={onForward}
        >
          Next
        </button>
      </div>
    </nav>
  );
}
