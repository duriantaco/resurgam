import { useCallback, useState } from "react";

export interface CursorController {
  readonly cursor: string | null;
  readonly canGoBack: boolean;
  readonly goBack: () => void;
  readonly goForward: (nextCursor: string) => void;
  readonly reset: () => void;
}

export function useCursor(): CursorController {
  const [history, setHistory] = useState<readonly (string | null)[]>([null]);
  const cursor = history.at(-1) ?? null;

  const goBack = useCallback(() => {
    setHistory((current) => (current.length > 1 ? current.slice(0, -1) : current));
  }, []);
  const goForward = useCallback((nextCursor: string) => {
    setHistory((current) => [...current, nextCursor]);
  }, []);
  const reset = useCallback(() => setHistory([null]), []);

  return { cursor, canGoBack: history.length > 1, goBack, goForward, reset };
}
