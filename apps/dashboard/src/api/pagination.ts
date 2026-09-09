import type { PageEnvelope, PageQuery } from "./types";

export interface LoadedRecords<T> {
  readonly items: readonly T[];
  readonly truncated: boolean;
}

/** Read bounded case lists without mistaking the first page for the whole case. */
export async function loadRecordPages<T>(
  load: (query: PageQuery, signal: AbortSignal) => Promise<PageEnvelope<T>>,
  signal: AbortSignal,
  maxPages = 20,
): Promise<LoadedRecords<T>> {
  const items: T[] = [];
  const cursors = new Set<string>();
  let cursor: string | null = null;
  for (let index = 0; index < maxPages; index += 1) {
    signal.throwIfAborted();
    const page = await load({ limit: 100, cursor }, signal);
    items.push(...page.items);
    cursor = page.page.next_cursor;
    if (cursor === null) return { items, truncated: false };
    if (cursors.has(cursor))
      throw new Error("The case changed while loading. Refresh to try again.");
    cursors.add(cursor);
  }
  return { items, truncated: true };
}
