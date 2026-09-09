import { describe, expect, it, vi } from "vitest";
import { loadRecordPages } from "./pagination";
import type { PageEnvelope, PageQuery } from "./types";

function page(items: readonly string[], nextCursor: string | null): PageEnvelope<string> {
  return {
    schema_version: "resurgam.dashboard.artifacts-page.v1",
    case_slug: "demo",
    items,
    page: { limit: 100, returned: items.length, next_cursor: nextCursor },
  };
}

describe("bounded record pagination", () => {
  it("includes later-page software in order and forwards cancellation to each request", async () => {
    const controller = new AbortController();
    const load = vi.fn(async (query: PageQuery, _signal: AbortSignal) =>
      query.cursor === null ? page(["first-file"], "page-two") : page(["selected-file"], null),
    );

    await expect(loadRecordPages(load, controller.signal)).resolves.toEqual({
      items: ["first-file", "selected-file"],
      truncated: false,
    });
    expect(load).toHaveBeenNthCalledWith(1, { limit: 100, cursor: null }, controller.signal);
    expect(load).toHaveBeenNthCalledWith(2, { limit: 100, cursor: "page-two" }, controller.signal);
  });

  it("reports a limited inventory without requesting pages beyond the bound", async () => {
    const load = vi
      .fn()
      .mockResolvedValueOnce(page(["one"], "page-two"))
      .mockResolvedValueOnce(page(["two"], "page-three"));

    await expect(loadRecordPages(load, new AbortController().signal, 2)).resolves.toEqual({
      items: ["one", "two"],
      truncated: true,
    });
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("rejects a repeated cursor instead of silently duplicating the inventory", async () => {
    const load = vi.fn(async () => page(["one"], "same-cursor"));

    await expect(loadRecordPages(load, new AbortController().signal)).rejects.toThrow(
      "The case changed while loading. Refresh to try again.",
    );
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("stops before the next page when the view cancels loading", async () => {
    const controller = new AbortController();
    const load = vi.fn(async () => {
      controller.abort(new Error("selection changed"));
      return page(["one"], "page-two");
    });

    await expect(loadRecordPages(load, controller.signal)).rejects.toThrow("selection changed");
    expect(load).toHaveBeenCalledOnce();
  });
});
