import { useCallback, useEffect, useState } from "react";

export const VIEW_KEYS = [
  "overview",
  "investigation",
  "comparisons",
  "graph",
  "artifacts",
  "findings",
  "evidence",
] as const;
export type ViewKey = (typeof VIEW_KEYS)[number];

export function parseView(search: string): ViewKey {
  const candidate = new URLSearchParams(search).get("view");
  // Preserve links published before the view was named for what it actually
  // presents: comparisons, not typed approval decisions.
  if (candidate === "decisions") {
    return "comparisons";
  }
  return VIEW_KEYS.find((view) => view === candidate) ?? "overview";
}

export function resolveCaseSlug(search: string): string | null {
  const slug = new URLSearchParams(search).get("case");
  if (slug === null) {
    return null;
  }
  if (/^[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$/u.test(slug)) {
    return slug;
  }
  return null;
}

export function viewHref(view: ViewKey): string {
  const url = new URL(window.location.href);
  if (view === "overview") {
    url.searchParams.delete("view");
  } else {
    url.searchParams.set("view", view);
  }
  url.hash = "";
  return `${url.pathname}${url.search}`;
}

export function useViewRoute(): readonly [ViewKey, (view: ViewKey) => void] {
  const [view, setView] = useState<ViewKey>(() => parseView(window.location.search));

  useEffect(() => {
    const onPopState = () => setView(parseView(window.location.search));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((nextView: ViewKey) => {
    const href = viewHref(nextView);
    window.history.pushState(window.history.state, "", href);
    setView(nextView);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  return [view, navigate] as const;
}
