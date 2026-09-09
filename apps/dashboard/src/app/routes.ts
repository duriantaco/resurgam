import { useCallback, useEffect, useState } from "react";

export const VIEW_KEYS = [
  "start",
  "overview",
  "integrations",
  "investigation",
  "comparisons",
  "graph",
  "artifacts",
  "code",
  "findings",
  "evidence",
] as const;
export type ViewKey = (typeof VIEW_KEYS)[number];

export const REVIEW_GOALS = ["understand", "compare", "review"] as const;
export type ReviewGoal = (typeof REVIEW_GOALS)[number];

export const WORKFLOW_STEPS = ["notes", "checks"] as const;
export type WorkflowStep = (typeof WORKFLOW_STEPS)[number];

export function parseWorkflowStep(search: string): WorkflowStep | null {
  if (parseView(search) !== "start") return null;
  const values = new URLSearchParams(search).getAll("step");
  return values.length === 1 ? (WORKFLOW_STEPS.find((step) => step === values[0]) ?? null) : null;
}

export function parseReviewGoal(search: string): ReviewGoal {
  const value = new URLSearchParams(search).get("goal");
  return REVIEW_GOALS.find((goal) => goal === value) ?? "understand";
}

export function parseArtifactSelection(search: string): string | null {
  const value = new URLSearchParams(search).get("artifact");
  return value === null || value === "" ? null : value;
}

export function parseAnalysisSelection(search: string): string | null {
  const value = new URLSearchParams(search).get("analysis");
  return value === null || value === "" ? null : value;
}

export interface WorkbenchRoute {
  readonly view: ViewKey;
  readonly goal: ReviewGoal;
  readonly artifactId: string | null;
  readonly analysisId: string | null;
  readonly workflowStep: WorkflowStep | null;
}

function currentRoute(): WorkbenchRoute {
  return {
    view: parseView(window.location.search),
    goal: parseReviewGoal(window.location.search),
    artifactId: parseArtifactSelection(window.location.search),
    analysisId: parseAnalysisSelection(window.location.search),
    workflowStep: parseWorkflowStep(window.location.search),
  };
}

export function useWorkbenchRoute() {
  const [route, setRoute] = useState(currentRoute);

  useEffect(() => {
    const restore = () => setRoute(currentRoute());
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, []);

  const update = useCallback((changes: Partial<WorkbenchRoute>, replace = false) => {
    const url = new URL(window.location.href);
    const previousStep = parseWorkflowStep(url.search);
    const artifactChanged =
      changes.artifactId !== undefined && changes.artifactId !== parseArtifactSelection(url.search);
    if (changes.view !== undefined) {
      if (changes.view === "overview") url.searchParams.delete("view");
      else url.searchParams.set("view", changes.view);
    }
    if (changes.goal !== undefined) url.searchParams.set("goal", changes.goal);
    if (changes.artifactId !== undefined) {
      if (changes.artifactId !== parseArtifactSelection(url.search)) {
        url.searchParams.delete("analysis");
      }
      if (changes.artifactId === null) url.searchParams.delete("artifact");
      else url.searchParams.set("artifact", changes.artifactId);
    }
    if (changes.analysisId !== undefined) {
      if (changes.analysisId === null) url.searchParams.delete("analysis");
      else url.searchParams.set("analysis", changes.analysisId);
    }
    if (artifactChanged || parseView(url.search) !== "start") {
      url.searchParams.delete("step");
    } else if (changes.workflowStep !== undefined) {
      if (changes.workflowStep === null) url.searchParams.delete("step");
      else url.searchParams.set("step", changes.workflowStep);
    } else if (previousStep === null) {
      url.searchParams.delete("step");
    }
    url.hash = "";
    const href = `${url.pathname}${url.search}`;
    if (replace) window.history.replaceState(window.history.state, "", href);
    else window.history.pushState(window.history.state, "", href);
    setRoute(currentRoute());
    if (changes.view !== undefined) window.scrollTo({ top: 0, behavior: "auto" });
  }, []);

  const navigate = useCallback((view: ViewKey) => update({ view }), [update]);
  const selectArtifact = useCallback((artifactId: string) => update({ artifactId }), [update]);
  const setGoal = useCallback((goal: ReviewGoal) => update({ goal }), [update]);
  return { ...route, navigate, selectArtifact, setGoal, update };
}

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
  const previousStep = parseWorkflowStep(url.search);
  if (view === "overview") {
    url.searchParams.delete("view");
  } else {
    url.searchParams.set("view", view);
  }
  if (view !== "start" || previousStep === null) url.searchParams.delete("step");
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
