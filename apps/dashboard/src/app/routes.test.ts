import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  parseAnalysisSelection,
  parseArtifactSelection,
  parseReviewGoal,
  parseView,
  parseWorkflowStep,
  resolveCaseSlug,
  useWorkbenchRoute,
  viewHref,
} from "./routes";

beforeEach(() => {
  window.history.replaceState(null, "", "/?case=demo");
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
});

afterEach(() => {
  cleanup();
  window.history.replaceState(null, "", "/");
});

describe("dashboard routes", () => {
  it("resolves a traversal-safe case from the launch query", () => {
    expect(resolveCaseSlug("?case=native-demo")).toBe("native-demo");
  });

  it("rejects missing, encoded-separator, and malformed case names", () => {
    expect(resolveCaseSlug("")).toBeNull();
    expect(resolveCaseSlug("?case=a%2Fb")).toBeNull();
    expect(resolveCaseSlug("?case=Uppercase")).toBeNull();
  });

  it("falls back to overview for unsupported views", () => {
    expect(parseView("?view=graph")).toBe("graph");
    expect(parseView("?view=investigation")).toBe("investigation");
    expect(parseView("?view=comparisons")).toBe("comparisons");
    expect(parseView("?view=code")).toBe("code");
    expect(parseView("?view=start")).toBe("start");
    expect(parseView("?view=integrations")).toBe("integrations");
    expect(parseView("?view=execute")).toBe("overview");
  });

  it("keeps legacy release-decision links working", () => {
    expect(parseView("?view=decisions")).toBe("comparisons");
  });

  it("accepts only a single supported workflow step on the Start page", () => {
    expect(parseWorkflowStep("?view=start&step=notes")).toBe("notes");
    expect(parseWorkflowStep("?view=start&step=checks")).toBe("checks");
    for (const query of [
      "?view=start&step=execute",
      "?view=start&step=",
      "?view=start&step=notes&step=checks",
      "?view=overview&step=notes",
      "?view=unknown&step=checks",
      "?step=notes",
    ])
      expect(parseWorkflowStep(query)).toBeNull();
  });

  it("restores a workflow destination from a direct link and browser history", async () => {
    window.history.replaceState(null, "", "/?case=demo&view=start&artifact=file-a&step=notes");
    const { result } = renderHook(useWorkbenchRoute);
    expect(result.current).toMatchObject({
      view: "start",
      artifactId: "file-a",
      workflowStep: "notes",
    });
    act(() => result.current.update({ view: "start", workflowStep: "checks" }));
    expect(new URLSearchParams(window.location.search).get("step")).toBe("checks");
    act(() => result.current.navigate("overview"));
    expect(result.current.workflowStep).toBeNull();
    expect(new URLSearchParams(window.location.search).has("step")).toBe(false);
    act(() => window.history.back());
    await waitFor(() => expect(result.current.workflowStep).toBe("checks"));
    act(() => window.history.back());
    await waitFor(() => expect(result.current.workflowStep).toBe("notes"));
    act(() => window.history.forward());
    await waitFor(() => expect(result.current.workflowStep).toBe("checks"));
    expect(result.current.artifactId).toBe("file-a");
  });

  it("clears workflow destinations when the file changes or a link leaves Start", () => {
    window.history.replaceState(null, "", "/?case=demo&view=start&artifact=file-a&step=notes");
    const { result } = renderHook(useWorkbenchRoute);
    expect(new URL(viewHref("overview"), window.location.origin).searchParams.has("step")).toBe(
      false,
    );
    expect(new URL(viewHref("integrations"), window.location.origin).searchParams.has("step")).toBe(
      false,
    );
    expect(new URL(viewHref("start"), window.location.origin).searchParams.get("step")).toBe(
      "notes",
    );
    act(() => result.current.selectArtifact("file-b"));
    expect(result.current.workflowStep).toBeNull();
    expect(new URLSearchParams(window.location.search).has("step")).toBe(false);
    act(() => result.current.update({ view: "overview", workflowStep: "checks" }));
    expect(result.current.workflowStep).toBeNull();
    expect(new URLSearchParams(window.location.search).has("step")).toBe(false);
  });

  it("does not revive an invalid workflow destination when navigating to Start", () => {
    window.history.replaceState(null, "", "/?case=demo&view=overview&artifact=file-a&step=notes");
    const { result } = renderHook(useWorkbenchRoute);
    expect(result.current.workflowStep).toBeNull();
    expect(new URL(viewHref("start"), window.location.origin).searchParams.has("step")).toBe(false);
    act(() => result.current.navigate("start"));
    expect(result.current.workflowStep).toBeNull();
    expect(new URLSearchParams(window.location.search).has("step")).toBe(false);
  });

  it("restores the review goal and opaque file selection from a shared link", () => {
    expect(parseReviewGoal("?goal=compare")).toBe("compare");
    expect(parseReviewGoal("?goal=review")).toBe("review");
    expect(parseReviewGoal("?goal=unsupported")).toBe("understand");
    expect(parseArtifactSelection("?artifact=entity%2Fone%20two")).toBe("entity/one two");
    expect(parseArtifactSelection("?artifact=")).toBeNull();
    expect(parseArtifactSelection("")).toBeNull();
    expect(parseAnalysisSelection("?analysis=analysis%2Fone")).toBe("analysis/one");
    expect(parseAnalysisSelection("?analysis=")).toBeNull();
  });

  it("keeps the selected file and goal in navigation links", () => {
    window.history.replaceState(
      null,
      "",
      "/?case=demo&view=start&artifact=entity%2Fone&analysis=publication-a&goal=review#old-section",
    );

    const code = new URL(viewHref("code"), window.location.origin);
    const overview = new URL(viewHref("overview"), window.location.origin);

    expect(code.searchParams.get("case")).toBe("demo");
    expect(code.searchParams.get("artifact")).toBe("entity/one");
    expect(code.searchParams.get("goal")).toBe("review");
    expect(code.searchParams.get("analysis")).toBe("publication-a");
    expect(code.searchParams.get("view")).toBe("code");
    expect(code.hash).toBe("");
    expect(overview.searchParams.has("view")).toBe(false);
    expect(overview.searchParams.get("artifact")).toBe("entity/one");
  });

  it("restores the whole review context through browser back and forward", async () => {
    window.history.replaceState(null, "", "/?case=demo&view=start&artifact=file-a&goal=review");
    const { result } = renderHook(useWorkbenchRoute);

    act(() => result.current.selectArtifact("file-b"));
    act(() => result.current.navigate("code"));
    act(() => result.current.setGoal("compare"));

    expect(result.current).toMatchObject({ view: "code", artifactId: "file-b", goal: "compare" });
    expect(new URLSearchParams(window.location.search).get("case")).toBe("demo");

    act(() => window.history.back());
    await waitFor(() =>
      expect(result.current).toMatchObject({ view: "code", artifactId: "file-b", goal: "review" }),
    );
    act(() => window.history.back());
    await waitFor(() =>
      expect(result.current).toMatchObject({ view: "start", artifactId: "file-b", goal: "review" }),
    );
    act(() => window.history.back());
    await waitFor(() =>
      expect(result.current).toMatchObject({ view: "start", artifactId: "file-a", goal: "review" }),
    );
    act(() => window.history.forward());
    await waitFor(() =>
      expect(result.current).toMatchObject({ view: "start", artifactId: "file-b", goal: "review" }),
    );
  });

  it("preserves software, analysis, and goal between integrations and the overview", async () => {
    window.history.replaceState(
      null,
      "",
      "/?case=demo&view=integrations&artifact=file-b&analysis=publication-b&goal=review",
    );
    const { result } = renderHook(useWorkbenchRoute);
    const overview = new URL(viewHref("overview"), window.location.origin);
    expect(overview.searchParams.get("artifact")).toBe("file-b");
    expect(overview.searchParams.get("analysis")).toBe("publication-b");
    expect(overview.searchParams.get("goal")).toBe("review");

    act(() => result.current.navigate("overview"));
    expect(result.current).toMatchObject({
      view: "overview",
      artifactId: "file-b",
      analysisId: "publication-b",
      goal: "review",
    });
    act(() => result.current.navigate("integrations"));
    expect(result.current).toMatchObject({
      view: "integrations",
      artifactId: "file-b",
      analysisId: "publication-b",
      goal: "review",
    });
    act(() => window.history.back());
    await waitFor(() =>
      expect(result.current).toMatchObject({
        view: "overview",
        artifactId: "file-b",
        analysisId: "publication-b",
        goal: "review",
      }),
    );
  });

  it("replaces an initial selection without adding an extra back-button step", () => {
    const { result } = renderHook(useWorkbenchRoute);
    const length = window.history.length;

    act(() => result.current.update({ artifactId: "first-file", view: "start" }, true));

    expect(window.history.length).toBe(length);
    expect(result.current).toMatchObject({ artifactId: "first-file", view: "start" });
    act(() => result.current.update({ artifactId: null }));
    expect(result.current.artifactId).toBeNull();
    expect(new URLSearchParams(window.location.search).has("artifact")).toBe(false);
  });

  it("clears the selected analysis when changing files and preserves an explicit atomic selection", async () => {
    window.history.replaceState(
      null,
      "",
      "/?case=demo&view=code&artifact=file-a&analysis=publication-a",
    );
    const { result } = renderHook(useWorkbenchRoute);

    act(() => result.current.selectArtifact("file-b"));
    expect(result.current).toMatchObject({ artifactId: "file-b", analysisId: null });
    expect(new URLSearchParams(window.location.search).has("analysis")).toBe(false);

    act(() =>
      result.current.update({ artifactId: "file-a", analysisId: "publication-a", view: "code" }),
    );
    expect(result.current).toMatchObject({
      artifactId: "file-a",
      analysisId: "publication-a",
      view: "code",
    });
    act(() => result.current.navigate("overview"));
    expect(result.current.analysisId).toBe("publication-a");
    act(() => window.history.back());
    await waitFor(() =>
      expect(result.current).toMatchObject({
        view: "code",
        artifactId: "file-a",
        analysisId: "publication-a",
      }),
    );
  });
});
