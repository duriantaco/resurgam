import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InvestigationPlanView } from "./InvestigationPlanView";
import { juiceShopCase } from "./juiceShopCase";
import type { DemoCase } from "./types";

describe("InvestigationPlanView", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn(() => {
      throw new Error("The static demo must not make browser requests");
    });
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("separates a coordinator preview from a captured plan or run", () => {
    render(<InvestigationPlanView investigation={juiceShopCase} />);

    expect(
      screen.getByRole("heading", {
        name: "Turn the frozen case into one bounded next action.",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Preview only—not a captured coordinator run."),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/captured before the investigation coordinator existed/i),
    ).toBeInTheDocument();

    const approvalBoundary = screen
      .getByRole("heading", {
        name: "No captured digest, no approved coordinator run.",
      })
      .closest("section");
    expect(approvalBoundary).not.toBeNull();
    expect(
      within(approvalBoundary as HTMLElement).getByText("Plan digest"),
    ).toBeInTheDocument();
    expect(
      within(approvalBoundary as HTMLElement).getByText("Coverage snapshot"),
    ).toBeInTheDocument();
    expect(
      within(approvalBoundary as HTMLElement).getAllByText("Not captured"),
    ).toHaveLength(5);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("shows an exact target, bounded policy, and registry-shaped next call", () => {
    render(<InvestigationPlanView investigation={juiceShopCase} />);

    expect(
      screen.getByRole("heading", {
        name: /move the exact supplied source archive toward a dependency/i,
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "sha256:4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("1 step")).toBeInTheDocument();
    expect(screen.getByText("0 steps · deny")).toBeInTheDocument();
    expect(screen.getAllByText("analysis.resurgam.static")).toHaveLength(2);

    const action = screen
      .getByRole("heading", { name: "Inspect the exact supplied bytes offline." })
      .closest("article");
    expect(action).not.toBeNull();
    expect(within(action as HTMLElement).getByText("offline")).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText("Local artifact only"),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText("Denied / not required"),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText("Not required"),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText(/resurgam artifact analyse sha256:/),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getAllByText("Not captured"),
    ).toHaveLength(2);
    expect(
      within(action as HTMLElement).getByText(/does not execute it/i),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText(/separate offline CLI action/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("keeps completed, empty blocked, unresolved, and unknown work visible", () => {
    render(<InvestigationPlanView investigation={juiceShopCase} />);

    expect(screen.getByLabelText("2 completed items")).toBeInTheDocument();
    expect(screen.getByLabelText("0 blocked items")).toBeInTheDocument();
    expect(screen.getByLabelText("3 unresolved / unrouted items")).toBeInTheDocument();
    expect(
      screen.getByText(/no blocked provider outcome was captured/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Exact byte identity retained" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Exact-version route is not yet applicable",
      }),
    ).toBeInTheDocument();

    const unknowns = screen
      .getByRole("heading", {
        name: "This next action narrows the case. It does not finish it.",
      })
      .closest("section");
    expect(unknowns).not.toBeNull();
    expect(within(unknowns as HTMLElement).getAllByRole("listitem")).toHaveLength(5);
    expect(
      within(unknowns as HTMLElement).getByText(
        /whether any published advisory is applicable, reachable, or exploitable/i,
      ),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("uses collector-specific action copy instead of analyzer instructions", () => {
    const analyzerAction = juiceShopCase.coordinatorPreview.nextActions[0];
    if (analyzerAction === undefined) {
      throw new Error("next-action fixture is missing");
    }
    const collectorCase: DemoCase = {
      ...juiceShopCase,
      coordinatorPreview: {
        ...juiceShopCase.coordinatorPreview,
        nextActions: [
          {
            ...analyzerAction,
            title: "Resolve the recovered domain with the fixed DNS profile.",
            providerKind: "collector",
            provider: "dns",
            networkRequired: true,
            approvalRequired: true,
          },
        ],
      },
    };

    render(<InvestigationPlanView investigation={collectorCase} />);

    const action = screen
      .getByRole("heading", {
        name: "Resolve the recovered domain with the fixed DNS profile.",
      })
      .closest("article");
    expect(action).not.toBeNull();
    expect(
      within(action as HTMLElement).getByText(/when the coordinator executes/i),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).getByText(/direct-collection path outside the coordinator/i),
    ).toBeInTheDocument();
    expect(
      within(action as HTMLElement).queryByText(/does not execute it/i),
    ).not.toBeInTheDocument();
  });
});
