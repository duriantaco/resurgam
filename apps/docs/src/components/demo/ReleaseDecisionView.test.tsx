import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReleaseDecisionView } from "./ReleaseDecisionView";
import {
  releaseSuppressionMetric,
  urllib3ReleaseDecision,
} from "./urllib3ReleaseDecision";

describe("ReleaseDecisionView", () => {
  let fetchSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchSpy = vi.fn(() => {
      throw new Error("The static release replay must not make browser requests");
    });
    vi.stubGlobal("fetch", fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("opens with exact A/B artifacts, a bounded disposition, and one next action", () => {
    const { container } = render(
      <ReleaseDecisionView comparison={urllib3ReleaseDecision} />,
    );

    expect(
      container.querySelector('[data-demo="release-decision-demo"]'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /2\.6\.3.*2\.7\.0/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "bf272323e553dfb2e87d9bfd225ca7b0f467b919d7bbd355436d3fd37cb0acd4",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "9fb4c81ebbb1ce9531cce37674bbc6f1360472bc18ca9a553ede278ef7276897",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Observed scoped field delta")).toBeInTheDocument();
    expect(screen.getByText(/not automatically adjudicated/i)).toBeInTheDocument();
    expect(
      screen.getByText(
        "3551840f1dc3a408c79310e1898489a860391bdbdcec5dae748d38efddf5ada8",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "1c5a7a34057233146f59c38f82597734d124751f2cc70f654bff6683ac4b64bf",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "observation_69c7f056640176ef9f6515029a5d3d7e372f2910144155052f70dc35d4644848",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "e1b7c6e5f52bd7e8a73f2538c956469eefff21c4b4977a205d2ce187fc52c8dc",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "observation_e61c4e6042c72c75bde1ca68359d700acb1b3e61434657ab94cb402e6a4bda8a",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "observation_583a1af01cba6fd2ac4d1058ef4cd8cc2d3957019dcfe8b2730a433383a2e01b",
      ),
    ).toBeInTheDocument();

    const decisionTab = screen.getByRole("tab", { name: /review/i });
    expect(decisionTab).toHaveAttribute("aria-selected", "true");
    expect(
      screen.getByRole("heading", {
        name: "Candidate needs a Python-runtime compatibility check.",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Analyst-authored editorial interpretation"),
    ).toBeInTheDocument();
    expect(screen.getByText(/written by an analyst for this public demo/i)).toBeInTheDocument();
    expect(screen.getByText(/across the compared scope, resurgam recorded/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Check the supported Python runtime matrix",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText(/if python 3\.9 is still supported, hold/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "A review-ready answer, not two tool dumps.",
      }),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  }, 10_000);

  it("shows the 21 real modifications and suppresses unchanged evidence", () => {
    render(<ReleaseDecisionView comparison={urllib3ReleaseDecision} />);

    fireEvent.click(screen.getByRole("tab", { name: /observed changes/i }));
    const changesPanel = screen.getByRole("tabpanel", {
      name: /observed changes/i,
    });

    expect(
      within(changesPanel).getByRole("heading", { name: "Artifact content SHA-256" }),
    ).toBeInTheDocument();
    expect(within(changesPanel).getByText("bf272323e553…0acd4")).toBeInTheDocument();
    expect(within(changesPanel).getByText("9fb4c81ebbb1…6897")).toBeInTheDocument();
    expect(
      within(changesPanel).getByRole("heading", { name: "Artifact size" }),
    ).toBeInTheDocument();
    expect(within(changesPanel).getByText("131,584 bytes")).toBeInTheDocument();
    expect(within(changesPanel).getByText("131,087 bytes")).toBeInTheDocument();
    expect(
      within(changesPanel).getByText(/size is envelope metadata and an observed difference/i),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByRole("heading", { name: "Declared package" }),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByRole("heading", { name: "urllib3/_base_connection.py" }),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByRole("heading", {
        name: "urllib3-<version>.dist-info/RECORD",
      }),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByText(
        /sha256:4f57301f7461cecac187a073dc03865436e846c13bbde8a3a993d75d04d1d918/i,
      ),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByText("urllib3 2.6.3 · Python >=3.9"),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByText("urllib3 2.7.0 · Python >=3.10"),
    ).toBeInTheDocument();
    expect(
      within(changesPanel).getByText(
        /24 unchanged shipped members and 5 unchanged dependency declarations/i,
      ),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("separates compared, inapplicable, and unavailable decision gates", () => {
    render(<ReleaseDecisionView comparison={urllib3ReleaseDecision} />);

    const decisionTab = screen.getByRole("tab", { name: /review/i });
    decisionTab.focus();
    fireEvent.keyDown(decisionTab, { key: "End" });
    const coverageTab = screen.getByRole("tab", { name: /coverage \+ gaps/i });
    expect(coverageTab).toHaveFocus();
    expect(coverageTab).toHaveAttribute("aria-selected", "true");

    const coveragePanel = screen.getByRole("tabpanel", {
      name: /coverage \+ gaps/i,
    });
    for (const dimension of urllib3ReleaseDecision.dimensions) {
      expect(
        within(coveragePanel).getByRole("heading", { name: dimension.label }),
      ).toBeInTheDocument();
    }
    expect(within(coveragePanel).getAllByText("Complete")).toHaveLength(3);
    expect(within(coveragePanel).getByText("Partial")).toBeInTheDocument();
    expect(within(coveragePanel).getAllByText("Not applicable")).toHaveLength(2);
    expect(within(coveragePanel).getAllByText("Unavailable")).toHaveLength(3);
    expect(
      within(coveragePanel).getByText(/resurgam\.ecosystem-manifest@1/i),
    ).toBeInTheDocument();
    expect(within(coveragePanel).getByText(/archive\.structure@1/i)).toBeInTheDocument();
    expect(within(coveragePanel).getByText(/resurgam\.static@1/i)).toBeInTheDocument();
    expect(
      within(coveragePanel).getByRole("heading", {
        name: "Independent verification not run",
      }),
    ).toBeInTheDocument();
    expect(within(coveragePanel).getByText("verification: null")).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("pins the verified comparison facts", () => {
    expect(urllib3ReleaseDecision.status).toBe("partial");
    expect(urllib3ReleaseDecision.disposition).toBe("observed-field-delta");
    expect(urllib3ReleaseDecision.changes).toHaveLength(21);
    expect(urllib3ReleaseDecision.unchangedSuppressed).toEqual({
      members: 24,
      dependencyDeclarations: 5,
    });
    expect(
      releaseSuppressionMetric(urllib3ReleaseDecision.unchangedSuppressed),
    ).toEqual({
      value: "29",
      label:
        "unchanged records suppressed (24 shipped members + 5 dependency declarations)",
    });
    expect(urllib3ReleaseDecision.verification).toBeNull();
    expect(urllib3ReleaseDecision.dimensions).toHaveLength(9);
    expect(urllib3ReleaseDecision.engineOutcome.reportSha256).toBe(
      "3551840f1dc3a408c79310e1898489a860391bdbdcec5dae748d38efddf5ada8",
    );
    expect(urllib3ReleaseDecision.baseline.analysis).toEqual({
      resultSha256: "1c5a7a34057233146f59c38f82597734d124751f2cc70f654bff6683ac4b64bf",
      observationId:
        "observation_69c7f056640176ef9f6515029a5d3d7e372f2910144155052f70dc35d4644848",
      decompositionObservationId:
        "observation_dacf49c6519b7dd5432de071c1b3c346fd439b5dd4b756f66688a5548269576b",
    });
    expect(urllib3ReleaseDecision.candidate.analysis).toEqual({
      resultSha256: "e1b7c6e5f52bd7e8a73f2538c956469eefff21c4b4977a205d2ce187fc52c8dc",
      observationId:
        "observation_e61c4e6042c72c75bde1ca68359d700acb1b3e61434657ab94cb402e6a4bda8a",
      decompositionObservationId:
        "observation_22063b3bbe9e67e28638456de426dff16e07728d9631d71a632fd5202aa1a0f5",
    });
    expect(
      urllib3ReleaseDecision.dimensions.map(({ id, coverage, change, modified }) => ({
        id,
        coverage,
        change,
        modified,
      })),
    ).toEqual([
      { id: "artifact", coverage: "complete", change: "changed", modified: 2 },
      {
        id: "shipped-files",
        coverage: "complete",
        change: "changed",
        modified: 18,
      },
      { id: "composition", coverage: "complete", change: "changed", modified: 1 },
      {
        id: "static",
        coverage: "partial",
        change: "no-observed-change",
        modified: 0,
      },
      {
        id: "container",
        coverage: "not-applicable",
        change: "not-compared",
        modified: 0,
      },
      {
        id: "mobile",
        coverage: "not-applicable",
        change: "not-compared",
        modified: 0,
      },
      {
        id: "vulnerability-applicability",
        coverage: "unavailable",
        change: "not-compared",
        modified: 0,
      },
      {
        id: "reachability",
        coverage: "unavailable",
        change: "not-compared",
        modified: 0,
      },
      {
        id: "behavior",
        coverage: "unavailable",
        change: "not-compared",
        modified: 0,
      },
    ]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
