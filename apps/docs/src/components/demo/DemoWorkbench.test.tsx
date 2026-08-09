import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DemoWorkbench } from "./DemoWorkbench";
import { juiceShopCase } from "./juiceShopCase";

describe("DemoWorkbench", () => {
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

  it("opens with an analyst result, scoped inputs, and explicit limits", () => {
    const { container } = render(<DemoWorkbench investigation={juiceShopCase} />);

    expect(
      container.querySelector('[data-demo="public-investigation-demo"]'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "OWASP Juice Shop v20.1.1 public software surface",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: /accept as a reproducible public-surface and artifact-inventory baseline/i,
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Three inputs. Three bounded tool routes.",
      }),
    ).toBeInTheDocument();
    const inputSection = screen
      .getByRole("heading", {
        name: "Three inputs. Three bounded tool routes.",
      })
      .closest("section");
    expect(inputSection).not.toBeNull();
    expect(
      within(inputSection as HTMLElement).getByText(
        "Direct target HTTPS retrieval and TLS probe: yes",
      ),
    ).toBeInTheDocument();
    expect(
      within(inputSection as HTMLElement).getByText(
        "Third-party API request: yes",
      ),
    ).toBeInTheDocument();
    expect(
      within(inputSection as HTMLElement).getByText(
        "Analysis network access: none",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("4", { selector: "strong" })).toBeInTheDocument();
    expect(screen.getByText("18", { selector: "strong" })).toBeInTheDocument();
    expect(screen.getByText("1,274", { selector: "strong" })).toBeInTheDocument();
    expect(screen.getByText("Scoped baseline retained")).toBeInTheDocument();

    const briefTab = screen.getByRole("tab", { name: /analyst brief/i });
    expect(briefTab).toHaveAttribute("aria-selected", "true");
    expect(
      screen.getByRole("heading", {
        name: "What did the analyst actually learn?",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Vulnerability applicability or exploitability",
      }),
    ).toBeInTheDocument();
    expect(screen.getAllByText("No analysis receipt exists")).toHaveLength(3);
    expect(
      screen.queryByRole("heading", { level: 3, name: "3,066 entities" }),
    ).not.toBeInTheDocument();

    for (const tab of screen.getAllByRole("tab")) {
      const panelId = tab.getAttribute("aria-controls");
      expect(panelId).not.toBeNull();
      expect(document.getElementById(panelId as string)).toHaveAttribute(
        "role",
        "tabpanel",
      );
    }

    briefTab.focus();
    fireEvent.keyDown(briefTab, { key: "ArrowRight" });
    const planTab = screen.getByRole("tab", { name: /investigation plan/i });
    expect(planTab).toHaveFocus();
    expect(planTab).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(planTab, { key: "Home" });
    expect(briefTab).toHaveFocus();
    expect(briefTab).toHaveAttribute("aria-selected", "true");
    expect(fetchSpy).not.toHaveBeenCalled();
  }, 15_000);

  it("opens the coordinator preview without claiming a historical execution", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);

    fireEvent.click(screen.getByRole("tab", { name: /investigation plan/i }));
    const planPanel = screen.getByRole("tabpanel", {
      name: /investigation plan/i,
    });

    expect(
      within(planPanel).getByRole("heading", {
        name: "Turn the frozen case into one bounded next action.",
      }),
    ).toBeInTheDocument();
    expect(
      within(planPanel).getByText("Preview only—not a captured coordinator run."),
    ).toBeInTheDocument();
    expect(within(planPanel).getByText("Plan digest")).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("follows an assessment to the exact supporting receipt", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);

    const assessmentHeading = screen.getByRole("heading", {
      name: "A timestamped public-delivery baseline",
    });
    const assessment = assessmentHeading.closest("article");
    const assessmentRecord = juiceShopCase.assessments.find(
      (record) => record.title === assessmentHeading.textContent,
    );
    const evidenceRecord = juiceShopCase.evidence.find(
      (record) => record.id === assessmentRecord?.evidenceIds[0],
    );
    expect(assessment).not.toBeNull();
    expect(evidenceRecord).toBeDefined();

    fireEvent.click(
      within(assessment as HTMLElement).getByRole("button", {
        name: /view evidence 1 for a timestamped public-delivery baseline/i,
      }),
    );

    expect(screen.getByRole("tab", { name: /receipts/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    const receiptsPanel = screen.getByRole("tabpanel", { name: /receipts/i });
    const selectedReceipt = within(receiptsPanel)
      .getByText(evidenceRecord!.collector)
      .closest("article");
    expect(selectedReceipt).not.toBeNull();
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.contact);
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.sourceUri);
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.summary);
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.rawSha256);
    expect(selectedReceipt).toHaveFocus();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("lets an analyst inspect graph edges and explains the large totals", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);
    fireEvent.click(screen.getByRole("tab", { name: /evidence graph/i }));
    const graphPanel = screen.getByRole("tabpanel", {
      name: /evidence graph/i,
    });

    expect(
      screen.getByRole("img", { name: /public evidence graph projection/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 3, name: "juice-shop.github.io" }),
    ).toBeInTheDocument();
    expect(screen.getByText("3,066 entities")).toBeInTheDocument();
    expect(screen.getByText("3,096 relationships")).toBeInTheDocument();
    expect(screen.getByText("release assets")).toBeInTheDocument();
    expect(screen.getByText("has-asset")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Source archive, artifact" }));
    expect(screen.getByRole("heading", { name: "Source archive" })).toBeInTheDocument();
    expect(
      screen.getByText(/no graph edge binds them to one exact commit/i),
    ).toBeInTheDocument();
    expect(within(graphPanel).getByText("artifact.supplied")).toBeInTheDocument();
    expect(
      within(graphPanel).getByRole("heading", {
        name: "Stable subject identity",
      }),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByText(
        "sha256:4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
      ),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByRole("heading", {
        name: "Latest observed facts",
      }),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByRole("heading", {
        name: "Declared collection scope",
      }),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByText(
        "Content-addressed storage + offline decomposition",
      ),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByRole("heading", { name: "Evidence timeline" }),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByRole("heading", { name: "Explicit gaps" }),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByText("Tag archive ↔ exact Git commit"),
    ).toBeInTheDocument();
    expect(
      within(graphPanel).getByText(
        /unknown or untested is not evidence that something is absent/i,
      ),
    ).toBeInTheDocument();

    const repositoryNode = screen.getByRole("button", {
      name: "juice-shop/juice-shop, repository",
    });
    repositoryNode.focus();
    fireEvent.click(repositoryNode);
    expect(repositoryNode).toHaveFocus();
    expect(
      screen.getByText(/no edge links it to the public domain/i),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Source archive, artifact" }),
    );
    const timeline = within(graphPanel)
      .getByRole("heading", { name: "Evidence timeline" })
      .closest("section");
    expect(timeline).not.toBeNull();
    const artifactTimelineEntry = within(timeline as HTMLElement)
      .getByText("artifact.supplied")
      .closest("li");
    expect(artifactTimelineEntry).not.toBeNull();
    fireEvent.click(
      within(artifactTimelineEntry as HTMLElement).getByRole("button", {
        name: "Open artifact.supplied receipt",
      }),
    );
    expect(screen.getByRole("tab", { name: /receipts/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    const artifactEvidence = juiceShopCase.evidence.find(
      (record) => record.collector === "artifact.supplied",
    );
    expect(artifactEvidence).toBeDefined();
    const receiptsPanel = screen.getByRole("tabpanel", { name: /receipts/i });
    const selectedReceipt = within(receiptsPanel)
      .getByText(artifactEvidence!.collector)
      .closest("article");
    expect(selectedReceipt).toHaveFocus();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("turns release and archive inventory into useful next-inspection signals", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);

    fireEvent.click(screen.getByRole("tab", { name: /release \+ archive/i }));
    expect(
      screen.getByRole("heading", {
        name: "Published metadata versus bytes we actually verified.",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("No commit digest")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "What the 18 published asset names reveal",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("Node 22 / Node 24 / Node 26")).toBeInTheDocument();
    expect(
      screen.getByText("Darwin x64 / Linux x64 / Windows x64"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: "Where deeper source analysis should begin",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("631")).toBeInTheDocument();
    expect(screen.getByText("frontend/angular.json")).toBeInTheDocument();
    expect(
      screen.getByText(/frozen capture parsed no manifest or source semantics/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/top 8 of 28 path groups/i)).toBeInTheDocument();
    expect(screen.getByText(/omits 107 occurrences/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /reproduce/i }));
    expect(
      screen.getByRole("heading", { name: "Rebuild the same bounded case." }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /performs one direct.*https-root retrieval.*separate verified tls probe/i,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/resurgam collect domain juice-shop.github.io/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/zero findings means zero vulnerabilities/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("labels the web result as a bounded delivery snapshot", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);
    fireEvent.click(screen.getByRole("tab", { name: /web surface/i }));

    expect(
      screen.getByRole("heading", {
        name: "A delivery snapshot—not a backend fingerprint.",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("HTTP 200")).toBeInTheDocument();
    expect(screen.getByText("0 signals")).toBeInTheDocument();
    expect(
      screen.getByText(/inconclusive result—not evidence that no framework exists/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /tls leaf is not cryptographically or session-bound to the http response/i,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Zero findings does not mean clean." }),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("pins the captured case identifiers and derived inventory facts", () => {
    expect(juiceShopCase.capturedAt).toBe("2026-08-03T13:45:20Z");
    expect(juiceShopCase.counts).toEqual({
      entities: 3_066,
      relationships: 3_096,
      observations: 5,
      findings: 0,
    });
    expect(juiceShopCase.scopedInputs).toHaveLength(3);
    expect(juiceShopCase.assessments).toHaveLength(8);
    expect(juiceShopCase.graphNodes).toHaveLength(7);
    expect(
      juiceShopCase.graphNodes.every(
        (node) =>
          node.subjectKey.length > 0 &&
          node.identityBasis.length > 0 &&
          node.latestFacts.length > 0 &&
          node.gapAssessmentIds.length > 0,
      ),
    ).toBe(true);
    for (const node of juiceShopCase.graphNodes) {
      expect(
        juiceShopCase.scopedInputs.some((scope) =>
          scope.evidenceIds.some((id) => node.evidenceIds.includes(id)),
        ),
      ).toBe(true);
      expect(
        node.gapAssessmentIds.every((id) =>
          juiceShopCase.assessments.some((assessment) => assessment.id === id),
        ),
      ).toBe(true);
    }
    expect(juiceShopCase.web.technologies).toEqual([]);
    expect(juiceShopCase.web.bodySha256).toBe(
      "4349bc4b78b66cedc80465022f3ebd1fd39e4cbcdb021afa9aeb0a347f958db4",
    );
    expect(juiceShopCase.artifact.sha256).toBe(
      "4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
    );
    expect(juiceShopCase.artifact.fileSignals[0]).toEqual({
      label: "TypeScript paths",
      count: 631,
      detail: "391 .ts + 149 .spec.ts + 91 .test.ts occurrences",
    });
    expect(juiceShopCase.release.selectedAssetSummary).toEqual({
      distributionArchiveRecords: 9,
      checksumSidecars: 9,
      publishedBytes: 1_097_687_577,
      filenameRuntimes: ["Node 22", "Node 24", "Node 26"],
      filenamePlatforms: ["Darwin x64", "Linux x64", "Windows x64"],
    });
    expect(juiceShopCase.evidence.map((record) => record.id)).toEqual([
      "observation_f64499f9ad459615c49f7bbb84cfe7fafcb0208a1d4378e88b1f2f7663d42b4f",
      "observation_df544ede32fe4bcfc73e95cf2d8155f1c0e2979986413c2cfa9dc80a0486ee45",
      "observation_40af6603d0b4156bd58d6fc0b7d60ba1a09f835e4cec16f28513c415388828c0",
      "observation_1a6752a7ef2bd04de769ec320123b3bb168f5b57136bddd30a7bf2dcde5761c2",
      "observation_195bd96f388c2db6eb11d2192a69a8d00d0ee33cc6b9e502fec5f1e9b2bf381f",
    ]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
