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

  it("opens with an understandable, confidence-labelled public investigation", () => {
    const { container } = render(<DemoWorkbench investigation={juiceShopCase} />);

    expect(
      container.querySelector('[data-demo="public-investigation-demo"]'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", {
        name: /what can public delivery evidence and a github-generated archive for an official tag establish about owasp juice shop/i,
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("juice-shop.github.io")).toBeInTheDocument();
    expect(
      screen.getByText(/emitted no technology inference and no vulnerability finding/i),
    ).toBeInTheDocument();
    expect(screen.getByText("Case: juice-shop-public")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Web surface" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    const webTab = screen.getByRole("tab", { name: "Web surface" });
    webTab.focus();
    fireEvent.keyDown(webTab, { key: "ArrowRight" });
    const releaseTab = screen.getByRole("tab", {
      name: "Release & source archive",
    });
    expect(releaseTab).toHaveFocus();
    expect(releaseTab).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(releaseTab, { key: "Home" });
    expect(webTab).toHaveFocus();
    expect(webTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("HTTP 200")).toBeInTheDocument();
    expect(screen.getAllByText("Observed")).not.toHaveLength(0);
    expect(screen.queryByText("Inferred")).not.toBeInTheDocument();
    expect(screen.getByText("Not proven")).toBeInTheDocument();
    expect(
      screen.getByText(/no framework or platform technology signal met/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/resurgam emitted zero findings in this case/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("follows a displayed claim to the exact supporting evidence receipt", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);

    const claimHeading = screen.getByRole("heading", {
      name: "The documentation root returned HTTP 200 at capture time",
    });
    const claim = claimHeading.closest("article");
    const claimRecord = juiceShopCase.claims.find(
      (record) => record.title === claimHeading.textContent,
    );
    const evidenceRecord = juiceShopCase.evidence.find((record) =>
      claimRecord?.evidenceIds.includes(record.id),
    );
    expect(claim).not.toBeNull();
    expect(evidenceRecord).toBeDefined();
    fireEvent.click(
      within(claim as HTMLElement).getByRole("button", {
        name: `View evidence for ${claimHeading.textContent}`,
      }),
    );

    expect(screen.getByRole("tab", { name: "Evidence receipts" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    const selectedReceipt = screen
      .getByText(evidenceRecord!.collector)
      .closest("article");
    expect(selectedReceipt).not.toBeNull();
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.sourceUri);
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.summary);
    expect(selectedReceipt).toHaveTextContent(evidenceRecord!.rawSha256);
    expect(selectedReceipt).toHaveFocus();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("lets an analyst inspect graph nodes with pointer and keyboard controls", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);
    fireEvent.click(screen.getByRole("tab", { name: "Evidence graph" }));

    expect(
      screen.getByRole("img", { name: /public evidence graph projection/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "juice-shop.github.io" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Source archive, artifact" }));
    expect(screen.getByRole("heading", { name: "Source archive" })).toBeInTheDocument();
    expect(screen.getByText(/no graph edge binds them to one exact commit/i)).toBeInTheDocument();
    expect(screen.getByText("artifact.supplied")).toBeInTheDocument();

    const repositoryNode = screen.getByRole("button", {
      name: "juice-shop/juice-shop, repository",
    });
    repositoryNode.focus();
    expect(repositoryNode).toHaveFocus();
    fireEvent.click(repositoryNode);
    expect(
      screen.getByRole("heading", { name: "juice-shop/juice-shop" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/no edge links it to the documentation domain/i)).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("distinguishes release metadata from supplied source bytes and states boundaries", () => {
    render(<DemoWorkbench investigation={juiceShopCase} />);

    fireEvent.click(
      screen.getByRole("tab", { name: "Release & source archive" }),
    );
    expect(
      screen.getByRole("heading", {
        name: "Release metadata versus supplied source bytes",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("No commit-digest edge")).toBeInTheDocument();
    expect(
      screen.getByText("juice-shop-v20.1.1-source.tar.gz"),
    ).toBeInTheDocument();
    expect(screen.getByText("1,715")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Reproduce" }));
    expect(
      screen.getByRole("heading", { name: "Rebuild the case from public inputs" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/resurgam collect domain juice-shop.github.io/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/owasp's intentionally insecure project attribution is external context/i),
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("pins the captured case identifiers and exact source digest", () => {
    expect(juiceShopCase.capturedAt).toBe("2026-08-03T13:45:20Z");
    expect(juiceShopCase.counts).toEqual({
      entities: 3_066,
      relationships: 3_096,
      observations: 5,
      findings: 0,
    });
    expect(juiceShopCase.web.technologies).toEqual([]);
    expect(juiceShopCase.web.bodySha256).toBe(
      "4349bc4b78b66cedc80465022f3ebd1fd39e4cbcdb021afa9aeb0a347f958db4",
    );
    expect(juiceShopCase.artifact.sha256).toBe(
      "4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
    );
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
