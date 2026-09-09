import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type ApiClient, ApiError } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type { ArtifactRecord, IntegrationsResponse } from "../../api/types";
import { IntegrationsView } from "./IntegrationsView";

const ARTIFACT = {
  id: `entity_${"a".repeat(64)}`,
  label: "shop.zip",
  sha256: "a".repeat(64),
} as ArtifactRecord;
const OTHER = { ...ARTIFACT, id: `entity_${"b".repeat(64)}`, label: "other.zip" };

const INVENTORY: IntegrationsResponse = {
  schema_version: "resurgam.dashboard.integrations.v1",
  case_slug: "review",
  artifact: { id: ARTIFACT.id, label: ARTIFACT.label, sha256: "a".repeat(64) },
  components: [
    {
      id: "component-manifest",
      name: "react",
      version: null,
      declaration: "^19",
      ecosystem: "npm",
      purl: "pkg:npm/react",
      basis: "manifest",
      source_name: "package.json",
      evidence_ids: ["evidence-manifest"],
    },
    {
      id: "component-supplied",
      name: "requests",
      version: "2.32.0",
      ecosystem: "pypi",
      purl: "pkg:pypi/requests@2.32.0",
      basis: "supplied",
      source_name: "inventory.json",
      evidence_ids: ["evidence-supplied"],
    },
  ],
  capabilities: [
    {
      id: "capability-one",
      name: "read a file",
      namespace: "host-interaction/file-system/read",
      description: "Recognized file access patterns",
      scope: "function",
      match_count: 3,
      evidence_ids: ["evidence-capa"],
      report_sha256: "f".repeat(64),
      basis: "supplied",
    },
  ],
  reports: [
    {
      id: "report-one",
      format: "cyclonedx",
      name: "inventory.json",
      sha256: "d".repeat(64),
      imported_at: "2026-09-08T00:00:00Z",
      tool_name: "Syft",
      tool_version: "1.0",
      component_count: 1,
      capability_count: 0,
      status: "complete",
      binding: "user-associated",
      gaps: ["Package presence was not checked against the file."],
      evidence_ids: ["evidence-supplied"],
    },
  ],
  counts: { components: 2, capabilities: 1, reports: 1 },
  gaps: ["Runtime behavior has not been observed."],
  truncated: { components: false, capabilities: false, reports: false },
};

function setup(
  overrides: Partial<ApiClient> = {},
  selectedArtifact: ArtifactRecord | null = ARTIFACT,
) {
  const client = {
    getIntegrations: vi.fn(async (id: string) => ({
      ...INVENTORY,
      artifact: { ...INVENTORY.artifact, id },
    })),
    getWorkflow: vi.fn(async () => ({ enabled: true })),
    importIntegrationReport: vi.fn(async () => ({})),
    downloadIntegrationExport: vi.fn(async () => new Blob(["# Review"], { type: "text/markdown" })),
    ...overrides,
  } as unknown as ApiClient;
  const onNavigate = vi.fn();
  const onRefresh = vi.fn();
  const tree = (artifact: ArtifactRecord | null) => (
    <ApiProvider client={client}>
      <IntegrationsView selectedArtifact={artifact} onNavigate={onNavigate} onRefresh={onRefresh} />
    </ApiProvider>
  );
  const result = render(tree(selectedArtifact));
  return {
    client,
    onNavigate,
    onRefresh,
    rerender: (artifact: ArtifactRecord | null) => result.rerender(tree(artifact)),
  };
}

async function ready() {
  await screen.findByRole("heading", { name: "Packages and components" });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("IntegrationsView", () => {
  it("asks for selected software without requesting another file's records", () => {
    const { client, onNavigate } = setup({}, null);
    expect(screen.getByRole("heading", { name: "Choose a file to review" })).toBeVisible();
    expect(client.getIntegrations).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Add software" }));
    expect(onNavigate).toHaveBeenCalledWith("start");
  });

  it("explains evidence basis, distinguishes declared ranges, and searches loaded records", async () => {
    const { client } = setup();
    await ready();
    expect(client.getIntegrations).toHaveBeenCalledWith(ARTIFACT.id, expect.any(AbortSignal));
    expect(screen.getByText("Listed in package information")).toBeVisible();
    expect(screen.getByText("Version requirement: ^19")).toBeVisible();
    expect(screen.getByText("Reported by an imported tool")).toBeVisible();
    expect(screen.getByText("Reported code pattern")).toBeVisible();
    expect(screen.getByText(/Its presence and use in this software/)).toBeVisible();
    expect(screen.getByText("Runtime behavior has not been observed.")).not.toBeVisible();
    fireEvent.click(screen.getByText("What remains unknown (1)"));
    expect(screen.getByText("Runtime behavior has not been observed.")).toBeVisible();
    expect(screen.getByText(/Associated with this software during import/)).toBeVisible();
    expect(screen.getByText("evidence-manifest")).not.toBeVisible();
    fireEvent.click(screen.getAllByText("Component evidence")[0] as HTMLElement);
    expect(screen.getByText("evidence-manifest")).toBeVisible();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "read a file" } });
    expect(screen.queryByRole("heading", { name: "react" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "read a file" })).toBeVisible();
    expect(screen.getByText("No component records match your search.")).toBeVisible();
  });

  it("explains lockfiles and distinguishes a recorded version from a requirement", async () => {
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        components: [
          ...INVENTORY.components,
          {
            id: "component-lockfile",
            name: "locked-package",
            version: "19.0.0",
            declaration: null,
            ecosystem: "npm",
            purl: "pkg:npm/locked-package@19.0.0",
            basis: "lockfile" as const,
            source_name: "package-lock.json",
            evidence_ids: ["evidence-lockfile"],
          },
        ],
        counts: { ...INVENTORY.counts, components: 3 },
      })),
    });
    await ready();
    expect(screen.getByText("Version recorded in a lockfile")).toBeVisible();
    expect(screen.getByText(/A lockfile records the package versions selected/)).toBeVisible();
    expect(screen.getByText("Recorded version: 19.0.0 · JavaScript package (npm)")).toBeVisible();
    expect(screen.getByText("Exact version not recorded · JavaScript package (npm)")).toBeVisible();
    expect(screen.getByText(/A package may appear in more than one source/)).toBeVisible();
  });

  it("presents reported patterns with uncertainty and keeps original technical evidence expandable", async () => {
    const ruleName = "custom rule for unusual data processing";
    const description = "A raw scanner description that does not prove runtime behavior.";
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        capabilities: INVENTORY.capabilities.map((item) => ({
          ...item,
          name: ruleName,
          description,
        })),
      })),
    });
    await ready();
    const row = screen.getByRole("heading", { name: ruleName }).closest("li");
    expect(row).not.toBeNull();
    const capability = within(row as HTMLElement);
    expect(capability.getByText("Reported code pattern")).toBeVisible();
    expect(capability.getByText(/Actual behavior has not been verified here/)).toBeVisible();
    expect(capability.getByText(/does the reported pattern fit what you expect/)).toBeVisible();
    expect(capability.getByText(description)).not.toBeVisible();
    expect(capability.getByText("Reported matches")).not.toBeVisible();
    expect(capability.getByText("function")).not.toBeVisible();
    fireEvent.click(capability.getByText("Capability evidence"));
    expect(capability.getByText(description)).toBeVisible();
    expect(capability.getByText("Original rule name")).toBeVisible();
    expect(capability.getByText("3")).toBeVisible();
    expect(capability.getByText("host-interaction/file-system/read")).toBeVisible();
    expect(capability.getByText("f".repeat(64))).toBeVisible();
    expect(capability.getByText("evidence-capa")).toBeVisible();
    fireEvent.change(screen.getByRole("searchbox"), {
      target: { value: "raw scanner description" },
    });
    expect(screen.getByRole("heading", { name: ruleName })).toBeVisible();
  });

  it("shows omissions and renders hostile report content as plain text", async () => {
    const hostile = '<img src=x onerror="alert(1)">';
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        components: INVENTORY.components.slice(0, 1).map((item) => ({ ...item, name: hostile })),
        truncated: { ...INVENTORY.truncated, components: true },
      })),
    });
    await ready();
    expect(screen.getByRole("heading", { name: hostile })).toBeVisible();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(screen.getByText(/Search covers the loaded records/)).toBeVisible();
  });

  it("keeps partial import status visible while putting full report gaps in details", async () => {
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        reports: INVENTORY.reports.map((report) => ({
          ...report,
          status: "partial",
          gaps: ["One unsupported package record was skipped."],
        })),
      })),
    });
    await ready();
    expect(screen.getByText("Partial import")).toBeVisible();
    expect(screen.getByText(/Some report content could not be included/)).toBeVisible();
    expect(screen.getByText("One unsupported package record was skipped.")).not.toBeVisible();
    fireEvent.click(screen.getByText("Report details"));
    expect(screen.getByText("One unsupported package record was skipped.")).toBeVisible();
  });

  it("distinguishes an attached capa report with zero matches from a missing report", async () => {
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        capabilities: [],
        counts: { ...INVENTORY.counts, capabilities: 0 },
        reports: INVENTORY.reports.map((report) => ({
          ...report,
          format: "capa" as const,
          component_count: 0,
          capability_count: 0,
        })),
      })),
    });
    await ready();
    expect(
      screen.getByText(/A capa report is attached, with no capability matches recorded/),
    ).toBeVisible();
    expect(
      screen.getByText(/does not establish that the software has no capabilities/),
    ).toBeVisible();
    expect(screen.queryByText(/No capability report is available/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "unmatched term" } });
    expect(screen.getByText("No capability records match your search.")).toBeVisible();
  });

  it("explains that no report means the capability check has not been done here", async () => {
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        capabilities: [],
        counts: { ...INVENTORY.counts, capabilities: 0 },
      })),
    });
    await ready();
    expect(
      screen.getByText(/Code patterns have not been checked through this workflow/),
    ).toBeVisible();
    expect(screen.queryByText(/A capa report is attached/)).not.toBeInTheDocument();
  });

  it("imports an explicitly selected format for the current file and refreshes the inventory", async () => {
    const { client, onRefresh } = setup();
    await ready();
    fireEvent.change(screen.getByLabelText("Report format"), { target: { value: "capa" } });
    expect(screen.getByText(/SHA-256 fingerprint must match/)).toBeVisible();
    const file = new File(['{"meta":{}}'], "capabilities.json", { type: "application/json" });
    fireEvent.change(screen.getByLabelText("JSON report · up to 4 MiB"), {
      target: { files: [file] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import report for this software" }));
    await waitFor(() =>
      expect(client.importIntegrationReport).toHaveBeenCalledWith(
        ARTIFACT.id,
        "capa",
        file,
        expect.any(AbortSignal),
      ),
    );
    expect(await screen.findByText(/Report imported for shop.zip/)).toBeVisible();
    expect(onRefresh).toHaveBeenCalledOnce();
    expect(screen.getByRole("button", { name: "Import report for this software" })).toBeDisabled();
  });

  it("blocks empty and oversized reports before upload", async () => {
    const { client } = setup();
    await ready();
    for (const file of [
      new File([], "empty.json"),
      new File([new Uint8Array(4 * 1024 * 1024 + 1)], "large.json"),
    ]) {
      fireEvent.change(screen.getByLabelText("JSON report · up to 4 MiB"), {
        target: { files: [file] },
      });
      expect(screen.getByRole("alert")).toHaveTextContent("no larger than 4 MiB");
      expect(
        screen.getByRole("button", { name: "Import report for this software" }),
      ).toBeDisabled();
    }
    expect(client.importIntegrationReport).not.toHaveBeenCalled();
  });

  it("explains malformed report errors without claiming an import succeeded", async () => {
    const { onRefresh } = setup({
      importIntegrationReport: vi.fn(async () => {
        throw new ApiError("The report is not valid CycloneDX JSON.", 400, "invalid_report");
      }),
    });
    await ready();
    fireEvent.change(screen.getByLabelText("JSON report · up to 4 MiB"), {
      target: { files: [new File(["not JSON"], "report.json")] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import report for this software" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("not valid CycloneDX JSON");
    expect(onRefresh).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Import report for this software" })).toBeEnabled();
  });

  it("clears the previous file's draft and ignores a late import after selection changes", async () => {
    let finish: ((value: unknown) => void) | undefined;
    const importReport = vi.fn(
      (_id: string, _format: string, _file: File, _signal?: AbortSignal) =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    const { rerender, onRefresh } = setup({ importIntegrationReport: importReport });
    await ready();
    fireEvent.change(screen.getByLabelText("JSON report · up to 4 MiB"), {
      target: { files: [new File(["{}"], "first.json")] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import report for this software" }));
    await waitFor(() => expect(importReport).toHaveBeenCalledOnce());
    rerender(OTHER);
    await ready();
    expect(importReport.mock.calls[0]?.[3]?.aborted).toBe(true);
    expect(screen.getByRole("button", { name: "Import report for this software" })).toBeDisabled();
    expect((screen.getByLabelText("JSON report · up to 4 MiB") as HTMLInputElement).value).toBe("");
    await act(async () => finish?.({}));
    expect(onRefresh).not.toHaveBeenCalled();
    expect(screen.queryByText(/Report imported/)).not.toBeInTheDocument();
  });

  it("rejects inventory for a different artifact and disables actions", async () => {
    setup({
      getIntegrations: vi.fn(async () => ({
        ...INVENTORY,
        artifact: { ...INVENTORY.artifact, id: OTHER.id },
      })),
    });
    expect(await screen.findByText(/inventory belongs to another file/)).toBeVisible();
    expect(screen.queryByRole("heading", { name: "react" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download review report" })).toBeDisabled();
  });

  it("allows authenticated downloads in a session with imports disabled", async () => {
    const createObjectURL = vi.fn(() => "blob:review-download");
    const revokeObjectURL = vi.fn();
    const NativeURL = URL;
    vi.stubGlobal(
      "URL",
      class extends NativeURL {
        static createObjectURL = createObjectURL;
        static revokeObjectURL = revokeObjectURL;
      },
    );
    let downloadedName: string | undefined;
    let downloadedHref: string | undefined;
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadedName = this.download;
      downloadedHref = this.href;
    });
    const { client, rerender } = setup({
      getWorkflow: vi.fn(async () => ({ enabled: false })) as unknown as ApiClient["getWorkflow"],
    });
    await ready();
    expect(screen.getByLabelText("JSON report · up to 4 MiB")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Download review report" }));
    await waitFor(() => expect(downloadedName).toBe("shop.zip-review.md"));
    expect(downloadedHref).toBe("blob:review-download");
    expect(client.downloadIntegrationExport).toHaveBeenCalledWith(
      ARTIFACT.id,
      "markdown",
      expect.any(AbortSignal),
    );
    expect(createObjectURL).toHaveBeenCalledOnce();
    rerender(OTHER);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:review-download");
  });

  it("explains an expired session when a download fails", async () => {
    setup({
      downloadIntegrationExport: vi.fn(async () => {
        throw new ApiError("Unauthorized", 401);
      }),
    });
    await ready();
    fireEvent.click(screen.getByRole("button", { name: "Download component list" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("session has expired");
  });
});
