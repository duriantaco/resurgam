import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type { ComparisonRecord, PageEnvelope } from "../../api/types";
import { DecisionsView } from "./DecisionsView";

const NEXT_COMMAND = "resurgam verify --case demo --comparison comparison_abc";
const REPORT_SHA256 = "8".repeat(64);
const BASELINE_EVIDENCE_ID = `observation_${"1".repeat(64)}`;
const CHANGE_EVIDENCE_ID = `observation_${"9".repeat(64)}`;

const COMPARISON: ComparisonRecord = {
  id: `comparison_${"a".repeat(64)}`,
  report_sha256: REPORT_SHA256,
  label: "Widget 1.0 → 1.1",
  question: "Did the candidate change the shipped dependency set?",
  question_status: "context-only",
  created_at: "2026-08-04T08:00:00Z",
  status: "partial",
  baseline: {
    artifact_id: `entity_${"b".repeat(64)}`,
    analysis_id: `entity_${"c".repeat(64)}`,
    label: "widget-1.0.tar.gz",
    sha256: "1".repeat(64),
    result_sha256: "2".repeat(64),
    evidence_ids: [BASELINE_EVIDENCE_ID],
    observed_at: "2026-08-03T08:00:00Z",
  },
  candidate: {
    artifact_id: `entity_${"d".repeat(64)}`,
    analysis_id: `entity_${"e".repeat(64)}`,
    label: "widget-1.1.tar.gz",
    sha256: "3".repeat(64),
    result_sha256: "4".repeat(64),
    evidence_ids: [],
    observed_at: null,
  },
  disposition: {
    status: "no-observed-field-delta",
    summary: "No dependency field delta was observed in the compared manifests.",
    caveat: "Runtime loading and behavior were outside this comparison.",
  },
  dimensions: [
    {
      id: "composition",
      label: "Declared composition",
      change_status: "no-observed-change",
      coverage_status: "complete",
      counts: { added: 0, removed: 0, modified: 0 },
      evidence_ids: [`observation_${"f".repeat(64)}`],
      methodology: {
        status: "comparable",
        baseline: {
          sha256: "5".repeat(64),
          analyzers: [
            {
              name: "resurgam.ecosystem-manifest",
              version: "2",
              tool_sha256: "6".repeat(64),
              limits_sha256: "7".repeat(64),
            },
          ],
          truncated: false,
        },
        candidate: {
          sha256: "5".repeat(64),
          analyzers: [
            {
              name: "resurgam.ecosystem-manifest",
              version: "2",
              tool_sha256: "6".repeat(64),
              limits_sha256: "7".repeat(64),
            },
          ],
          truncated: false,
        },
      },
      gaps: [],
    },
    {
      id: "behavior",
      label: "Runtime behavior",
      change_status: "not-compared",
      coverage_status: "unavailable",
      counts: { added: 0, removed: 0, modified: 0 },
      evidence_ids: [],
      methodology: { status: "not-run", baseline: null, candidate: null },
      gaps: ["No executable corpus was run."],
    },
  ],
  changes: [
    {
      id: "change-script",
      dimension: "package scripts",
      kind: "modified",
      subject: {
        kind: "package-manifest",
        key: "package.json",
        label: "root package.json",
      },
      before: { script: "node old.js", marker: '<img src=x onerror="alert(1)">' },
      after: { script: "node new.js" },
      evidence_ids: [CHANGE_EVIDENCE_ID],
    },
  ],
  change_counts: { observed: 3, retained: 1, retained_serialized_bytes: 512 },
  verification: null,
  next_steps: [
    {
      capability: "behavior.differential",
      reason: "Test whether the same interface produces the same outputs.",
      command: NEXT_COMMAND,
    },
  ],
  truncated: { dimensions: false, changes: true, next_steps: false },
};

function page(items: readonly ComparisonRecord[]): PageEnvelope<ComparisonRecord> {
  return {
    schema_version: "resurgam.dashboard.comparisons-page.v1",
    case_slug: "demo",
    items,
    page: { limit: 10, returned: items.length, next_cursor: null },
  };
}

afterEach(cleanup);

describe("DecisionsView", () => {
  it("puts supplied compatibility differences before static change explanations", async () => {
    const client = {
      getComparisons: vi.fn(async () =>
        page([
          {
            ...COMPARISON,
            verification: {
              status: "differences-reported",
              reports: [],
              total_reports: 6,
              truncated: true,
            },
          },
        ]),
      ),
      getWorkflow: vi.fn(async () => ({ enabled: false })),
    } as unknown as ApiClient;
    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );
    const outcome = await screen.findByRole("heading", {
      name: "Supplied tests report different results",
    });
    const changes = screen.getByRole("heading", { name: "What changed and what to check" });
    expect(
      outcome.compareDocumentPosition(changes) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
  it("reloads attached reports after an import and loads workflow availability once", async () => {
    const attached: ComparisonRecord = {
      ...COMPARISON,
      verification: { status: "not-tested", reports: [], total_reports: 0, truncated: false },
    };
    const client = {
      getComparisons: vi
        .fn()
        .mockResolvedValueOnce(page([COMPARISON]))
        .mockResolvedValue(page([attached])),
      getWorkflow: vi.fn(async () => ({ enabled: true })),
      importVerificationReport: vi.fn(async () => ({})),
    } as unknown as ApiClient;
    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );
    await screen.findByRole("heading", { name: COMPARISON.label });
    fireEvent.click(screen.getByText("Add a compatibility report"));
    await waitFor(() => expect(screen.getByLabelText("Verification JSON report")).toBeEnabled());
    const file = new File(["{}"], "verification.json");
    fireEvent.change(screen.getByLabelText("Verification JSON report"), {
      target: { files: [file] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import report" }));
    expect(
      await screen.findByRole("heading", { name: "No test cases were reported" }),
    ).toBeVisible();
    expect(client.getComparisons).toHaveBeenCalledTimes(2);
    expect(client.getWorkflow).toHaveBeenCalledOnce();
    expect(screen.getByRole("status")).toHaveTextContent(
      `Compatibility report attached to ${COMPARISON.label}`,
    );
  });

  it("keeps comparison reading available if workflow availability fails", async () => {
    const client = {
      getComparisons: vi.fn(async () => page([COMPARISON])),
      getWorkflow: vi.fn(async () => {
        throw new Error("unavailable");
      }),
    } as unknown as ApiClient;
    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );
    expect(await screen.findByRole("heading", { name: COMPARISON.label })).toBeVisible();
    expect(await screen.findByRole("button", { name: "Retry import availability" })).toBeVisible();
    fireEvent.click(screen.getByText("Add a compatibility report"));
    expect(screen.getByLabelText("Verification JSON report")).toBeDisabled();
  });

  it("aborts an in-progress import when its comparison page is replaced", async () => {
    let resolve: (value: unknown) => void = () => {};
    let signal: AbortSignal | undefined;
    const client = {
      getComparisons: vi
        .fn()
        .mockResolvedValueOnce({
          ...page([COMPARISON]),
          page: { limit: 10, returned: 1, next_cursor: "next" },
        })
        .mockResolvedValue(page([])),
      getWorkflow: vi.fn(async () => ({ enabled: true })),
      importVerificationReport: vi.fn((_id: string, _file: File, incoming: AbortSignal) => {
        signal = incoming;
        return new Promise((done) => {
          resolve = done;
        });
      }),
    } as unknown as ApiClient;
    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );
    await screen.findByRole("heading", { name: COMPARISON.label });
    fireEvent.click(screen.getByText("Add a compatibility report"));
    await waitFor(() => expect(screen.getByLabelText("Verification JSON report")).toBeEnabled());
    fireEvent.change(screen.getByLabelText("Verification JSON report"), {
      target: { files: [new File(["{}"], "report.json")] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import report" }));
    fireEvent.click(screen.getByRole("button", { name: /next/i }));
    await screen.findByText("No release comparison has been published");
    expect(signal?.aborted).toBe(true);
    await act(async () => resolve({}));
    expect(client.getComparisons).toHaveBeenCalledTimes(2);
    expect(screen.queryByText(/Compatibility report attached/)).not.toBeInTheDocument();
  });

  it("renders an evidence-scoped comparison without implying safety or verification", async () => {
    const client = {
      getComparisons: vi.fn(async () => page([COMPARISON])),
      getWorkflow: vi.fn(async () => ({ enabled: true })),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { name: "Release comparisons" })).toBeVisible();
    expect(await screen.findByRole("heading", { name: COMPARISON.label })).toBeVisible();
    expect(screen.getByRole("heading", { name: "Package commands changed" })).toBeVisible();
    expect(screen.getByText(/If your setup or build calls these commands/)).toBeVisible();
    expect(screen.getByLabelText("Immutable comparison identifiers")).not.toBeVisible();
    expect(screen.getByText(CHANGE_EVIDENCE_ID)).not.toBeVisible();
    fireEvent.click(screen.getByText(/Before, after, and evidence/));
    fireEvent.click(screen.getByText("Compared files, analysis scope, and publication details"));
    expect(screen.getByLabelText("Immutable comparison identifiers")).toBeVisible();
    expect(screen.getByText(REPORT_SHA256)).toBeVisible();
    expect(screen.getByText(COMPARISON.id)).toBeVisible();
    expect(screen.getByText(BASELINE_EVIDENCE_ID)).toBeVisible();
    expect(screen.getByText(CHANGE_EVIDENCE_ID)).toBeVisible();
    expect(screen.getByText(COMPARISON.baseline.label)).toBeVisible();
    expect(screen.getByText(COMPARISON.candidate.label)).toBeVisible();
    expect(screen.getByText("No scoped field delta observed")).toBeVisible();
    expect(screen.getByText(/does not answer the free-text review context/i)).toBeVisible();
    expect(screen.getByText("Comparable methodology")).toBeVisible();
    expect(screen.getAllByText("resurgam.ecosystem-manifest 2")).toHaveLength(2);
    expect(screen.getByText("Methodology not run")).toBeVisible();
    expect(screen.getByText(/512 B serialized/i)).toBeVisible();
    expect(screen.getByText(/dimension remains unknown/i)).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Compatibility has not been checked here" }),
    ).toBeVisible();
    expect(screen.getByText("No executable corpus was run.")).toBeVisible();
    expect(screen.getByText(NEXT_COMMAND)).toBeVisible();
    expect(screen.getByText(/additional changes were omitted/i)).toBeVisible();
    expect(screen.getByText(/<img src=x onerror/)).toBeVisible();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(client.getComparisons).toHaveBeenCalledWith(
      { limit: 10, cursor: null },
      expect.any(AbortSignal),
    );
  });

  it("states that an absent publication is not a clean result", async () => {
    const client = {
      getComparisons: vi.fn(async () => page([])),
      getWorkflow: vi.fn(async () => ({ enabled: false })),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <DecisionsView />
      </ApiProvider>,
    );

    const emptyState = await screen.findByText("No release comparison has been published");
    expect(emptyState).toBeVisible();
    expect(
      within(emptyState.closest("div") as HTMLElement).getByText(/not a clean result/i),
    ).toBeVisible();
  });
});
