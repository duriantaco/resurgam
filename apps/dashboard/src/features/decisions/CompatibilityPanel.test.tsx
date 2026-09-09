import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type { CompatibilityReport, CompatibilitySummary } from "../../api/types";
import { CompatibilityPanel } from "./CompatibilityPanel";

const REPORT: CompatibilityReport = {
  id: "report-first",
  sha256: "a".repeat(64),
  imported_at: "2026-09-09T04:00:00Z",
  evidence_ids: ["observation-reported"],
  cases: 2,
  matched: 1,
  mismatched: 1,
  policy: {
    compare_stdout: true,
    compare_stderr: false,
    compare_exit: true,
    compare_filesystem: false,
    structured_json: true,
    require_raw_stdout_when_json: false,
  },
  examples: [
    {
      case_id: "missing-config",
      input: { config: null },
      differences: [{ dimension: "exit_code", before: 0, after: 1 }],
    },
  ],
  examples_truncated: false,
};

function summary(
  reports: readonly CompatibilityReport[],
  status: CompatibilitySummary["status"] = "differences-reported",
): CompatibilitySummary {
  return { status, reports, total_reports: reports.length, truncated: false };
}

function mount(
  verification: CompatibilitySummary | null,
  enabled = false,
  client = {} as ApiClient,
) {
  const onImported = vi.fn();
  const element = (comparisonId: string, api = client) => (
    <ApiProvider client={api}>
      <CompatibilityPanel
        comparisonId={comparisonId}
        verification={verification}
        importEnabled={enabled}
        onImported={onImported}
      />
    </ApiProvider>
  );
  return { ...render(element("comparison-first")), onImported, element };
}

function chooseReport() {
  fireEvent.click(screen.getByText("Add a compatibility report"));
  const file = new File(["{}"], "verification.json", { type: "application/json" });
  fireEvent.change(screen.getByLabelText("Verification JSON report"), {
    target: { files: [file] },
  });
  return file;
}

afterEach(cleanup);

describe("compatibility results", () => {
  it("shows a real report-shaped configuration difference and readable process results immediately", () => {
    const termination = {
      kind: "exit",
      exit_code: 0,
      signal: null,
      signal_name: null,
      timed_out: false,
      oom_killed: false,
      ambiguous: false,
    };
    mount(
      summary([
        {
          ...REPORT,
          examples: [
            {
              case_id: "default-timeout",
              input: {},
              differences: [
                {
                  dimension: "structured_output",
                  before: { timeout: 30 },
                  after: { error: "timeout is required" },
                },
                {
                  dimension: "termination",
                  before: termination,
                  after: { ...termination, exit_code: 2 },
                },
              ],
            },
          ],
        },
      ]),
    );
    expect(screen.getByText("Case default-timeout")).toBeVisible();
    expect(screen.getByText("Exited with code 0")).toBeVisible();
    expect(screen.getByText("Exited with code 2")).toBeVisible();
    expect(screen.getByText("timeout", { selector: "dt" })).toBeVisible();
    expect(screen.getByText("30", { selector: "dd" })).toBeVisible();
    expect(screen.getByText("error", { selector: "dt" })).toBeVisible();
    expect(screen.getByText("timeout is required", { selector: "dd" })).toBeVisible();
    const exact = screen.getByText(/"exit_code": 2/);
    expect(exact).not.toBeVisible();
    fireEvent.click(
      within(exact.closest("details") as HTMLElement).getByText("Exact reported value"),
    );
    expect(exact).toBeVisible();
    expect(screen.queryByText(/missing configuration caused/)).not.toBeInTheDocument();
  });

  it.each([
    [{ exit_code: 137, timed_out: true }, "Timed out"],
    [{ exit_code: 137, oom_killed: true }, "Reported out-of-memory termination"],
    [{ exit_code: 137, signal: 9, signal_name: "SIGKILL" }, "Terminated by signal 9 (SIGKILL)"],
    [{ exit_code: 137, ambiguous: true }, "Process status is ambiguous"],
  ])(
    "keeps unusual termination explicit without calling it a normal exit",
    (termination, expected) => {
      mount(
        summary([
          {
            ...REPORT,
            examples: [
              {
                case_id: "process-state",
                input: {},
                differences: [
                  { dimension: "termination", before: { exit_code: 0 }, after: termination },
                ],
              },
            ],
          },
        ]),
      );
      expect(screen.getByText(expected)).toBeVisible();
      expect(screen.queryByText("Exited with code 137")).not.toBeInTheDocument();
    },
  );

  it("keeps later differing cases under a disclosure and falls back to exact JSON for nested output", () => {
    mount(
      summary([
        {
          ...REPORT,
          examples: [
            REPORT.examples[0] as CompatibilityReport["examples"][number],
            {
              case_id: "nested-output",
              input: { nested: true },
              differences: [
                {
                  dimension: "structured_output",
                  before: { config: { timeout: 30 } },
                  after: [1, 2],
                },
              ],
            },
          ],
        },
      ]),
    );
    expect(screen.getByText("Case missing-config")).toBeVisible();
    expect(screen.getByText("Case nested-output")).not.toBeVisible();
    fireEvent.click(screen.getByText("More differing inputs and results"));
    expect(screen.getByText("Case nested-output")).toBeVisible();
    expect(screen.getByText(/"timeout": 30/)).toBeVisible();
  });
  it("shows supplied differences, the unchecked dimensions, and exact example evidence on demand", () => {
    mount(summary([REPORT]));
    expect(
      screen.getByRole("heading", { name: "Supplied tests report different results" }),
    ).toBeVisible();
    expect(screen.getByText("1 matched")).toBeVisible();
    expect(screen.getByText("1 differed")).toBeVisible();
    expect(screen.getByText(/Error output, File changes/)).toBeVisible();
    expect(screen.getByText(/formatting differences may be ignored/)).toBeVisible();
    expect(
      screen.getByText(/producer and results have not been independently verified/),
    ).toBeVisible();
    expect(screen.getByText("Case missing-config")).toBeVisible();
    expect(screen.getByText("Exit status")).toBeVisible();
    expect(screen.getByText('"config": null', { exact: false })).toBeVisible();
    fireEvent.click(screen.getByText("Report source and evidence"));
    expect(screen.getByText(REPORT.sha256)).toBeVisible();
    expect(screen.getByText("observation-reported")).toBeVisible();
  });

  it("preserves reported failures when another attached report matches", () => {
    mount(
      summary([
        REPORT,
        { ...REPORT, id: "report-second", matched: 2, mismatched: 0, examples: [] },
      ]),
    );
    expect(
      screen.getByRole("heading", { name: "Supplied tests report different results" }),
    ).toBeVisible();
    expect(
      within(screen.getByLabelText("Supplied report 1")).getByText("1 differed"),
    ).toBeVisible();
    expect(within(screen.getByLabelText("Supplied report 2")).getByText("2 matched")).toBeVisible();
  });

  it("honors a failure outside the bounded report preview", () => {
    mount({
      ...summary([{ ...REPORT, matched: 2, mismatched: 0, examples: [] }]),
      total_reports: 6,
      truncated: true,
    });
    expect(
      screen.getByRole("heading", { name: "Supplied tests report different results" }),
    ).toBeVisible();
    expect(screen.getByText(/Showing 1 of 6 attached reports/)).toBeVisible();
  });

  it("limits matching results to reported inputs and enabled checks", () => {
    mount(summary([{ ...REPORT, matched: 2, mismatched: 0, examples: [] }], "matches-reported"));
    expect(
      screen.getByRole("heading", { name: "Supplied tests report matching results" }),
    ).toBeVisible();
    expect(screen.getByText(/Other inputs and unchecked behavior remain untested/)).toBeVisible();
    expect(screen.queryByText(/passed|equivalent|approved/i)).not.toBeInTheDocument();
  });

  it("distinguishes an empty test report from a matching test report", () => {
    mount(
      summary([{ ...REPORT, cases: 0, matched: 0, mismatched: 0, examples: [] }], "not-tested"),
    );
    expect(screen.getByRole("heading", { name: "No test cases were reported" })).toBeVisible();
    expect(screen.queryByText("0 matched")).not.toBeInTheDocument();
    expect(screen.queryByText("Matches reported")).not.toBeInTheDocument();
  });

  it("does not present cases with every check disabled as matches", () => {
    mount(
      summary(
        [
          {
            ...REPORT,
            matched: 2,
            mismatched: 0,
            examples: [],
            policy: {
              ...REPORT.policy,
              compare_stdout: false,
              compare_stderr: false,
              compare_exit: false,
              compare_filesystem: false,
            },
          },
        ],
        "not-tested",
      ),
    );
    expect(
      screen.getByRole("heading", { name: "No compatibility checks were enabled" }),
    ).toBeVisible();
    expect(screen.getByText(/They do not establish matching behavior/)).toBeVisible();
    expect(screen.queryByText("2 matched")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "No test cases were reported" }),
    ).not.toBeInTheDocument();
  });

  it("does not claim the entire history has no cases from a truncated empty preview", () => {
    mount({
      ...summary([{ ...REPORT, cases: 0, matched: 0, mismatched: 0, examples: [] }], "not-tested"),
      total_reports: 6,
      truncated: true,
    });
    expect(
      screen.getByRole("heading", { name: "No compatibility result is established" }),
    ).toBeVisible();
  });

  it("shows readable output directly and explains encoded binary output before its bytes", () => {
    mount(
      summary([
        {
          ...REPORT,
          examples: [
            {
              case_id: "binary-output",
              input: "sample",
              differences: [
                {
                  dimension: "stdout",
                  before: { text: "Readable output" },
                  after: { base64: "/wA=" },
                },
              ],
            },
          ],
        },
      ]),
    );
    expect(screen.getByText("Standard output")).toBeVisible();
    expect(screen.getByText("Readable output")).toBeVisible();
    expect(screen.getByText("Reported as binary output (Base64).")).toBeVisible();
    expect(screen.getByText("/wA=")).not.toBeVisible();
    fireEvent.click(screen.getByText("Encoded output bytes"));
    expect(screen.getByText("/wA=")).toBeVisible();
  });

  it("distinguishes no report and prevents imports when case editing is disabled", () => {
    mount(null);
    expect(
      screen.getByRole("heading", { name: "Compatibility has not been checked here" }),
    ).toBeVisible();
    fireEvent.click(screen.getByText("Add a compatibility report"));
    expect(screen.getByLabelText("Verification JSON report")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Import report" })).toBeDisabled();
  });

  it("submits only on demand, blocks duplicate submissions, and refreshes after success", async () => {
    let resolve: (value: unknown) => void = () => {};
    const importReport = vi.fn(
      () =>
        new Promise((done) => {
          resolve = done;
        }),
    );
    const { onImported } = mount(null, true, {
      importVerificationReport: importReport,
    } as unknown as ApiClient);
    expect(importReport).not.toHaveBeenCalled();
    const file = chooseReport();
    fireEvent.click(screen.getByRole("button", { name: "Import report" }));
    fireEvent.submit(
      screen.getByLabelText("Verification JSON report").closest("form") as HTMLFormElement,
    );
    expect(importReport).toHaveBeenCalledExactlyOnceWith(
      "comparison-first",
      file,
      expect.any(AbortSignal),
    );
    expect(screen.getByRole("button", { name: "Importing report…" })).toBeDisabled();
    await act(async () => resolve({}));
    expect(onImported).toHaveBeenCalledOnce();
    expect(screen.getByRole("button", { name: "Import report" })).toBeDisabled();
  });

  it("preserves the selected file and presents a rejected hash binding for correction", async () => {
    const importReport = vi.fn(async () => {
      throw new Error("Candidate SHA-256 does not match this comparison.");
    });
    const { onImported } = mount(null, true, {
      importVerificationReport: importReport,
    } as unknown as ApiClient);
    chooseReport();
    fireEvent.click(screen.getByRole("button", { name: "Import report" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Candidate SHA-256 does not match");
    expect(screen.getByRole("button", { name: "Import report" })).toBeEnabled();
    expect(onImported).not.toHaveBeenCalled();
  });

  it.each(["comparison", "client", "unmount"])(
    "aborts an old import and ignores its completion after changing %s",
    async (change) => {
      let resolve: (value: unknown) => void = () => {};
      let signal: AbortSignal | undefined;
      const client = {
        importVerificationReport: vi.fn((_id, _file, received: AbortSignal) => {
          signal = received;
          return new Promise((done) => {
            resolve = done;
          });
        }),
      } as unknown as ApiClient;
      const view = mount(null, true, client);
      chooseReport();
      fireEvent.click(screen.getByRole("button", { name: "Import report" }));
      if (change === "unmount") view.unmount();
      else
        view.rerender(
          view.element(
            change === "comparison" ? "comparison-next" : "comparison-first",
            change === "client" ? { ...client } : client,
          ),
        );
      expect(signal?.aborted).toBe(true);
      await act(async () => resolve({}));
      expect(view.onImported).not.toHaveBeenCalled();
      if (change !== "unmount")
        expect(screen.getByRole("button", { name: "Import report" })).toBeDisabled();
    },
  );

  it("rejects empty and oversized files before upload", () => {
    const importReport = vi.fn();
    mount(null, true, { importVerificationReport: importReport } as unknown as ApiClient);
    fireEvent.click(screen.getByText("Add a compatibility report"));
    for (const file of [
      new File([], "empty.json"),
      new File([new Uint8Array(4 * 1024 * 1024 + 1)], "large.json"),
    ]) {
      fireEvent.change(screen.getByLabelText("Verification JSON report"), {
        target: { files: [file] },
      });
      expect(screen.getByRole("alert")).toHaveTextContent(
        "non-empty JSON report no larger than 4 MiB",
      );
      expect(screen.getByRole("button", { name: "Import report" })).toBeDisabled();
    }
    expect(importReport).not.toHaveBeenCalled();
  });
});
