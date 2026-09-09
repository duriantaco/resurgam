import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type ApiClient, ApiError } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type {
  ArtifactRecord,
  WorkflowJob,
  WorkflowResponse,
  WorkflowReview,
} from "../../api/types";
import type { WorkflowStep } from "../../app/routes";
import { WorkflowView } from "./WorkflowView";

const ARTIFACT: ArtifactRecord = {
  id: "artifact-a",
  kind: "artifact",
  key: "urn:sha256:aaa",
  label: "client.bin",
  sha256: "a".repeat(64),
  size: 42,
  format: "elf",
  architecture: "x86-64",
  infrastructure: {
    leads: [],
    omitted: 0,
    truncated: false,
    source_state: "not-analyzed",
    gaps: [],
    planned_command: null,
  },
};

const WORKFLOW: WorkflowResponse = {
  schema_version: "resurgam.dashboard.workflow.v1",
  enabled: true,
  max_upload_bytes: 32 * 1024 * 1024,
  jobs: [],
  reviews: [],
};

function job(status: WorkflowJob["status"] = "queued"): WorkflowJob {
  return {
    id: "job-a",
    artifact_id: ARTIFACT.id,
    action: "analyse",
    status,
    created_at: "2026-09-08T10:00:00Z",
    updated_at: "2026-09-08T10:00:00Z",
    message:
      status === "complete"
        ? "File information has been saved."
        : "Your file is waiting for inspection.",
  };
}

function setup(
  overrides: Partial<ApiClient> = {},
  selected: string | null = ARTIFACT.id,
  requestedStep: WorkflowStep | null = null,
) {
  const api = {
    getWorkflow: vi.fn(async () => WORKFLOW),
    uploadArtifact: vi.fn(async () => ({
      artifact_id: "artifact-new",
      sha256: "c".repeat(64),
      name: "new.bin",
    })),
    startAnalysisJob: vi.fn(async () => job()),
    startComparisonJob: vi.fn(async () => ({
      ...job(),
      action: "compare",
      candidate_artifact_id: "artifact-b",
    })),
    cancelAnalysisJob: vi.fn(async () => job("cancelled")),
    addReview: vi.fn(),
    ...overrides,
  };
  const onSelectArtifact = vi.fn();
  const onNavigate = vi.fn();
  const onRefresh = vi.fn();
  function Harness() {
    const [selectedId, setSelectedId] = useState(selected);
    return (
      <ApiProvider client={api as unknown as ApiClient}>
        <WorkflowView
          caseSlug="demo"
          artifacts={[ARTIFACT, { ...ARTIFACT, id: "artifact-b", label: "other.bin" }]}
          selectedArtifactId={selectedId}
          onSelectArtifact={(id) => {
            onSelectArtifact(id);
            setSelectedId(id);
          }}
          onNavigate={onNavigate}
          onRefresh={onRefresh}
          requestedStep={requestedStep}
        />
      </ApiProvider>
    );
  }
  const rendered = render(<Harness />);
  return { ...rendered, api, onSelectArtifact, onNavigate, onRefresh };
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("WorkflowView", () => {
  it.each([
    ["notes", "4. Review and leave a note"],
    ["checks", "3. Gather information"],
  ] as const)(
    "focuses the requested %s section after loading without making changes",
    async (step, title) => {
      let finishLoading: ((data: WorkflowResponse) => void) | undefined;
      const { api, onSelectArtifact } = setup(
        {
          getWorkflow: vi.fn(
            () =>
              new Promise<WorkflowResponse>((resolve) => {
                finishLoading = resolve;
              }),
          ),
        },
        ARTIFACT.id,
        step,
      );
      const heading = screen.getByRole("heading", { name: title });
      const scroll = vi.fn();
      heading.scrollIntoView = scroll;
      expect(heading).not.toHaveFocus();
      await act(async () => finishLoading?.(WORKFLOW));
      expect(heading).toHaveFocus();
      expect(scroll).toHaveBeenCalledOnce();
      expect(scroll).toHaveBeenCalledWith({ block: "start", behavior: "auto" });
      expect(screen.getByLabelText("Use a file already in this case")).toHaveValue(ARTIFACT.id);
      expect(screen.getByLabelText("Note for client.bin")).toBeEnabled();
      expect(onSelectArtifact).not.toHaveBeenCalled();
      expect(api.startAnalysisJob).not.toHaveBeenCalled();
      expect(api.startComparisonJob).not.toHaveBeenCalled();
      expect(api.addReview).not.toHaveBeenCalled();
      expect(api.uploadArtifact).not.toHaveBeenCalled();
      screen.getByLabelText("Note for client.bin").focus();
      fireEvent.change(screen.getByLabelText("Note for client.bin"), {
        target: { value: "Keep my focus" },
      });
      expect(screen.getByLabelText("Note for client.bin")).toHaveFocus();
      expect(scroll).toHaveBeenCalledOnce();
    },
  );

  it("leaves focus alone when there is no requested workflow destination", async () => {
    setup();
    await waitFor(() => expect(screen.getByLabelText("Note for client.bin")).toBeEnabled());
    expect(screen.getByRole("heading", { name: "4. Review and leave a note" })).not.toHaveFocus();
    expect(screen.getByRole("heading", { name: "3. Gather information" })).not.toHaveFocus();
  });

  it("lets the user choose existing software and starts only the requested check", async () => {
    const { api, onSelectArtifact, onNavigate } = setup({}, null);
    await waitFor(() =>
      expect(screen.getByLabelText("Or add a file from your computer")).toBeEnabled(),
    );
    expect(screen.getByRole("button", { name: "Analyze file" })).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Use a file already in this case"), {
      target: { value: ARTIFACT.id },
    });
    expect(onSelectArtifact).toHaveBeenCalledWith(ARTIFACT.id);
    expect(api.startAnalysisJob).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Analyze file" }));
    await waitFor(() =>
      expect(api.startAnalysisJob).toHaveBeenCalledWith(
        ARTIFACT.id,
        "analyse",
        expect.any(AbortSignal),
      ),
    );

    fireEvent.click(screen.getByRole("radio", { name: /Review version changes/ }));
    fireEvent.click(screen.getByRole("button", { name: "Open saved comparisons" }));
    expect(onNavigate).toHaveBeenCalledWith("comparisons");
  });

  it("uploads and selects a file without automatically analyzing it", async () => {
    const { api, onSelectArtifact, onRefresh } = setup();
    const input = screen.getByLabelText("Or add a file from your computer");
    await waitFor(() => expect(input).toBeEnabled());
    const file = new File(["local bytes"], "new.bin");

    fireEvent.change(input, { target: { files: [file] } });
    expect(api.uploadArtifact).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Add file to case" }));

    await waitFor(() => expect(onSelectArtifact).toHaveBeenCalledWith("artifact-new"));
    expect(api.uploadArtifact).toHaveBeenCalledWith(file, expect.any(AbortSignal));
    expect(screen.getByLabelText("Use a file already in this case")).toHaveValue("artifact-new");
    expect(onRefresh).toHaveBeenCalledOnce();
    expect(api.startAnalysisJob).not.toHaveBeenCalled();
  });

  it("requires two distinct files and explicitly starts a comparison", async () => {
    const { api } = setup();
    fireEvent.click(screen.getByRole("radio", { name: /Review version changes/ }));
    await waitFor(() => expect(screen.getByLabelText("Candidate version")).toBeEnabled());
    expect(screen.getByRole("button", { name: "Run comparison" })).toBeDisabled();
    expect(
      within(screen.getByLabelText("Candidate version")).queryByRole("option", {
        name: "client.bin",
      }),
    ).not.toBeInTheDocument();
    expect(screen.getByText(/Run Analyze file for both versions/)).toHaveTextContent(
      "program behavior remains untested",
    );

    fireEvent.change(screen.getByLabelText("Candidate version"), {
      target: { value: "artifact-b" },
    });
    expect(api.startComparisonJob).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Run comparison" }));

    await waitFor(() =>
      expect(api.startComparisonJob).toHaveBeenCalledWith(
        "artifact-a",
        "artifact-b",
        expect.any(AbortSignal),
      ),
    );
    expect(api.startAnalysisJob).not.toHaveBeenCalled();
  });

  it("preserves the selected comparison pair when the request fails", async () => {
    setup({
      startComparisonJob: vi.fn(async () => {
        throw new Error("connection lost");
      }),
    });
    fireEvent.click(screen.getByRole("radio", { name: /Review version changes/ }));
    await waitFor(() => expect(screen.getByLabelText("Candidate version")).toBeEnabled());
    fireEvent.change(screen.getByLabelText("Candidate version"), {
      target: { value: "artifact-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run comparison" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The comparison could not be started",
    );
    expect(screen.getByLabelText("Candidate version")).toHaveValue("artifact-b");
    expect(screen.getByLabelText("Use a file already in this case")).toHaveValue("artifact-a");
  });

  it("shows completed comparisons for either file and opens the comparison results", async () => {
    const comparison: WorkflowJob = {
      ...job("complete"),
      action: "compare",
      candidate_artifact_id: "artifact-b",
    };
    const { onNavigate } = setup(
      { getWorkflow: vi.fn(async () => ({ ...WORKFLOW, jobs: [comparison] })) },
      "artifact-b",
    );

    expect(await screen.findByText("Version comparison · Results ready")).toBeVisible();
    expect(screen.getByText("client.bin → other.bin")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Read comparison" }));
    expect(onNavigate).toHaveBeenCalledWith("comparisons");
  });

  it("retries a failed comparison using its original pair when the candidate is selected", async () => {
    const comparison: WorkflowJob = {
      ...job("failed"),
      action: "compare",
      candidate_artifact_id: "artifact-b",
      message: "Inspect both versions first, then retry.",
    };
    const { api } = setup(
      { getWorkflow: vi.fn(async () => ({ ...WORKFLOW, jobs: [comparison] })) },
      "artifact-b",
    );

    fireEvent.click(await screen.findByRole("button", { name: "Retry check" }));

    await waitFor(() =>
      expect(api.startComparisonJob).toHaveBeenCalledWith(
        "artifact-a",
        "artifact-b",
        expect.any(AbortSignal),
      ),
    );
    expect(api.startAnalysisJob).not.toHaveBeenCalled();
  });

  it("rejects files above the server limit before upload", async () => {
    const { api } = setup({
      getWorkflow: vi.fn(async () => ({ ...WORKFLOW, max_upload_bytes: 1024 * 1024 })),
    });
    const input = screen.getByLabelText("Or add a file from your computer");
    await waitFor(() => expect(input).toBeEnabled());
    const file = new File(["small fixture"], "oversized.bin");
    Object.defineProperty(file, "size", { value: 2 * 1024 * 1024 });

    fireEvent.change(input, { target: { files: [file] } });

    expect(screen.getByRole("alert")).toHaveTextContent("Choose a file smaller than 1 MiB");
    expect(screen.getByRole("button", { name: "Add file to case" })).toBeDisabled();
    expect(api.uploadArtifact).not.toHaveBeenCalled();
  });

  it("explains a start failure without exposing tool error text", async () => {
    const startAnalysisJob = vi.fn(async () => {
      throw new ApiError("internal-tool --private-path /secret", 500);
    });
    setup({ startAnalysisJob });
    await waitFor(() => expect(screen.getByRole("button", { name: "Analyze file" })).toBeEnabled());

    fireEvent.click(screen.getByRole("button", { name: "Analyze file" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("The check could not be started");
    expect(screen.queryByText(/internal-tool/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze file" })).toBeEnabled();
  });

  it("saves a review for the selected file and keeps other files' notes separate", async () => {
    let reviews: readonly WorkflowReview[] = [
      {
        id: "review-b",
        artifact_id: "artifact-b",
        outcome: "reviewed",
        note: "Other file note",
        created_at: "2026-09-08T09:00:00Z",
      },
    ];
    const addReview = vi.fn(
      async (artifactId: string, outcome: WorkflowReview["outcome"], note: string) => {
        const review: WorkflowReview = {
          id: "review-a",
          artifact_id: artifactId,
          outcome,
          note,
          created_at: "2026-09-08T10:00:00Z",
        };
        reviews = [...reviews, review];
        return review;
      },
    );
    setup({ getWorkflow: vi.fn(async () => ({ ...WORKFLOW, reviews })), addReview });
    await waitFor(() => expect(screen.getByLabelText("Your assessment")).toBeEnabled());
    expect(screen.queryByText("Other file note")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Your assessment"), { target: { value: "follow-up" } });
    fireEvent.change(screen.getByLabelText("Note for client.bin"), {
      target: { value: "  Check the entry point.  " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save review note" }));

    expect(await screen.findByText("Review note saved for this file.")).toBeVisible();
    expect(addReview).toHaveBeenCalledWith(
      ARTIFACT.id,
      "follow-up",
      "Check the entry point.",
      expect.any(AbortSignal),
    );
    expect(
      within(screen.getByRole("region", { name: "Saved review notes" })).getByText(
        "Check the entry point.",
      ),
    ).toBeVisible();
    expect(screen.getByLabelText("Note for client.bin")).toHaveValue("");

    fireEvent.change(screen.getByLabelText("Use a file already in this case"), {
      target: { value: "artifact-b" },
    });
    expect(screen.queryByText("Check the entry point.")).not.toBeInTheDocument();
    expect(screen.getByText("Other file note")).toBeVisible();
  });

  it("retains unsaved review text when saving fails", async () => {
    setup({
      addReview: vi.fn(async () => {
        throw new Error("connection reset");
      }),
    });
    await waitFor(() => expect(screen.getByLabelText("Note for client.bin")).toBeEnabled());
    fireEvent.change(screen.getByLabelText("Note for client.bin"), {
      target: { value: "Keep this note" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save review note" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Your note could not be saved");
    expect(screen.getByLabelText("Note for client.bin")).toHaveValue("Keep this note");
  });

  it("refreshes results when a running check finishes and stops polling", async () => {
    vi.useFakeTimers();
    const getWorkflow = vi
      .fn()
      .mockResolvedValueOnce({ ...WORKFLOW, jobs: [job("running")] })
      .mockResolvedValue({ ...WORKFLOW, jobs: [job("complete")] });
    const { onRefresh } = setup({ getWorkflow });
    await act(async () => {});
    expect(screen.getByText(/Software inspection · Checking file/)).toBeVisible();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });

    expect(screen.getByText(/Software inspection · Results ready/)).toBeVisible();
    expect(onRefresh).toHaveBeenCalledOnce();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000);
    });
    expect(getWorkflow).toHaveBeenCalledTimes(2);
  });

  it("pauses on connection failure and allows an explicit status retry", async () => {
    vi.useFakeTimers();
    const getWorkflow = vi
      .fn()
      .mockResolvedValueOnce({ ...WORKFLOW, jobs: [job("running")] })
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValue({ ...WORKFLOW, jobs: [job("complete")] });
    setup({ getWorkflow });
    await act(async () => {});
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(screen.getByRole("alert")).toHaveTextContent("Could not load the latest check status");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000);
    });
    expect(getWorkflow).toHaveBeenCalledTimes(2);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Refresh status" }));
    });

    expect(screen.getByText(/Software inspection · Results ready/)).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("bounds background polling and aborts requests when leaving the view", async () => {
    vi.useFakeTimers();
    const getWorkflow = vi.fn(async (_signal?: AbortSignal) => ({
      ...WORKFLOW,
      jobs: [job("running")],
    }));
    const { unmount } = setup({ getWorkflow });
    await act(async () => {});
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5 * 60_000);
    });
    expect(screen.getByText(/Automatic status updates are paused/)).toBeVisible();
    expect(getWorkflow).toHaveBeenCalledTimes(151);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(getWorkflow).toHaveBeenCalledTimes(151);

    const signal = getWorkflow.mock.calls[0]?.[0];
    unmount();
    expect(signal?.aborted).toBe(true);
  });

  it("cancels a queued check through the API and offers a retry", async () => {
    let currentJob = job();
    const cancelAnalysisJob = vi.fn(async () => {
      currentJob = job("cancelled");
      return currentJob;
    });
    setup({
      getWorkflow: vi.fn(async () => ({ ...WORKFLOW, jobs: [currentJob] })),
      cancelAnalysisJob,
    });
    fireEvent.click(await screen.findByRole("button", { name: "Cancel queued check" }));

    await waitFor(() =>
      expect(cancelAnalysisJob).toHaveBeenCalledWith("job-a", expect.any(AbortSignal)),
    );
    expect(await screen.findByRole("button", { name: "Retry check" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Cancel queued check" })).not.toBeInTheDocument();
  });
});
