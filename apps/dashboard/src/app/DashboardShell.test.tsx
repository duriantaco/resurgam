import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { ApiClient } from "../api/client";
import { ApiProvider } from "../api/context";
import type {
  AnalysisRecord,
  ArtifactRecord,
  AssistantAnswerResponse,
  AssistantChatMessage,
  AssistantContextDescriptor,
  AssistantContextResponse,
  AssistantStatusResponse,
} from "../api/types";
import { DashboardShell } from "./DashboardShell";
import type { ViewKey } from "./routes";

const FIRST: ArtifactRecord = {
  id: "file-a",
  kind: "artifact",
  key: "urn:file-a",
  label: "Earlier version",
  sha256: null,
  size: 32,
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
const SECOND: ArtifactRecord = { ...FIRST, id: "file-b", label: "Later version" };
const STATUS: AssistantStatusResponse = {
  schema_version: "resurgam.assistant.status.v1",
  available: true,
  configured: true,
  provider: "openai",
  model: "test-model",
  keyring: "Keychain",
  setup: [],
  privacy: "Only send when asked.",
};

function answer(text: string): AssistantAnswerResponse {
  return {
    schema_version: "resurgam.assistant.answer.v1",
    authoritative: false,
    answer: text,
    citations: [],
    follow_up_questions: [],
    model: "test-model",
    context_label: "Software summary",
  };
}

function client() {
  return {
    getAssistantStatus: vi.fn(async () => STATUS),
    getAssistantContext: vi.fn(
      async (context: AssistantContextDescriptor): Promise<AssistantContextResponse> => ({
        schema_version: "resurgam.assistant.context.v1",
        title: "Software explanation",
        question: `What can I learn about ${context.artifact_id}?`,
        context_label: "Software summary",
        suggested_questions: [],
        sources: [],
      }),
    ),
    chatAssistant: vi.fn(
      async (
        context: AssistantContextDescriptor,
        _history: readonly AssistantChatMessage[],
        _question: string,
        _signal?: AbortSignal,
      ) => answer(`Answer for ${context.artifact_id}`),
    ),
  };
}

function shell(
  api: ReturnType<typeof client>,
  artifact = FIRST,
  view: ViewKey = "overview",
  onSelectArtifact = vi.fn(),
  onNavigate = vi.fn(),
) {
  return (
    <ApiProvider client={api as unknown as ApiClient}>
      <DashboardShell
        activeView={view}
        caseSlug="demo"
        summary={null}
        onNavigate={onNavigate}
        assistantContext={{ view: "review", artifact_id: artifact.id }}
        artifacts={[FIRST, SECOND]}
        selectedArtifactId={artifact.id}
        onSelectArtifact={onSelectArtifact}
        goal="understand"
      >
        <h1>Software explanation</h1>
      </DashboardShell>
    </ApiProvider>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("DashboardShell", () => {
  it.each([
    ["notes", "Save a review note", "4. Review and leave a note"],
    ["checks", "Run the first checks", "3. Gather information"],
  ] as const)(
    "opens the recommended %s step for the selected file without starting work",
    async (step, label, heading) => {
      vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
      window.history.replaceState(null, "", "/?case=demo&artifact=file-b&goal=understand");
      const records = (items: readonly unknown[]) => ({
        items,
        page: { limit: 100, returned: items.length, next_cursor: null },
      });
      const analysis: AnalysisRecord = {
        id: "analysis-for-second-file",
        label: "Saved code check",
        artifact_id: SECOND.id,
        artifact_sha256: SECOND.sha256,
        result_sha256: "c".repeat(64),
        output_sha256: "d".repeat(64),
        status: "complete",
        ecosystem: null,
        container: null,
        mobile: null,
        analyzers: [],
        ghidra: {
          selected: true,
          available: true,
          status: "complete",
          version: "12.1.2",
          receipt_sha256: "e".repeat(64),
          native_program: true,
          warnings: [],
        },
      };
      const mutations = {
        startAnalysisJob: vi.fn(),
        startComparisonJob: vi.fn(),
        addReview: vi.fn(),
        uploadArtifact: vi.fn(),
      };
      const api = {
        ...client(),
        ...mutations,
        getCase: vi.fn(async () => ({
          case: { case_slug: "demo", counts: { findings: 0, entities: 2, observations: 0 } },
        })),
        getArtifacts: vi.fn(async () => records([FIRST, SECOND])),
        getAnalyses: vi.fn(async () => records(step === "notes" ? [analysis] : [])),
        getFindings: vi.fn(async () => records([])),
        getWorkflow: vi.fn(async () => ({ enabled: true, jobs: [], reviews: [] })),
        getIntegrations: vi.fn(async (id: string) => ({
          schema_version: "resurgam.dashboard.integrations.v1",
          case_slug: "demo",
          artifact: { id, label: SECOND.label, sha256: "b".repeat(64) },
          components: [],
          capabilities: [],
          reports: [],
          counts: { components: 0, capabilities: 0, reports: 0 },
          gaps: [],
          truncated: { components: false, capabilities: false, reports: false },
        })),
      } as unknown as ApiClient;
      render(
        <ApiProvider client={api}>
          <App caseSlug="demo" />
        </ApiProvider>,
      );
      const explanation = within(
        await screen.findByRole("region", { name: "Your file explained" }),
      );
      fireEvent.click(await explanation.findByRole("button", { name: label }));
      await waitFor(() => expect(screen.getByRole("heading", { name: heading })).toHaveFocus());
      expect(new URLSearchParams(window.location.search).get("step")).toBe(step);
      expect(new URLSearchParams(window.location.search).get("view")).toBe("start");
      expect(screen.getByLabelText("Selected software")).toHaveValue(SECOND.id);
      expect(screen.getByLabelText("Use a file already in this case")).toHaveValue(SECOND.id);
      expect(screen.getByLabelText(`Note for ${SECOND.label}`)).toBeEnabled();
      act(() => window.history.back());
      await screen.findByRole("region", { name: "Your file explained" });
      act(() => window.history.forward());
      await waitFor(() => expect(screen.getByRole("heading", { name: heading })).toHaveFocus());
      expect(screen.getByLabelText("Selected software")).toHaveValue(SECOND.id);
      for (const mutation of Object.values(mutations)) expect(mutation).not.toHaveBeenCalled();
    },
  );

  it("makes Components a primary selected-software page on desktop and mobile", () => {
    const navigate = vi.fn();
    window.history.replaceState(null, "", "/?case=demo&view=integrations&artifact=file-b");
    render(shell(client(), SECOND, "integrations", vi.fn(), navigate));
    const desktop = screen.getByRole("link", { name: "Components & capabilities" });
    const mobile = within(screen.getByRole("navigation", { name: "Case sections" })).getByRole(
      "link",
      { name: "Components" },
    );
    expect(desktop.closest("details")).toBeNull();
    expect(desktop).toHaveAttribute("aria-current", "page");
    expect(mobile).toHaveAttribute("aria-current", "page");
    expect(desktop).toHaveAttribute("href", "/?case=demo&view=integrations&artifact=file-b");
    expect(screen.getByText("This page follows your software selection")).toBeVisible();
    fireEvent.click(desktop);
    fireEvent.click(mobile);
    expect(navigate).toHaveBeenNthCalledWith(1, "integrations");
    expect(navigate).toHaveBeenNthCalledWith(2, "integrations");
  });

  it("keeps the App inventory and assistant bound to software while navigating Components and Summary", async () => {
    vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
    window.history.replaceState(
      null,
      "",
      "/?case=demo&view=integrations&artifact=file-b&goal=review",
    );
    const assistant = client();
    const records = (items: readonly unknown[]) => ({
      items,
      page: { limit: 100, returned: items.length, next_cursor: null },
    });
    const getIntegrations = vi.fn(async (id: string) => ({
      schema_version: "resurgam.dashboard.integrations.v1",
      case_slug: "demo",
      artifact: { id, label: id === FIRST.id ? FIRST.label : SECOND.label, sha256: "a".repeat(64) },
      components: [],
      capabilities: [],
      reports: [],
      counts: { components: 0, capabilities: 0, reports: 0 },
      gaps: [],
      truncated: { components: false, capabilities: false, reports: false },
    }));
    const api = {
      ...assistant,
      getCase: vi.fn(async () => ({
        case: { case_slug: "demo", counts: { findings: 0, entities: 2, observations: 0 } },
      })),
      getArtifacts: vi.fn(async () => records([FIRST, SECOND])),
      getAnalyses: vi.fn(async () => records([])),
      getFindings: vi.fn(async () => records([])),
      getWorkflow: vi.fn(async () => ({ enabled: true })),
      getIntegrations,
    } as unknown as ApiClient;
    render(
      <ApiProvider client={api}>
        <App caseSlug="demo" />
      </ApiProvider>,
    );

    await screen.findByRole("heading", { name: "Packages and components" });
    expect(screen.getByLabelText("Selected software")).toHaveValue(SECOND.id);
    expect(getIntegrations).toHaveBeenLastCalledWith(SECOND.id, expect.any(AbortSignal));
    fireEvent.click(screen.getByRole("button", { name: "Ask about this page" }));
    await waitFor(() =>
      expect(assistant.getAssistantContext).toHaveBeenLastCalledWith(
        { view: "integrations", artifact_id: SECOND.id },
        expect.any(AbortSignal),
      ),
    );

    fireEvent.change(screen.getByLabelText("Selected software"), { target: { value: FIRST.id } });
    await waitFor(() =>
      expect(getIntegrations).toHaveBeenLastCalledWith(FIRST.id, expect.any(AbortSignal)),
    );
    await waitFor(() =>
      expect(assistant.getAssistantContext).toHaveBeenLastCalledWith(
        { view: "integrations", artifact_id: FIRST.id },
        expect.any(AbortSignal),
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "Back to software summary" }));
    expect(await screen.findByRole("heading", { name: FIRST.label })).toBeVisible();
    const explanation = within(screen.getByRole("region", { name: "Your file explained" }));
    expect(await explanation.findByRole("button", { name: "Run the first checks" })).toBeVisible();
    expect(explanation.getAllByRole("button")).toHaveLength(1);
    expect(
      screen.getByRole("heading", { name: "Saved checks for this file", hidden: true }),
    ).not.toBeVisible();
    expect(getIntegrations).toHaveBeenLastCalledWith(FIRST.id, expect.any(AbortSignal));
    await waitFor(() =>
      expect(assistant.getAssistantContext).toHaveBeenLastCalledWith(
        { view: "review", artifact_id: FIRST.id },
        expect.any(AbortSignal),
      ),
    );
    expect(screen.getByLabelText("Selected software")).toHaveValue(FIRST.id);
    expect(new URLSearchParams(window.location.search).get("goal")).toBe("review");

    fireEvent.click(screen.getByRole("button", { name: "Components & capabilities" }));
    await screen.findByRole("heading", { name: "Packages and components" });
    expect(screen.getByLabelText("Selected software")).toHaveValue(FIRST.id);
    await waitFor(() =>
      expect(assistant.getAssistantContext).toHaveBeenLastCalledWith(
        { view: "integrations", artifact_id: FIRST.id },
        expect.any(AbortSignal),
      ),
    );
    expect(assistant.chatAssistant).not.toHaveBeenCalled();
  }, 15_000);

  it("opens the assistant only when requested and keeps ordinary reading available", async () => {
    const api = client();
    render(shell(api));

    expect(screen.getByRole("heading", { name: "Software explanation" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Ask about this page" })).toHaveAttribute(
      "aria-expanded",
      "false",
    );
    expect(screen.queryByRole("complementary", { name: "Ask Resurgam" })).not.toBeInTheDocument();
    expect(api.getAssistantStatus).not.toHaveBeenCalled();
    expect(api.getAssistantContext).not.toHaveBeenCalled();
    expect(api.chatAssistant).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Ask about this page" }));

    expect(await screen.findByText("What can I learn about file-a?")).toBeVisible();
    expect(api.getAssistantContext).toHaveBeenCalledWith(
      { view: "review", artifact_id: FIRST.id },
      expect.any(AbortSignal),
    );
    expect(api.chatAssistant).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Hide assistant" })).toHaveAttribute(
      "aria-expanded",
      "true",
    );

    fireEvent.click(screen.getByRole("button", { name: "Hide assistant" }));
    expect(
      screen.getByRole("complementary", { name: "Ask Resurgam", hidden: true }),
    ).not.toBeVisible();
    expect(screen.getByRole("heading", { name: "Software explanation" })).toBeVisible();
  });

  it.each(["findings", "comparisons", "investigation"] as const)(
    "labels the %s page as covering the whole case",
    (view) => {
      render(shell(client(), FIRST, view));
      expect(screen.getByText("This page shows the whole case")).toBeVisible();
      expect(screen.getByLabelText("Selected software")).toHaveValue(FIRST.id);
    },
  );

  it("labels selected-file pages and forwards a software selection", () => {
    const select = vi.fn();
    render(shell(client(), FIRST, "code", select));
    expect(screen.getByText("This page follows your software selection")).toBeVisible();

    fireEvent.change(screen.getByLabelText("Selected software"), { target: { value: SECOND.id } });

    expect(select).toHaveBeenCalledWith(SECOND.id);
  });

  it("clears the old conversation and draft when the selected software changes", async () => {
    const api = client();
    const { rerender } = render(shell(api));
    fireEvent.click(screen.getByRole("button", { name: "Ask about this page" }));
    await screen.findByText("What can I learn about file-a?");
    fireEvent.change(screen.getByLabelText("Ask a follow-up about this page"), {
      target: { value: "Explain the earlier file" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByText("Answer for file-a")).toBeVisible();
    fireEvent.change(screen.getByLabelText("Ask a follow-up about this page"), {
      target: { value: "Unsent earlier-file question" },
    });

    rerender(shell(api, SECOND));

    expect(await screen.findByText("What can I learn about file-b?")).toBeVisible();
    expect(screen.queryByText("Answer for file-a")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Ask a follow-up about this page")).toHaveValue("");
    fireEvent.change(screen.getByLabelText("Ask a follow-up about this page"), {
      target: { value: "Explain the later file" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));

    await waitFor(() =>
      expect(api.chatAssistant).toHaveBeenNthCalledWith(
        2,
        { view: "review", artifact_id: SECOND.id },
        [],
        "Explain the later file",
        expect.any(AbortSignal),
      ),
    );
  });

  it("discards a late assistant reply for the previous software selection", async () => {
    const api = client();
    let resolveReply: (response: AssistantAnswerResponse) => void = () => undefined;
    const pendingReply = new Promise<AssistantAnswerResponse>((resolve) => {
      resolveReply = resolve;
    });
    api.chatAssistant.mockImplementationOnce(async () => pendingReply);
    const { rerender } = render(shell(api));
    fireEvent.click(screen.getByRole("button", { name: "Ask about this page" }));
    await screen.findByText("What can I learn about file-a?");
    fireEvent.change(screen.getByLabelText("Ask a follow-up about this page"), {
      target: { value: "Explain this file" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));
    const requestSignal = api.chatAssistant.mock.calls[0]?.[3];

    rerender(shell(api, SECOND));
    await screen.findByText("What can I learn about file-b?");
    expect(requestSignal?.aborted).toBe(true);
    await act(async () => {
      resolveReply(answer("Late answer about the earlier file"));
    });

    expect(screen.queryByText("Late answer about the earlier file")).not.toBeInTheDocument();
    expect(screen.queryByText("Explain this file")).not.toBeInTheDocument();
  });
});
