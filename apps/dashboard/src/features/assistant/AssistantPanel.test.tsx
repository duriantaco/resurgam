import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type {
  AssistantAnswerResponse,
  AssistantContextDescriptor,
  AssistantContextResponse,
  AssistantStatusResponse,
} from "../../api/types";
import { AssistantPanel } from "./AssistantPanel";

afterEach(cleanup);

const CONTEXT: AssistantContextDescriptor = { view: "findings" };
const SOURCE = {
  id: "S1",
  kind: "findings",
  label: "Assessed findings",
  locator: { view: "findings" },
};
const PAGE: AssistantContextResponse = {
  schema_version: "resurgam.assistant.context.v1",
  title: "Ask about assessed findings",
  question: "Which claims require review, and what evidence supports them?",
  context_label: "Findings",
  suggested_questions: ["Which finding should I verify first?"],
  sources: [SOURCE],
};

function status(configured: boolean): AssistantStatusResponse {
  return {
    schema_version: "resurgam.assistant.status.v1",
    available: true,
    configured,
    provider: "openai",
    model: "gpt-5.6",
    keyring: "Keychain",
    setup: ["resurgam ai configure --provider openai", "resurgam ai status"],
    privacy: "No case data is sent until a question is submitted.",
  };
}

function answer(): AssistantAnswerResponse {
  return {
    schema_version: "resurgam.assistant.answer.v1",
    authoritative: false,
    answer: "<img src=x onerror=alert(1)> This remains plain text and cites S1.",
    citations: [SOURCE],
    follow_up_questions: ["What evidence is still missing?"],
    model: "gpt-5.6",
    context_label: "Findings",
  };
}

function client(configured: boolean): ApiClient {
  return {
    getAssistantStatus: vi.fn(async () => status(configured)),
    getAssistantContext: vi.fn(async () => PAGE),
    chatAssistant: vi.fn(async () => answer()),
  } as unknown as ApiClient;
}

describe("AssistantPanel", () => {
  it("explains the page and keyring setup without contacting a provider", async () => {
    const api = client(false);
    render(
      <ApiProvider client={api}>
        <AssistantPanel context={CONTEXT} onNavigate={vi.fn()} />
      </ApiProvider>,
    );

    expect(await screen.findByText("What this page answers")).toBeVisible();
    expect(screen.getByText(PAGE.question)).toBeVisible();
    expect(screen.getByText("AI explanation is not configured")).toBeVisible();
    expect(screen.getByText("resurgam ai configure --provider openai")).toBeVisible();
    expect(screen.getByText("resurgam ai status")).toBeVisible();
    expect(api.chatAssistant).not.toHaveBeenCalled();
  });

  it("sends exact context only on Ask, preserves bounded history, and renders plain text", async () => {
    const api = client(true);
    const navigate = vi.fn();
    render(
      <ApiProvider client={api}>
        <AssistantPanel context={CONTEXT} onNavigate={navigate} />
      </ApiProvider>,
    );

    const composer = await screen.findByLabelText("Ask a follow-up about this page");
    expect(api.chatAssistant).not.toHaveBeenCalled();
    fireEvent.change(composer, { target: { value: "Why is this flagged?" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));

    expect(await screen.findByText(answer().answer)).toBeVisible();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(api.chatAssistant).toHaveBeenNthCalledWith(
      1,
      CONTEXT,
      [],
      "Why is this flagged?",
      expect.any(AbortSignal),
    );

    fireEvent.click(screen.getByRole("button", { name: "S1 · Assessed findings" }));
    expect(navigate).toHaveBeenCalledWith("findings");

    fireEvent.click(screen.getByRole("button", { name: "What evidence is still missing?" }));
    await waitFor(() => expect(api.chatAssistant).toHaveBeenCalledTimes(2));
    expect(api.chatAssistant).toHaveBeenNthCalledWith(
      2,
      CONTEXT,
      [
        { role: "user", content: "Why is this flagged?" },
        { role: "assistant", content: answer().answer },
      ],
      "What evidence is still missing?",
      expect.any(AbortSignal),
    );
  });
});
