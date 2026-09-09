import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import { useApi } from "../../api/context";
import type {
  AssistantAnswerResponse,
  AssistantChatMessage,
  AssistantCitation,
  AssistantContextDescriptor,
  AssistantStatusResponse,
} from "../../api/types";
import { type ApiResource, useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { Badge } from "../../components/Badge";

interface ConversationTurn {
  readonly id: number;
  readonly question: string;
  readonly response: AssistantAnswerResponse;
}

const MAX_VISIBLE_TURNS = 32;

export function AssistantPanel({
  context,
  onNavigate,
}: {
  readonly context: AssistantContextDescriptor;
  readonly onNavigate: (view: ViewKey) => void;
}) {
  const client = useApi();
  const contextKey = JSON.stringify(context);
  const loadStatus = useCallback(
    (api: ApiClient, signal: AbortSignal) => api.getAssistantStatus(signal),
    [],
  );
  const loadContext = useCallback(
    (api: ApiClient, signal: AbortSignal) => api.getAssistantContext(context, signal),
    [context],
  );
  const status = useApiResource(loadStatus, "assistant-status");
  const page = useApiResource(loadContext, contextKey);
  const [turns, setTurns] = useState<readonly ConversationTurn[]>([]);
  const [question, setQuestion] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const activeRequest = useRef<AbortController | null>(null);
  const nextTurnId = useRef(0);

  useEffect(() => {
    activeRequest.current?.abort(`assistant context changed: ${contextKey}`);
    activeRequest.current = null;
    nextTurnId.current = 0;
    setTurns([]);
    setQuestion("");
    setPending(null);
    setError(null);
  }, [contextKey]);

  useEffect(
    () => () => {
      activeRequest.current?.abort("assistant panel unmounted");
    },
    [],
  );

  const ask = useCallback(
    async (selectedQuestion: string) => {
      const rendered = selectedQuestion.trim();
      if (rendered === "" || pending !== null) return;
      const controller = new AbortController();
      activeRequest.current = controller;
      setPending(rendered);
      setError(null);
      try {
        const history = conversationHistory(turns);
        const response = await client.chatAssistant(context, history, rendered, controller.signal);
        if (!controller.signal.aborted) {
          const id = nextTurnId.current;
          nextTurnId.current += 1;
          setTurns((values) =>
            [...values, { id, question: rendered, response }].slice(-MAX_VISIBLE_TURNS),
          );
          setQuestion("");
        }
      } catch (reason: unknown) {
        if (!controller.signal.aborted) {
          setError(reason instanceof Error ? reason.message : "The assistant request failed.");
        }
      } finally {
        if (activeRequest.current === controller) activeRequest.current = null;
        if (!controller.signal.aborted) setPending(null);
      }
    },
    [client, context, pending, turns],
  );

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void ask(question);
  };

  return (
    <aside className="assistant-panel" aria-label="Ask Resurgam">
      <header className="assistant-panel__header">
        <div>
          <span>Contextual analyst</span>
          <h2>Ask Resurgam</h2>
        </div>
        <AssistantStatus status={status} />
      </header>

      {page.status === "loading" ? (
        <p className="assistant-muted">Preparing page context…</p>
      ) : null}
      {page.status === "error" ? (
        <div className="assistant-error" role="alert">
          <strong>Context unavailable</strong>
          <span>{page.error.message}</span>
        </div>
      ) : null}
      {page.status === "success" ? (
        <>
          <section className="assistant-brief" aria-labelledby="assistant-page-question">
            <span>{page.data.context_label}</span>
            <h3 id="assistant-page-question">What this page answers</h3>
            <p>{page.data.question}</p>
          </section>
          <details className="assistant-sources">
            <summary>{page.data.sources.length} bounded sources available</summary>
            <ul>
              {page.data.sources.map((source) => (
                <li key={source.id}>
                  <code>{source.id}</code>
                  <span>{source.label}</span>
                </li>
              ))}
            </ul>
          </details>
        </>
      ) : null}

      {status.status === "success" && !status.data.configured ? (
        <AssistantSetup
          available={status.data.available}
          keyring={status.data.keyring}
          setup={status.data.setup}
        />
      ) : null}

      <div className="assistant-conversation" aria-live="polite">
        {turns.map((turn) => (
          <div className="assistant-turn" key={turn.id}>
            <div className="assistant-message assistant-message--user">
              <strong>You</strong>
              <p>{turn.question}</p>
            </div>
            <div className="assistant-message assistant-message--answer">
              <strong>Resurgam</strong>
              <p>{turn.response.answer}</p>
              <CitationList citations={turn.response.citations} onNavigate={onNavigate} />
              {turn.response.follow_up_questions.length === 0 ? null : (
                <fieldset className="assistant-followups">
                  <legend>Ask another question</legend>
                  {turn.response.follow_up_questions.map((followUp) => (
                    <button
                      type="button"
                      key={followUp}
                      disabled={pending !== null}
                      onClick={() => void ask(followUp)}
                    >
                      {followUp}
                    </button>
                  ))}
                </fieldset>
              )}
              <small>AI explanation · not evidence · {turn.response.model}</small>
            </div>
          </div>
        ))}
        {pending === null ? null : (
          <div className="assistant-message assistant-message--pending">
            <strong>Reviewing bounded evidence</strong>
            <p>{pending}</p>
          </div>
        )}
        {error === null ? null : (
          <div className="assistant-error" role="alert">
            <strong>Could not answer</strong>
            <span>{error}</span>
          </div>
        )}
      </div>

      {page.status === "success" && turns.length === 0 ? (
        <fieldset className="assistant-prompts">
          <legend>Suggested questions</legend>
          {page.data.suggested_questions.map((suggestion) => (
            <button
              type="button"
              key={suggestion}
              disabled={status.status !== "success" || !status.data.configured || pending !== null}
              onClick={() => void ask(suggestion)}
            >
              {suggestion}
            </button>
          ))}
        </fieldset>
      ) : null}

      <form className="assistant-composer" onSubmit={onSubmit}>
        <label htmlFor="assistant-question">Ask a follow-up about this page</label>
        <textarea
          id="assistant-question"
          rows={3}
          maxLength={4000}
          value={question}
          placeholder="What does this finding mean, and what evidence supports it?"
          onChange={(event) => setQuestion(event.target.value)}
        />
        <div>
          <small>Only the listed page sources are sent when you ask.</small>
          <button
            className="button"
            type="submit"
            disabled={
              status.status !== "success" ||
              !status.data.configured ||
              page.status !== "success" ||
              pending !== null ||
              question.trim() === ""
            }
          >
            Ask
          </button>
        </div>
      </form>
    </aside>
  );
}

function AssistantStatus({ status }: { readonly status: ApiResource<AssistantStatusResponse> }) {
  if (status.status !== "success") return <Badge>checking</Badge>;
  return status.data.configured ? <Badge tone="success">connected</Badge> : <Badge>offline</Badge>;
}

function AssistantSetup({
  available,
  keyring,
  setup,
}: {
  readonly available: boolean;
  readonly keyring: string;
  readonly setup: readonly string[];
}) {
  return (
    <section className="assistant-setup">
      <strong>AI explanation is not configured</strong>
      <p>
        {available
          ? `Store your API key securely in ${keyring}; it is never sent to the browser.`
          : "No usable operating-system keyring backend was detected."}
      </p>
      {setup.map((command) => (
        <code key={command}>{command}</code>
      ))}
    </section>
  );
}

function CitationList({
  citations,
  onNavigate,
}: {
  readonly citations: readonly AssistantCitation[];
  readonly onNavigate: (view: ViewKey) => void;
}) {
  if (citations.length === 0)
    return <p className="assistant-caveat">No source citation returned.</p>;
  return (
    <ul className="assistant-citations" aria-label="Answer sources">
      {citations.map((citation) => (
        <li key={citation.id}>
          <button
            type="button"
            title={citation.label}
            onClick={() => onNavigate(routeForLocator(citation.locator.view))}
          >
            {citation.id} · {citation.label}
          </button>
        </li>
      ))}
    </ul>
  );
}

function conversationHistory(turns: readonly ConversationTurn[]): readonly AssistantChatMessage[] {
  return turns.slice(-6).flatMap((turn) => [
    { role: "user" as const, content: turn.question },
    { role: "assistant" as const, content: turn.response.answer },
  ]);
}

function routeForLocator(view: string | undefined): ViewKey {
  const routes: Readonly<Record<string, ViewKey>> = {
    review: "overview",
    integrations: "integrations",
    findings: "findings",
    code: "code",
    "next-steps": "investigation",
    changes: "comparisons",
    relationships: "graph",
    software: "artifacts",
    evidence: "evidence",
  };
  return view === undefined ? "overview" : (routes[view] ?? "overview");
}
