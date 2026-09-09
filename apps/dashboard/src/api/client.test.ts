import { describe, expect, it, vi } from "vitest";
import { ApiError, createApiClient } from "./client";

const TOKEN = "B".repeat(43);

describe("dashboard API client", () => {
  it("imports verification bytes bound to an explicit comparison with authentication and cancellation", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ report_id: "report-example" }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "release-review",
      fetchImplementation: request as typeof fetch,
    });
    const file = new File(["{}"], "compatibility report.json", { type: "application/json" });
    const controller = new AbortController();
    await client.importVerificationReport("comparison_example", file, controller.signal);
    expect(request).toHaveBeenCalledOnce();
    expect(request.mock.calls[0]).toEqual([
      "/api/v1/cases/release-review/workflow/verification-reports",
      expect.objectContaining({
        method: "POST",
        body: file,
        signal: controller.signal,
        credentials: "same-origin",
        cache: "no-store",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${TOKEN}`,
          "Content-Type": "application/octet-stream",
          "X-File-Name": "compatibility%20report.json",
          "X-Comparison-Id": "comparison_example",
        },
      }),
    ]);
  });
  it("uses case-scoped read-only routes and bearer authentication", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ items: [], page: {} }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "native-demo",
      fetchImplementation: request as typeof fetch,
    });

    await client.getFindings({ limit: 40, severity: "high", cursor: "opaque cursor" });

    expect(request).toHaveBeenCalledOnce();
    const [url, options] = request.mock.calls[0] ?? [];
    expect(url).toBe(
      "/api/v1/cases/native-demo/findings?limit=40&severity=high&cursor=opaque+cursor",
    );
    expect(options).toMatchObject({
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${TOKEN}`,
      },
    });
  });

  it("loads a bounded dossier for an encoded entity identifier", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ schema_version: "resurgam.dashboard.subject-dossier.v1" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "surface-review",
      fetchImplementation: request as typeof fetch,
    });

    await client.getSubjectDossier("entity_test/value");

    expect(request).toHaveBeenCalledOnce();
    const [url, options] = request.mock.calls[0] ?? [];
    expect(url).toBe("/api/v1/cases/surface-review/entities/entity_test%2Fvalue/dossier");
    expect(options).toMatchObject({
      method: "GET",
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
  });

  it("loads bounded comparison publications from the selected case", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ items: [], page: {} }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "release-review",
      fetchImplementation: request as typeof fetch,
    });

    await client.getComparisons({ limit: 20, cursor: "next page" });

    expect(request).toHaveBeenCalledOnce();
    const [url, options] = request.mock.calls[0] ?? [];
    expect(url).toBe("/api/v1/cases/release-review/comparisons?limit=20&cursor=next+page");
    expect(options).toMatchObject({
      method: "GET",
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
  });

  it("loads the current investigation through a case-scoped GET-only route", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ schema_version: "resurgam.dashboard.investigation.v1" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "package-review",
      fetchImplementation: request as typeof fetch,
    });

    await client.getInvestigation();

    expect(request).toHaveBeenCalledOnce();
    const [url, options] = request.mock.calls[0] ?? [];
    expect(url).toBe("/api/v1/cases/package-review/investigation");
    expect(options).toMatchObject({
      method: "GET",
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
  });

  it("loads only semantic code evidence routes with encoded identifiers", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "native-review",
      fetchImplementation: request as typeof fetch,
    });

    await client.getGhidraDisassembly("entity_analysis/value", "function_ram/value", {
      offset: 4,
      limit: 20,
    });
    await client.getCodeEvidenceContext("entity_analysis/value", "function_ram/value");

    expect(request.mock.calls[0]?.[0]).toBe(
      "/api/v1/cases/native-review/analyses/entity_analysis%2Fvalue/ghidra/functions/function_ram%2Fvalue/disassembly?offset=4&limit=20",
    );
    expect(request.mock.calls[1]?.[0]).toBe(
      "/api/v1/cases/native-review/analyses/entity_analysis%2Fvalue/ghidra/functions/function_ram%2Fvalue/context",
    );
    expect(request.mock.calls[0]?.[1]).toMatchObject({ method: "GET", cache: "no-store" });
  });

  it("posts only a typed assistant descriptor, bounded history, and question", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ schema_version: "resurgam.assistant.answer.v1" }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "native-review",
      fetchImplementation: request as typeof fetch,
    });
    const context = {
      view: "code" as const,
      analysis_id: `entity_${"a".repeat(64)}`,
      function_id: "function_ram_0x1000",
    };

    await client.chatAssistant(
      context,
      [
        { role: "user", content: "What does it do?" },
        { role: "assistant", content: "The current evidence suggests parsing." },
      ],
      "Which branch should I inspect?",
    );

    const [url, options] = request.mock.calls[0] ?? [];
    expect(url).toBe("/api/v1/cases/native-review/assistant/chat");
    expect(options).toMatchObject({
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
    });
    expect(JSON.parse(String(options?.body))).toEqual({
      context,
      history: [
        { role: "user", content: "What does it do?" },
        { role: "assistant", content: "The current evidence suggests parsing." },
      ],
      question: "Which branch should I inspect?",
    });
    expect(String(options?.body)).not.toContain("api_key");
  });

  it("surfaces the bounded JSON error contract", async () => {
    const request = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ error: { code: "case_not_found", message: "Case does not exist" } }),
          { status: 404, headers: { "Content-Type": "application/json" } },
        ),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "missing",
      fetchImplementation: request as typeof fetch,
    });

    const failure = await client.getCase().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({
      status: 404,
      code: "case_not_found",
      message: "Case does not exist",
    });
  });

  it("uploads the file bytes to the selected case with an encoded file name", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(
          JSON.stringify({
            artifact_id: "artifact-a",
            sha256: "a".repeat(64),
            name: "client ü.bin",
          }),
          {
            headers: { "Content-Type": "application/json" },
          },
        ),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "local-review",
      fetchImplementation: request as typeof fetch,
    });
    const file = new File([new Uint8Array([0, 1, 255])], "client ü.bin");
    const controller = new AbortController();

    await client.uploadArtifact(file, controller.signal);

    expect(request).toHaveBeenCalledWith(
      "/api/v1/cases/local-review/workflow/upload",
      expect.objectContaining({
        method: "POST",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${TOKEN}`,
          "Content-Type": "application/octet-stream",
          "X-File-Name": "client%20%C3%BC.bin",
        },
        body: file,
        signal: controller.signal,
        credentials: "same-origin",
        cache: "no-store",
      }),
    );
  });

  it("uses bounded workflow routes and typed job and review requests", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response("{}", {
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "local-review",
      fetchImplementation: request as typeof fetch,
    });

    await client.getWorkflow();
    await client.startAnalysisJob("artifact-a", "analyse");
    await client.cancelAnalysisJob("job/a");
    await client.addReview("artifact-a", "follow-up", "Check the declared entry point.");

    expect(request.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/cases/local-review/workflow",
      "/api/v1/cases/local-review/workflow/jobs",
      "/api/v1/cases/local-review/workflow/jobs/job%2Fa/cancel",
      "/api/v1/cases/local-review/workflow/reviews",
    ]);
    expect(request.mock.calls[0]?.[1]?.method).toBe("GET");
    expect(JSON.parse(String(request.mock.calls[1]?.[1]?.body))).toEqual({
      artifact_id: "artifact-a",
      action: "analyse",
    });
    expect(JSON.parse(String(request.mock.calls[2]?.[1]?.body))).toEqual({});
    expect(JSON.parse(String(request.mock.calls[3]?.[1]?.body))).toEqual({
      artifact_id: "artifact-a",
      outcome: "follow-up",
      note: "Check the declared entry point.",
    });
  });

  it("preserves upload error codes so the UI can explain recovery", async () => {
    const request = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ error: { code: "upload_too_large", message: "Upload exceeds limit" } }),
          {
            status: 413,
            headers: { "Content-Type": "application/json" },
          },
        ),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "local-review",
      fetchImplementation: request as typeof fetch,
    });

    await expect(client.uploadArtifact(new File(["test"], "test.bin"))).rejects.toMatchObject({
      status: 413,
      code: "upload_too_large",
    });
  });

  it("starts a comparison with both file identifiers and the comparison action", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response("{}", {
          headers: { "Content-Type": "application/json" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "local-review",
      fetchImplementation: request as typeof fetch,
    });
    const controller = new AbortController();

    await client.startComparisonJob("baseline-a", "candidate-b", controller.signal);

    expect(request.mock.calls[0]?.[0]).toBe("/api/v1/cases/local-review/workflow/jobs");
    expect(request.mock.calls[0]?.[1]).toMatchObject({ method: "POST", signal: controller.signal });
    expect(JSON.parse(String(request.mock.calls[0]?.[1]?.body))).toEqual({
      artifact_id: "baseline-a",
      action: "compare",
      candidate_artifact_id: "candidate-b",
    });
  });

  it("rejects successful non-JSON responses", async () => {
    const request = vi.fn(
      async () =>
        new Response("not JSON", {
          status: 200,
          headers: { "Content-Type": "text/plain" },
        }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "demo",
      fetchImplementation: request as typeof fetch,
    });

    await expect(client.getCase()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("loads integrations and imports report bytes with explicit software and format headers", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response("{}", { headers: { "Content-Type": "application/json" } }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "review",
      fetchImplementation: request as typeof fetch,
    });
    const file = new File(["{}"], "report ü.json");
    const controller = new AbortController();

    await client.getIntegrations("entity_a/b", controller.signal);
    await client.importIntegrationReport("entity_selected", "capa", file, controller.signal);

    expect(request.mock.calls[0]?.[0]).toBe(
      "/api/v1/cases/review/artifacts/entity_a%2Fb/integrations",
    );
    expect(request.mock.calls[1]).toEqual([
      "/api/v1/cases/review/workflow/reports",
      expect.objectContaining({
        method: "POST",
        body: file,
        signal: controller.signal,
        cache: "no-store",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${TOKEN}`,
          "Content-Type": "application/octet-stream",
          "X-File-Name": "report%20%C3%BC.json",
          "X-Artifact-Id": "entity_selected",
          "X-Report-Format": "capa",
        },
      }),
    ]);
  });

  it("downloads review files through bearer-authenticated requests without token links", async () => {
    const request = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response("# Review", { headers: { "Content-Type": "text/markdown; charset=utf-8" } }),
    );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "review",
      fetchImplementation: request as typeof fetch,
    });
    const controller = new AbortController();
    const blob = await client.downloadIntegrationExport(
      "entity_a/b",
      "markdown",
      controller.signal,
    );

    expect(blob.size).toBe(8);
    expect(request.mock.calls[0]).toEqual([
      "/api/v1/cases/review/artifacts/entity_a%2Fb/export?format=markdown",
      expect.objectContaining({
        method: "GET",
        signal: controller.signal,
        cache: "no-store",
        credentials: "same-origin",
        headers: { Accept: "text/markdown", Authorization: `Bearer ${TOKEN}` },
      }),
    ]);
    expect(String(request.mock.calls[0]?.[0])).not.toContain(TOKEN);
  });

  it("rejects export errors and unexpected HTML responses before creating a download", async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ error: { code: "unauthorized", message: "Session expired" } }),
          { status: 401, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response("<html>wrong endpoint</html>", { headers: { "Content-Type": "text/html" } }),
      );
    const client = createApiClient({
      token: TOKEN,
      caseSlug: "review",
      fetchImplementation: request as typeof fetch,
    });

    await expect(client.downloadIntegrationExport("entity_a", "cyclonedx")).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
    });
    await expect(client.downloadIntegrationExport("entity_a", "markdown")).rejects.toMatchObject({
      code: "invalid_response",
    });
  });
});
