import { describe, expect, it, vi } from "vitest";
import { ApiError, createApiClient } from "./client";

const TOKEN = "B".repeat(43);

describe("dashboard API client", () => {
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
});
