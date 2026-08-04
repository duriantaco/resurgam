import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type { EntityRecord, SubjectDossierResponse } from "../../api/types";
import { SubjectInspector, safeJsonText } from "./SubjectInspector";

const NODE: EntityRecord = {
  id: `entity_${"a".repeat(64)}`,
  kind: "web-service",
  key: "https://example.test/",
  label: "HTTPS service at example.test",
};

const DOSSIER: SubjectDossierResponse = {
  schema_version: "resurgam.dashboard.subject-dossier.v1",
  case_slug: "surface-review",
  subject: {
    id: `subject_${"b".repeat(64)}`,
    kind: "web-service",
    key: "https://example.test/",
    labels: ["HTTPS service at example.test"],
    entity_ids: [NODE.id, `entity_${"c".repeat(64)}`],
    snapshot_count: 2,
  },
  latest_observed_at: "2026-08-04T08:00:00Z",
  claims: [
    {
      id: "claim-status",
      predicate: "http-status",
      value: { status: 200, marker: '<img src=x onerror="alert(1)">' },
      observed_at: "2026-08-04T08:00:00Z",
      basis: "direct-public-signal",
      evidence_ids: [`observation_${"d".repeat(64)}`],
      changed: true,
    },
  ],
  coverage: [
    {
      id: "coverage-root",
      capability: "public.https-root",
      status: "partial",
      started_at: "2026-08-04T07:59:58Z",
      finished_at: "2026-08-04T08:00:00Z",
      evidence_ids: [`observation_${"d".repeat(64)}`],
      scope: { url: "https://example.test/", crawl_depth: 0 },
      gaps: ["referenced resources were not fetched"],
      details: "One bounded HTTPS-root request completed.",
    },
  ],
  history: [
    {
      observation_id: `observation_${"d".repeat(64)}`,
      collector: "web.surface",
      mode: "active",
      retrieved_at: "2026-08-04T08:00:00Z",
    },
  ],
  counts: {
    claims: 1,
    projected_claims: 1,
    redacted_claims: 0,
    changed_claims: 1,
    coverage_records: 1,
    evidence: 1,
  },
  truncated: {
    claims: false,
    coverage: false,
    history: false,
    subject_snapshots: false,
  },
};

afterEach(cleanup);

describe("SubjectInspector", () => {
  it("keeps the selected identity visible while the dossier loads", async () => {
    let resolveDossier: ((value: SubjectDossierResponse) => void) | undefined;
    const dossier = new Promise<SubjectDossierResponse>((resolve) => {
      resolveDossier = resolve;
    });
    const client = {
      getSubjectDossier: vi.fn(() => dossier),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <SubjectInspector node={NODE} />
      </ApiProvider>,
    );

    expect(screen.getByText(NODE.label)).toBeVisible();
    expect(screen.getByText(NODE.key)).toBeVisible();
    expect(screen.getByRole("status")).toHaveTextContent("Loading evidence-linked dossier");

    await act(async () => resolveDossier?.(DOSSIER));
    expect(await screen.findByRole("heading", { name: "Latest observed facts" })).toBeVisible();
  });

  it("renders observed facts, changes, gaps, and evidence as escaped text", async () => {
    const client = {
      getSubjectDossier: vi.fn(async () => DOSSIER),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <SubjectInspector node={NODE} />
      </ApiProvider>,
    );

    expect(await screen.findAllByText("http-status")).toHaveLength(2);
    expect(screen.getByRole("heading", { name: "Latest observed facts" })).toBeVisible();
    expect(screen.getByText(/not automatically a contradiction/i)).toBeVisible();
    expect(screen.getByText("public.https-root")).toBeVisible();
    expect(screen.getByText("Declared scope")).toBeVisible();
    expect(screen.getByText(/crawl_depth/)).toBeVisible();
    expect(screen.getByText("referenced resources were not fetched")).toBeVisible();
    expect(screen.getByText("web.surface")).toBeVisible();
    expect(screen.getByText(/<img src=x onerror/)).toBeVisible();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(client.getSubjectDossier).toHaveBeenCalledWith(NODE.id, expect.any(AbortSignal));
  });

  it("states that missing coverage is not evidence of absence", async () => {
    const client = {
      getSubjectDossier: vi.fn(async () => ({
        ...DOSSIER,
        coverage: [],
        counts: { ...DOSSIER.counts, coverage_records: 0 },
      })),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <SubjectInspector node={NODE} />
      </ApiProvider>,
    );

    expect(
      await screen.findByText("No coverage recorded — this does not mean absent"),
    ).toBeVisible();
  });

  it("formats JSON-compatible values without evaluating them", () => {
    expect(safeJsonText({ enabled: true })).toBe('{\n  "enabled": true\n}');
    expect(safeJsonText("plain text")).toBe("plain text");
  });
});
