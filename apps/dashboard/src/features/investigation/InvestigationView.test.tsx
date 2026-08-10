import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type { InvestigationResponse } from "../../api/types";
import { InvestigationView } from "./InvestigationView";

const PLAN_DIGEST = "9".repeat(64);
const REQUEST_DIGEST = "6".repeat(64);
const CALL_DIGEST = "5".repeat(64);
const CAPABILITY_STATE = {
  disposition: null,
  retry_policy: null,
  attempts: 0,
  definition_sha256: null,
  blocked_reason: null,
  last_finished_at: null,
  temporal_basis: null,
} as const;

const REPORT: InvestigationResponse = {
  schema_version: "resurgam.dashboard.investigation.v1",
  case_slug: "package-review",
  target: {
    scope: "case",
    label: "package-review",
    subject_id: null,
    subject_kind: null,
    subject_key: null,
    entity_counts: { artifact: 1, package: 12, technology: 2 },
    entity_kinds_omitted: 0,
  },
  goal: "Map the supplied package and prioritize bounded follow-up work.",
  policy: {
    network_policy: "propose",
    allow_active: false,
    max_steps: 64,
    max_network_steps: 16,
    allowed_capabilities: [],
    allowed_providers: [],
    allowed_provider_kinds: ["analyzer", "collector"],
    allowed_risk_classes: [],
  },
  summary: {
    routed_subjects: 13,
    fully_covered_subjects: 1,
    coverage_records: 3,
    answered_capabilities: 1,
    open_capabilities: 1,
    failed_capabilities: 1,
    unavailable_capabilities: 1,
    blocked_capabilities: 1,
    unsupported_capabilities: 1,
    unrouted_kinds: 1,
    recorded_gaps: 1,
    next_actions: 2,
  },
  questions: {
    answered: [
      {
        subject_id: "subject-artifact",
        subject_kind: "artifact",
        subject_key: `urn:sha256:${"a".repeat(64)}`,
        capability: "analysis.resurgam.static",
        coverage_ids: ["coverage-static"],
      },
    ],
    open: [
      {
        ...CAPABILITY_STATE,
        subject_id: "subject-package",
        subject_kind: "package",
        subject_key: "pkg:npm/react",
        capability: "vulnerability.osv-package-query",
        status: "absent",
        provider: "osv-package",
        provider_kind: "collector",
        network_required: true,
        command:
          "resurgam collect package pkg:npm/react --case package-review --collector osv-package",
        coverage_ids: [],
        gaps: [],
      },
    ],
    failed: [
      {
        ...CAPABILITY_STATE,
        subject_id: "subject-domain",
        subject_kind: "domain",
        subject_key: "api.example.test",
        capability: "certificate.transparency-enumeration",
        status: "failed",
        provider: "certificate-transparency",
        provider_kind: "collector",
        network_required: true,
        command: null,
        coverage_ids: ["coverage-ct"],
        gaps: [
          "The upstream query failed.",
          "No certificate rows were available for normalization.",
        ],
      },
    ],
    unavailable: [
      {
        ...CAPABILITY_STATE,
        subject_id: "subject-artifact",
        subject_kind: "artifact",
        subject_key: "sample.elf",
        capability: "analysis.ghidra",
        status: "unavailable",
        provider: "ghidra",
        provider_kind: "analyzer",
        network_required: false,
        command: null,
        coverage_ids: ["coverage-ghidra"],
        gaps: ["Ghidra is not installed."],
        note: "The provider was unavailable in this environment.",
      },
    ],
    blocked: [
      {
        ...CAPABILITY_STATE,
        subject_id: "subject-domain",
        subject_kind: "domain",
        subject_key: "api.example.test",
        capability: "dns.resolve-addresses",
        status: "partial",
        provider: "dns",
        provider_kind: "collector",
        network_required: true,
        command: "resurgam collect domain api.example.test --case package-review --collector dns",
        coverage_ids: ["coverage-dns"],
        gaps: ["The fixed resolver profile already returned a partial result."],
        disposition: "blocked",
        retry_policy: "scope-change",
        attempts: 1,
        blocked_reason: "Change the fixed profile or limits before retrying.",
        last_finished_at: "2026-08-09T00:00:00Z",
        temporal_basis: "historical",
        note: "The current fixed profile cannot make progress.",
      },
    ],
    unsupported: [
      {
        ...CAPABILITY_STATE,
        subject_id: "subject-package",
        subject_kind: "package",
        subject_key: "pkg:generic/vendor/item",
        capability: "vulnerability.osv-package-query",
        status: "not-applicable",
        provider: "osv-package",
        provider_kind: "collector",
        network_required: true,
        command:
          "resurgam collect package pkg:generic/vendor/item --case package-review --collector osv-package",
        coverage_ids: [],
        gaps: ["The package ecosystem has no supported OSV mapping."],
        disposition: "unsupported",
      },
    ],
    unrouted: [
      {
        kind: "technology",
        entity_count: 2,
        subject_count: 2,
        note: "No built-in capability applies.",
      },
    ],
    recorded_gaps: [
      {
        subject_id: "subject-artifact",
        capability: "analysis.resurgam.static",
        status: "complete",
        coverage_ids: ["coverage-static"],
        gap: "Runtime behavior was not observed.",
      },
    ],
  },
  next_actions: {
    planner: "coverage-gap",
    planner_version: "1",
    request_digest: REQUEST_DIGEST,
    omitted_by_policy: 0,
    omitted_by_planner: 0,
    omitted_by_budget: 0,
    steps: [
      {
        ordinal: 1,
        ...{
          ...CAPABILITY_STATE,
          subject_id: "subject-package",
          subject_kind: "package",
          subject_key: "pkg:npm/react",
          capability: "vulnerability.osv-package-query",
          status: "absent" as const,
          provider: "osv-package",
          provider_kind: "collector" as const,
          network_required: true,
          command:
            "resurgam collect package pkg:npm/react --case package-review --collector osv-package",
          coverage_ids: [],
          gaps: [],
        },
        reason: "absent",
        risk_class: "third-party-api",
        tool_name: "vulnerability.osv-package",
        tool_version: "2",
        mode: "passive",
        approval_required: true,
        execution_sha256: CALL_DIGEST,
        limits: '{"max_vulnerabilities":512}',
        scope: '{"contact_hosts":["api.osv.dev"]}',
      },
      {
        ordinal: 2,
        ...CAPABILITY_STATE,
        subject_id: "subject-domain",
        subject_kind: "domain",
        subject_key: "api.example.test",
        capability: "certificate.transparency-enumeration",
        status: "failed",
        provider: "certificate-transparency",
        provider_kind: "collector",
        network_required: true,
        command:
          "resurgam collect domain api.example.test --case package-review --collector certificate-transparency",
        coverage_ids: ["coverage-ct"],
        gaps: ["The upstream query failed."],
        reason: "failed",
        risk_class: "third-party-api",
        tool_name: "certificate.transparency-crtsh",
        tool_version: "1",
        mode: "passive",
        disposition: "retryable",
        retry_policy: "transient",
        attempts: 1,
        approval_required: true,
        execution_sha256: "4".repeat(64),
        limits: '{"queries":2}',
        scope: '{"target":"api.example.test"}',
      },
    ],
  },
  provenance: {
    graph_sha256: "7".repeat(64),
    ledger_digest: "8".repeat(64),
    coverage_sha256: "3".repeat(64),
    plan_digest: PLAN_DIGEST,
  },
  truncated: {
    answered: false,
    open: false,
    failed: false,
    unavailable: false,
    blocked: false,
    unsupported: false,
    unrouted: false,
    recorded_gaps: false,
    next_actions: false,
    entity_kinds: false,
  },
};

afterEach(cleanup);

describe("InvestigationView", () => {
  it("renders the target, analyst questions, ordered work, and explicit unknowns", async () => {
    const client = {
      getInvestigation: vi.fn(async () => REPORT),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <InvestigationView />
      </ApiProvider>,
    );

    expect(
      await screen.findByRole("heading", {
        name: "What do we know, and what should happen next?",
      }),
    ).toBeVisible();
    expect(screen.getByRole("heading", { name: "package-review" })).toBeVisible();
    expect(screen.getAllByText("Vulnerability OSV package query")).toHaveLength(2);
    expect(screen.getAllByText("Network contact")).toHaveLength(2);
    expect(screen.getAllByText("Risk: third-party-api")).toHaveLength(2);
    expect(screen.getByText("vulnerability.osv-package 2 · passive")).toBeVisible();
    expect(screen.getByTitle(CALL_DIGEST)).toBeVisible();

    const queue = screen.getByRole("heading", { name: "Next actions" }).closest("section");
    expect(queue).not.toBeNull();
    const actions = within(queue as HTMLElement).getAllByRole("listitem");
    expect(actions[0]).toHaveTextContent("pkg:npm/react");
    expect(actions[1]).toHaveTextContent("api.example.test");

    expect(
      screen.getByRole("heading", {
        name: "Retryable, blocked, unavailable, and unsupported",
      }),
    ).toBeVisible();
    expect(screen.getByText("Ghidra is not installed.")).toBeVisible();
    expect(screen.getByText("The provider was unavailable in this environment.")).toBeVisible();
    expect(screen.getByText("The current fixed profile cannot make progress.")).toBeVisible();
    expect(screen.getByText("No built-in capability applies.")).toBeVisible();
    expect(screen.getByText("No certificate rows were available for normalization.")).toBeVisible();
    expect(screen.getAllByText("technology")).toHaveLength(2);
    expect(screen.getByText("Runtime behavior was not observed.")).toBeVisible();
    expect(screen.getByTitle(PLAN_DIGEST)).toBeVisible();
    expect(screen.getByTitle(REQUEST_DIGEST)).toBeVisible();
    expect(screen.queryByRole("button", { name: /run|execute/i })).not.toBeInTheDocument();
    expect(client.getInvestigation).toHaveBeenCalledWith(expect.any(AbortSignal));
  });

  it("does not call an empty plan a clean result", async () => {
    const empty: InvestigationResponse = {
      ...REPORT,
      summary: { ...REPORT.summary, next_actions: 0 },
      next_actions: { ...REPORT.next_actions, steps: [] },
    };
    const client = {
      getInvestigation: vi.fn(async () => empty),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <InvestigationView />
      </ApiProvider>,
    );

    expect(await screen.findByText("No action is currently planned")).toBeVisible();
    expect(screen.getByText(/review unavailable and unrouted items/i)).toBeVisible();
  });

  it("reports entity kinds omitted by the bounded projection", async () => {
    const bounded: InvestigationResponse = {
      ...REPORT,
      target: { ...REPORT.target, entity_kinds_omitted: 3 },
    };
    const client = {
      getInvestigation: vi.fn(async () => bounded),
    } as unknown as ApiClient;

    render(
      <ApiProvider client={client}>
        <InvestigationView />
      </ApiProvider>,
    );

    expect(await screen.findByText(/3 additional entity kinds were omitted/i)).toBeVisible();
  });
});
