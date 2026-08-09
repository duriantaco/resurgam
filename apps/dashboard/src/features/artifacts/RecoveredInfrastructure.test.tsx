import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import {
  RecoveredInfrastructure,
  type RecoveredInfrastructureSummary,
} from "./RecoveredInfrastructure";

const PLAN_COMMAND = `resurgam artifact pivot-plan sha256:${"a".repeat(
  64,
)} --case demo --collector dns --workspace '/tmp/custom workspace'`;

const SUMMARY: RecoveredInfrastructureSummary = {
  leads: [
    {
      id: "lead-candidate",
      kind: "url",
      value: "https://api.example.test/v1/session",
      status: "candidate",
      source: {
        label: "Static string",
        location: "file-offset:4812",
      },
      uncertainty: "The string may be dead code, test data, or an inactive endpoint.",
      collection: {
        state: "not-recorded",
        records: [],
        records_omitted: 0,
        truncated: false,
        gaps: [],
      },
      links: [],
      links_omitted: 0,
    },
    {
      id: "lead-collected",
      kind: "domain",
      value: "cdn.example.test",
      status: "candidate",
      source: {
        label: "Ghidra string",
        location: "virtual-address:0x004017d0",
      },
      uncertainty:
        "Coverage records describe the declared collection scope and outcome; they do not prove the artifact contacted the endpoint.",
      collection: {
        state: "recorded",
        records: [
          {
            id: "coverage-dns",
            capability: "dns.resolve-addresses",
            status: "complete",
            started_at: "2026-08-06T08:29:59Z",
            finished_at: "2026-08-06T08:30:00Z",
            evidence_count: 1,
            gaps: ["CNAME chains were not collected."],
            gaps_omitted: 0,
          },
        ],
        records_omitted: 0,
        truncated: false,
        gaps: [],
      },
      links: [
        { id: "ip-1", kind: "ip", label: "203.0.113.20", predicate: "resolves-to" },
        {
          id: "certificate-1",
          kind: "tls-certificate",
          label: `sha256:${"a".repeat(64)}`,
          predicate: "presents-certificate",
        },
      ],
      links_omitted: 3,
    },
  ],
  omitted: 2,
  truncated: true,
  source_state: "available",
  gaps: ["Indicator extraction reached its configured candidate bound."],
  planned_command: PLAN_COMMAND,
};

afterEach(cleanup);

describe("RecoveredInfrastructure", () => {
  it("separates recovered leads, collection coverage, and linked graph results", () => {
    render(<RecoveredInfrastructure summary={SUMMARY} />);

    expect(screen.getByRole("region", { name: "Recovered infrastructure" })).toBeInTheDocument();
    expect(screen.getByText("2 leads")).toBeInTheDocument();
    expect(screen.getAllByText("candidate")).toHaveLength(2);
    expect(screen.getByText("supported source examined")).toBeInTheDocument();
    expect(screen.getByText("No matching coverage record")).toBeInTheDocument();
    expect(screen.getByText("1 coverage record shown")).toBeInTheDocument();
    expect(screen.getByText("complete")).toBeInTheDocument();
    expect(screen.getByText("2026-08-06T08:29:59Z")).toBeInTheDocument();
    expect(screen.getByText("2026-08-06T08:30:00Z").closest("p")).toHaveTextContent(
      "1 linked evidence record",
    );
    expect(screen.getByText(/does not prove ownership, current deployment/i)).toBeInTheDocument();
    expect(screen.queryByText("coverage recorded")).not.toBeInTheDocument();
  });

  it("shows one artifact-wide command, exact sources, predicates, bounds, and uncertainty", () => {
    render(<RecoveredInfrastructure summary={SUMMARY} />);

    expect(screen.getByText("file-offset:4812")).toBeInTheDocument();
    expect(screen.getByText("virtual-address:0x004017d0")).toBeInTheDocument();
    expect(screen.getAllByText(PLAN_COMMAND)).toHaveLength(1);
    expect(screen.getByText("Plan DNS collection for all current leads")).toBeInTheDocument();
    expect(screen.getByText(PLAN_COMMAND)).toHaveTextContent("--collector dns");
    expect(screen.getByText(PLAN_COMMAND)).toHaveTextContent("--workspace '/tmp/custom workspace'");
    expect(screen.getByText(/not scoped to an individual row/i)).toBeInTheDocument();
    expect(screen.getByText("203.0.113.20")).toBeInTheDocument();
    expect(screen.getByText(`sha256:${"a".repeat(64)}`)).toBeInTheDocument();
    expect(screen.getByText(/2 additional infrastructure leads were omitted/i)).toBeInTheDocument();
    expect(screen.getByText(/3 additional linked relationships were omitted/i)).toBeInTheDocument();
    expect(screen.getByText("Bounded-view gaps")).toBeInTheDocument();

    const linked = screen.getByRole("list", {
      name: "Linked infrastructure for cdn.example.test",
    });
    expect(within(linked).getByText("resolves-to")).toBeInTheDocument();
    expect(within(linked).getByText("presents-certificate")).toBeInTheDocument();
    expect(within(linked).getByText("ip")).toBeInTheDocument();
    expect(within(linked).getByText("tls-certificate")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("shows complete coverage honestly when the completed lookup linked no result", () => {
    const recorded = SUMMARY.leads[1];
    if (recorded === undefined) throw new Error("recorded lead fixture is missing");
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [{ ...recorded, links: [], links_omitted: 0 }],
          omitted: 0,
          truncated: false,
          source_state: "available",
          gaps: [],
          planned_command: PLAN_COMMAND,
        }}
      />,
    );

    expect(screen.getByText("candidate")).toBeInTheDocument();
    expect(screen.getByText("1 coverage record shown")).toBeInTheDocument();
    expect(screen.getByText("complete")).toBeInTheDocument();
    expect(
      screen.getByText(/coverage records exist, but no qualifying linked IP/i),
    ).toBeInTheDocument();
  });

  it("never renders a clean negative when the projection is truncated", () => {
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [],
          omitted: 0,
          truncated: true,
          source_state: "available",
          gaps: ["Indicator extraction reached a configured bound; additional leads may exist."],
          planned_command: null,
        }}
      />,
    );

    expect(
      screen.getByText(/No leads are visible in this bounded projection/i),
    ).toBeInTheDocument();
    expect(screen.getAllByText(/Additional leads may exist/i)).toHaveLength(2);
    expect(screen.queryByText(/within the completed extraction bounds/i)).not.toBeInTheDocument();
  });

  it("renders a qualified empty state after a complete extraction", () => {
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [],
          omitted: 0,
          truncated: false,
          source_state: "available",
          gaps: [],
          planned_command: null,
        }}
      />,
    );

    expect(screen.getByText("0 leads")).toBeInTheDocument();
    expect(screen.getByText(/within the completed extraction bounds/i)).toBeInTheDocument();
  });

  it("does not render a clean negative for an ingest-only artifact", () => {
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [],
          omitted: 0,
          truncated: false,
          source_state: "not-analyzed",
          gaps: [],
          planned_command: null,
        }}
      />,
    );

    expect(screen.getByText("not analyzed")).toBeInTheDocument();
    expect(screen.getByText(/No conclusion can be drawn/i)).toBeInTheDocument();
    expect(screen.queryByText(/within the completed extraction bounds/i)).not.toBeInTheDocument();
  });

  it("labels analyzed artifacts without a supported source as unsupported", () => {
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [],
          omitted: 0,
          truncated: false,
          source_state: "unsupported",
          gaps: [],
          planned_command: null,
        }}
      />,
    );

    expect(screen.getByText("unsupported source")).toBeInTheDocument();
    expect(
      screen.getByText(/not evidence that the artifact contains no endpoints/i),
    ).toBeInTheDocument();
  });

  it("shows omitted coverage records and gaps even when no visible gap remains", () => {
    const recorded = SUMMARY.leads[1];
    if (recorded === undefined) {
      throw new Error("recorded lead fixture is missing");
    }
    const coverage = recorded.collection.records[0];
    if (coverage === undefined) {
      throw new Error("coverage fixture is missing");
    }
    render(
      <RecoveredInfrastructure
        summary={{
          leads: [
            {
              ...recorded,
              collection: {
                state: "recorded",
                records: [{ ...coverage, gaps: [], gaps_omitted: 2 }],
                records_omitted: 3,
                truncated: true,
                gaps: [],
              },
            },
          ],
          omitted: 0,
          truncated: false,
          source_state: "available",
          gaps: [],
          planned_command: null,
        }}
      />,
    );

    expect(screen.getByText(/2 additional declared gaps were omitted/i)).toBeInTheDocument();
    expect(screen.getByText(/3 additional collection records were omitted/i)).toBeInTheDocument();
    expect(screen.getByText(/collection history is truncated/i)).toBeInTheDocument();
  });
});
