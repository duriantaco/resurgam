import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { CaseSummary } from "../../api/types";
import { OverviewView } from "./OverviewView";

const SUMMARY: CaseSummary = {
  schema_version: 1,
  case_slug: "native-demo",
  counts: {
    entities: 12,
    relationships: 8,
    observations: 4,
    findings: 2,
    entity_evidence_links: 5,
    relationship_evidence_links: 3,
    finding_entity_links: 2,
    finding_evidence_links: 2,
    subjects: 6,
    subject_entity_links: 8,
    claims: 12,
    claim_evidence_links: 12,
    coverage: 2,
    coverage_evidence_links: 2,
  },
  entity_kinds: { artifact: 2, function: 10 },
  relationship_predicates: { "calls-function": 8 },
  observation_modes: { supplied: 2, derived: 2 },
  finding_statuses: { confirmed: 1, candidate: 1 },
  finding_severities: { informational: 1, medium: 1 },
  subject_kinds: { artifact: 2, package: 4 },
  claim_bases: { derived: 8, supplied: 4 },
  coverage_statuses: { complete: 1, partial: 1 },
  coverage_capabilities: { "analysis.static": 1, "web.https-root": 1 },
};

describe("OverviewView", () => {
  it("explains what the analyst sees and does not imply raw output access", () => {
    render(<OverviewView summary={SUMMARY} />);

    expect(screen.getByRole("heading", { name: "native-demo" })).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("Executed capabilities")).toBeInTheDocument();
    expect(screen.getByText("analysis.static")).toBeInTheDocument();
    expect(screen.getByText(/arbitrary analyzer files are not exposed/i)).toBeInTheDocument();
  });
});
