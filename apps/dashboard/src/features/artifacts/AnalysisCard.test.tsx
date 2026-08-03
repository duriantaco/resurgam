import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { AnalysisRecord } from "../../api/types";
import { AnalysisCard } from "./AnalysisCard";

const ANALYSIS: AnalysisRecord = {
  id: `entity_${"a".repeat(64)}`,
  label: "native analysis",
  artifact_id: `entity_${"b".repeat(64)}`,
  artifact_sha256: "c".repeat(64),
  result_sha256: "d".repeat(64),
  output_sha256: "e".repeat(64),
  status: "complete",
  analyzers: [
    {
      name: "native.inventory.v1",
      version: "1",
      status: "complete",
      requested_capabilities: ["artifact.static-inventory"],
      completed_capabilities: ["artifact.static-inventory"],
      warnings: [],
    },
  ],
  ghidra: {
    selected: true,
    available: true,
    status: "complete",
    version: "12.1.2",
    receipt_sha256: "f".repeat(64),
    warnings: [],
  },
};

describe("AnalysisCard", () => {
  it("shows projected analyzer status and the verified semantic explorer", () => {
    render(<AnalysisCard analysis={ANALYSIS} />);

    expect(screen.getByText("native.inventory.v1")).toBeInTheDocument();
    expect(screen.getByText("12.1.2")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open explorer" })).toBeInTheDocument();
  });
});
