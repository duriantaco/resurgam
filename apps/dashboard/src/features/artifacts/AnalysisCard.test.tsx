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
  ecosystem: null,
  container: null,
  mobile: null,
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
    native_program: true,
    warnings: [],
  },
};

describe("AnalysisCard", () => {
  it("shows projected analyzer status and the native Ghidra handoff", () => {
    render(<AnalysisCard analysis={ANALYSIS} caseSlug="native-review" onOpenCode={() => {}} />);

    expect(screen.getByText("native.inventory.v1")).toBeInTheDocument();
    expect(screen.getByText("12.1.2")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Inspect verified code and case evidence" }),
    ).toBeEnabled();
    expect(screen.getByText(/resurgam ghidra open --case native-review/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open explorer" })).not.toBeInTheDocument();
  });

  it("shows package declarations, tools, commands, and their evidence limits", () => {
    const ecosystemAnalysis: AnalysisRecord = {
      ...ANALYSIS,
      ghidra: { ...ANALYSIS.ghidra, selected: false, available: false, status: null },
      ecosystem: {
        selected: true,
        applicable: true,
        status: "complete",
        counts: {
          manifests_emitted: 1,
          dependency_declarations: 2,
          locked_packages: 1,
          technology_signals: 2,
        },
        manifests: [
          {
            id: "1".repeat(64),
            path: "package/package.json",
            kind: "npm-package-json",
            status: "valid",
            sha256: "2".repeat(64),
            diagnostics: [],
          },
        ],
        packages: [
          {
            manifest_id: "1".repeat(64),
            ecosystem: "npm",
            name: "owned-ui",
            purl: "pkg:npm/owned-ui",
            version: "1.2.3",
            requires_runtime: ">=22",
            private: true,
          },
        ],
        dependencies: [
          {
            manifest_id: "1".repeat(64),
            ecosystem: "npm",
            name: "next",
            purl: "pkg:npm/next",
            scope: "runtime",
            declaration: "^15",
            optional: false,
            conditional: false,
            marker: null,
          },
        ],
        locked_packages: [
          {
            manifest_id: "1".repeat(64),
            name: "next",
            version: "15.4.1",
            install_path: "node_modules/next",
            integrity: "sha512-fixture",
          },
        ],
        scripts: [
          {
            manifest_id: "1".repeat(64),
            name: "build",
            target: '<img src=x onerror="alert(1)">',
          },
        ],
        entry_points: [],
        technologies: [
          {
            manifest_id: "1".repeat(64),
            technology: "Next.js",
            category: "frontend-framework",
            basis: "declared-dependency",
            scope: "runtime",
            declaration: "^15",
          },
        ],
        truncated: { dependencies: true },
        warnings: [],
        stop_reason: null,
      },
    };

    render(<AnalysisCard analysis={ecosystemAnalysis} caseSlug="native-review" />);

    expect(screen.getByRole("region", { name: "Declared package metadata" })).toBeInTheDocument();
    expect(screen.getByText("owned-ui")).toBeInTheDocument();
    expect(screen.getByText("Next.js")).toBeInTheDocument();
    expect(screen.getAllByText("next")).toHaveLength(2);
    expect(screen.getByText("15.4.1")).toBeInTheDocument();
    expect(screen.getByText(/not proof that the package was installed/i)).toBeInTheDocument();
    expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(screen.getByText(/not proof that a framework was loaded/i)).toBeInTheDocument();
    expect(screen.getByText(/bounded preview/i)).toBeInTheDocument();
  });
});
