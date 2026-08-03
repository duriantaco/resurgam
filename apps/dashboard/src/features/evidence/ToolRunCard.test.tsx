import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ToolReceiptRecord } from "../../api/types";
import { ToolRunCard } from "./ToolRunCard";

const TOOL_RUN: ToolReceiptRecord = {
  id: `toolrun_${"a".repeat(64)}`,
  analysis_id: `entity_${"b".repeat(64)}`,
  tool: "ghidra.headless.v1",
  version: "1",
  status: "complete",
  execution_kind: "external-isolated",
  receipt_sha256: "c".repeat(64),
  receipt_available: true,
  isolation: {
    backend: "docker",
    profile: "ghidra",
    isolated: true,
    network_disabled: true,
    read_only_root: true,
  },
  returncode: 0,
  timed_out: false,
  warnings: [],
  stdout: {
    sha256: "d".repeat(64),
    total_bytes: 512,
    captured_bytes: 512,
    truncated: false,
  },
  stderr: null,
};

describe("ToolRunCard", () => {
  it("renders isolation and bounded stream metadata", () => {
    render(<ToolRunCard receipt={TOOL_RUN} />);

    expect(screen.getByRole("heading", { name: "ghidra.headless.v1" })).toBeInTheDocument();
    expect(screen.getByText("Network disabled").nextElementSibling).toHaveTextContent("Yes");
    expect(screen.getByText("512 B captured")).toBeInTheDocument();
  });
});
