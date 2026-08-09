import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { ArtifactRecord } from "../../api/types";
import { ArtifactCard } from "./ArtifactCard";

const DIGEST = "a".repeat(64);

const ARTIFACT: ArtifactRecord = {
  id: `entity_${"b".repeat(64)}`,
  kind: "artifact",
  key: `urn:sha256:${DIGEST}`,
  label: "owned client",
  sha256: DIGEST,
  size: 2048,
  format: "elf",
  architecture: "x86-64",
  infrastructure: {
    leads: [
      {
        id: `lead_${"c".repeat(64)}`,
        kind: "domain",
        value: "api.example.dev",
        status: "candidate",
        source: {
          label: "Static string",
          location: "file-offset:4812",
        },
        uncertainty: "The reference may be dead code, test data, or an inactive endpoint.",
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
    ],
    omitted: 0,
    truncated: false,
    source_state: "available",
    gaps: [],
    planned_command: `resurgam artifact pivot-plan sha256:${DIGEST} --case demo --collector dns --workspace .resurgam`,
  },
};

afterEach(cleanup);

describe("ArtifactCard", () => {
  it("renders recovered infrastructure with one artifact-wide planning command", () => {
    render(<ArtifactCard artifact={ARTIFACT} />);

    expect(screen.getByRole("heading", { name: "owned client" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Recovered infrastructure" })).toBeInTheDocument();
    expect(screen.getByText("api.example.dev")).toBeInTheDocument();
    expect(screen.getByText("candidate")).toBeInTheDocument();
    expect(screen.getByText("No matching coverage record")).toBeInTheDocument();
    expect(screen.getByText("Plan DNS collection for all current leads")).toBeInTheDocument();
    expect(
      screen.getByText(
        `resurgam artifact pivot-plan sha256:${DIGEST} --case demo --collector dns --workspace .resurgam`,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("supported source examined")).toBeInTheDocument();
  });
});
