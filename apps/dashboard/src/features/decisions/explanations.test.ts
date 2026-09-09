import { describe, expect, it } from "vitest";
import type { ComparisonChangeRecord } from "../../api/types";
import { explainChange, groupChanges } from "./explanations";

function change(id: string, dimension: string): ComparisonChangeRecord {
  return {
    id,
    dimension,
    kind: "modified",
    subject: { kind: "record", key: id, label: id },
    before: "old",
    after: "new",
    evidence_ids: [`evidence-${id}`],
  };
}

describe("comparison explanations", () => {
  it("places fingerprint-only changes after field explanations while retaining their evidence", () => {
    const identity = change("hash", "artifact identity");
    const groups = groupChanges([
      identity,
      change("file", "shipped file content"),
      change("entry", "entry points"),
    ]);
    expect(groups.map((group) => group.dimension)).toEqual([
      "shipped file content",
      "entry points",
      "artifact identity",
    ]);
    expect(groups[2]?.changes[0]).toBe(identity);
  });
  it("does not turn changed file fingerprints into a behavior claim", () => {
    const result = explainChange("artifact identity");
    expect(result.title).toBe("The files contain different bytes");
    expect(result.meaning).toContain("without changing behavior");
    expect(result.check).toContain("compatibility tests");
  });

  it.each([
    ["dependency declarations", "requirements", "If your build"],
    ["locked packages", "does not establish which packages run", "If you install"],
    ["exports", "does not establish compatible argument types", "If callers depend"],
    ["entry points", "start or import", "If your application uses"],
    ["package scripts", "declared commands", "If your setup or build"],
    ["functions", "Names alone do not describe", "If these functions"],
  ])("explains %s with a conditional check", (dimension, meaning, check) => {
    expect(explainChange(dimension).meaning).toContain(meaning);
    expect(explainChange(dimension).check).toContain(check);
  });

  it("keeps unknown dimensions descriptive and links the full evidence without ranking by counts", () => {
    const first = change("one", "entry points");
    const records = [first, change("two", "future metadata"), change("three", "future metadata")];
    const groups = groupChanges(records);
    expect(groups.map((group) => group.dimension)).toEqual(["entry points", "future metadata"]);
    expect(groups[0]?.changes[0]).toBe(first);
    expect(groups[1]?.changes).toEqual(records.slice(1));
    expect(groups[1]?.meaning).toBe(
      "The compared analyses recorded different values in this area.",
    );
    expect(groups[1]?.check).toContain("before and after evidence");
  });
});
