import { describe, expect, it } from "vitest";
import { parseView, resolveCaseSlug } from "./routes";

describe("dashboard routes", () => {
  it("resolves a traversal-safe case from the launch query", () => {
    expect(resolveCaseSlug("?case=native-demo")).toBe("native-demo");
  });

  it("rejects missing, encoded-separator, and malformed case names", () => {
    expect(resolveCaseSlug("")).toBeNull();
    expect(resolveCaseSlug("?case=a%2Fb")).toBeNull();
    expect(resolveCaseSlug("?case=Uppercase")).toBeNull();
  });

  it("falls back to overview for unsupported views", () => {
    expect(parseView("?view=graph")).toBe("graph");
    expect(parseView("?view=execute")).toBe("overview");
  });
});
