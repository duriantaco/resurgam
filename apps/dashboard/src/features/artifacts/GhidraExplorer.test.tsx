import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { createApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import { GhidraExplorer } from "./GhidraExplorer";

const ANALYSIS_ID = `entity_${"a".repeat(64)}`;

describe("GhidraExplorer", () => {
  it("loads verified semantic identifiers and renders decompilation as text", async () => {
    const request = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const body = url.endsWith("/decompilation")
        ? {
            schema_version: "resurgam.dashboard.ghidra-decompilation.v1",
            analysis_id: ANALYSIS_ID,
            result_sha256: "b".repeat(64),
            function: { id: "function_ram_0x1000", name: "main", entry: "ram:0x1000" },
            decompile_status: "complete",
            signature: "int main(void)",
            code: "int main(void) { return 7; }",
            total_characters: 28,
            truncated: false,
          }
        : {
            schema_version: "resurgam.dashboard.ghidra-functions.v1",
            analysis_id: ANALYSIS_ID,
            result_sha256: "b".repeat(64),
            items: [
              {
                id: "function_ram_0x1000",
                name: "main",
                entry: "ram:0x1000",
                namespace: "Global",
                signature: "int main(void)",
                calling_convention: "__cdecl",
                return_type: "int",
                body_address_count: 4,
                is_thunk: false,
                has_varargs: false,
                has_no_return: false,
                parameter_count: 0,
                decompile_status: "complete",
              },
            ],
            page: { offset: 0, limit: 25, returned: 1, total: 1, next_offset: null },
          };
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });
    const client = createApiClient({
      token: "A".repeat(43),
      caseSlug: "owned",
      fetchImplementation: request as typeof fetch,
    });

    render(
      <ApiProvider client={client}>
        <GhidraExplorer analysisId={ANALYSIS_ID} />
      </ApiProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Open explorer" }));

    expect(await screen.findByText("int main(void) { return 7; }")).toBeInTheDocument();
    expect(request).toHaveBeenCalledTimes(2);
  });
});
