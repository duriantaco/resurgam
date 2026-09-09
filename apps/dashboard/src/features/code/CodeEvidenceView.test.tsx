import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type {
  AnalysisRecord,
  ArtifactRecord,
  CodeEvidenceContext,
  GhidraControlFlow,
  GhidraDecompilation,
  GhidraDisassembly,
  GhidraFunctionSummary,
  GhidraPageEnvelope,
  GhidraPcode,
  PageEnvelope,
} from "../../api/types";
import { CodeEvidenceView } from "./CodeEvidenceView";

const ANALYSIS_ID = `entity_${"a".repeat(64)}`;
const FUNCTION_ID = "function_ram_0x1000";

const ANALYSIS: AnalysisRecord = {
  id: ANALYSIS_ID,
  label: "owned native analysis",
  artifact_id: `entity_${"b".repeat(64)}`,
  artifact_sha256: "1".repeat(64),
  result_sha256: "2".repeat(64),
  output_sha256: "3".repeat(64),
  status: "complete",
  ecosystem: null,
  container: null,
  mobile: null,
  analyzers: [],
  ghidra: {
    selected: true,
    available: true,
    status: "complete",
    version: "12.1.2",
    receipt_sha256: "4".repeat(64),
    native_program: true,
    warnings: [],
  },
};

const FUNC: GhidraFunctionSummary = {
  id: FUNCTION_ID,
  name: "owned_function",
  entry: "ram:0x1000",
  namespace: "Global",
  signature: "int owned_function(void)",
  calling_convention: "__cdecl",
  return_type: "int",
  body_address_count: 4,
  is_thunk: false,
  has_varargs: false,
  has_no_return: false,
  parameter_count: 0,
  decompile_status: "complete",
};

function client(
  analysis = ANALYSIS,
  func = FUNC,
  findingTitle = "Function requires review",
): ApiClient {
  const functions: GhidraPageEnvelope<GhidraFunctionSummary> = {
    schema_version: "resurgam.dashboard.ghidra-functions.v1",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    items: [func],
    page: { offset: 0, limit: 500, returned: 1, total: 1, next_offset: null },
  };
  const decompile: GhidraDecompilation = {
    schema_version: "resurgam.dashboard.ghidra-decompilation.v1",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    function: func,
    decompile_status: "complete",
    signature: func.signature,
    code: `int ${func.name}(void) { return 7; }`,
    total_characters: 39,
    truncated: false,
  };
  const listing: GhidraDisassembly = {
    schema_version: "resurgam.dashboard.ghidra-disassembly.v1",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    function: func,
    instructions: [
      {
        address: "ram:0x1000",
        bytes: "b807000000",
        mnemonic: "MOV",
        operands: ["EAX", "0x7"],
        length: 5,
        flow_type: "FALL_THROUGH",
      },
    ],
    page: { offset: 0, limit: 500, returned: 1, total: 1, next_offset: null },
  };
  const flow: GhidraControlFlow = {
    schema_version: "resurgam.dashboard.ghidra-cfg.v1",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    function: func,
    blocks: [
      {
        name: func.name,
        start: "ram:0x1000",
        end: "ram:0x1004",
        address_count: 5,
        flow_type: "TERMINATOR",
        destinations: [],
      },
    ],
    page: { offset: 0, limit: 500, returned: 1, total: 1, next_offset: null },
  };
  const pcode: GhidraPcode = {
    schema_version: "resurgam.dashboard.ghidra-pcode.v1",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    function: func,
    instructions: [{ address: "ram:0x1000", mnemonic: "MOV", operations: [] }],
    page: { offset: 0, limit: 500, returned: 1, total: 1, next_offset: null },
  };
  const context: CodeEvidenceContext = {
    schema_version: "resurgam.dashboard.code-evidence-context.v1",
    case_slug: "demo",
    analysis_id: analysis.id,
    result_sha256: "2".repeat(64),
    artifact_sha256: "1".repeat(64),
    output_sha256: "3".repeat(64),
    function: func,
    entity: {
      id: `entity_${"c".repeat(64)}`,
      kind: "native-function",
      key: "urn:resurgam:native-function:owned",
      label: func.name,
    },
    related_entities: [],
    relationships: [],
    findings: [
      {
        id: `finding_${"d".repeat(64)}`,
        title: findingTitle,
        category: "code-review",
        status: "candidate",
        severity: "medium",
        entity_ids: [`entity_${"c".repeat(64)}`],
        evidence_ids: [`observation_${"e".repeat(64)}`],
        details: "Exact function-scoped finding.",
        details_truncated: false,
      },
    ],
    evidence: [
      {
        id: `observation_${"e".repeat(64)}`,
        collector: "fixture.code-review",
        version: "1",
        mode: "derived",
        source_uri: "urn:resurgam:test",
        retrieved_at: "2026-08-13T00:00:00Z",
        raw_sha256: "f".repeat(64),
      },
    ],
    provenance: [],
    sources: [{ path: "ghidra/functions.json", size: 123, sha256: "8".repeat(64) }],
    truncated: { relationships: false, findings: false, evidence: false },
  };
  const analyses: PageEnvelope<AnalysisRecord> = {
    schema_version: "resurgam.dashboard.analyses-page.v1",
    case_slug: "demo",
    items: [analysis],
    page: { limit: 100, returned: 1, next_cursor: null },
  };
  return {
    getAnalyses: vi.fn(async () => analyses),
    getGhidraFunctions: vi.fn(async () => functions),
    getGhidraDecompilation: vi.fn(async () => decompile),
    getGhidraDisassembly: vi.fn(async () => listing),
    getGhidraControlFlow: vi.fn(async () => flow),
    getGhidraPcode: vi.fn(async () => pcode),
    getCodeEvidenceContext: vi.fn(async () => context),
  } as unknown as ApiClient;
}

const OTHER_ANALYSIS: AnalysisRecord = {
  ...ANALYSIS,
  id: `entity_${"9".repeat(64)}`,
  artifact_id: `entity_${"8".repeat(64)}`,
  label: "other software analysis",
};
const OTHER_FUNC: GhidraFunctionSummary = {
  ...FUNC,
  id: "function_ram_0x2000",
  name: "other_function",
  signature: "int other_function(void)",
};

function analysisPage(
  items: readonly AnalysisRecord[],
  nextCursor: string | null = null,
): PageEnvelope<AnalysisRecord> {
  return {
    schema_version: "resurgam.dashboard.analyses-page.v1",
    case_slug: "demo",
    items,
    page: { limit: 100, returned: items.length, next_cursor: nextCursor },
  };
}

function twoFileClient() {
  const first = client();
  const second = client(OTHER_ANALYSIS, OTHER_FUNC, "Other file needs attention");
  const forAnalysis = (id: string) => (id === ANALYSIS_ID ? first : second);
  const api: ApiClient = {
    ...first,
    getAnalyses: vi.fn(async () => analysisPage([ANALYSIS, OTHER_ANALYSIS])),
    getGhidraFunctions: vi.fn((id, query, signal) =>
      forAnalysis(id).getGhidraFunctions(id, query, signal),
    ),
    getGhidraDecompilation: vi.fn((id, functionId, signal) =>
      forAnalysis(id).getGhidraDecompilation(id, functionId, signal),
    ),
    getGhidraDisassembly: vi.fn((id, functionId, query, signal) =>
      forAnalysis(id).getGhidraDisassembly(id, functionId, query, signal),
    ),
    getGhidraControlFlow: vi.fn((id, functionId, query, signal) =>
      forAnalysis(id).getGhidraControlFlow(id, functionId, query, signal),
    ),
    getGhidraPcode: vi.fn((id, functionId, query, signal) =>
      forAnalysis(id).getGhidraPcode(id, functionId, query, signal),
    ),
    getCodeEvidenceContext: vi.fn((id, functionId, signal) =>
      forAnalysis(id).getCodeEvidenceContext(id, functionId, signal),
    ),
  };
  return { api, first, second };
}

afterEach(cleanup);

describe("CodeEvidenceView", () => {
  it("keeps code, findings, evidence, provenance, and native handoff together", async () => {
    const api = client();
    const onAssistantContext = vi.fn();
    render(
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          onAssistantContext={onAssistantContext}
        />
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { name: "Code evidence" })).toBeVisible();
    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();
    expect(await screen.findByText("Function requires review")).toBeVisible();
    expect(await screen.findByText("fixture.code-review 1")).toBeVisible();
    expect(await screen.findByText(/resurgam ghidra open --case demo/)).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Listing" }));
    const table = await screen.findByRole("table");
    expect(within(table).getByText("b8 07 00 00 00")).toBeVisible();
    expect(within(table).getByText("EAX, 0x7")).toBeVisible();

    fireEvent.click(screen.getByText("Provenance and source documents"));
    expect(screen.getByText("ghidra/functions.json")).toBeVisible();
    expect(api.getCodeEvidenceContext).toHaveBeenCalledWith(
      ANALYSIS_ID,
      FUNCTION_ID,
      expect.any(AbortSignal),
    );
    expect(onAssistantContext).toHaveBeenLastCalledWith({
      view: "code",
      analysis_id: ANALYSIS_ID,
      function_id: FUNCTION_ID,
      artifact_id: ANALYSIS.artifact_id,
    });
  });

  it("finds a later-page analysis and only loads code for the selected file", async () => {
    const { api } = twoFileClient();
    api.getAnalyses = vi
      .fn()
      .mockResolvedValueOnce(analysisPage([OTHER_ANALYSIS], "page-two"))
      .mockResolvedValueOnce(analysisPage([ANALYSIS]));
    render(
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId={ANALYSIS.artifact_id}
        />
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: OTHER_ANALYSIS.label })).not.toBeInTheDocument();
    expect(within(screen.getByLabelText("Analysis")).getAllByRole("option")).toHaveLength(1);
    expect(api.getAnalyses).toHaveBeenNthCalledWith(
      2,
      { limit: 100, cursor: "page-two" },
      expect.any(AbortSignal),
    );
    expect(api.getGhidraFunctions).toHaveBeenCalledOnce();
    expect(api.getGhidraFunctions).toHaveBeenCalledWith(
      ANALYSIS_ID,
      expect.any(Object),
      expect.any(AbortSignal),
    );
  });

  it("removes the old code while another file loads and publishes its new assistant context", async () => {
    const { api, second } = twoFileClient();
    const otherFunctions = await second.getGhidraFunctions(OTHER_ANALYSIS.id);
    let finishFunctions: (value: GhidraPageEnvelope<GhidraFunctionSummary>) => void = () =>
      undefined;
    const pendingFunctions = new Promise<GhidraPageEnvelope<GhidraFunctionSummary>>((resolve) => {
      finishFunctions = resolve;
    });
    vi.mocked(second.getGhidraFunctions).mockReturnValueOnce(pendingFunctions);
    const onAssistantContext = vi.fn();
    const view = (selectedId: string | null) => (
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId={selectedId}
          onAssistantContext={onAssistantContext}
        />
      </ApiProvider>
    );
    const { rerender } = render(view(ANALYSIS.artifact_id));
    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();
    expect(await screen.findByText("Function requires review")).toBeVisible();

    rerender(view(OTHER_ANALYSIS.artifact_id));

    expect(screen.queryByRole("heading", { name: "owned_function" })).not.toBeInTheDocument();
    expect(screen.queryByText("Function requires review")).not.toBeInTheDocument();
    expect(screen.queryByText("int owned_function(void) { return 7; }")).not.toBeInTheDocument();
    await act(async () => {
      finishFunctions(otherFunctions);
    });
    expect(await screen.findByRole("heading", { name: "other_function" })).toBeVisible();
    expect(await screen.findByText("Other file needs attention")).toBeVisible();
    expect(onAssistantContext).toHaveBeenLastCalledWith({
      view: "code",
      analysis_id: OTHER_ANALYSIS.id,
      function_id: OTHER_FUNC.id,
      artifact_id: OTHER_ANALYSIS.artifact_id,
    });

    rerender(view(null));
    expect(screen.getByText("No verified code publication is available")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "other_function" })).not.toBeInTheDocument();
  });

  it("discards a late evidence response from the previous selected file", async () => {
    const { api, first } = twoFileClient();
    const oldEvidence = await first.getCodeEvidenceContext(ANALYSIS_ID, FUNCTION_ID);
    let finishEvidence: (value: CodeEvidenceContext) => void = () => undefined;
    const pendingEvidence = new Promise<CodeEvidenceContext>((resolve) => {
      finishEvidence = resolve;
    });
    vi.mocked(first.getCodeEvidenceContext).mockReturnValueOnce(pendingEvidence);
    const view = (selectedId: string | null) => (
      <ApiProvider client={api}>
        <CodeEvidenceView caseSlug="demo" onNavigate={vi.fn()} selectedArtifactId={selectedId} />
      </ApiProvider>
    );
    const { rerender } = render(view(ANALYSIS.artifact_id));
    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();
    const previousSignal = vi.mocked(api.getCodeEvidenceContext).mock.calls[0]?.[2];

    rerender(view(OTHER_ANALYSIS.artifact_id));
    expect(await screen.findByText("Other file needs attention")).toBeVisible();
    expect(previousSignal?.aborted).toBe(true);
    await act(async () => {
      finishEvidence(oldEvidence);
    });

    expect(screen.queryByText("Function requires review")).not.toBeInTheDocument();
    expect(screen.getByText("Other file needs attention")).toBeVisible();
  });

  it("does not fall back to another file when the selection has no code publication", async () => {
    const { api } = twoFileClient();
    render(
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId="file-without-code"
        />
      </ApiProvider>,
    );

    expect(await screen.findByText("No verified code publication is available")).toBeVisible();
    expect(api.getGhidraFunctions).not.toHaveBeenCalled();
    expect(api.getCodeEvidenceContext).not.toHaveBeenCalled();
  });

  it("does not substitute another analysis for an unavailable requested publication", async () => {
    const { api } = twoFileClient();
    render(
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId={ANALYSIS.artifact_id}
          preferredAnalysisId={OTHER_ANALYSIS.id}
        />
      </ApiProvider>,
    );

    expect(await screen.findByText("Selected code analysis is unavailable")).toBeVisible();
    expect(api.getGhidraFunctions).not.toHaveBeenCalled();
    expect(api.getCodeEvidenceContext).not.toHaveBeenCalled();
  });

  it("honors the exact analysis from a shared link and restores it after a dropdown change", async () => {
    const { api } = twoFileClient();
    api.getAnalyses = vi.fn(async () =>
      analysisPage([ANALYSIS, { ...OTHER_ANALYSIS, artifact_id: ANALYSIS.artifact_id }]),
    );
    const onSelectAnalysis = vi.fn();
    const view = (preferredAnalysisId: string) => (
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId={ANALYSIS.artifact_id}
          preferredAnalysisId={preferredAnalysisId}
          onSelectAnalysis={onSelectAnalysis}
        />
      </ApiProvider>
    );
    const { rerender } = render(view(OTHER_ANALYSIS.id));

    expect(await screen.findByRole("heading", { name: "other_function" })).toBeVisible();
    expect(api.getGhidraFunctions).toHaveBeenNthCalledWith(
      1,
      OTHER_ANALYSIS.id,
      expect.any(Object),
      expect.any(AbortSignal),
    );
    fireEvent.change(screen.getByLabelText("Analysis"), { target: { value: ANALYSIS_ID } });
    expect(onSelectAnalysis).toHaveBeenCalledWith(ANALYSIS_ID);
    rerender(view(ANALYSIS_ID));
    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();

    rerender(view(OTHER_ANALYSIS.id));

    expect(await screen.findByRole("heading", { name: "other_function" })).toBeVisible();
    expect(screen.getByLabelText("Analysis")).toHaveValue(OTHER_ANALYSIS.id);
    expect(screen.queryByRole("heading", { name: "owned_function" })).not.toBeInTheDocument();
  });

  it("binds a legacy analysis by exact digest and still scopes the assistant to the selected file", async () => {
    const selectedArtifact: ArtifactRecord = {
      id: `entity_${"b".repeat(64)}`,
      kind: "artifact",
      key: `urn:sha256:${"1".repeat(64)}`,
      label: "Selected binary",
      sha256: "1".repeat(64),
      size: 32,
      format: "elf",
      architecture: "x86-64",
      infrastructure: {
        leads: [],
        omitted: 0,
        truncated: false,
        source_state: "available",
        gaps: [],
        planned_command: null,
      },
    };
    const legacy = { ...ANALYSIS, artifact_id: null };
    const api = client(legacy);
    api.getAnalyses = vi.fn(async () =>
      analysisPage([
        { ...OTHER_ANALYSIS, artifact_id: null, artifact_sha256: "9".repeat(64) },
        legacy,
      ]),
    );
    const onAssistantContext = vi.fn();
    render(
      <ApiProvider client={api}>
        <CodeEvidenceView
          caseSlug="demo"
          onNavigate={vi.fn()}
          selectedArtifactId={selectedArtifact.id}
          selectedArtifact={selectedArtifact}
          onAssistantContext={onAssistantContext}
        />
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { name: "owned_function" })).toBeVisible();
    expect(within(screen.getByLabelText("Analysis")).getAllByRole("option")).toHaveLength(1);
    expect(api.getGhidraFunctions).toHaveBeenCalledWith(
      ANALYSIS_ID,
      expect.any(Object),
      expect.any(AbortSignal),
    );
    expect(onAssistantContext).toHaveBeenLastCalledWith({
      view: "code",
      artifact_id: selectedArtifact.id,
      analysis_id: ANALYSIS_ID,
      function_id: FUNCTION_ID,
    });
  });
});
