export interface CaseCounts {
  readonly entities: number;
  readonly relationships: number;
  readonly observations: number;
  readonly findings: number;
  readonly entity_evidence_links: number;
  readonly relationship_evidence_links: number;
  readonly finding_entity_links: number;
  readonly finding_evidence_links: number;
}

export interface CaseSummary {
  readonly schema_version: number;
  readonly case_slug: string;
  readonly counts: CaseCounts;
  readonly entity_kinds: Readonly<Record<string, number>>;
  readonly relationship_predicates: Readonly<Record<string, number>>;
  readonly observation_modes: Readonly<Record<string, number>>;
  readonly finding_statuses: Readonly<Record<string, number>>;
  readonly finding_severities: Readonly<Record<string, number>>;
}

export interface CaseResponse {
  readonly schema_version: "resurgam.dashboard.case.v1";
  readonly case: CaseSummary;
}

export interface PageMetadata {
  readonly limit: number;
  readonly returned: number;
  readonly next_cursor: string | null;
}

export interface PageEnvelope<T> {
  readonly schema_version:
    | "resurgam.dashboard.artifacts-page.v1"
    | "resurgam.dashboard.analyses-page.v1"
    | "resurgam.dashboard.findings-page.v1"
    | "resurgam.dashboard.observations-page.v1"
    | "resurgam.dashboard.tool-runs-page.v1";
  readonly case_slug: string;
  readonly items: readonly T[];
  readonly page: PageMetadata;
}

export interface EntityRecord {
  readonly id: string;
  readonly kind: string;
  readonly key: string;
  readonly label: string;
}

export interface RelationshipRecord {
  readonly id: string;
  readonly source_id: string;
  readonly predicate: string;
  readonly target_id: string;
}

export type ObservationMode = "passive" | "authenticated" | "active" | "supplied" | "derived";

export interface ObservationRecord {
  readonly id: string;
  readonly collector: string;
  readonly version: string;
  readonly mode: ObservationMode;
  readonly source_uri: string;
  readonly retrieved_at: string;
  readonly raw_sha256: string;
}

export type FindingStatus = "candidate" | "confirmed" | "rejected" | "resolved";
export type FindingSeverity = "informational" | "low" | "medium" | "high" | "critical";

export interface FindingRecord {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly status: FindingStatus;
  readonly severity: FindingSeverity;
  readonly entity_ids: readonly string[];
  readonly evidence_ids: readonly string[];
  readonly details: string;
  readonly details_truncated: boolean;
}

export interface ArtifactRecord {
  readonly id: string;
  readonly kind: "artifact";
  readonly key: string;
  readonly label: string;
  readonly sha256: string | null;
  readonly size: number | null;
  readonly format: string | null;
  readonly architecture: string | null;
}

export interface AnalysisRecord {
  readonly id: string;
  readonly label: string;
  readonly artifact_id: string | null;
  readonly artifact_sha256: string | null;
  readonly result_sha256: string | null;
  readonly output_sha256: string | null;
  readonly status: string;
  readonly ghidra: GhidraSummary;
  readonly analyzers: readonly AnalyzerSummary[];
}

export interface GhidraSummary {
  readonly selected: boolean;
  readonly available: boolean;
  readonly status: string | null;
  readonly version: string | null;
  readonly receipt_sha256: string | null;
  readonly warnings: readonly string[];
}

export interface AnalyzerSummary {
  readonly name: string;
  readonly version: string | null;
  readonly status: string;
  readonly requested_capabilities: readonly string[];
  readonly completed_capabilities: readonly string[];
  readonly warnings: readonly string[];
}

export interface ToolReceiptRecord {
  readonly id: string;
  readonly analysis_id: string | null;
  readonly tool: string;
  readonly version: string | null;
  readonly execution_kind: string | null;
  readonly status: string;
  readonly timed_out: boolean;
  readonly receipt_sha256: string | null;
  readonly receipt_available: boolean;
  readonly returncode: number | null;
  readonly isolation: IsolationSummary;
  readonly warnings: readonly string[];
  readonly stdout: StreamSummary | null;
  readonly stderr: StreamSummary | null;
}

export interface IsolationSummary {
  readonly backend: string | null;
  readonly profile: string | null;
  readonly isolated: boolean;
  readonly network_disabled: boolean;
  readonly read_only_root: boolean;
}

export interface StreamSummary {
  readonly sha256: string | null;
  readonly total_bytes: number | null;
  readonly captured_bytes: number | null;
  readonly truncated: boolean;
}

export interface GraphResponse {
  readonly schema_version: "resurgam.dashboard.graph.v1";
  readonly case_slug: string;
  readonly nodes: readonly EntityRecord[];
  readonly edges: readonly RelationshipRecord[];
  readonly focus: string | null;
  readonly depth: 0 | 1;
  readonly page: PageMetadata;
}

export interface ApiErrorBody {
  readonly error?: {
    readonly code?: string;
    readonly message?: string;
  };
}

export interface PageQuery {
  readonly limit?: number;
  readonly cursor?: string | null;
}

export interface ObservationQuery extends PageQuery {
  readonly mode?: ObservationMode | "";
}

export interface FindingQuery extends PageQuery {
  readonly status?: FindingStatus | "";
  readonly severity?: FindingSeverity | "";
}

export interface GraphQuery extends PageQuery {
  readonly focus?: string;
  readonly depth?: 0 | 1;
}

export interface OffsetPageQuery {
  readonly offset?: number;
  readonly limit?: number;
}

export interface OffsetPageMetadata {
  readonly offset: number;
  readonly limit: number;
  readonly returned: number;
  readonly total: number;
  readonly next_offset: number | null;
}

export interface GhidraPageEnvelope<T> {
  readonly schema_version: string;
  readonly analysis_id: string;
  readonly result_sha256: string;
  readonly items: readonly T[];
  readonly page: OffsetPageMetadata;
}

export interface GhidraFunctionSummary {
  readonly id: string;
  readonly name: string;
  readonly entry: string;
  readonly namespace: string;
  readonly signature: string;
  readonly calling_convention: string | null;
  readonly return_type: string;
  readonly body_address_count: number;
  readonly is_thunk: boolean;
  readonly has_varargs: boolean;
  readonly has_no_return: boolean;
  readonly parameter_count: number;
  readonly decompile_status: string | null;
}

export interface GhidraImport {
  readonly name: string;
  readonly qualified_name: string;
  readonly library: string;
  readonly symbol_type: string;
  readonly address: string | null;
}

export interface GhidraString {
  readonly address: string;
  readonly value: string;
  readonly length: number;
  readonly data_type: string;
}

export interface GhidraCallEdge {
  readonly source: string;
  readonly source_entry: string;
  readonly target: string;
  readonly target_entry: string;
  readonly target_name: string;
  readonly target_external: boolean;
}

export interface GhidraFunctionIdentity {
  readonly id: string;
  readonly name: string;
  readonly entry: string;
}

export interface GhidraDecompilation {
  readonly schema_version: "resurgam.dashboard.ghidra-decompilation.v1";
  readonly analysis_id: string;
  readonly result_sha256: string;
  readonly function: GhidraFunctionIdentity;
  readonly decompile_status: string | null;
  readonly signature: string | null;
  readonly code: string | null;
  readonly total_characters: number;
  readonly truncated: boolean;
}

export interface GhidraCfgDestination {
  readonly address: string;
  readonly referent: string;
  readonly flow_type: string;
}

export interface GhidraCfgBlock {
  readonly name: string;
  readonly start: string;
  readonly end: string;
  readonly address_count: number;
  readonly flow_type: string;
  readonly destinations: readonly GhidraCfgDestination[];
}

export interface GhidraControlFlow {
  readonly schema_version: "resurgam.dashboard.ghidra-cfg.v1";
  readonly analysis_id: string;
  readonly result_sha256: string;
  readonly function: GhidraFunctionIdentity;
  readonly blocks: readonly GhidraCfgBlock[];
  readonly page: OffsetPageMetadata;
}

export interface GhidraVarnode {
  readonly address: string;
  readonly offset: string;
  readonly size: number;
  readonly kind: string;
}

export interface GhidraPcodeOperation {
  readonly sequence: number;
  readonly opcode: number;
  readonly mnemonic: string;
  readonly output: GhidraVarnode | null;
  readonly inputs: readonly (GhidraVarnode | null)[];
}

export interface GhidraPcodeInstruction {
  readonly address: string;
  readonly mnemonic: string;
  readonly operations: readonly GhidraPcodeOperation[];
}

export interface GhidraPcode {
  readonly schema_version: "resurgam.dashboard.ghidra-pcode.v1";
  readonly analysis_id: string;
  readonly result_sha256: string;
  readonly function: GhidraFunctionIdentity;
  readonly instructions: readonly GhidraPcodeInstruction[];
  readonly page: OffsetPageMetadata;
}
