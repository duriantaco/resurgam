export interface CaseCounts {
  readonly entities: number;
  readonly relationships: number;
  readonly observations: number;
  readonly findings: number;
  readonly entity_evidence_links: number;
  readonly relationship_evidence_links: number;
  readonly finding_entity_links: number;
  readonly finding_evidence_links: number;
  readonly subjects: number;
  readonly subject_entity_links: number;
  readonly claims: number;
  readonly claim_evidence_links: number;
  readonly coverage: number;
  readonly coverage_evidence_links: number;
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
  readonly subject_kinds: Readonly<Record<string, number>>;
  readonly claim_bases: Readonly<Record<string, number>>;
  readonly coverage_statuses: Readonly<Record<string, number>>;
  readonly coverage_capabilities: Readonly<Record<string, number>>;
}

export interface CaseResponse {
  readonly schema_version: "resurgam.dashboard.case.v1";
  readonly case: CaseSummary;
}

export type InvestigationCapabilityStatus =
  | "absent"
  | "complete"
  | "failed"
  | "not-applicable"
  | "partial"
  | "unavailable"
  | "unknown";

export interface InvestigationCapability {
  readonly subject_id: string;
  readonly subject_kind: string;
  readonly subject_key: string;
  readonly capability: string;
  readonly status: InvestigationCapabilityStatus;
  readonly provider: string;
  readonly provider_kind: "collector" | "analyzer" | "unknown";
  readonly network_required: boolean;
  readonly disposition: string | null;
  readonly retry_policy: string | null;
  readonly attempts: number;
  readonly definition_sha256: string | null;
  readonly blocked_reason: string | null;
  readonly last_finished_at: string | null;
  readonly temporal_basis: string | null;
  readonly command: string | null;
  readonly coverage_ids: readonly string[];
  readonly gaps: readonly string[];
}

export interface InvestigationAnswer {
  readonly subject_id: string;
  readonly subject_kind: string;
  readonly subject_key: string;
  readonly capability: string;
  readonly coverage_ids: readonly string[];
}

export interface InvestigationAction extends InvestigationCapability {
  readonly ordinal: number;
  readonly reason: string;
  readonly risk_class: string | null;
  readonly tool_name: string;
  readonly tool_version: string;
  readonly mode: string;
  readonly approval_required: boolean;
  readonly execution_sha256: string | null;
  readonly limits: string | null;
  readonly scope: string | null;
}

export interface InvestigationResponse {
  readonly schema_version: "resurgam.dashboard.investigation.v1";
  readonly case_slug: string;
  readonly target: {
    readonly scope: "case" | "subject";
    readonly label: string;
    readonly subject_id: string | null;
    readonly subject_kind: string | null;
    readonly subject_key: string | null;
    readonly entity_counts: Readonly<Record<string, number>>;
    readonly entity_kinds_omitted: number;
  };
  readonly goal: string;
  readonly policy: {
    readonly network_policy: string;
    readonly allow_active: boolean;
    readonly max_steps: number;
    readonly max_network_steps: number;
    readonly allowed_capabilities: readonly string[];
    readonly allowed_providers: readonly string[];
    readonly allowed_provider_kinds: readonly string[];
    readonly allowed_risk_classes: readonly string[];
  };
  readonly summary: {
    readonly routed_subjects: number;
    readonly fully_covered_subjects: number;
    readonly coverage_records: number;
    readonly answered_capabilities: number;
    readonly open_capabilities: number;
    readonly failed_capabilities: number;
    readonly unavailable_capabilities: number;
    readonly blocked_capabilities: number;
    readonly unsupported_capabilities: number;
    readonly unrouted_kinds: number;
    readonly recorded_gaps: number;
    readonly next_actions: number;
  };
  readonly questions: {
    readonly answered: readonly InvestigationAnswer[];
    readonly open: readonly InvestigationCapability[];
    readonly failed: readonly InvestigationCapability[];
    readonly unavailable: readonly (InvestigationCapability & { readonly note: string | null })[];
    readonly blocked: readonly (InvestigationCapability & { readonly note: string | null })[];
    readonly unsupported: readonly InvestigationCapability[];
    readonly unrouted: readonly {
      readonly kind: string;
      readonly entity_count: number;
      readonly subject_count: number;
      readonly note: string | null;
    }[];
    readonly recorded_gaps: readonly {
      readonly subject_id: string;
      readonly capability: string;
      readonly status: string;
      readonly coverage_ids: readonly string[];
      readonly gap: string;
    }[];
  };
  readonly next_actions: {
    readonly planner: string | null;
    readonly planner_version: string | null;
    readonly request_digest: string | null;
    readonly omitted_by_policy: number;
    readonly omitted_by_planner: number;
    readonly omitted_by_budget: number;
    readonly steps: readonly InvestigationAction[];
  };
  readonly provenance: {
    readonly graph_sha256: string | null;
    readonly ledger_digest: string | null;
    readonly coverage_sha256: string | null;
    readonly plan_digest: string | null;
  };
  readonly truncated: Readonly<
    Record<
      | "answered"
      | "open"
      | "failed"
      | "unavailable"
      | "blocked"
      | "unsupported"
      | "unrouted"
      | "recorded_gaps"
      | "next_actions"
      | "entity_kinds",
      boolean
    >
  >;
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
    | "resurgam.dashboard.comparisons-page.v1"
    | "resurgam.dashboard.findings-page.v1"
    | "resurgam.dashboard.observations-page.v1"
    | "resurgam.dashboard.tool-runs-page.v1";
  readonly case_slug: string;
  readonly items: readonly T[];
  readonly page: PageMetadata;
}

export type ComparisonRunStatus = "complete" | "partial" | "failed";

export type ComparisonDispositionStatus =
  | "observed-field-delta"
  | "no-observed-field-delta"
  | "inconclusive"
  | "failed";

export type ComparisonChangeStatus = "changed" | "no-observed-change" | "not-compared" | "failed";

export type ComparisonMethodologyStatus =
  | "comparable"
  | "incompatible"
  | "unavailable"
  | "not-applicable"
  | "not-run"
  | "direct";

export interface ComparisonMethodologySide {
  readonly sha256: string | null;
  readonly analyzers: readonly {
    readonly name: string;
    readonly version: string;
    readonly tool_sha256: string | null;
    readonly limits_sha256: string | null;
  }[];
  readonly truncated: boolean;
}

export interface ComparisonArtifactReference {
  readonly artifact_id: string;
  readonly analysis_id: string;
  readonly label: string;
  readonly sha256: string;
  readonly result_sha256: string;
  readonly evidence_ids: readonly string[];
  readonly observed_at: string | null;
}

export interface ComparisonDimensionRecord {
  readonly id: string;
  readonly label: string;
  readonly change_status: ComparisonChangeStatus;
  readonly coverage_status: SubjectCoverageStatus;
  readonly counts: {
    readonly added: number;
    readonly removed: number;
    readonly modified: number;
  };
  readonly evidence_ids: readonly string[];
  readonly methodology: {
    readonly status: ComparisonMethodologyStatus;
    readonly baseline: ComparisonMethodologySide | null;
    readonly candidate: ComparisonMethodologySide | null;
  };
  readonly gaps: readonly string[];
}

export interface ComparisonChangeRecord {
  readonly id: string;
  readonly dimension: string;
  readonly kind: "added" | "removed" | "modified";
  readonly subject: {
    readonly kind: string;
    readonly key: string;
    readonly label: string;
  };
  readonly before: unknown | null;
  readonly after: unknown | null;
  readonly evidence_ids: readonly string[];
}

export interface ComparisonRecord {
  readonly id: string;
  readonly report_sha256: string | null;
  readonly label: string;
  readonly question: string;
  readonly question_status: "context-only";
  readonly created_at: string;
  readonly status: ComparisonRunStatus;
  readonly baseline: ComparisonArtifactReference;
  readonly candidate: ComparisonArtifactReference;
  readonly disposition: {
    readonly status: ComparisonDispositionStatus;
    readonly summary: string;
    readonly caveat: string;
  };
  readonly dimensions: readonly ComparisonDimensionRecord[];
  readonly changes: readonly ComparisonChangeRecord[];
  readonly change_counts: {
    readonly observed: number;
    readonly retained: number;
    readonly retained_serialized_bytes: number | null;
  };
  readonly verification: null;
  readonly next_steps: readonly {
    readonly capability: string;
    readonly reason: string;
    readonly command: string;
  }[];
  readonly truncated: {
    readonly dimensions: boolean;
    readonly changes: boolean;
    readonly next_steps: boolean;
  };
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

export type InfrastructureLeadKind = "domain" | "url";
export type InfrastructureLeadStatus = "candidate";
export type InfrastructureCollectionState = "not-recorded" | "recorded" | "unknown";
export type InfrastructureSourceState = "available" | "not-analyzed" | "unsupported";
export type InfrastructureLinkKind = "ip" | "web-service" | "tls-certificate";
export type InfrastructureLinkPredicate = "resolves-to" | "exposes" | "presents-certificate";

export interface InfrastructureLeadSource {
  readonly label: string;
  readonly location: string;
}

export interface InfrastructureLink {
  readonly id: string;
  readonly kind: InfrastructureLinkKind;
  readonly label: string;
  readonly predicate: InfrastructureLinkPredicate;
}

export interface InfrastructureCoverageRecord {
  readonly id: string;
  readonly capability: string;
  readonly status: SubjectCoverageStatus;
  readonly started_at: string;
  readonly finished_at: string;
  readonly evidence_count: number;
  readonly gaps: readonly string[];
  readonly gaps_omitted: number;
}

export interface InfrastructureCollectionSummary {
  readonly state: InfrastructureCollectionState;
  readonly records: readonly InfrastructureCoverageRecord[];
  readonly records_omitted: number;
  readonly truncated: boolean;
  readonly gaps: readonly string[];
}

export interface RecoveredInfrastructureLead {
  readonly id: string;
  readonly kind: InfrastructureLeadKind;
  readonly value: string;
  readonly status: InfrastructureLeadStatus;
  readonly source: InfrastructureLeadSource;
  readonly uncertainty: string;
  readonly collection: InfrastructureCollectionSummary;
  readonly links: readonly InfrastructureLink[];
  readonly links_omitted: number;
}

export interface RecoveredInfrastructureSummary {
  readonly leads: readonly RecoveredInfrastructureLead[];
  readonly omitted: number;
  readonly truncated: boolean;
  readonly source_state: InfrastructureSourceState;
  readonly gaps: readonly string[];
  readonly planned_command: string | null;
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
  readonly infrastructure: RecoveredInfrastructureSummary;
}

export interface AnalysisRecord {
  readonly id: string;
  readonly label: string;
  readonly artifact_id: string | null;
  readonly artifact_sha256: string | null;
  readonly result_sha256: string | null;
  readonly output_sha256: string | null;
  readonly status: string;
  readonly ecosystem: EcosystemSummary | null;
  readonly container: ContainerSummary | null;
  readonly mobile: MobileSummary | null;
  readonly ghidra: GhidraSummary;
  readonly analyzers: readonly AnalyzerSummary[];
}

export interface EcosystemSummary {
  readonly selected: true;
  readonly applicable: boolean;
  readonly status: string;
  readonly counts: Readonly<Record<string, number>>;
  readonly manifests: readonly EcosystemManifestSummary[];
  readonly packages: readonly EcosystemPackageSummary[];
  readonly dependencies: readonly EcosystemDependencySummary[];
  readonly locked_packages: readonly EcosystemLockedPackageSummary[];
  readonly scripts: readonly EcosystemScriptSummary[];
  readonly entry_points: readonly EcosystemEntryPointSummary[];
  readonly technologies: readonly EcosystemTechnologySummary[];
  readonly truncated: Readonly<Record<string, boolean>>;
  readonly warnings: readonly string[];
  readonly stop_reason: string | null;
}

export interface EcosystemManifestSummary {
  readonly id: string;
  readonly path: string;
  readonly kind: string;
  readonly status: string;
  readonly sha256: string;
  readonly diagnostics: readonly {
    readonly code: string;
    readonly field: string | null;
    readonly message: string;
  }[];
}

export interface EcosystemPackageSummary {
  readonly manifest_id: string;
  readonly ecosystem: string;
  readonly name: string;
  readonly purl: string;
  readonly version: string | null;
  readonly requires_runtime: string | null;
  readonly private: boolean | null;
}

export interface EcosystemDependencySummary {
  readonly manifest_id: string;
  readonly ecosystem: string;
  readonly name: string;
  readonly purl: string;
  readonly scope: string;
  readonly declaration: string | null;
  readonly optional: boolean;
  readonly conditional: boolean;
  readonly marker: string | null;
}

export interface EcosystemLockedPackageSummary {
  readonly manifest_id: string;
  readonly name: string;
  readonly version: string | null;
  readonly install_path: string;
  readonly integrity: string | null;
}

export interface EcosystemScriptSummary {
  readonly manifest_id: string;
  readonly name: string;
  readonly target: string;
}

export interface EcosystemEntryPointSummary {
  readonly manifest_id: string;
  readonly group: string;
  readonly name: string;
  readonly target: string;
}

export interface EcosystemTechnologySummary {
  readonly manifest_id: string;
  readonly technology: string;
  readonly category: string;
  readonly basis: string;
  readonly scope: string | null;
  readonly declaration: string | null;
}

export interface ContainerSummary {
  readonly selected: true;
  readonly status: string;
  readonly counts: Readonly<Record<string, number>>;
  readonly images: readonly ContainerImageSummary[];
  readonly gaps: readonly string[];
  readonly diagnostics: readonly {
    readonly code: string;
    readonly location: string;
    readonly message: string;
  }[];
  readonly limits_hit: readonly string[];
  readonly warnings: readonly string[];
  readonly stop_reason: string | null;
}

export interface ContainerImageSummary {
  readonly id: string;
  readonly layout: string | null;
  readonly references: readonly string[];
  readonly image_digest: string | null;
  readonly digest_basis: string | null;
  readonly config_digest: string | null;
  readonly created: string | null;
  readonly architecture: string | null;
  readonly os: string | null;
  readonly variant: string | null;
  readonly platform_basis: string | null;
  readonly entrypoint: readonly string[];
  readonly cmd: readonly string[];
  readonly env_keys: readonly string[];
  readonly working_dir: string | null;
  readonly user: string | null;
  readonly ports: readonly string[];
  readonly volumes: readonly string[];
  readonly layers: readonly {
    readonly ordinal: number;
    readonly digest: string | null;
    readonly media_type: string | null;
    readonly declared_size: number | null;
    readonly archive_path: string | null;
  }[];
}

export interface MobileSummary {
  readonly selected: true;
  readonly status: string;
  readonly platform: string | null;
  readonly packaging: string | null;
  readonly counts: Readonly<Record<string, number>>;
  readonly application: {
    readonly bundle_id: string | null;
    readonly name: string | null;
    readonly version: string | null;
    readonly build_version: string | null;
    readonly minimum_os: string | null;
    readonly executable: string | null;
    readonly url_schemes: readonly string[];
    readonly permission_keys: readonly string[];
    readonly ats_status: string | null;
    readonly background_modes: readonly string[];
  };
  readonly security: {
    readonly signing_status: string | null;
    readonly signing_validation: string | null;
    readonly main_executable_encryption: string | null;
  };
  readonly frameworks: readonly string[];
  readonly native_libraries: readonly string[];
  readonly dex_files: readonly string[];
  readonly extensions: readonly string[];
  readonly gaps: readonly string[];
  readonly limits_hit: readonly string[];
  readonly skipped_records_omitted: number;
  readonly warnings: readonly string[];
  readonly stop_reason: string | null;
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

export type SubjectCoverageStatus =
  | "complete"
  | "partial"
  | "failed"
  | "unavailable"
  | "not-applicable";

export interface SubjectClaimRecord {
  readonly id: string;
  readonly predicate: string;
  readonly value: unknown;
  readonly observed_at: string | null;
  readonly basis: string;
  readonly evidence_ids: readonly string[];
  readonly changed: boolean;
}

export interface SubjectCoverageRecord {
  readonly id: string;
  readonly capability: string;
  readonly status: SubjectCoverageStatus;
  readonly started_at: string | null;
  readonly finished_at: string | null;
  readonly evidence_ids: readonly string[];
  readonly scope: unknown;
  readonly gaps: readonly string[];
  readonly details: string;
}

export interface SubjectHistoryRecord {
  readonly observation_id: string;
  readonly collector: string;
  readonly mode: ObservationMode;
  readonly retrieved_at: string;
}

export interface SubjectDossierResponse {
  readonly schema_version: "resurgam.dashboard.subject-dossier.v1";
  readonly case_slug: string;
  readonly subject: {
    readonly id: string;
    readonly kind: string;
    readonly key: string;
    readonly labels: readonly string[];
    readonly entity_ids: readonly string[];
    readonly snapshot_count: number;
  };
  readonly latest_observed_at: string | null;
  readonly claims: readonly SubjectClaimRecord[];
  readonly coverage: readonly SubjectCoverageRecord[];
  readonly history: readonly SubjectHistoryRecord[];
  readonly counts: {
    readonly claims: number;
    readonly projected_claims: number;
    readonly redacted_claims: number;
    readonly changed_claims: number;
    readonly coverage_records: number;
    readonly evidence: number;
  };
  readonly truncated: {
    readonly claims: boolean;
    readonly coverage: boolean;
    readonly history: boolean;
    readonly subject_snapshots: boolean;
  };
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
