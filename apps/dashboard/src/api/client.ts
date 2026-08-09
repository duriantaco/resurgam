import type {
  AnalysisRecord,
  ApiErrorBody,
  ArtifactRecord,
  CaseResponse,
  ComparisonRecord,
  FindingQuery,
  FindingRecord,
  GhidraCallEdge,
  GhidraControlFlow,
  GhidraDecompilation,
  GhidraFunctionSummary,
  GhidraImport,
  GhidraPageEnvelope,
  GhidraPcode,
  GhidraString,
  GraphQuery,
  GraphResponse,
  InvestigationResponse,
  ObservationQuery,
  ObservationRecord,
  OffsetPageQuery,
  PageEnvelope,
  PageQuery,
  SubjectDossierResponse,
  ToolReceiptRecord,
} from "./types";

const DEFAULT_BASE_URL = "/api/v1";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code = "request_failed") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export interface ApiClient {
  getCase(signal?: AbortSignal): Promise<CaseResponse>;
  getInvestigation(signal?: AbortSignal): Promise<InvestigationResponse>;
  getGraph(query?: GraphQuery, signal?: AbortSignal): Promise<GraphResponse>;
  getComparisons(query?: PageQuery, signal?: AbortSignal): Promise<PageEnvelope<ComparisonRecord>>;
  getSubjectDossier(entityId: string, signal?: AbortSignal): Promise<SubjectDossierResponse>;
  getArtifacts(query?: PageQuery, signal?: AbortSignal): Promise<PageEnvelope<ArtifactRecord>>;
  getAnalyses(query?: PageQuery, signal?: AbortSignal): Promise<PageEnvelope<AnalysisRecord>>;
  getFindings(query?: FindingQuery, signal?: AbortSignal): Promise<PageEnvelope<FindingRecord>>;
  getObservations(
    query?: ObservationQuery,
    signal?: AbortSignal,
  ): Promise<PageEnvelope<ObservationRecord>>;
  getReceipts(query?: PageQuery, signal?: AbortSignal): Promise<PageEnvelope<ToolReceiptRecord>>;
  getGhidraFunctions(
    analysisId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPageEnvelope<GhidraFunctionSummary>>;
  getGhidraImports(
    analysisId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPageEnvelope<GhidraImport>>;
  getGhidraStrings(
    analysisId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPageEnvelope<GhidraString>>;
  getGhidraCallgraph(
    analysisId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPageEnvelope<GhidraCallEdge>>;
  getGhidraDecompilation(
    analysisId: string,
    functionId: string,
    signal?: AbortSignal,
  ): Promise<GhidraDecompilation>;
  getGhidraControlFlow(
    analysisId: string,
    functionId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraControlFlow>;
  getGhidraPcode(
    analysisId: string,
    functionId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPcode>;
}

export interface ApiClientOptions {
  readonly token: string;
  readonly caseSlug: string;
  readonly baseUrl?: string;
  readonly fetchImplementation?: typeof fetch;
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/$/, "");
  const casePath = `/cases/${encodeURIComponent(options.caseSlug)}`;
  const requestFetch = options.fetchImplementation ?? fetch;
  const ghidraPath = (analysisId: string) =>
    `${casePath}/analyses/${encodeURIComponent(analysisId)}/ghidra`;

  async function request<T>(path: string, query: object = {}, signal?: AbortSignal): Promise<T> {
    const parameters = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if ((typeof value === "string" && value !== "") || typeof value === "number") {
        parameters.set(key, String(value));
      }
    }
    const queryString = parameters.toString();
    let querySuffix = "";
    if (queryString !== "") {
      querySuffix = `?${queryString}`;
    }
    const requestOptions: RequestInit = {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${options.token}`,
      },
      credentials: "same-origin",
      cache: "no-store",
    };
    if (signal !== undefined) {
      requestOptions.signal = signal;
    }
    const response = await requestFetch(`${baseUrl}${path}${querySuffix}`, requestOptions);

    if (!response.ok) {
      let body: ApiErrorBody | undefined;
      try {
        body = (await response.json()) as ApiErrorBody;
      } catch {
        body = undefined;
      }
      const message = body?.error?.message ?? `Request failed with status ${response.status}`;
      const code = body?.error?.code ?? "request_failed";
      throw new ApiError(message, response.status, code);
    }

    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/json")) {
      throw new ApiError("The dashboard API returned a non-JSON response", 502, "invalid_response");
    }
    return (await response.json()) as T;
  }

  return {
    getCase: (signal) => request<CaseResponse>(casePath, {}, signal),
    getInvestigation: (signal) =>
      request<InvestigationResponse>(`${casePath}/investigation`, {}, signal),
    getGraph: (query = {}, signal) => request<GraphResponse>(`${casePath}/graph`, query, signal),
    getComparisons: (query = {}, signal) =>
      request<PageEnvelope<ComparisonRecord>>(`${casePath}/comparisons`, query, signal),
    getSubjectDossier: (entityId, signal) =>
      request<SubjectDossierResponse>(
        `${casePath}/entities/${encodeURIComponent(entityId)}/dossier`,
        {},
        signal,
      ),
    getArtifacts: (query = {}, signal) =>
      request<PageEnvelope<ArtifactRecord>>(`${casePath}/artifacts`, query, signal),
    getAnalyses: (query = {}, signal) =>
      request<PageEnvelope<AnalysisRecord>>(`${casePath}/analyses`, query, signal),
    getFindings: (query = {}, signal) =>
      request<PageEnvelope<FindingRecord>>(`${casePath}/findings`, query, signal),
    getObservations: (query = {}, signal) =>
      request<PageEnvelope<ObservationRecord>>(`${casePath}/observations`, query, signal),
    getReceipts: (query = {}, signal) =>
      request<PageEnvelope<ToolReceiptRecord>>(`${casePath}/tool-runs`, query, signal),
    getGhidraFunctions: (analysisId, query = {}, signal) =>
      request<GhidraPageEnvelope<GhidraFunctionSummary>>(
        `${ghidraPath(analysisId)}/functions`,
        query,
        signal,
      ),
    getGhidraImports: (analysisId, query = {}, signal) =>
      request<GhidraPageEnvelope<GhidraImport>>(`${ghidraPath(analysisId)}/imports`, query, signal),
    getGhidraStrings: (analysisId, query = {}, signal) =>
      request<GhidraPageEnvelope<GhidraString>>(`${ghidraPath(analysisId)}/strings`, query, signal),
    getGhidraCallgraph: (analysisId, query = {}, signal) =>
      request<GhidraPageEnvelope<GhidraCallEdge>>(
        `${ghidraPath(analysisId)}/callgraph`,
        query,
        signal,
      ),
    getGhidraDecompilation: (analysisId, functionId, signal) =>
      request<GhidraDecompilation>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/decompilation`,
        {},
        signal,
      ),
    getGhidraControlFlow: (analysisId, functionId, query = {}, signal) =>
      request<GhidraControlFlow>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/cfg`,
        query,
        signal,
      ),
    getGhidraPcode: (analysisId, functionId, query = {}, signal) =>
      request<GhidraPcode>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/pcode`,
        query,
        signal,
      ),
  };
}
