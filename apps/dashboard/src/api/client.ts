import type {
  AnalysisRecord,
  ApiErrorBody,
  ArtifactRecord,
  AssistantAnswerResponse,
  AssistantChatMessage,
  AssistantContextDescriptor,
  AssistantContextResponse,
  AssistantStatusResponse,
  CaseResponse,
  CodeEvidenceContext,
  ComparisonRecord,
  FindingQuery,
  FindingRecord,
  GhidraCallEdge,
  GhidraControlFlow,
  GhidraDecompilation,
  GhidraDisassembly,
  GhidraFunctionSummary,
  GhidraImport,
  GhidraPageEnvelope,
  GhidraPcode,
  GhidraString,
  GraphQuery,
  GraphResponse,
  IntegrationExportFormat,
  IntegrationReportFormat,
  IntegrationsResponse,
  InvestigationResponse,
  ObservationQuery,
  ObservationRecord,
  OffsetPageQuery,
  PageEnvelope,
  PageQuery,
  ReviewOutcome,
  SubjectDossierResponse,
  ToolReceiptRecord,
  UploadedArtifact,
  WorkflowAction,
  WorkflowJob,
  WorkflowResponse,
  WorkflowReview,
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
  getWorkflow(signal?: AbortSignal): Promise<WorkflowResponse>;
  getIntegrations(artifactId: string, signal?: AbortSignal): Promise<IntegrationsResponse>;
  importIntegrationReport(
    artifactId: string,
    format: IntegrationReportFormat,
    file: File,
    signal?: AbortSignal,
  ): Promise<unknown>;
  importVerificationReport(
    comparisonId: string,
    file: File,
    signal?: AbortSignal,
  ): Promise<unknown>;
  downloadIntegrationExport(
    artifactId: string,
    format: IntegrationExportFormat,
    signal?: AbortSignal,
  ): Promise<Blob>;
  uploadArtifact(file: File, signal?: AbortSignal): Promise<UploadedArtifact>;
  startAnalysisJob(
    artifactId: string,
    action: Exclude<WorkflowAction, "compare">,
    signal?: AbortSignal,
  ): Promise<WorkflowJob>;
  startComparisonJob(
    baselineArtifactId: string,
    candidateArtifactId: string,
    signal?: AbortSignal,
  ): Promise<WorkflowJob>;
  cancelAnalysisJob(jobId: string, signal?: AbortSignal): Promise<WorkflowJob>;
  addReview(
    artifactId: string,
    outcome: ReviewOutcome,
    note: string,
    signal?: AbortSignal,
  ): Promise<WorkflowReview>;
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
  getGhidraDisassembly(
    analysisId: string,
    functionId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraDisassembly>;
  getGhidraPcode(
    analysisId: string,
    functionId: string,
    query?: OffsetPageQuery,
    signal?: AbortSignal,
  ): Promise<GhidraPcode>;
  getCodeEvidenceContext(
    analysisId: string,
    functionId: string,
    signal?: AbortSignal,
  ): Promise<CodeEvidenceContext>;
  getAssistantStatus(signal?: AbortSignal): Promise<AssistantStatusResponse>;
  getAssistantContext(
    context: AssistantContextDescriptor,
    signal?: AbortSignal,
  ): Promise<AssistantContextResponse>;
  chatAssistant(
    context: AssistantContextDescriptor,
    history: readonly AssistantChatMessage[],
    question: string,
    signal?: AbortSignal,
  ): Promise<AssistantAnswerResponse>;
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

    if (!isJsonResponse(response)) {
      throw new ApiError("The dashboard API returned a non-JSON response", 502, "invalid_response");
    }
    return (await response.json()) as T;
  }

  async function post<T>(
    path: string,
    value: object,
    signal?: AbortSignal,
    file?: File,
    headers: Readonly<Record<string, string>> = {},
  ): Promise<T> {
    const requestOptions: RequestInit = {
      method: "POST",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${options.token}`,
        "Content-Type": file ? "application/octet-stream" : "application/json",
        ...(file ? { "X-File-Name": encodeURIComponent(file.name) } : {}),
        ...headers,
      },
      credentials: "same-origin",
      cache: "no-store",
      body: file ?? JSON.stringify(value),
    };
    if (signal !== undefined) requestOptions.signal = signal;
    const response = await requestFetch(`${baseUrl}${path}`, requestOptions);
    if (!response.ok) {
      let body: ApiErrorBody | undefined;
      try {
        body = (await response.json()) as ApiErrorBody;
      } catch {
        body = undefined;
      }
      throw new ApiError(
        body?.error?.message ?? `Request failed with status ${response.status}`,
        response.status,
        body?.error?.code ?? "request_failed",
      );
    }
    if (!isJsonResponse(response)) {
      throw new ApiError("The dashboard API returned a non-JSON response", 502, "invalid_response");
    }
    return (await response.json()) as T;
  }

  return {
    getCase: (signal) => request<CaseResponse>(casePath, {}, signal),
    getWorkflow: (signal) => request<WorkflowResponse>(`${casePath}/workflow`, {}, signal),
    getIntegrations: (artifactId, signal) =>
      request<IntegrationsResponse>(
        `${casePath}/artifacts/${encodeURIComponent(artifactId)}/integrations`,
        {},
        signal,
      ),
    importIntegrationReport: (artifactId, format, file, signal) =>
      post<unknown>(`${casePath}/workflow/reports`, {}, signal, file, {
        "X-Artifact-Id": artifactId,
        "X-Report-Format": format,
      }),
    importVerificationReport: (comparisonId, file, signal) =>
      post<unknown>(`${casePath}/workflow/verification-reports`, {}, signal, file, {
        "X-Comparison-Id": comparisonId,
      }),
    downloadIntegrationExport: async (artifactId, format, signal) => {
      const mediaType = format === "markdown" ? "text/markdown" : "application/vnd.cyclonedx+json";
      const requestOptions: RequestInit = {
        method: "GET",
        headers: { Accept: mediaType, Authorization: `Bearer ${options.token}` },
        credentials: "same-origin",
        cache: "no-store",
      };
      if (signal !== undefined) requestOptions.signal = signal;
      const response = await requestFetch(
        `${baseUrl}${casePath}/artifacts/${encodeURIComponent(artifactId)}/export?format=${format}`,
        requestOptions,
      );
      if (!response.ok) {
        let body: ApiErrorBody | undefined;
        try {
          body = (await response.json()) as ApiErrorBody;
        } catch {
          body = undefined;
        }
        throw new ApiError(
          body?.error?.message ?? `Download failed with status ${response.status}`,
          response.status,
          body?.error?.code ?? "request_failed",
        );
      }
      const receivedType = response.headers
        .get("content-type")
        ?.split(";", 1)[0]
        ?.trim()
        .toLowerCase();
      if (
        receivedType !== mediaType &&
        !(format === "cyclonedx" && receivedType === "application/json")
      ) {
        throw new ApiError("The export returned an unexpected file type", 502, "invalid_response");
      }
      return response.blob();
    },
    uploadArtifact: (file, signal) =>
      post<UploadedArtifact>(`${casePath}/workflow/upload`, {}, signal, file),
    startAnalysisJob: (artifactId, action, signal) =>
      post<WorkflowJob>(`${casePath}/workflow/jobs`, { artifact_id: artifactId, action }, signal),
    startComparisonJob: (baselineArtifactId, candidateArtifactId, signal) =>
      post<WorkflowJob>(
        `${casePath}/workflow/jobs`,
        {
          artifact_id: baselineArtifactId,
          action: "compare",
          candidate_artifact_id: candidateArtifactId,
        },
        signal,
      ),
    cancelAnalysisJob: (jobId, signal) =>
      post<WorkflowJob>(
        `${casePath}/workflow/jobs/${encodeURIComponent(jobId)}/cancel`,
        {},
        signal,
      ),
    addReview: (artifactId, outcome, note, signal) =>
      post<WorkflowReview>(
        `${casePath}/workflow/reviews`,
        { artifact_id: artifactId, outcome, note },
        signal,
      ),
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
    getGhidraDisassembly: (analysisId, functionId, query = {}, signal) =>
      request<GhidraDisassembly>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/disassembly`,
        query,
        signal,
      ),
    getGhidraPcode: (analysisId, functionId, query = {}, signal) =>
      request<GhidraPcode>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/pcode`,
        query,
        signal,
      ),
    getCodeEvidenceContext: (analysisId, functionId, signal) =>
      request<CodeEvidenceContext>(
        `${ghidraPath(analysisId)}/functions/${encodeURIComponent(functionId)}/context`,
        {},
        signal,
      ),
    getAssistantStatus: (signal) =>
      request<AssistantStatusResponse>(`${casePath}/assistant/status`, {}, signal),
    getAssistantContext: (context, signal) =>
      request<AssistantContextResponse>(`${casePath}/assistant/context`, context, signal),
    chatAssistant: (context, history, question, signal) =>
      post<AssistantAnswerResponse>(
        `${casePath}/assistant/chat`,
        { context, history, question },
        signal,
      ),
  };
}

function isJsonResponse(response: Response): boolean {
  const contentType = response.headers.get("content-type") ?? "";
  return contentType.split(";", 1)[0]?.trim().toLowerCase() === "application/json";
}
