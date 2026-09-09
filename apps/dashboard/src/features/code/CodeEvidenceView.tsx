import { useCallback, useEffect, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import { loadRecordPages } from "../../api/pagination";
import type {
  AnalysisRecord,
  ArtifactRecord,
  AssistantContextDescriptor,
  GhidraFunctionSummary,
  GhidraPageEnvelope,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { Badge, toneForStatus } from "../../components/Badge";
import { PageHeader } from "../../components/PageHeader";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { compactId } from "../../lib/display";
import { analysisMatchesArtifact } from "../overview/presentation";
import { FunctionEvidenceWorkspace } from "./FunctionEvidenceWorkspace";

const FUNCTION_LIMIT = 500;

export function CodeEvidenceView({
  caseSlug,
  onNavigate,
  onAssistantContext = () => undefined,
  selectedArtifactId,
  selectedArtifact,
  preferredAnalysisId,
  onSelectAnalysis,
}: {
  readonly caseSlug: string;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onAssistantContext?: (context: AssistantContextDescriptor) => void;
  readonly selectedArtifactId?: string | null;
  readonly selectedArtifact?: ArtifactRecord | null;
  readonly preferredAnalysisId?: string | null;
  readonly onSelectAnalysis?: (id: string) => void;
}) {
  const loadAnalyses = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      loadRecordPages((query, requestSignal) => client.getAnalyses(query, requestSignal), signal),
    [],
  );
  const analyses = useApiResource(loadAnalyses, "code-evidence-analyses");
  const available = useMemo(
    () =>
      analyses.data?.items.filter((analysis) => {
        if (!analysis.ghidra.selected || !analysis.ghidra.available) return false;
        if (selectedArtifact !== undefined) {
          return selectedArtifact !== null && analysisMatchesArtifact(analysis, selectedArtifact);
        }
        return (
          selectedArtifactId === undefined ||
          (selectedArtifactId !== null && analysis.artifact_id === selectedArtifactId)
        );
      }) ?? [],
    [analyses.data, selectedArtifactId, selectedArtifact],
  );
  const selectionScope = selectedArtifact?.id ?? selectedArtifactId ?? null;
  const [localSelection, setLocalSelection] = useState<{
    readonly scope: string | null;
    readonly preference: string | null | undefined;
    readonly id: string;
  } | null>(null);
  const requestedAnalysisId =
    onSelectAnalysis === undefined &&
    localSelection?.scope === selectionScope &&
    localSelection.preference === preferredAnalysisId
      ? localSelection.id
      : (preferredAnalysisId ?? null);
  const selectedAnalysis =
    requestedAnalysisId === null
      ? (available[0] ?? null)
      : (available.find((analysis) => analysis.id === requestedAnalysisId) ?? null);
  const selectAnalysis = (id: string) => {
    if (onSelectAnalysis === undefined) {
      setLocalSelection({ scope: selectionScope, preference: preferredAnalysisId, id });
    } else {
      onSelectAnalysis(id);
    }
  };
  useEffect(() => {
    setLocalSelection((current) =>
      current?.scope === selectionScope && current.preference === preferredAnalysisId
        ? current
        : null,
    );
  }, [preferredAnalysisId, selectionScope]);
  const unavailableSelection = requestedAnalysisId !== null && selectedAnalysis === null;
  const publishAssistantContext = useCallback(
    (context: AssistantContextDescriptor) => {
      const artifactId = selectedArtifact?.id ?? selectedArtifactId;
      onAssistantContext(
        artifactId === undefined || artifactId === null
          ? context
          : { ...context, artifact_id: artifactId },
      );
    },
    [onAssistantContext, selectedArtifactId, selectedArtifact],
  );

  return (
    <div className="view-stack code-evidence-view">
      <PageHeader
        eyebrow="Technical details"
        title="Code evidence"
        description="Explore how the selected executable is put together. Ghidra reconstructs readable code from compiled instructions; names and types may be approximate."
        actions={
          <button
            type="button"
            className="button button--secondary"
            onClick={() => onNavigate("overview")}
          >
            Back to software explanation
          </button>
        }
      />

      {analyses.status === "loading" ? <LoadingPanel label="Finding code analyses" /> : null}
      {analyses.status === "error" ? (
        <ErrorPanel error={analyses.error} onRetry={analyses.reload} />
      ) : null}
      {analyses.status === "success" && unavailableSelection ? (
        <EmptyState title="Selected code analysis is unavailable">
          The requested analysis is not an available code publication for the selected software in
          the loaded records.
          {available.length > 0
            ? " Choose another saved analysis below."
            : " Return to the software explanation to review its saved checks."}
        </EmptyState>
      ) : analyses.status === "success" && available.length === 0 ? (
        <EmptyState title="No verified code publication is available">
          No Ghidra code view was found for the selected software in the loaded analyses. Packages
          and archives can still be understood through their software summary. Native code
          inspection requires a Ghidra-enabled analysis.
        </EmptyState>
      ) : null}
      {analyses.data?.truncated ? (
        <p className="availability-note">
          The analysis list reached its 2,000-record limit. Other saved analyses may be outside this
          view.
        </p>
      ) : null}
      {analyses.status === "success" && available.length > 0 ? (
        <AnalysisPicker
          analyses={available}
          selected={selectedAnalysis}
          onSelect={selectAnalysis}
        />
      ) : null}
      {analyses.status === "success" && selectedAnalysis !== null ? (
        <FunctionBrowser
          key={selectedAnalysis.id}
          analysis={selectedAnalysis}
          caseSlug={caseSlug}
          onNavigate={onNavigate}
          onAssistantContext={publishAssistantContext}
        />
      ) : null}
    </div>
  );
}

function AnalysisPicker({
  analyses,
  selected,
  onSelect,
}: {
  readonly analyses: readonly AnalysisRecord[];
  readonly selected: AnalysisRecord | null;
  readonly onSelect: (analysisId: string) => void;
}) {
  return (
    <section className="panel code-analysis-strip" aria-labelledby="code-analysis-title">
      <div>
        <span className="record-card__kicker">Verified publication</span>
        <h2 id="code-analysis-title">{selected?.label ?? "Choose a saved code analysis"}</h2>
        {selected === null ? null : (
          <p>
            Artifact <code>{compactId(selected.artifact_sha256 ?? "unknown", 16)}</code> · result{" "}
            <code>{compactId(selected.result_sha256 ?? "unknown", 16)}</code>
          </p>
        )}
      </div>
      <label>
        <span>Analysis</span>
        <select value={selected?.id ?? ""} onChange={(event) => onSelect(event.target.value)}>
          {selected === null ? (
            <option value="" disabled>
              Choose an available analysis
            </option>
          ) : null}
          {analyses.map((analysis) => (
            <option key={analysis.id} value={analysis.id}>
              {analysis.label} · {compactId(analysis.id)}
            </option>
          ))}
        </select>
      </label>
      {selected === null ? null : (
        <Badge tone={toneForStatus(selected.ghidra.status ?? "complete")}>
          {`Ghidra ${selected.ghidra.version ?? "verified"}`}
        </Badge>
      )}
    </section>
  );
}

function FunctionBrowser({
  analysis,
  caseSlug,
  onNavigate,
  onAssistantContext,
}: {
  readonly analysis: AnalysisRecord;
  readonly caseSlug: string;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onAssistantContext: (context: AssistantContextDescriptor) => void;
}) {
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const loadFunctions = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraFunctions(analysis.id, { offset, limit: FUNCTION_LIMIT }, signal),
    [analysis.id, offset],
  );
  const functions = useApiResource(loadFunctions, `${analysis.id}:${offset}`);
  const pageItems = functions.data?.items;
  const selected = pageItems?.find((item) => item.id === selectedId) ?? pageItems?.[0] ?? null;

  useEffect(() => {
    const first = pageItems?.[0];
    if (first !== undefined && !pageItems?.some((item) => item.id === selectedId)) {
      setSelectedId(first.id);
    }
  }, [pageItems, selectedId]);

  if (functions.status === "loading") return <LoadingPanel label="Loading function index" />;
  if (functions.status === "error") {
    return <ErrorPanel error={functions.error} onRetry={functions.reload} />;
  }
  if (functions.data.items.length === 0) {
    return (
      <EmptyState title="No functions were exported">
        The publication is valid, but Ghidra did not identify a non-external function.
      </EmptyState>
    );
  }

  return (
    <div className="code-workbench">
      <FunctionIndex
        envelope={functions.data}
        query={query}
        selectedId={selected?.id ?? null}
        onQuery={setQuery}
        onSelect={setSelectedId}
        onPrevious={() => setOffset((value) => Math.max(0, value - FUNCTION_LIMIT))}
        onNext={() => {
          if (functions.data.page.next_offset !== null) {
            setOffset(functions.data.page.next_offset);
          }
        }}
      />
      {selected === null ? null : (
        <FunctionEvidenceWorkspace
          key={`${analysis.id}:${selected.id}`}
          analysis={analysis}
          caseSlug={caseSlug}
          func={selected}
          onNavigate={onNavigate}
          onAssistantContext={onAssistantContext}
        />
      )}
    </div>
  );
}

function FunctionIndex({
  envelope,
  query,
  selectedId,
  onQuery,
  onSelect,
  onPrevious,
  onNext,
}: {
  readonly envelope: GhidraPageEnvelope<GhidraFunctionSummary>;
  readonly query: string;
  readonly selectedId: string | null;
  readonly onQuery: (query: string) => void;
  readonly onSelect: (functionId: string) => void;
  readonly onPrevious: () => void;
  readonly onNext: () => void;
}) {
  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    if (!needle) return envelope.items;
    return envelope.items.filter((item) =>
      [item.name, item.entry, item.namespace, item.signature].some((value) =>
        value.toLocaleLowerCase().includes(needle),
      ),
    );
  }, [envelope.items, query]);

  return (
    <aside className="panel function-index" aria-label="Function index">
      <div className="panel__header">
        <div>
          <h2>Functions</h2>
          <span>
            {filtered.length} shown · {envelope.page.total} total
          </span>
        </div>
      </div>
      <label className="search-field">
        <span>Filter loaded functions</span>
        <input
          type="search"
          value={query}
          placeholder="Name, address, namespace"
          onChange={(event) => onQuery(event.target.value)}
        />
      </label>
      <p className="code-limit-note">
        Loaded {envelope.page.offset + 1}–{envelope.page.offset + envelope.page.returned} of{" "}
        {envelope.page.total} functions.
      </p>
      <ul className="function-index__list">
        {filtered.map((func) => (
          <li key={func.id}>
            <button
              type="button"
              className={func.id === selectedId ? "is-active" : ""}
              aria-pressed={func.id === selectedId}
              onClick={() => onSelect(func.id)}
            >
              <strong>{func.name}</strong>
              <code>{func.entry}</code>
              <span>{func.signature}</span>
            </button>
          </li>
        ))}
      </ul>
      {envelope.page.offset > 0 || envelope.page.next_offset !== null ? (
        <div className="function-index__pagination">
          <button
            className="button button--secondary"
            type="button"
            disabled={envelope.page.offset === 0}
            onClick={onPrevious}
          >
            Previous
          </button>
          <button
            className="button button--secondary"
            type="button"
            disabled={envelope.page.next_offset === null}
            onClick={onNext}
          >
            Next
          </button>
        </div>
      ) : null}
    </aside>
  );
}
