import { type ReactNode, useCallback, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  GhidraControlFlow,
  GhidraDecompilation,
  GhidraFunctionSummary,
  GhidraPcode,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { Badge, toneForStatus } from "../../components/Badge";
import { ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { formatInteger } from "../../lib/display";

const FUNCTION_PAGE_SIZE = 25;
const DOCUMENT_PAGE_SIZE = 100;
type DocumentTab = "decompilation" | "cfg" | "pcode";

export function GhidraFunctions({ analysisId }: { readonly analysisId: string }) {
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraFunctions(analysisId, { offset, limit: FUNCTION_PAGE_SIZE }, signal),
    [analysisId, offset],
  );
  const resource = useApiResource(load, `${analysisId}:functions:${offset}`);
  const selected =
    resource.data?.items.find((item) => item.id === selectedId) ?? resource.data?.items[0] ?? null;

  if (resource.status === "loading") return <LoadingPanel label="Verifying Ghidra functions" />;
  if (resource.status === "error") {
    return <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  }
  if (resource.data.items.length === 0) {
    return <p className="muted-copy">This publication contains no indexed functions.</p>;
  }

  return (
    <div className="function-explorer">
      <aside className="function-browser" aria-label="Ghidra functions">
        <div className="function-browser__heading">
          <strong>Indexed functions</strong>
          <span>{formatInteger(resource.data.page.total)} total</span>
        </div>
        <div className="function-list">
          {resource.data.items.map((item) => (
            <FunctionButton
              key={item.id}
              value={item}
              selected={selected?.id === item.id}
              onSelect={setSelectedId}
            />
          ))}
        </div>
        <div className="offset-pagination">
          <button
            className="button button--secondary"
            type="button"
            disabled={offset === 0}
            onClick={() => {
              setSelectedId(null);
              setOffset(Math.max(0, offset - FUNCTION_PAGE_SIZE));
            }}
          >
            Previous
          </button>
          <button
            className="button button--secondary"
            type="button"
            disabled={resource.data.page.next_offset === null}
            onClick={() => {
              const next = resource.data.page.next_offset;
              if (next !== null) {
                setSelectedId(null);
                setOffset(next);
              }
            }}
          >
            Next
          </button>
        </div>
      </aside>
      {selected === null ? null : (
        <FunctionDocuments analysisId={analysisId} functionSummary={selected} />
      )}
    </div>
  );
}

function FunctionButton({
  value,
  selected,
  onSelect,
}: {
  readonly value: GhidraFunctionSummary;
  readonly selected: boolean;
  readonly onSelect: (id: string) => void;
}) {
  return (
    <button
      className={selected ? "function-button is-active" : "function-button"}
      type="button"
      aria-pressed={selected}
      onClick={() => onSelect(value.id)}
    >
      <span>{value.name}</span>
      <code>{value.entry}</code>
      <Badge tone={toneForStatus(value.decompile_status ?? "unknown")}>
        {value.decompile_status ?? "unknown"}
      </Badge>
    </button>
  );
}

function FunctionDocuments({
  analysisId,
  functionSummary,
}: {
  readonly analysisId: string;
  readonly functionSummary: GhidraFunctionSummary;
}) {
  const [tab, setTab] = useState<DocumentTab>("decompilation");
  return (
    <section className="function-document" aria-label={`Function ${functionSummary.name}`}>
      <header>
        <div>
          <span className="record-card__kicker">{functionSummary.namespace}</span>
          <h5>{functionSummary.name}</h5>
          <code>{functionSummary.signature}</code>
        </div>
        <dl className="function-metrics">
          <div>
            <dt>Entry</dt>
            <dd>{functionSummary.entry}</dd>
          </div>
          <div>
            <dt>Body</dt>
            <dd>{formatInteger(functionSummary.body_address_count)} addresses</dd>
          </div>
          <div>
            <dt>Parameters</dt>
            <dd>{formatInteger(functionSummary.parameter_count)}</dd>
          </div>
        </dl>
      </header>
      <nav className="tab-list tab-list--compact" aria-label="Function documents">
        {(["decompilation", "cfg", "pcode"] as const).map((item) => (
          <button
            key={item}
            className={tab === item ? "tab-button is-active" : "tab-button"}
            type="button"
            aria-pressed={tab === item}
            onClick={() => setTab(item)}
          >
            {item === "cfg" ? "Control flow" : item === "pcode" ? "P-code" : "Decompilation"}
          </button>
        ))}
      </nav>
      {tab === "decompilation" ? (
        <DecompilationPanel analysisId={analysisId} functionId={functionSummary.id} />
      ) : tab === "cfg" ? (
        <ControlFlowPanel analysisId={analysisId} functionId={functionSummary.id} />
      ) : (
        <PcodePanel analysisId={analysisId} functionId={functionSummary.id} />
      )}
    </section>
  );
}

function DecompilationPanel({
  analysisId,
  functionId,
}: {
  readonly analysisId: string;
  readonly functionId: string;
}) {
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraDecompilation(analysisId, functionId, signal),
    [analysisId, functionId],
  );
  const resource = useApiResource(load, `${analysisId}:${functionId}:decompilation`);
  return <DocumentResource resource={resource} render={renderDecompilation} />;
}

function ControlFlowPanel({
  analysisId,
  functionId,
}: {
  readonly analysisId: string;
  readonly functionId: string;
}) {
  const [offset, setOffset] = useState(0);
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraControlFlow(
        analysisId,
        functionId,
        { offset, limit: DOCUMENT_PAGE_SIZE },
        signal,
      ),
    [analysisId, functionId, offset],
  );
  const resource = useApiResource(load, `${analysisId}:${functionId}:cfg:${offset}`);
  return (
    <DocumentResource
      resource={resource}
      render={(value) => (
        <>
          <ul className="semantic-list">
            {value.blocks.map((block) => (
              <li key={`${block.start}:${block.end}`}>
                <strong>{block.name}</strong>
                <code>
                  {block.start} → {block.end}
                </code>
                <span>
                  {block.flow_type} · {block.destinations.length} destinations
                </span>
              </li>
            ))}
          </ul>
          <OffsetButtons page={value.page} onOffset={setOffset} />
        </>
      )}
    />
  );
}

function PcodePanel({
  analysisId,
  functionId,
}: {
  readonly analysisId: string;
  readonly functionId: string;
}) {
  const [offset, setOffset] = useState(0);
  const load = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraPcode(analysisId, functionId, { offset, limit: DOCUMENT_PAGE_SIZE }, signal),
    [analysisId, functionId, offset],
  );
  const resource = useApiResource(load, `${analysisId}:${functionId}:pcode:${offset}`);
  return (
    <DocumentResource
      resource={resource}
      render={(value) => (
        <>
          <ul className="semantic-list semantic-list--code">
            {value.instructions.map((instruction) => (
              <li key={`${instruction.address}:${instruction.mnemonic}`}>
                <code>{instruction.address}</code>
                <strong>{instruction.mnemonic}</strong>
                <span>
                  {instruction.operations.map((operation) => operation.mnemonic).join(" · ")}
                </span>
              </li>
            ))}
          </ul>
          <OffsetButtons page={value.page} onOffset={setOffset} />
        </>
      )}
    />
  );
}

function DocumentResource<T>({
  resource,
  render,
}: {
  readonly resource: ReturnType<typeof useApiResource<T>>;
  readonly render: (value: T) => ReactNode;
}) {
  if (resource.status === "loading") return <LoadingPanel label="Verifying semantic document" />;
  if (resource.status === "error")
    return <ErrorPanel error={resource.error} onRetry={resource.reload} />;
  return <div className="document-content">{render(resource.data)}</div>;
}

function renderDecompilation(value: GhidraDecompilation) {
  return (
    <>
      <div className="document-meta">
        <Badge tone={toneForStatus(value.decompile_status ?? "unknown")}>
          {value.decompile_status ?? "unknown"}
        </Badge>
        <span>{formatInteger(value.total_characters)} characters</span>
        {value.truncated ? <Badge tone="warning">bounded preview</Badge> : null}
      </div>
      <pre className="decompilation">
        <code>{value.code ?? "No decompiled text was produced."}</code>
      </pre>
    </>
  );
}

function OffsetButtons({
  page,
  onOffset,
}: {
  readonly page: GhidraControlFlow["page"] | GhidraPcode["page"];
  readonly onOffset: (offset: number) => void;
}) {
  return (
    <div className="offset-pagination">
      <span>
        {page.returned} of {page.total} records
      </span>
      <button
        className="button button--secondary"
        type="button"
        disabled={page.offset === 0}
        onClick={() => onOffset(Math.max(0, page.offset - page.limit))}
      >
        Previous
      </button>
      <button
        className="button button--secondary"
        type="button"
        disabled={page.next_offset === null}
        onClick={() => (page.next_offset === null ? undefined : onOffset(page.next_offset))}
      >
        Next
      </button>
    </div>
  );
}
