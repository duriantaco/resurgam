import { useCallback, useEffect, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  AnalysisRecord,
  AssistantContextDescriptor,
  CodeEvidenceContext,
  GhidraControlFlow,
  GhidraDecompilation,
  GhidraDisassembly,
  GhidraFunctionSummary,
  GhidraPcode,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { Badge, toneForStatus } from "../../components/Badge";
import { ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { compactId } from "../../lib/display";

type CodeTab = "decompile" | "listing" | "flow" | "pcode";

export function FunctionEvidenceWorkspace({
  analysis,
  caseSlug,
  func,
  onNavigate,
  onAssistantContext,
}: {
  readonly analysis: AnalysisRecord;
  readonly caseSlug: string;
  readonly func: GhidraFunctionSummary;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onAssistantContext: (context: AssistantContextDescriptor) => void;
}) {
  const [tab, setTab] = useState<CodeTab>("decompile");
  const loadDecompilation = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraDecompilation(analysis.id, func.id, signal),
    [analysis.id, func.id],
  );
  const loadDisassembly = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraDisassembly(analysis.id, func.id, { limit: 500 }, signal),
    [analysis.id, func.id],
  );
  const loadFlow = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraControlFlow(analysis.id, func.id, { limit: 500 }, signal),
    [analysis.id, func.id],
  );
  const loadPcode = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGhidraPcode(analysis.id, func.id, { limit: 500 }, signal),
    [analysis.id, func.id],
  );
  const loadContext = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getCodeEvidenceContext(analysis.id, func.id, signal),
    [analysis.id, func.id],
  );
  const decompilation = useApiResource(loadDecompilation, `${analysis.id}:${func.id}:decompile`);
  const disassembly = useApiResource(loadDisassembly, `${analysis.id}:${func.id}:listing`);
  const flow = useApiResource(loadFlow, `${analysis.id}:${func.id}:flow`);
  const pcode = useApiResource(loadPcode, `${analysis.id}:${func.id}:pcode`);
  const context = useApiResource(loadContext, `${analysis.id}:${func.id}:context`);

  useEffect(() => {
    onAssistantContext({
      view: "code",
      analysis_id: analysis.id,
      function_id: func.id,
      ...(analysis.artifact_id === null ? {} : { artifact_id: analysis.artifact_id }),
    });
  }, [analysis.id, analysis.artifact_id, func.id, onAssistantContext]);

  return (
    <div className="function-workspace">
      <section className="panel function-workspace__main" aria-labelledby="selected-function-title">
        <header className="function-heading">
          <div>
            <span className="record-card__kicker">Selected function</span>
            <h2 id="selected-function-title">{func.name}</h2>
            <code>{func.entry}</code>
          </div>
          <div className="function-heading__badges">
            <Badge tone={toneForStatus(func.decompile_status ?? "unknown")}>
              {func.decompile_status ?? "unknown"}
            </Badge>
            {func.is_thunk ? <Badge>thunk</Badge> : null}
          </div>
        </header>
        <p className="function-signature">{func.signature}</p>
        <p className="muted-copy">
          A function is one routine inside the program. This view connects its reconstructed code to
          the evidence and review findings beside it.
        </p>
        <details>
          <summary>Function details</summary>
          <dl className="function-metadata">
            <div>
              <dt>Namespace</dt>
              <dd>{func.namespace}</dd>
            </div>
            <div>
              <dt>Convention</dt>
              <dd>{func.calling_convention ?? "Not recorded"}</dd>
            </div>
            <div>
              <dt>Body addresses</dt>
              <dd>{func.body_address_count.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Parameters</dt>
              <dd>{func.parameter_count}</dd>
            </div>
          </dl>
        </details>

        <nav className="code-tabs" aria-label="Function code views">
          {(
            [
              ["decompile", "Decompile"],
              ["listing", "Listing"],
              ["flow", "Control flow"],
              ["pcode", "P-code"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={tab === key ? "is-active" : ""}
              aria-pressed={tab === key}
              onClick={() => setTab(key)}
            >
              {label}
            </button>
          ))}
        </nav>
        <p className="muted-copy">
          {
            {
              decompile:
                "Readable C reconstructed from the executable. It may differ from the original source.",
              listing: "The processor instructions and their exact locations in this function.",
              flow: "The blocks and branches Ghidra found in the code. These are possible paths, not an execution trace.",
              pcode: "Ghidra's intermediate instructions, used for deeper technical analysis.",
            }[tab]
          }
        </p>

        <CodePane
          tab={tab}
          decompilation={decompilation}
          disassembly={disassembly}
          flow={flow}
          pcode={pcode}
        />
      </section>
      <ContextPanel
        context={context}
        caseSlug={caseSlug}
        analysis={analysis}
        functionId={func.id}
        onNavigate={onNavigate}
      />
    </div>
  );
}

type Resource<T> = ReturnType<typeof useApiResource<T>>;

function CodePane({
  tab,
  decompilation,
  disassembly,
  flow,
  pcode,
}: {
  readonly tab: CodeTab;
  readonly decompilation: Resource<GhidraDecompilation>;
  readonly disassembly: Resource<GhidraDisassembly>;
  readonly flow: Resource<GhidraControlFlow>;
  readonly pcode: Resource<GhidraPcode>;
}) {
  const selected = { decompile: decompilation, listing: disassembly, flow, pcode }[tab];
  if (selected.status === "loading") return <LoadingPanel label={`Loading ${tab}`} />;
  if (selected.status === "error") {
    return <ErrorPanel error={selected.error} onRetry={selected.reload} />;
  }
  if (tab === "decompile") {
    const document = decompilation.data as GhidraDecompilation;
    return (
      <div className="code-pane">
        {document.code === null ? (
          <p className="code-empty">No decompiled C was emitted ({document.decompile_status}).</p>
        ) : (
          <pre className="decompile-code">
            <code>{document.code}</code>
          </pre>
        )}
        {document.truncated ? (
          <p className="code-limit-note">
            Preview truncated at {document.code?.length.toLocaleString()} of{" "}
            {document.total_characters.toLocaleString()} characters.
          </p>
        ) : null}
      </div>
    );
  }
  if (tab === "listing") {
    const document = disassembly.data as GhidraDisassembly;
    return (
      <div className="code-pane">
        <table className="instruction-table">
          <thead>
            <tr>
              <th>Address</th>
              <th>Bytes</th>
              <th>Instruction</th>
            </tr>
          </thead>
          <tbody>
            {document.instructions.map((instruction) => (
              <tr key={instruction.address}>
                <td>
                  <code>{instruction.address}</code>
                </td>
                <td>
                  <code>{spacedBytes(instruction.bytes)}</code>
                </td>
                <td>
                  <strong>{instruction.mnemonic}</strong>{" "}
                  <span>{instruction.operands.join(", ")}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <PageLimit page={document.page} label="instructions" />
      </div>
    );
  }
  if (tab === "flow") {
    const document = flow.data as GhidraControlFlow;
    return <ControlFlow document={document} />;
  }
  const document = pcode.data as GhidraPcode;
  return (
    <div className="code-pane">
      <ul className="pcode-list">
        {document.instructions.map((instruction) => (
          <li key={instruction.address}>
            <div>
              <code>{instruction.address}</code>
              <strong>{instruction.mnemonic}</strong>
            </div>
            {instruction.operations.length === 0 ? (
              <span>No P-code operations</span>
            ) : (
              <ul>
                {instruction.operations.map((operation) => (
                  <li key={`${instruction.address}:${operation.sequence}`}>
                    <code>{operation.sequence.toString().padStart(2, "0")}</code>
                    <strong>{operation.mnemonic}</strong>
                    <span>{operation.inputs.map(formatVarnode).join(", ") || "—"}</span>
                  </li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
      <PageLimit page={document.page} label="instructions" />
    </div>
  );
}

function ControlFlow({ document }: { readonly document: GhidraControlFlow }) {
  const blockByStart = useMemo(
    () => new Map(document.blocks.map((block) => [block.start, block])),
    [document.blocks],
  );
  return (
    <div className="code-pane">
      <div className="cfg-list">
        {document.blocks.map((block) => (
          <article key={block.start} className="cfg-block">
            <header>
              <code>{block.start}</code>
              <Badge>{block.flow_type}</Badge>
            </header>
            <strong>{block.name}</strong>
            <span>
              {block.address_count.toLocaleString()} addresses · ends {block.end}
            </span>
            {block.destinations.length === 0 ? (
              <p>Terminal block</p>
            ) : (
              <ul>
                {block.destinations.map((destination) => (
                  <li
                    key={`${destination.referent}:${destination.address}:${destination.flow_type}`}
                  >
                    <span>{destination.flow_type}</span>
                    <code>
                      {destination.referent} → {destination.address}
                    </code>
                    {blockByStart.has(destination.address) ? <em>loaded block</em> : null}
                  </li>
                ))}
              </ul>
            )}
          </article>
        ))}
      </div>
      <PageLimit page={document.page} label="blocks" />
    </div>
  );
}

function ContextPanel({
  context,
  caseSlug,
  analysis,
  functionId,
  onNavigate,
}: {
  readonly context: Resource<CodeEvidenceContext>;
  readonly caseSlug: string;
  readonly analysis: AnalysisRecord;
  readonly functionId: string;
  readonly onNavigate: (view: ViewKey) => void;
}) {
  if (context.status === "loading") {
    return (
      <aside>
        <LoadingPanel label="Joining case context" />
      </aside>
    );
  }
  if (context.status === "error") {
    return (
      <aside>
        <ErrorPanel error={context.error} onRetry={context.reload} />
      </aside>
    );
  }
  const value = context.data;
  return (
    <aside className="panel context-panel" aria-label="Function evidence context">
      <section>
        <div className="panel__header">
          <h2>Review context</h2>
          <Badge>read only</Badge>
        </div>
        {value.entity === null ? (
          <p className="context-note">
            This function is verified in the publication but has no matching graph entity. No
            finding linkage is implied.
          </p>
        ) : (
          <>
            <strong>{value.entity.label}</strong>
            <code className="context-identifier">{value.entity.id}</code>
            <button
              className="context-link context-link--button"
              type="button"
              onClick={() => onNavigate("graph")}
            >
              Open knowledge graph
            </button>
          </>
        )}
      </section>
      <section>
        <h3>
          Related findings <span>{value.findings.length}</span>
        </h3>
        {value.findings.length === 0 ? (
          <p className="context-note">No assessed finding is linked to this exact function.</p>
        ) : (
          <ul className="context-list">
            {value.findings.map((finding) => (
              <li key={finding.id}>
                <div>
                  <Badge tone={toneForStatus(finding.severity)}>{finding.severity}</Badge>
                  <Badge tone={toneForStatus(finding.status)}>{finding.status}</Badge>
                </div>
                <strong>{finding.title}</strong>
                <p>{finding.details}</p>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section>
        <h3>
          Evidence <span>{value.evidence.length}</span>
        </h3>
        {value.evidence.length === 0 ? (
          <p className="context-note">No observation is cited by the linked findings.</p>
        ) : (
          <ul className="context-list context-list--compact">
            {value.evidence.map((evidence) => (
              <li key={evidence.id}>
                <strong>
                  {evidence.collector} {evidence.version}
                </strong>
                <span>
                  {evidence.mode} · {evidence.retrieved_at}
                </span>
                <code>{compactId(evidence.raw_sha256, 16)}</code>
              </li>
            ))}
          </ul>
        )}
      </section>
      <details className="provenance-drawer">
        <summary>Provenance and source documents</summary>
        <dl>
          <div>
            <dt>Artifact</dt>
            <dd>
              <code>{value.artifact_sha256}</code>
            </dd>
          </div>
          <div>
            <dt>Analysis result</dt>
            <dd>
              <code>{value.result_sha256}</code>
            </dd>
          </div>
          <div>
            <dt>Output manifest</dt>
            <dd>
              <code>{value.output_sha256}</code>
            </dd>
          </div>
        </dl>
        <ul className="source-list">
          {value.sources.map((source) => (
            <li key={source.path}>
              <strong>{source.path}</strong>
              <span>{source.size.toLocaleString()} B</span>
              <code>{source.sha256}</code>
            </li>
          ))}
        </ul>
        {value.provenance.map((record) => (
          <div className="provenance-record" key={`${record.tool.name}:${record.source.path}`}>
            <strong>
              {record.tool.name} {record.tool.version}
            </strong>
            <span>{record.source.path}</span>
            <code>{record.run_receipt_sha256}</code>
          </div>
        ))}
      </details>
      {analysis.ghidra.native_program ? (
        <section className="native-handoff">
          <h3>Deep analysis in Ghidra</h3>
          <p>Open the same immutable program in Ghidra's native CodeBrowser.</p>
          <code>{`resurgam ghidra open --case ${caseSlug} --analysis ${analysis.id}`}</code>
          <small>Selected Resurgam function ID: {functionId}</small>
        </section>
      ) : null}
    </aside>
  );
}

function PageLimit({
  page,
  label,
}: {
  readonly page: {
    readonly returned: number;
    readonly total: number;
    readonly next_offset: number | null;
  };
  readonly label: string;
}) {
  return page.next_offset === null ? null : (
    <p className="code-limit-note">
      Showing {page.returned} of {page.total} {label}.
    </p>
  );
}

function spacedBytes(value: string): string {
  return value.match(/.{1,2}/gu)?.join(" ") ?? value;
}

function formatVarnode(value: { readonly kind: string; readonly offset: string } | null): string {
  return value === null ? "null" : `${value.kind}:${value.offset}`;
}
