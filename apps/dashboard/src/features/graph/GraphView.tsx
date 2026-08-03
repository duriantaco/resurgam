import { useCallback, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import type { EntityRecord } from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import { Badge } from "../../components/Badge";
import { PageHeader } from "../../components/PageHeader";
import { Pagination } from "../../components/Pagination";
import { EmptyState, ErrorPanel, LoadingPanel } from "../../components/ResourceState";
import { useCursor } from "../../hooks/useCursor";
import { compactId } from "../../lib/display";
import { GraphCanvas } from "./GraphCanvas";
import { RelationshipList } from "./RelationshipList";

const PAGE_SIZE = 200;

export function GraphView() {
  const pagination = useCursor();
  const [focus, setFocus] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const loadGraph = useCallback(
    (client: ApiClient, signal: AbortSignal) =>
      client.getGraph(
        {
          limit: PAGE_SIZE,
          cursor: pagination.cursor,
          ...(focus === null ? {} : { focus, depth: 1 as const }),
        },
        signal,
      ),
    [focus, pagination.cursor],
  );
  const resource = useApiResource(
    loadGraph,
    `${pagination.cursor ?? "first"}:${focus ?? "overview"}`,
  );

  const filteredNodes = useMemo(() => {
    if (resource.data === null) return [];
    const needle = search.trim().toLocaleLowerCase();
    if (!needle) return resource.data.nodes;
    return resource.data.nodes.filter((node) =>
      [node.label, node.kind, node.key, node.id].some((value) =>
        value.toLocaleLowerCase().includes(needle),
      ),
    );
  }, [resource.data, search]);

  const selected = resource.data?.nodes.find((node) => node.id === focus) ?? null;

  return (
    <div className="view-stack">
      <PageHeader
        eyebrow="Evidence-linked model"
        title="Knowledge graph"
        description="Browse a bounded graph overview or focus on the one-hop neighborhood around a single entity."
        actions={
          focus === null ? null : (
            <button
              className="button button--secondary"
              type="button"
              onClick={() => {
                setFocus(null);
                pagination.reset();
              }}
            >
              Clear focus
            </button>
          )
        }
      />

      <div className="toolbar">
        <label className="search-field">
          <span>Filter loaded nodes</span>
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            type="search"
            placeholder="Label, kind, key, or ID"
          />
        </label>
        <span className="toolbar__note">Server page limit: {PAGE_SIZE}</span>
      </div>

      {resource.status === "loading" ? <LoadingPanel label="Loading graph neighborhood" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      {resource.status === "success" && resource.data.nodes.length === 0 ? (
        <EmptyState title="The graph is empty">
          Add an artifact or collect evidence from the CLI, then reopen this view.
        </EmptyState>
      ) : null}
      {resource.status === "success" && resource.data.nodes.length > 0 ? (
        <>
          <section className="panel graph-panel" aria-labelledby="relationship-map-title">
            <div className="panel__header">
              <div>
                <h2 id="relationship-map-title">Relationship map</h2>
                <span>
                  {filteredNodes.length} matching nodes · {resource.data.edges.length} edges loaded
                </span>
              </div>
            </div>
            {filteredNodes.length === 0 ? (
              <EmptyState title="No matching nodes">
                Change the local filter to see this graph page.
              </EmptyState>
            ) : (
              <GraphCanvas
                nodes={filteredNodes}
                edges={resource.data.edges}
                selectedId={focus}
                onSelect={(id) => {
                  setFocus(id);
                  pagination.reset();
                }}
              />
            )}
          </section>

          <div className="graph-detail-grid">
            <section className="panel" aria-labelledby="node-list-title">
              <div className="panel__header">
                <h2 id="node-list-title">Node list</h2>
              </div>
              <ul className="record-list compact-record-list">
                {filteredNodes.map((node) => (
                  <li key={node.id}>
                    <button
                      className="record-select"
                      type="button"
                      onClick={() => {
                        setFocus(node.id);
                        pagination.reset();
                      }}
                    >
                      <span>
                        <Badge>{node.kind}</Badge>
                        <strong>{node.label}</strong>
                      </span>
                      <code>{compactId(node.id)}</code>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
            <NodeInspector node={selected} />
          </div>

          <RelationshipList
            nodes={resource.data.nodes}
            edges={resource.data.edges}
            onSelect={(id) => {
              setFocus(id);
              pagination.reset();
            }}
          />

          <Pagination
            itemCount={resource.data.page.returned}
            canGoBack={pagination.canGoBack}
            canGoForward={resource.data.page.next_cursor !== null}
            onBack={pagination.goBack}
            onForward={() => {
              if (resource.data.page.next_cursor !== null)
                pagination.goForward(resource.data.page.next_cursor);
            }}
          />
        </>
      ) : null}
    </div>
  );
}

function NodeInspector({ node }: { readonly node: EntityRecord | null }) {
  return (
    <aside className="panel inspector" aria-labelledby="node-inspector-title">
      <div className="panel__header">
        <h2 id="node-inspector-title">Focused entity</h2>
      </div>
      {node === null ? (
        <p className="muted-copy">Select a node to load its bounded one-hop neighborhood.</p>
      ) : (
        <dl className="definition-list">
          <div>
            <dt>Label</dt>
            <dd>{node.label}</dd>
          </div>
          <div>
            <dt>Kind</dt>
            <dd>
              <Badge>{node.kind}</Badge>
            </dd>
          </div>
          <div>
            <dt>Canonical key</dt>
            <dd>
              <code>{node.key}</code>
            </dd>
          </div>
          <div>
            <dt>Entity ID</dt>
            <dd>
              <code>{node.id}</code>
            </dd>
          </div>
        </dl>
      )}
    </aside>
  );
}
