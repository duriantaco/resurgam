import { useCallback, useEffect, useRef, useState } from "react";
import { type ApiClient, ApiError } from "../../api/client";
import { useApi } from "../../api/context";
import type {
  ArtifactRecord,
  IntegrationCapability,
  IntegrationComponent,
  IntegrationExportFormat,
  IntegrationReport,
  IntegrationReportFormat,
} from "../../api/types";
import { useApiResource } from "../../api/useApiResource";
import type { ViewKey } from "../../app/routes";
import { Badge, toneForStatus } from "../../components/Badge";
import { PageHeader } from "../../components/PageHeader";
import { ErrorPanel, LoadingPanel } from "../../components/ResourceState";

const MAX_REPORT_BYTES = 4 * 1024 * 1024;
const PAGE_SIZE = 50;
const BASIS_LABELS = {
  manifest: "Listed in package information",
  lockfile: "Version recorded in a lockfile",
  supplied: "Reported by an imported tool",
} as const;
const BASIS_EXPLANATIONS = {
  manifest:
    "The software's package information lists this item. This alone does not confirm that it is included or used when the software runs.",
  lockfile:
    "A lockfile records the package versions selected during dependency setup. It does not confirm which packages are used when the software runs.",
  supplied:
    "An imported report lists this item. Its presence and use in this software have not been independently verified here.",
} as const;

interface IntegrationsViewProps {
  readonly selectedArtifact: ArtifactRecord | null;
  readonly onNavigate: (view: ViewKey) => void;
  readonly onRefresh: () => void;
}

export function IntegrationsView(props: IntegrationsViewProps) {
  const { selectedArtifact, onNavigate } = props;
  if (selectedArtifact === null) {
    return (
      <>
        <PageHeader
          eyebrow="Software inventory"
          title="Components & capabilities"
          description="Select software to see its packages and saved tool reports."
        />
        <section className="review-notice">
          <h2>Choose a file to review</h2>
          <p>Select a file above, or add one to this case.</p>
          <button className="button" type="button" onClick={() => onNavigate("start")}>
            Add software
          </button>
        </section>
      </>
    );
  }
  // A new file gets a fresh form and request lifecycle, including during an import.
  return <SelectedIntegrations key={selectedArtifact.id} {...props} artifact={selectedArtifact} />;
}

function SelectedIntegrations({
  artifact,
  onNavigate,
  onRefresh,
}: IntegrationsViewProps & { readonly artifact: ArtifactRecord }) {
  const client = useApi();
  const loader = useCallback(
    async (api: ApiClient, signal: AbortSignal) => {
      const [inventory, workflow] = await Promise.all([
        api.getIntegrations(artifact.id, signal),
        api.getWorkflow(signal),
      ]);
      if (inventory.artifact.id !== artifact.id) {
        throw new Error("The component inventory belongs to another file. Refresh to reconnect.");
      }
      return { inventory, enabled: workflow.enabled };
    },
    [artifact.id],
  );
  const resource = useApiResource(loader, artifact.id);
  const [format, setFormat] = useState<IntegrationReportFormat>("cyclonedx");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [componentLimit, setComponentLimit] = useState(PAGE_SIZE);
  const [capabilityLimit, setCapabilityLimit] = useState(PAGE_SIZE);
  const controller = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const downloadUrls = useRef(new Set<string>());

  // biome-ignore lint/correctness/useExhaustiveDependencies: Replacing the authenticated client starts a fresh report session.
  useEffect(() => {
    const requestController = new AbortController();
    controller.current = requestController;
    pending.current = false;
    setBusy(null);
    setFile(null);
    setNotice(null);
    setError(null);
    if (fileInput.current) fileInput.current.value = "";
    const urls = downloadUrls.current;
    return () => {
      requestController.abort();
      for (const url of urls) URL.revokeObjectURL(url);
      urls.clear();
    };
  }, [client]);

  async function perform(label: string, work: (signal: AbortSignal) => Promise<void>) {
    const current = controller.current;
    if (!current || current.signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(label);
    setError(null);
    setNotice(null);
    try {
      await work(current.signal);
    } catch (reason) {
      if (!current.signal.aborted) setError(reportError(reason));
    } finally {
      if (!current.signal.aborted) {
        pending.current = false;
        setBusy(null);
      }
    }
  }

  function importReport() {
    if (!file || resource.data?.enabled !== true) return;
    if (file.size === 0 || file.size > MAX_REPORT_BYTES) {
      setError("Choose a non-empty JSON report no larger than 4 MiB.");
      return;
    }
    void perform("Importing report", async (signal) => {
      await client.importIntegrationReport(artifact.id, format, file, signal);
      if (signal.aborted) return;
      setNotice(
        `Report imported for ${artifact.label}. What the tool reported is now available below.`,
      );
      setFile(null);
      if (fileInput.current) fileInput.current.value = "";
      resource.reload();
      onRefresh();
    });
  }

  function download(format: IntegrationExportFormat) {
    void perform("Preparing download", async (signal) => {
      const blob = await client.downloadIntegrationExport(artifact.id, format, signal);
      if (signal.aborted) return;
      const url = URL.createObjectURL(blob);
      downloadUrls.current.add(url);
      const link = document.createElement("a");
      const name = artifact.label.replace(/[^a-zA-Z0-9._-]+/gu, "-").slice(0, 100) || "software";
      link.href = url;
      link.download = format === "markdown" ? `${name}-review.md` : `${name}-components.cdx.json`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => {
        if (downloadUrls.current.delete(url)) URL.revokeObjectURL(url);
      }, 1_000);
      setNotice("Download prepared for the selected software.");
    });
  }

  const inventory = resource.data?.inventory;
  const needle = search.trim().toLocaleLowerCase();
  const components =
    inventory?.components.filter((item) =>
      [item.name, item.version, item.declaration, item.ecosystem, item.purl, item.source_name]
        .join(" ")
        .toLocaleLowerCase()
        .includes(needle),
    ) ?? [];
  const capabilities =
    inventory?.capabilities.filter((item) =>
      [item.name, item.namespace, item.description, item.scope]
        .join(" ")
        .toLocaleLowerCase()
        .includes(needle),
    ) ?? [];

  return (
    <div className="integrations-view">
      <PageHeader
        eyebrow="Selected software"
        title="Components & capabilities"
        description={`Explore packages and saved tool reports for ${artifact.label}.`}
        actions={
          <button
            className="button button--ghost"
            type="button"
            onClick={() => onNavigate("overview")}
          >
            Back to software summary
          </button>
        }
      />
      <section className="integration-intro" aria-label="About this inventory">
        <p>
          <strong>Components</strong> are software building blocks, such as libraries. This page
          shows the packages listed for this file and where that information came from.
        </p>
        <p>
          <strong>Capabilities</strong> are code patterns identified by an imported tool report.
          They help you decide what to investigate. Actual behavior has not been verified here;
          these results alone do not tell you whether software is safe.
        </p>
      </section>
      {error === null ? null : (
        <p className="integration-feedback" role="alert">
          {error}
        </p>
      )}
      {notice === null ? null : (
        <p className="integration-feedback" role="status">
          {notice}
        </p>
      )}
      {resource.status === "loading" ? <LoadingPanel label="Loading software inventory" /> : null}
      {resource.status === "error" ? (
        <ErrorPanel error={resource.error} onRetry={resource.reload} />
      ) : null}
      <div className="integration-actions">
        <section className="integration-panel" aria-labelledby="import-report-heading">
          <h2 id="import-report-heading">Add a tool report</h2>
          <p>
            Attach a saved JSON report to <strong>{artifact.label}</strong>.
          </p>
          <p className="integration-help">
            A package inventory lists software building blocks. A capability report identifies
            patterns in code. Choose the kind of report your analysis tool produced.
          </p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              importReport();
            }}
          >
            <label htmlFor="integration-format">Report format</label>
            <select
              id="integration-format"
              value={format}
              disabled={busy !== null}
              onChange={(event) => {
                setFormat(event.target.value as IntegrationReportFormat);
                setError(null);
              }}
            >
              <option value="cyclonedx">Package inventory · CycloneDX</option>
              <option value="capa">Code capabilities · capa</option>
            </select>
            <p id="integration-format-help" className="integration-help">
              {format === "cyclonedx"
                ? "Use CycloneDX JSON 1.4–1.6 from Syft or another tool. The supported package inventory covers npm and Python."
                : "Use a static capa JSON report for this exact file. Its SHA-256 fingerprint must match the selected software."}
            </p>
            <label htmlFor="integration-file">JSON report · up to 4 MiB</label>
            <input
              ref={fileInput}
              id="integration-file"
              type="file"
              accept=".json,application/json"
              aria-describedby="integration-format-help"
              disabled={busy !== null || resource.data?.enabled !== true}
              onChange={(event) => {
                const next = event.target.files?.[0] ?? null;
                setFile(next);
                setNotice(null);
                setError(
                  next && (next.size === 0 || next.size > MAX_REPORT_BYTES)
                    ? "Choose a non-empty JSON report no larger than 4 MiB."
                    : null,
                );
              }}
            />
            <button
              className="button"
              type="submit"
              disabled={
                busy !== null ||
                !file ||
                file.size === 0 ||
                file.size > MAX_REPORT_BYTES ||
                resource.data?.enabled !== true
              }
            >
              {busy === "Importing report" ? busy : "Import report for this software"}
            </button>
          </form>
          {resource.data?.enabled === false ? (
            <p className="integration-help">
              Imports are unavailable in this session. Open the local case dashboard to add reports.
            </p>
          ) : null}
        </section>
        <section className="integration-panel" aria-labelledby="export-review-heading">
          <h2 id="export-review-heading">Share the review</h2>
          <p>
            Share what is known about this software, the supporting evidence, and what still needs
            checking.
          </p>
          <button
            className="button"
            type="button"
            disabled={busy !== null || !inventory}
            onClick={() => download("markdown")}
          >
            Download review report
          </button>
          <p className="integration-help">
            Start here for a readable summary with your saved notes and source references. The
            download is a Markdown text file.
          </p>
          <button
            className="button button--ghost"
            type="button"
            disabled={busy !== null || !inventory}
            onClick={() => download("cyclonedx")}
          >
            Download component list
          </button>
          <p className="integration-help">
            CycloneDX JSON for compatible inventory tools. Includes evidence limits.
          </p>
        </section>
      </div>
      {inventory ? (
        <>
          <section className="integration-panel" aria-label="Inventory coverage">
            <div className="integration-counts">
              <p>
                <strong>{inventory.counts.components.toLocaleString()}</strong> package listings
                <span>A package may appear in more than one source.</span>
              </p>
              <p>
                <strong>{inventory.counts.capabilities.toLocaleString()}</strong> reported code
                patterns
                <span>Clues from tool reports, with behavior still unverified.</span>
              </p>
              <p>
                <strong>{inventory.counts.reports.toLocaleString()}</strong> saved tool reports
                <span>Results attached to this file for review.</span>
              </p>
            </div>
            <p className="integration-help">
              These counts describe the available information. A zero does not mean a check found
              the software safe.
            </p>
            {inventory.gaps.length > 0 ? (
              <details className="integration-coverage">
                <summary>What remains unknown ({new Set(inventory.gaps).size})</summary>
                <TextList items={inventory.gaps} />
              </details>
            ) : null}
            {Object.values(inventory.truncated).some(Boolean) ? (
              <p className="integration-limit">
                This is a limited inventory preview. Some saved records are omitted; counts and
                exports retain their stated coverage limits.
              </p>
            ) : null}
          </section>
          <label className="integration-search" htmlFor="integration-search">
            Search components and capabilities
            <input
              id="integration-search"
              type="search"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                setComponentLimit(PAGE_SIZE);
                setCapabilityLimit(PAGE_SIZE);
              }}
              placeholder="Package, version, or capability"
            />
          </label>
          <section aria-labelledby="components-heading">
            <h2 id="components-heading">Packages and components</h2>
            <p className="integration-help">
              Use the source shown on each package to understand why it appears here. A version
              requirement describes what the software asks for; a recorded version identifies one
              specific release.
            </p>
            {components.length === 0 ? (
              <p className="integration-empty">
                {needle
                  ? "No component records match your search."
                  : "No component records are available. Inspect a supported package or import a CycloneDX report to add a package inventory."}
              </p>
            ) : (
              <ul className="integration-records">
                {components.slice(0, componentLimit).map((item) => (
                  <ComponentRow key={item.id} item={item} />
                ))}
              </ul>
            )}
            {components.length > componentLimit ? (
              <button
                className="button button--ghost"
                type="button"
                onClick={() => setComponentLimit((value) => value + PAGE_SIZE)}
              >
                Show more components ({components.length - componentLimit} remaining)
              </button>
            ) : null}
            {inventory.truncated.components ? (
              <p className="integration-limit">
                The saved component inventory exceeds this preview. Search covers the loaded
                records.
              </p>
            ) : null}
          </section>
          <section aria-labelledby="capabilities-heading">
            <h2 id="capabilities-heading">Reported code capabilities</h2>
            <p className="integration-help">
              Each name below is a rule label from an imported report. A match means the tool
              recognized a pattern in the code. It does not establish what the software did while
              running.
            </p>
            {capabilities.length === 0 ? (
              <p className="integration-empty">
                {needle
                  ? "No capability records match your search."
                  : inventory.counts.capabilities > 0 || inventory.truncated.capabilities
                    ? "No capability records are included in this preview. Open the report details for coverage limits."
                    : inventory.reports.some((report) => report.format === "capa")
                      ? "A capa report is attached, with no capability matches recorded in this inventory. This does not establish that the software has no capabilities or is safe."
                      : inventory.truncated.reports
                        ? "No capability records are included in this preview. The imported report history is limited."
                        : "No capability report is available. Code patterns have not been checked through this workflow. Import a static capa report to add the tool's results."}
              </p>
            ) : (
              <ul className="integration-records">
                {capabilities.slice(0, capabilityLimit).map((item) => (
                  <CapabilityRow key={item.id} item={item} />
                ))}
              </ul>
            )}
            {capabilities.length > capabilityLimit ? (
              <button
                className="button button--ghost"
                type="button"
                onClick={() => setCapabilityLimit((value) => value + PAGE_SIZE)}
              >
                Show more capabilities ({capabilities.length - capabilityLimit} remaining)
              </button>
            ) : null}
            {inventory.truncated.capabilities ? (
              <p className="integration-limit">
                The saved capability inventory exceeds this preview. Search covers the loaded
                records.
              </p>
            ) : null}
          </section>
          <section aria-labelledby="reports-heading">
            <h2 id="reports-heading">Imported report history</h2>
            {inventory.reports.length === 0 ? (
              <p className="integration-empty">
                No tool reports have been imported for this software.
              </p>
            ) : (
              <ul className="integration-records">
                {inventory.reports.map((item) => (
                  <ReportRow key={item.id} item={item} />
                ))}
              </ul>
            )}
            {inventory.truncated.reports ? (
              <p className="integration-limit">
                Some imported reports are omitted from this preview.
              </p>
            ) : null}
          </section>
        </>
      ) : null}
    </div>
  );
}

function ComponentRow({ item }: { readonly item: IntegrationComponent }) {
  return (
    <li className="integration-record">
      <div className="integration-record-heading">
        <h3>{item.name ?? "Unnamed component"}</h3>
        <Badge tone="neutral">{BASIS_LABELS[item.basis]}</Badge>
      </div>
      <p>
        {item.version ? `Recorded version: ${item.version}` : "Exact version not recorded"}
        {item.ecosystem ? ` · ${ecosystemLabel(item.ecosystem)}` : ""}
      </p>
      {item.declaration ? (
        <p className="integration-help">Version requirement: {item.declaration}</p>
      ) : null}
      <p className="integration-help">{BASIS_EXPLANATIONS[item.basis]}</p>
      {item.source_name ? <p className="integration-help">Source: {item.source_name}</p> : null}
      <details>
        <summary>Component evidence</summary>
        <dl>
          <dt>Source type</dt>
          <dd>{item.basis}</dd>
          <dt>Package system</dt>
          <dd>{item.ecosystem ?? "Not recorded"}</dd>
          <dt>Package identifier</dt>
          <dd>{item.purl ?? "Not recorded"}</dd>
          <dt>Record ID</dt>
          <dd>{item.id}</dd>
        </dl>
        <EvidenceIds values={item.evidence_ids} />
      </details>
    </li>
  );
}

function CapabilityRow({ item }: { readonly item: IntegrationCapability }) {
  return (
    <li className="integration-record">
      <div className="integration-record-heading">
        <h3>{item.name ?? "Unnamed capability"}</h3>
        <Badge tone="neutral">Reported code pattern</Badge>
      </div>
      <p>
        An imported tool report identified a code pattern under this rule name. Actual behavior has
        not been verified here.
      </p>
      <p className="integration-help">
        Use this as a question for review: does the reported pattern fit what you expect this
        software to do? Open the evidence to see what the tool recorded.
      </p>
      <details>
        <summary>Capability evidence</summary>
        <dl>
          <dt>Original rule name</dt>
          <dd>{item.name ?? "Not recorded"}</dd>
          <dt>Original rule description</dt>
          <dd>{item.description ?? "Not recorded"}</dd>
          <dt>Reported matches</dt>
          <dd>{item.match_count.toLocaleString()}</dd>
          <dt>Rule scope</dt>
          <dd>{item.scope ?? "Not recorded"}</dd>
          <dt>Rule category</dt>
          <dd>{item.namespace ?? "Not recorded"}</dd>
          <dt>Report fingerprint</dt>
          <dd>{item.report_sha256}</dd>
          <dt>Record ID</dt>
          <dd>{item.id}</dd>
        </dl>
        <EvidenceIds values={item.evidence_ids} />
      </details>
    </li>
  );
}

function ReportRow({ item }: { readonly item: IntegrationReport }) {
  return (
    <li className="integration-record">
      <div className="integration-record-heading">
        <h3>{item.name ?? "Imported report"}</h3>
        <span className="integration-record-badges">
          <Badge tone="neutral">{item.format === "capa" ? "capa" : "CycloneDX"}</Badge>
          <Badge tone={toneForStatus(item.status)}>
            {item.status === "partial"
              ? "Partial import"
              : item.status === "complete"
                ? "Import complete"
                : item.status}
          </Badge>
        </span>
      </div>
      <p>
        {item.component_count.toLocaleString()} package listings ·{" "}
        {item.capability_count.toLocaleString()} reported code patterns
      </p>
      <p className="integration-help">
        {item.binding === "matched-digest"
          ? "The report's file fingerprint matches the selected software."
          : "Associated with this software during import. Its contents have not been checked against the file."}
      </p>
      {item.status === "partial" ? (
        <p className="integration-help">
          Some report content could not be included. Open Report details for the recorded gaps.
        </p>
      ) : null}
      <details>
        <summary>Report details</summary>
        <TextList items={item.gaps} />
        <dl>
          <dt>Imported</dt>
          <dd>{item.imported_at}</dd>
          <dt>Reported tool</dt>
          <dd>{[item.tool_name, item.tool_version].filter(Boolean).join(" ") || "Not recorded"}</dd>
          <dt>Import status</dt>
          <dd>{item.status}</dd>
          <dt>Report fingerprint</dt>
          <dd>{item.sha256}</dd>
          <dt>Record ID</dt>
          <dd>{item.id}</dd>
        </dl>
        <EvidenceIds values={item.evidence_ids} />
      </details>
    </li>
  );
}

function ecosystemLabel(ecosystem: string): string {
  if (ecosystem === "npm") return "JavaScript package (npm)";
  if (ecosystem === "pypi") return "Python package (PyPI)";
  return ecosystem;
}

function EvidenceIds({ values }: { readonly values: readonly string[] }) {
  return (
    <div className="integration-evidence">
      <strong>Evidence references</strong>
      {values.length === 0 ? <p>No evidence references recorded.</p> : <TextList items={values} />}
    </div>
  );
}

function TextList({ items }: { readonly items: readonly string[] }) {
  return items.length === 0 ? null : (
    <ul className="integration-text-list">
      {[...new Set(items)].map((item) => (
        <li key={item}>{item}</li>
      ))}
    </ul>
  );
}

function reportError(error: unknown): string {
  if (!(error instanceof ApiError)) return "The request could not finish. Refresh and try again.";
  if (error.status === 401 || error.status === 403)
    return "This dashboard session has expired or cannot access these reports. Reopen the local case dashboard.";
  if (error.code === "workflow_disabled")
    return "Imports are unavailable in this session. Open the local case dashboard to add reports.";
  if (error.status === 413 || error.code === "upload_too_large")
    return "Choose a non-empty JSON report no larger than 4 MiB.";
  if (error.code === "artifact_not_found")
    return "The selected software is no longer available. Refresh the file list.";
  if (error.status === 400 || error.status === 422 || error.status === 409) return error.message;
  return "The report request could not finish. Refresh and try again.";
}
