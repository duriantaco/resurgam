import { useEffect, useRef, useState } from "react";
import { useApi } from "../../api/context";
import type { CompatibilityReport, CompatibilitySummary } from "../../api/types";
import { Badge } from "../../components/Badge";
import { formatInteger, formatTimestamp } from "../../lib/display";
import { compatibilityOutcome } from "./explanations";

const MAX_REPORT_BYTES = 4 * 1024 * 1024;
const CHECKS = [
  ["compare_stdout", "Standard output"],
  ["compare_stderr", "Error output"],
  ["compare_exit", "Exit status"],
  ["compare_filesystem", "File changes"],
] as const;

const OUTCOMES = {
  missing: {
    title: "Compatibility has not been checked here",
    description:
      "Add a saved test report to see whether both versions produced the same results for the supplied inputs.",
    label: "No report",
    tone: "neutral",
  },
  differences: {
    title: "Supplied tests report different results",
    description:
      "Review the differing cases below. If your application depends on those results, investigate before adopting the candidate.",
    label: "Differences reported",
    tone: "warning",
  },
  matches: {
    title: "Supplied tests report matching results",
    description:
      "The reports describe matching results for their tested inputs and enabled checks. Other inputs and unchecked behavior remain untested.",
    label: "Matches reported",
    tone: "info",
  },
  empty: {
    title: "No test cases were reported",
    description:
      "The attached reports contain no test cases. There is no compatibility result to assess yet.",
    label: "No test cases",
    tone: "neutral",
  },
  unchecked: {
    title: "No compatibility checks were enabled",
    description:
      "The listed cases had no enabled comparison checks. They do not establish matching behavior.",
    label: "Checks disabled",
    tone: "warning",
  },
  untested: {
    title: "No compatibility result is established",
    description:
      "The attached reports do not establish results from tested cases with enabled checks. Some reports are outside this preview.",
    label: "Not tested",
    tone: "neutral",
  },
} as const;

export function CompatibilityPanel({
  comparisonId,
  verification,
  importEnabled,
  onImported,
}: {
  readonly comparisonId: string;
  readonly verification: CompatibilitySummary | null;
  readonly importEnabled: boolean;
  readonly onImported: () => void;
}) {
  const client = useApi();
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const controller = useRef<AbortController | null>(null);
  const pending = useRef(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: A new comparison or authenticated client starts a new import session.
  useEffect(() => {
    const current = new AbortController();
    controller.current = current;
    pending.current = false;
    setFile(null);
    setBusy(false);
    setError(null);
    if (input.current) input.current.value = "";
    return () => current.abort();
  }, [client, comparisonId]);

  async function importReport() {
    const current = controller.current;
    if (!importEnabled || !file || !current || current.signal.aborted || pending.current) return;
    if (file.size === 0 || file.size > MAX_REPORT_BYTES) {
      setError("Choose a non-empty JSON report no larger than 4 MiB.");
      return;
    }
    pending.current = true;
    setBusy(true);
    setError(null);
    try {
      await client.importVerificationReport(comparisonId, file, current.signal);
      if (current.signal.aborted) return;
      setFile(null);
      if (input.current) input.current.value = "";
      onImported();
    } catch (reason) {
      if (!current.signal.aborted) {
        setError(reason instanceof Error ? reason.message : "The report could not be imported.");
      }
    } finally {
      if (!current.signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  const outcome = OUTCOMES[compatibilityOutcome(verification)];
  return (
    <section className="comparison-compatibility" aria-labelledby={`verification-${comparisonId}`}>
      <header className="comparison-section__heading">
        <div>
          <span className="eyebrow">Check compatibility</span>
          <h3 id={`verification-${comparisonId}`}>{outcome.title}</h3>
        </div>
        <Badge tone={outcome.tone}>{outcome.label}</Badge>
      </header>
      <p>{outcome.description}</p>
      {verification !== null ? (
        <>
          <p className="muted-copy">
            These are supplied results. Matching file fingerprints attach each report to this pair
            of files; the report producer and results have not been independently verified here.
          </p>
          <div className="compatibility-report-list">
            {verification.reports.map((report, index) => (
              <Report key={report.id} report={report} ordinal={index + 1} />
            ))}
          </div>
          {verification.truncated ? (
            <p className="comparison-truncation">
              Showing {formatInteger(verification.reports.length)} of{" "}
              {formatInteger(verification.total_reports)} attached reports. The overall result
              includes reports outside this preview; a later matching report does not erase an
              earlier difference.
            </p>
          ) : null}
        </>
      ) : null}
      <details className="comparison-details compatibility-import">
        <summary>Add a compatibility report</summary>
        <p>
          Choose saved Resurgam verification JSON (up to 4 MiB). The report must identify this exact
          baseline and candidate by SHA-256. Importing attaches recorded results to this comparison.
        </p>
        {!importEnabled ? (
          <p className="muted-copy">Report imports are currently unavailable for this case.</p>
        ) : null}
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void importReport();
          }}
        >
          <label htmlFor={`verification-file-${comparisonId}`}>Verification JSON report</label>
          <input
            ref={input}
            id={`verification-file-${comparisonId}`}
            type="file"
            accept=".json,application/json"
            disabled={!importEnabled || busy}
            onChange={(event) => {
              const next = event.currentTarget.files?.[0] ?? null;
              setFile(next);
              setError(
                next && (next.size === 0 || next.size > MAX_REPORT_BYTES)
                  ? "Choose a non-empty JSON report no larger than 4 MiB."
                  : null,
              );
            }}
          />
          <button
            className="button button--secondary"
            type="submit"
            disabled={
              !importEnabled || busy || !file || file.size === 0 || file.size > MAX_REPORT_BYTES
            }
          >
            {busy ? "Importing report…" : "Import report"}
          </button>
        </form>
        {error ? <p role="alert">{error}</p> : null}
      </details>
    </section>
  );
}

function Report({
  report,
  ordinal,
}: {
  readonly report: CompatibilityReport;
  readonly ordinal: number;
}) {
  const disabled = CHECKS.filter(([key]) => !report.policy[key]).map(([, label]) => label);
  const enabled = CHECKS.filter(([key]) => report.policy[key]).map(([, label]) => label);
  return (
    <article className="compatibility-report" aria-label={`Supplied report ${ordinal}`}>
      <header>
        <strong>
          Report {ordinal} · {formatTimestamp(report.imported_at)}
        </strong>
        <Badge tone={report.mismatched > 0 ? "warning" : "neutral"}>
          {report.cases === 0 ? "No test cases" : `${formatInteger(report.cases)} reported cases`}
        </Badge>
      </header>
      {report.cases > 0 && enabled.length > 0 ? (
        <p>
          <strong>{formatInteger(report.matched)} matched</strong> ·{" "}
          <strong>{formatInteger(report.mismatched)} differed</strong>
        </p>
      ) : null}
      <p>
        <strong>Enabled checks:</strong> {enabled.join(", ") || "None"}
      </p>
      {disabled.length > 0 ? (
        <p className="compatibility-unchecked">
          <strong>Not checked:</strong> {disabled.join(", ")}
        </p>
      ) : null}
      {report.policy.compare_stdout && report.policy.structured_json ? (
        <p className="muted-copy">
          When both outputs parse as JSON, JSON values are compared
          {report.policy.require_raw_stdout_when_json
            ? " along with their exact output bytes."
            : "; formatting differences may be ignored."}
        </p>
      ) : null}
      {report.examples[0] ? (
        <ol className="compatibility-examples compatibility-examples--first">
          <Example example={report.examples[0]} />
        </ol>
      ) : null}
      {report.examples.length > 1 ? (
        <details className="comparison-details">
          <summary>More differing inputs and results</summary>
          <ol className="compatibility-examples" start={2}>
            {report.examples.slice(1).map((example) => (
              <Example key={example.case_id} example={example} />
            ))}
          </ol>
        </details>
      ) : null}
      {report.examples_truncated ? (
        <p className="comparison-truncation">
          Some differing cases or their details are omitted from this preview.
        </p>
      ) : null}
      <details className="comparison-details">
        <summary>Report source and evidence</summary>
        <dl>
          <dt>Report SHA-256</dt>
          <dd>
            <code className="comparison-exact-id">{report.sha256}</code>
          </dd>
          <dt>Report record</dt>
          <dd>
            <code className="comparison-exact-id">{report.id}</code>
          </dd>
          <dt>Evidence records</dt>
          <dd>
            {report.evidence_ids.length
              ? report.evidence_ids.map((id) => (
                  <code className="comparison-exact-id" key={id}>
                    {id}
                  </code>
                ))
              : "No evidence identifiers published."}
          </dd>
        </dl>
      </details>
    </article>
  );
}

function Example({ example }: { readonly example: CompatibilityReport["examples"][number] }) {
  return (
    <li>
      <strong>Case {example.case_id}</strong>
      <div className="compatibility-input">
        <span>Input</span>
        {example.input !== null &&
        typeof example.input === "object" &&
        !Array.isArray(example.input) &&
        Object.keys(example.input).length === 0 ? (
          <>
            <p>No input fields were supplied.</p>
            <details className="comparison-details">
              <summary>Exact input</summary>
              <pre>{jsonText(example.input)}</pre>
            </details>
          </>
        ) : (
          <pre>{jsonText(example.input)}</pre>
        )}
      </div>
      {example.differences.map((difference) => (
        <div key={difference.dimension}>
          <strong>{dimensionLabel(difference.dimension)}</strong>
          <div className="comparison-before-after">
            <div>
              <span>Baseline result</span>
              <ResultValue dimension={difference.dimension} value={difference.before} />
            </div>
            <div>
              <span>Candidate result</span>
              <ResultValue dimension={difference.dimension} value={difference.after} />
            </div>
          </div>
        </div>
      ))}
    </li>
  );
}

function dimensionLabel(dimension: string): string {
  return (
    {
      stdout: "Standard output",
      stderr: "Error output",
      exit_code: "Exit status",
      termination: "Process result",
      filesystem: "File changes",
      structured_json: "JSON output",
      structured_output: "JSON output",
    }[dimension] ?? dimension
  );
}

function ResultValue({
  dimension,
  value,
}: {
  readonly dimension: string;
  readonly value: unknown;
}) {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    const termination = dimension === "termination" ? terminationText(record) : null;
    if (termination !== null) {
      return (
        <>
          <p className="compatibility-process-result">{termination}</p>
          <RawValue value={value} />
        </>
      );
    }
    if (dimension === "structured_output" || dimension === "structured_json") {
      const fields = Object.entries(record);
      if (
        fields.length > 0 &&
        fields.length <= 8 &&
        fields.every(
          ([, item]) =>
            item === null ||
            typeof item === "number" ||
            typeof item === "boolean" ||
            (typeof item === "string" && item.length <= 140),
        )
      ) {
        return (
          <>
            <dl className="compatibility-values">
              {fields.map(([key, item]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>{item === "" ? '""' : jsonText(item)}</dd>
                </div>
              ))}
            </dl>
            <RawValue value={value} />
          </>
        );
      }
    }
  }
  if (
    (dimension === "stdout" || dimension === "stderr") &&
    value !== null &&
    typeof value === "object"
  ) {
    const record = value as Record<string, unknown>;
    if (Object.keys(record).length === 1 && typeof record.text === "string") {
      return <code>{record.text || "Empty output"}</code>;
    }
    if (Object.keys(record).length === 1 && typeof record.base64 === "string") {
      return (
        <>
          <p>Reported as binary output (Base64).</p>
          <details className="comparison-details">
            <summary>Encoded output bytes</summary>
            <code>{record.base64}</code>
          </details>
        </>
      );
    }
  }
  return <code>{jsonText(value)}</code>;
}

function RawValue({ value }: { readonly value: unknown }) {
  return (
    <details className="comparison-details">
      <summary>Exact reported value</summary>
      <code>{jsonText(value)}</code>
    </details>
  );
}

function terminationText(record: Record<string, unknown>): string | null {
  const descriptions: string[] = [];
  if (record.ambiguous === true) descriptions.push("Process status is ambiguous");
  if (record.timed_out === true) descriptions.push("Timed out");
  if (record.oom_killed === true) descriptions.push("Reported out-of-memory termination");
  if (typeof record.signal === "number" && record.signal > 0) {
    descriptions.push(
      `Terminated by signal ${record.signal}${typeof record.signal_name === "string" && record.signal_name ? ` (${record.signal_name})` : ""}`,
    );
  } else if (record.kind === "signal") {
    descriptions.push("Reported signal termination");
  }
  if (
    descriptions.length === 0 &&
    typeof record.exit_code === "number" &&
    Number.isInteger(record.exit_code)
  ) {
    descriptions.push(`Exited with code ${record.exit_code}`);
  }
  return descriptions.length > 0 ? descriptions.join(" · ") : null;
}

function jsonText(value: unknown): string {
  return typeof value === "string" ? value : (JSON.stringify(value, null, 2) ?? "Not recorded");
}
