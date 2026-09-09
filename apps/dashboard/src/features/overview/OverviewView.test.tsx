import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import { ApiProvider } from "../../api/context";
import type {
  AnalysisRecord,
  ArtifactRecord,
  CaseSummary,
  ContainerSummary,
  EcosystemSummary,
  FindingRecord,
  IntegrationsResponse,
  MobileSummary,
  PageEnvelope,
} from "../../api/types";
import { OverviewView } from "./OverviewView";
import { analysisMatchesArtifact, presentSoftware } from "./presentation";

afterEach(cleanup);

const SUMMARY: CaseSummary = {
  schema_version: 1,
  case_slug: "native-demo",
  counts: {
    entities: 12,
    relationships: 8,
    observations: 4,
    findings: 2,
    entity_evidence_links: 5,
    relationship_evidence_links: 3,
    finding_entity_links: 2,
    finding_evidence_links: 2,
    subjects: 6,
    subject_entity_links: 8,
    claims: 12,
    claim_evidence_links: 12,
    coverage: 2,
    coverage_evidence_links: 2,
  },
  entity_kinds: { analysis: 900, artifact: 2, function: 10 },
  relationship_predicates: { "calls-function": 8 },
  observation_modes: { supplied: 2, derived: 2 },
  finding_statuses: { confirmed: 100, candidate: 100 },
  finding_severities: { informational: 1, medium: 1 },
  subject_kinds: { artifact: 2, package: 4 },
  claim_bases: { derived: 8, supplied: 4 },
  coverage_statuses: { complete: 1, partial: 1 },
  coverage_capabilities: { "analysis.static": 1, "web.https-root": 1 },
};

const ARTIFACT: ArtifactRecord = {
  id: `entity_${"1".repeat(64)}`,
  kind: "artifact",
  key: `sha256:${"2".repeat(64)}`,
  label: "router-firmware.bin",
  sha256: "2".repeat(64),
  size: 1024,
  format: "elf",
  architecture: "MIPS",
  infrastructure: {
    leads: [],
    omitted: 0,
    truncated: false,
    source_state: "not-analyzed",
    gaps: [],
    planned_command: null,
  },
};

const ANALYSIS: AnalysisRecord = {
  id: `entity_${"3".repeat(64)}`,
  label: "Ghidra analysis",
  artifact_id: ARTIFACT.id,
  artifact_sha256: ARTIFACT.sha256,
  result_sha256: "4".repeat(64),
  output_sha256: "5".repeat(64),
  status: "complete",
  ecosystem: null,
  container: null,
  mobile: null,
  analyzers: [],
  ghidra: {
    selected: true,
    available: true,
    status: "complete",
    version: "12.1.2",
    receipt_sha256: "6".repeat(64),
    native_program: true,
    warnings: [],
  },
};

const FINDING: FindingRecord = {
  id: `finding_${"7".repeat(64)}`,
  title: "Authentication branch needs verification",
  category: "native-review",
  status: "candidate",
  severity: "high",
  entity_ids: [`entity_${"8".repeat(64)}`],
  evidence_ids: [`observation_${"9".repeat(64)}`],
  details: "A derived result points to a branch; an analyst must verify reachability.",
  details_truncated: false,
};

const ECOSYSTEM: EcosystemSummary = {
  selected: true,
  applicable: true,
  status: "complete",
  counts: {},
  manifests: [
    {
      id: "manifest-1",
      path: "package/package.json",
      kind: "npm-package-json",
      status: "complete",
      sha256: "a".repeat(64),
      diagnostics: [],
    },
  ],
  packages: [
    {
      manifest_id: "manifest-1",
      ecosystem: "npm",
      name: "parcel-demo",
      version: "2.0.0",
      purl: "pkg:npm/parcel-demo@2.0.0",
      requires_runtime: null,
      private: false,
    },
  ],
  dependencies: [
    {
      manifest_id: "manifest-1",
      ecosystem: "npm",
      name: "express",
      purl: "pkg:npm/express",
      scope: "runtime",
      declaration: "^5.0.0",
      optional: false,
      conditional: false,
      marker: null,
    },
  ],
  locked_packages: [],
  scripts: [],
  entry_points: [],
  technologies: [],
  truncated: {},
  warnings: [],
  stop_reason: null,
};

const MOBILE: MobileSummary = {
  selected: true,
  status: "partial",
  platform: "android",
  packaging: "apk",
  counts: {},
  application: {
    bundle_id: null,
    name: null,
    version: null,
    build_version: null,
    minimum_os: null,
    executable: null,
    url_schemes: [],
    permission_keys: [],
    ats_status: null,
    background_modes: [],
  },
  security: { signing_status: null, signing_validation: null, main_executable_encryption: null },
  frameworks: [],
  native_libraries: [],
  dex_files: [],
  extensions: [],
  gaps: ["android-manifest-not-decoded"],
  limits_hit: [],
  skipped_records_omitted: 0,
  warnings: [],
  stop_reason: null,
};

const CONTAINER: ContainerSummary = {
  selected: true,
  status: "complete",
  counts: {},
  images: [
    {
      id: "image-1",
      layout: "oci",
      references: ["example/app:2"],
      image_digest: null,
      digest_basis: null,
      config_digest: null,
      created: null,
      architecture: "arm64",
      os: "linux",
      variant: null,
      platform_basis: "config",
      entrypoint: [],
      cmd: [],
      env_keys: [],
      working_dir: null,
      user: null,
      ports: [],
      volumes: [],
      layers: [],
    },
  ],
  gaps: [],
  diagnostics: [],
  limits_hit: [],
  warnings: [],
  stop_reason: null,
};

function page<T>(
  schemaVersion: PageEnvelope<T>["schema_version"],
  items: readonly T[],
  nextCursor: string | null = null,
): PageEnvelope<T> {
  return {
    schema_version: schemaVersion,
    case_slug: "native-demo",
    items,
    page: { limit: 100, returned: items.length, next_cursor: nextCursor },
  };
}

function client(
  options: {
    artifacts?: readonly ArtifactRecord[];
    analyses?: readonly AnalysisRecord[];
    findings?: readonly FindingRecord[];
    findingsCursor?: string;
  } = {},
): ApiClient {
  return {
    getArtifacts: vi.fn(async () =>
      page("resurgam.dashboard.artifacts-page.v1", options.artifacts ?? [ARTIFACT]),
    ),
    getAnalyses: vi.fn(async () =>
      page("resurgam.dashboard.analyses-page.v1", options.analyses ?? [ANALYSIS]),
    ),
    getFindings: vi.fn(async () =>
      page(
        "resurgam.dashboard.findings-page.v1",
        options.findings ?? [FINDING],
        options.findingsCursor,
      ),
    ),
    getIntegrations: vi.fn(async (id: string) =>
      inventoryFor(
        (options.artifacts ?? [ARTIFACT]).find((artifact) => artifact.id === id) ?? {
          ...ARTIFACT,
          id,
        },
      ),
    ),
  } as unknown as ApiClient;
}

function inventoryFor(artifact: ArtifactRecord, capabilityName?: string): IntegrationsResponse {
  return {
    schema_version: "resurgam.dashboard.integrations.v1",
    case_slug: SUMMARY.case_slug,
    artifact: { id: artifact.id, label: artifact.label, sha256: artifact.sha256 ?? "0".repeat(64) },
    components: [],
    capabilities:
      capabilityName === undefined
        ? []
        : [
            {
              id: `capability-${artifact.id}`,
              name: capabilityName,
              namespace: "file-system",
              description: "Original tool description",
              scope: "function",
              match_count: 1,
              evidence_ids: ["source-report"],
              report_sha256: "a".repeat(64),
              basis: "supplied",
            },
          ],
    reports: [],
    counts: { components: 0, capabilities: capabilityName === undefined ? 0 : 1, reports: 0 },
    gaps: [],
    truncated: { components: false, capabilities: false, reports: false },
  };
}

async function openSupportingChecks() {
  await screen.findByRole("region", { name: "Your file explained" });
  const disclosure = screen.getByText("Supporting checks and technical details");
  fireEvent.click(disclosure);
  return within(disclosure.closest("details") as HTMLElement);
}

function explainedFile() {
  return within(screen.getByRole("region", { name: "Your file explained" }));
}

function expectOneRecommendedAction(summary: ReturnType<typeof within>, label: string) {
  const nextStep = within(summary.getByRole("region", { name: label }));
  const action = nextStep.getByRole("button", { name: label });
  expect(nextStep.getAllByRole("button")).toHaveLength(1);
  expect(action).toBeVisible();
  for (const button of summary.getAllByRole("button")) {
    if (button !== action) expect(button).not.toBeVisible();
  }
}

describe("OverviewView", () => {
  it("opens components for the shared selected software without changing its selection", async () => {
    const selected = { ...ARTIFACT, id: "selected-package", label: "shop.tgz" };
    const onNavigate = vi.fn();
    const onSelectArtifact = vi.fn();
    render(
      <ApiProvider client={client({ artifacts: [ARTIFACT, selected] })}>
        <OverviewView
          summary={SUMMARY}
          selectedArtifactId={selected.id}
          selectedArtifact={selected}
          onSelectArtifact={onSelectArtifact}
          onNavigate={onNavigate}
        />
      </ApiProvider>,
    );
    expect(await screen.findByRole("heading", { name: selected.label })).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Components & capabilities" }));
    expect(onNavigate).toHaveBeenCalledWith("integrations");
    expect(onSelectArtifact).not.toHaveBeenCalled();
  });

  it("explains compiled software before progressively revealing code evidence", async () => {
    const onNavigate = vi.fn();
    render(
      <ApiProvider client={client()}>
        <OverviewView summary={SUMMARY} onNavigate={onNavigate} />
      </ApiProvider>,
    );
    await screen.findByRole("region", { name: "Your file explained" });
    const summary = explainedFile();
    expect(
      await summary.findByRole("heading", { name: "A developer can inspect the code" }),
    ).toBeVisible();
    expect(screen.getByRole("heading", { name: "router-firmware.bin" })).toBeVisible();
    expect(summary.getByRole("heading", { name: "What we learned" })).toBeVisible();
    expect(summary.getByRole("heading", { name: "What we still don’t know" })).toBeVisible();
    expect(screen.getByText("Authentication branch needs verification")).not.toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Saved checks for this file", hidden: true }),
    ).not.toBeVisible();
    expectOneRecommendedAction(summary, "Save a review note");
    const codeCard = summary.getByRole("article", { name: "A developer can inspect the code" });
    expect(within(codeCard).getByText(ANALYSIS.id)).not.toBeVisible();
    fireEvent.click(within(codeCard).getByText("View supporting evidence"));
    expect(within(codeCard).getByText(ANALYSIS.id)).toBeVisible();
    fireEvent.click(within(codeCard).getByRole("button", { name: "Inspect supporting code" }));
    expect(onNavigate).toHaveBeenCalledWith("code");
    expect(summary.getByText(/it does not show which paths actually ran/i)).toBeVisible();
    fireEvent.click(screen.getByText("Findings across the whole case"));
    expect(screen.getByText("Authentication branch needs verification")).toBeVisible();
    expect(screen.getByText(/These findings can relate to other files/)).toBeVisible();
    expect(screen.queryByText("900")).not.toBeInTheDocument();
    expect(screen.queryByText("200")).not.toBeInTheDocument();
  });

  it("binds summaries to the selected file even when an unrelated native analysis comes first", async () => {
    const packageFile = {
      ...ARTIFACT,
      id: "package-file",
      sha256: "b".repeat(64),
      label: "parcel.tgz",
      format: "gzip",
    };
    const packageAnalysis = {
      ...ANALYSIS,
      id: "package-analysis",
      artifact_id: packageFile.id,
      artifact_sha256: packageFile.sha256,
      ecosystem: ECOSYSTEM,
    };
    render(
      <ApiProvider
        client={client({
          artifacts: [ARTIFACT, packageFile],
          analyses: [ANALYSIS, packageAnalysis],
        })}
      >
        <OverviewView summary={SUMMARY} selectedArtifactId={packageFile.id} />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    expect(await checks.findByRole("heading", { name: "Package information found" })).toBeVisible();
    expect(checks.getByText("parcel-demo 2.0.0 (npm)")).toBeVisible();
    expect(checks.getByRole("heading", { name: "Dependencies are declared" })).toBeVisible();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /open code evidence/i })).not.toBeInTheDocument();
    expect(checks.getByText(/declarations do not establish what was installed/i)).toBeVisible();
  });

  it("uses the shared selected record when it is beyond the local inventory page", async () => {
    const selected = {
      ...ARTIFACT,
      id: "selected-later",
      label: "later-version.bin",
      sha256: "b".repeat(64),
    };
    render(
      <ApiProvider client={client()}>
        <OverviewView
          summary={SUMMARY}
          selectedArtifactId={selected.id}
          selectedArtifact={selected}
          onSelectArtifact={vi.fn()}
        />
      </ApiProvider>,
    );
    const summary = within(await screen.findByRole("region", { name: "Your file explained" }));
    expect(await summary.findByText(/No saved analysis is available for this file/)).toBeVisible();
    expect(screen.getByRole("heading", { name: "later-version.bin" })).toBeVisible();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("combobox", { name: "Software in this review" }),
    ).not.toBeInTheDocument();
  });

  it("loads later analysis pages before concluding that a selected file has no analysis", async () => {
    const api = client();
    vi.mocked(api.getAnalyses).mockResolvedValueOnce(
      page("resurgam.dashboard.analyses-page.v1", [], "next-page"),
    );
    render(
      <ApiProvider client={api}>
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    const summary = within(await screen.findByRole("region", { name: "Your file explained" }));
    expect(
      await summary.findByRole("heading", { name: "A developer can inspect the code" }),
    ).toBeVisible();
    expect(api.getAnalyses).toHaveBeenNthCalledWith(
      2,
      { cursor: "next-page", limit: 100 },
      expect.any(AbortSignal),
    );
    expect(screen.queryByText(/no analysis for this file was found/i)).not.toBeInTheDocument();
  });

  it("lets the reviewer choose between saved analyses without combining their results", async () => {
    const file = { ...ARTIFACT, format: "gzip", label: "package.tgz" };
    const first = { ...ANALYSIS, label: "First package check", ecosystem: ECOSYSTEM };
    const second = {
      ...ANALYSIS,
      id: "second-analysis",
      label: "Second package check",
      ecosystem: {
        ...ECOSYSTEM,
        packages: ECOSYSTEM.packages.map((item) => ({ ...item, name: "other-name" })),
      },
    };
    render(
      <ApiProvider client={client({ artifacts: [file], analyses: [first, second] })}>
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    expect(await checks.findByText("parcel-demo 2.0.0 (npm)")).toBeVisible();
    fireEvent.change(checks.getByRole("combobox", { name: "Saved analysis" }), {
      target: { value: second.id },
    });
    expect(checks.getByText("other-name 2.0.0 (npm)")).toBeVisible();
    expect(screen.queryByText("parcel-demo 2.0.0 (npm)")).not.toBeInTheDocument();
  });

  it("opens the exact selected code analysis from the summary and supporting checks", async () => {
    const onOpenCodeAnalysis = vi.fn();
    const onNavigate = vi.fn();
    const second = { ...ANALYSIS, id: "second-code-analysis", label: "Second code check" };
    render(
      <ApiProvider client={client({ analyses: [ANALYSIS, second] })}>
        <OverviewView
          summary={SUMMARY}
          onNavigate={onNavigate}
          onOpenCodeAnalysis={onOpenCodeAnalysis}
        />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    fireEvent.change(await checks.findByRole("combobox", { name: "Saved analysis" }), {
      target: { value: second.id },
    });
    const card = checks.getByRole("article", { name: "Code is available to inspect" });
    fireEvent.click(within(card).getByText("Show supporting evidence"));
    fireEvent.click(within(card).getByRole("button", { name: "Inspect supporting code" }));
    const summaryCard = explainedFile().getByRole("article", {
      name: "A developer can inspect the code",
    });
    fireEvent.click(within(summaryCard).getByText("View supporting evidence"));
    fireEvent.click(within(summaryCard).getByRole("button", { name: "Inspect supporting code" }));
    expect(onOpenCodeAnalysis).toHaveBeenNthCalledWith(1, second);
    expect(onOpenCodeAnalysis).toHaveBeenNthCalledWith(2, second);
    expect(onNavigate).not.toHaveBeenCalled();
  });

  it("restores the analysis from a shared route and keeps its selector controlled", async () => {
    const onSelectAnalysis = vi.fn();
    const second = { ...ANALYSIS, id: "restored-analysis", label: "Restored code check" };
    const api = client({ analyses: [ANALYSIS, second] });
    const { rerender } = render(
      <ApiProvider client={api}>
        <OverviewView
          summary={SUMMARY}
          preferredAnalysisId={second.id}
          onSelectAnalysis={onSelectAnalysis}
        />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    const selector = await checks.findByRole("combobox", { name: "Saved analysis" });
    expect(selector).toHaveValue(second.id);
    fireEvent.change(selector, { target: { value: ANALYSIS.id } });
    expect(onSelectAnalysis).toHaveBeenCalledWith(ANALYSIS.id);
    expect(selector).toHaveValue(second.id);
    rerender(
      <ApiProvider client={api}>
        <OverviewView
          summary={SUMMARY}
          preferredAnalysisId={ANALYSIS.id}
          onSelectAnalysis={onSelectAnalysis}
        />
      </ApiProvider>,
    );
    expect(selector).toHaveValue(ANALYSIS.id);
  });

  it("does not switch an unknown selection to the first available artifact", async () => {
    render(
      <ApiProvider client={client()}>
        <OverviewView summary={SUMMARY} selectedArtifactId="missing-artifact" />
      </ApiProvider>,
    );
    expect(await screen.findByText("Choose software")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "router-firmware.bin" })).not.toBeInTheDocument();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
  });

  it("ignores a late imported report after switching files and closes the previous file's details", async () => {
    const second = { ...ARTIFACT, id: "second-file", label: "second.bin", sha256: "b".repeat(64) };
    const secondAnalysis = {
      ...ANALYSIS,
      id: "second-analysis",
      artifact_id: second.id,
      artifact_sha256: second.sha256,
    };
    const api = client({ artifacts: [ARTIFACT, second], analyses: [ANALYSIS, secondAnalysis] });
    let resolvePrevious: ((data: IntegrationsResponse) => void) | undefined;
    vi.mocked(api.getIntegrations).mockImplementation(async (id) =>
      id === ARTIFACT.id
        ? new Promise<IntegrationsResponse>((resolve) => {
            resolvePrevious = resolve;
          })
        : inventoryFor(second, "pattern reported only for the second file"),
    );
    const tree = (artifact: ArtifactRecord) => (
      <ApiProvider client={api}>
        <OverviewView
          summary={SUMMARY}
          selectedArtifact={artifact}
          selectedArtifactId={artifact.id}
        />
      </ApiProvider>
    );
    const { rerender } = render(tree(ARTIFACT));
    await openSupportingChecks();
    expect(screen.getByRole("heading", { name: "Saved checks for this file" })).toBeVisible();
    await waitFor(() =>
      expect(api.getIntegrations).toHaveBeenCalledWith(ARTIFACT.id, expect.any(AbortSignal)),
    );
    const previousSignal = vi.mocked(api.getIntegrations).mock.calls[0]?.[1];
    rerender(tree(second));
    expect(previousSignal?.aborted).toBe(true);
    const summary = explainedFile();
    expect(
      await summary.findByText(/pattern reported only for the second file/, { selector: "p" }),
    ).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Saved checks for this file", hidden: true }),
    ).not.toBeVisible();
    await act(async () => resolvePrevious?.(inventoryFor(ARTIFACT, "obsolete first-file pattern")));
    expect(summary.queryByText(/obsolete first-file pattern/)).not.toBeInTheDocument();
    expect(
      summary.getByText(/pattern reported only for the second file/, { selector: "p" }),
    ).toBeVisible();
    expectOneRecommendedAction(summary, "Review reported abilities");
  });

  it("leaves a report with the wrong fingerprint out of the explanation", async () => {
    const api = client();
    vi.mocked(api.getIntegrations).mockResolvedValue({
      ...inventoryFor(ARTIFACT, "pattern from different bytes"),
      artifact: { id: ARTIFACT.id, label: ARTIFACT.label, sha256: "b".repeat(64) },
    });
    render(
      <ApiProvider client={api}>
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    const summary = within(await screen.findByRole("region", { name: "Your file explained" }));
    expect(
      await summary.findByText(/available component or ability results do not match this file/),
    ).toBeVisible();
    expect(summary.queryByText(/pattern from different bytes/)).not.toBeInTheDocument();
    expect(summary.getByRole("button", { name: "Check imported results" })).toBeVisible();
  });

  it("shows mobile metadata gaps without claiming that missing permissions are absent", async () => {
    const file = { ...ARTIFACT, format: "android_apk", label: "app.apk", architecture: null };
    render(
      <ApiProvider
        client={client({ artifacts: [file], analyses: [{ ...ANALYSIS, mobile: MOBILE }] })}
      >
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    expect(await checks.findByRole("heading", { name: "Mobile package inspected" })).toBeVisible();
    expect(checks.getByRole("heading", { name: "Some checks need follow-up" })).toBeVisible();
    expect(checks.getByText(/granted permissions are not established/i)).toBeVisible();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
    const mobileCard = checks.getByRole("article", { name: "Mobile package inspected" });
    fireEvent.click(within(mobileCard).getByText("Show supporting evidence"));
    expect(
      within(mobileCard).getByText("None recovered; requested permissions remain unknown."),
    ).toBeVisible();
  });

  it("presents image configuration without claiming layers were inspected", async () => {
    const file = {
      ...ARTIFACT,
      format: "oci_image_archive",
      label: "image.tar",
      architecture: null,
    };
    render(
      <ApiProvider
        client={client({ artifacts: [file], analyses: [{ ...ANALYSIS, container: CONTAINER }] })}
      >
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    const checks = await openSupportingChecks();
    expect(
      await checks.findByRole("heading", { name: "Container configuration inspected" }),
    ).toBeVisible();
    expect(checks.getByText("example/app:2 (linux / arm64)")).toBeVisible();
    expect(checks.getByText(/does not establish the contents of extracted layers/i)).toBeVisible();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
  });

  it("provides an actionable empty state without claiming the software passed", async () => {
    const onNavigate = vi.fn();
    render(
      <ApiProvider client={client({ artifacts: [], analyses: [], findings: [] })}>
        <OverviewView summary={SUMMARY} onNavigate={onNavigate} />
      </ApiProvider>,
    );
    expect(await screen.findByText("Bring software to begin")).toBeVisible();
    fireEvent.click(screen.getByText("Findings across the whole case"));
    expect(
      screen.getByText(/An empty list does not establish that the software is safe/),
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Start a review" }));
    expect(onNavigate).toHaveBeenCalledWith("start");
  });

  it("reports errors without presenting missing analysis as an empty result", async () => {
    const api = client();
    vi.mocked(api.getAnalyses).mockRejectedValue(new Error("Analysis records unavailable"));
    render(
      <ApiProvider client={api}>
        <OverviewView summary={SUMMARY} />
      </ApiProvider>,
    );
    expect(await screen.findByText("Analysis records unavailable")).toBeVisible();
    expect(screen.queryByText(/no analysis for this file was found/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Code is available to inspect")).not.toBeInTheDocument();
  });

  it("labels truncated findings as a loaded preview and follows the selected review goal", async () => {
    const onNavigate = vi.fn();
    render(
      <ApiProvider client={client({ findingsCursor: "more-findings" })}>
        <OverviewView summary={SUMMARY} goal="compare" onNavigate={onNavigate} />
      </ApiProvider>,
    );
    expect(
      await screen.findByText(/Some saved records are not included in this page/),
    ).toBeVisible();
    expect(screen.getByText("Your goal: compare releases")).toBeVisible();
    const summary = explainedFile();
    fireEvent.click(await summary.findByRole("button", { name: "Review saved version changes" }));
    expect(onNavigate).toHaveBeenCalledWith("comparisons");
  });
});

describe("software explanations", () => {
  it.each([
    ["ELF", "binary"],
    ["macho_universal", "binary"],
    ["pe", "binary"],
    ["zip", "archive"],
    ["python_wheel", "package"],
    ["android_app_bundle", "mobile"],
    ["ios_ipa", "mobile"],
    ["docker_image_archive", "container"],
    ["text", "text"],
    ["unrecognized", "unknown"],
  ])("recognizes %s without inferring software purpose", (format, kind) => {
    const result = presentSoftware({ ...ARTIFACT, format }, null);
    expect(result.kind).toBe(kind);
    expect(result.cards).toHaveLength(1);
    expect(result.cards[0]?.unknown.length).toBeGreaterThan(0);
  });

  it("rejects conflicting explicit links and missing identity before digest fallback", () => {
    expect(analysisMatchesArtifact({ ...ANALYSIS, artifact_id: "another-file" }, ARTIFACT)).toBe(
      false,
    );
    expect(
      analysisMatchesArtifact({ ...ANALYSIS, artifact_sha256: "b".repeat(64) }, ARTIFACT),
    ).toBe(false);
    expect(analysisMatchesArtifact({ ...ANALYSIS, artifact_id: null }, ARTIFACT)).toBe(true);
    expect(
      analysisMatchesArtifact(
        { ...ANALYSIS, artifact_id: null, artifact_sha256: null },
        { ...ARTIFACT, sha256: null },
      ),
    ).toBe(false);
    expect(
      presentSoftware(ARTIFACT, { ...ANALYSIS, artifact_id: "another-file", ecosystem: ECOSYSTEM })
        .kind,
    ).toBe("binary");
  });

  it("treats recovered addresses as references rather than observed connections", () => {
    const result = presentSoftware(
      {
        ...ARTIFACT,
        infrastructure: {
          ...ARTIFACT.infrastructure,
          source_state: "available",
          leads: [
            {
              id: "lead-1",
              kind: "domain",
              value: "example.test",
              status: "candidate",
              source: { label: "strings", location: "offset:12" },
              uncertainty: "unverified",
              collection: {
                state: "not-recorded",
                records: [],
                records_omitted: 0,
                truncated: false,
                gaps: [],
              },
              links: [],
              links_omitted: 0,
            },
          ],
        },
      },
      ANALYSIS,
    );
    const card = result.cards.find((item) => item.id === "addresses");
    expect(card?.found).toBe("1 reference in the loaded preview.");
    expect(card?.unknown).toContain("Whether this software contacts these addresses");
    expect(card?.evidence.some((item) => item.label === "example.test")).toBe(true);
  });
});
