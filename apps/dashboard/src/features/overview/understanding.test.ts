import { describe, expect, it } from "vitest";
import type {
  AnalysisRecord,
  ArtifactRecord,
  ContainerSummary,
  EcosystemSummary,
  IntegrationsResponse,
  MobileSummary,
} from "../../api/types";
import { buildUnderstanding, type UnderstandingInput } from "./understanding";

const ARTIFACT: ArtifactRecord = {
  id: "artifact-one",
  kind: "artifact",
  key: `sha256:${"a".repeat(64)}`,
  label: "sample.bin",
  sha256: "a".repeat(64),
  size: 1024,
  format: "elf",
  architecture: null,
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
  id: "analysis-one",
  label: "Saved analysis",
  artifact_id: ARTIFACT.id,
  artifact_sha256: ARTIFACT.sha256,
  result_sha256: "b".repeat(64),
  output_sha256: null,
  status: "complete",
  ecosystem: null,
  mobile: null,
  container: null,
  analyzers: [],
  ghidra: {
    selected: true,
    available: true,
    status: "complete",
    version: "12.0",
    receipt_sha256: null,
    native_program: true,
    warnings: [],
  },
};

const ECOSYSTEM: EcosystemSummary = {
  selected: true,
  applicable: true,
  status: "complete",
  counts: {},
  manifests: [
    {
      id: "manifest-one",
      path: "package.json",
      kind: "npm",
      status: "complete",
      sha256: "c".repeat(64),
      diagnostics: [],
    },
  ],
  packages: [
    {
      manifest_id: "manifest-one",
      ecosystem: "npm",
      name: "sample",
      purl: "pkg:npm/sample@1.0",
      version: "1.0",
      requires_runtime: null,
      private: false,
    },
  ],
  dependencies: [
    {
      manifest_id: "manifest-one",
      ecosystem: "npm",
      name: "react",
      purl: "pkg:npm/react",
      scope: "runtime",
      declaration: "^19",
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
  status: "complete",
  platform: "ios",
  packaging: "ipa",
  counts: {},
  application: {
    bundle_id: "example.app",
    name: "Example",
    version: "1",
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
  gaps: [],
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
      id: "image-one",
      layout: "oci",
      references: ["example/app:1"],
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

const INTEGRATIONS: IntegrationsResponse = {
  schema_version: "resurgam.dashboard.integrations.v1",
  case_slug: "review",
  artifact: { id: ARTIFACT.id, label: ARTIFACT.label, sha256: "a".repeat(64) },
  components: [],
  capabilities: [],
  reports: [],
  counts: { components: 0, capabilities: 0, reports: 0 },
  gaps: [],
  truncated: { components: false, capabilities: false, reports: false },
};

function reported(overrides: Partial<IntegrationsResponse> = {}): IntegrationsResponse {
  return {
    ...INTEGRATIONS,
    capabilities: [
      {
        id: "capability-one",
        name: "read file",
        namespace: "host-interaction/file-system/read",
        description: "Unverified source wording",
        scope: "function",
        match_count: 12,
        evidence_ids: ["evidence-one"],
        report_sha256: "d".repeat(64),
        basis: "supplied",
      },
    ],
    reports: [
      {
        id: "report-one",
        format: "capa",
        name: "patterns.json",
        sha256: "d".repeat(64),
        imported_at: "2026-09-09T00:00:00Z",
        tool_name: "capa",
        tool_version: "9",
        component_count: 0,
        capability_count: 1,
        status: "complete",
        binding: "matched-digest",
        gaps: [],
        evidence_ids: ["evidence-one"],
      },
    ],
    counts: { components: 0, capabilities: 1, reports: 1 },
    ...overrides,
  };
}

function summary(overrides: Partial<UnderstandingInput> = {}) {
  return buildUnderstanding({
    artifact: ARTIFACT,
    analysis: ANALYSIS,
    analysisState: "ready",
    integrations: INTEGRATIONS,
    integrationState: "ready",
    goal: "understand",
    ...overrides,
  });
}

describe("buildUnderstanding", () => {
  it.each([
    ["elf", "purpose and runtime behavior"],
    ["python_wheel", "real behavior"],
    ["zip", "contents and their purpose"],
    ["android_apk", "publisher identity"],
    ["oci_image_archive", "installed components or runtime behavior"],
    ["text", "program purpose"],
  ])("does not infer purpose from a %s file before checks", (format, uncertainty) => {
    const result = summary({
      artifact: { ...ARTIFACT, format },
      analysis: null,
      analysisState: "ready",
    });
    expect(result.status.label).toBe("Ready for first checks");
    expect(result.takeaways).toEqual([]);
    expect(result.unknowns.join(" ")).toContain(uncertainty);
    expect(result.nextStep.view).toBe("start");
    expect(result.nextStep.workflowStep).toBe("checks");
  });

  it("keeps a saved binary code view as supporting inspection, without implying execution", () => {
    const result = summary();
    expect(result.status.label).toBe("Saved results available");
    expect(result.takeaways.map((item) => item.id)).toEqual(["code"]);
    expect(result.takeaways[0]?.sourceLabel).toBe("From saved file inspection");
    expect(result.takeaways[0]?.unknown).toContain("does not show which paths actually ran");
    expect(result.unknowns).toEqual([result.takeaways[0]?.unknown]);
    expect(result.nextStep.label).toBe("Save a review note");
    expect(result.nextStep.workflowStep).toBe("notes");
  });

  it.each([
    ["package", { ecosystem: ECOSYSTEM }, "The package identifies itself", "what was installed"],
    [
      "mobile",
      { mobile: MOBILE },
      "The app's recorded identity is available",
      "granted permissions",
    ],
    [
      "container",
      { container: CONTAINER },
      "The container's saved setup is available",
      "running container",
    ],
  ] as const)(
    "explains saved %s metadata with its evidence boundary",
    (_kind, data, title, boundary) => {
      const result = summary({ analysis: { ...ANALYSIS, ...data } });
      expect(result.takeaways[0]?.title).toBe(title);
      expect(result.unknowns.join(" ")).toContain(boundary);
      expect(result.takeaways.some((card) => ["identity", "gaps"].includes(card.id))).toBe(false);
    },
  );

  it.each([
    ["loading", "Loading saved results", "still loading"],
    ["error", "Results need confirmation", "cannot tell"],
    ["partial-list", "Some questions remain unanswered", "Only part"],
  ] as const)(
    "distinguishes a %s result list from unperformed checks",
    (analysisState, label, uncertainty) => {
      const result = summary({ analysis: null, analysisState });
      expect(result.status.label).toBe(label);
      expect(result.unknowns.join(" ")).toContain(uncertainty);
      expect(result.nextStep.view).toBe("artifacts");
    },
  );

  it("describes partial checks as unanswered without suggesting a software pass or failure", () => {
    const result = summary({ analysis: { ...ANALYSIS, status: "partial" }, goal: "compare" });
    expect(result.status.label).toBe("Some questions remain unanswered");
    expect(result.nextStep.label).toBe("Review unanswered checks");
    expect(result.unknowns.join(" ")).toContain("incomplete or has missing information");
    expect(result.takeaways.some((card) => card.id === "gaps")).toBe(false);
  });

  it.each([
    { artifact_id: "different-file", artifact_sha256: ARTIFACT.sha256 },
    { artifact_id: ARTIFACT.id, artifact_sha256: "e".repeat(64) },
    { artifact_id: null, artifact_sha256: null },
  ])("rejects an analysis with inconsistent file identity %j", (identity) => {
    const result = summary({ analysis: { ...ANALYSIS, ...identity, ecosystem: ECOSYSTEM } });
    expect(result.status.label).toBe("Results need confirmation");
    expect(result.takeaways).toEqual([]);
    expect(JSON.stringify(result)).not.toContain("react");
  });

  it("retains legacy analysis links only when the file fingerprint matches", () => {
    const result = summary({ analysis: { ...ANALYSIS, artifact_id: null } });
    expect(result.takeaways.map((card) => card.id)).toEqual(["code"]);
  });

  it.each([
    { id: "different-file", sha256: "a".repeat(64) },
    { id: ARTIFACT.id, sha256: "e".repeat(64) },
  ])("rejects imported results with inconsistent file identity %j", (identity) => {
    const result = summary({
      integrations: reported({ artifact: { ...INTEGRATIONS.artifact, ...identity } }),
    });
    expect(result.takeaways.some((card) => card.id === "reported-capabilities")).toBe(false);
    expect(result.unknowns.join(" ")).toContain("do not match this file");
    expect(JSON.stringify(result)).not.toContain("read file");
  });

  it("shows imported-only results while still recommending this file's first checks", () => {
    const result = summary({
      analysis: null,
      analysisState: "ready",
      integrations: reported(),
    });
    expect(result.status.label).toBe("Imported results available");
    expect(result.takeaways[0]?.found).toContain("The report labels patterns as “read file”");
    expect(result.takeaways[0]?.sourceLabel).toBe("From an imported report");
    expect(result.takeaways[0]?.unknown).toContain("do not show that an action happened");
    expect(result.nextStep.view).toBe("start");
  });

  it("quotes arbitrary rule labels without turning keywords into asserted behavior", () => {
    const data = reported();
    const result = summary({
      integrations: reported({
        capabilities: data.capabilities.map((item) => ({
          ...item,
          name: "delete file? no: this is a reporting rule",
        })),
      }),
    });
    expect(result.takeaways[0]?.found).toContain(
      "The report labels patterns as “delete file? no: this is a reporting rule”",
    );
    expect(result.takeaways[0]?.meaning).toContain("may suggest");
    expect(result.takeaways[0]?.meaning).not.toContain("delete");
    expect(result.takeaways[0]?.found).not.toContain("12 actions");
    expect(result.nextStep.label).toBe("Review reported abilities");
  });

  it("bounds displayed report wording and preserves full names in supporting evidence", () => {
    const data = reported();
    const name = "pattern".repeat(100);
    const result = summary({
      integrations: reported({
        capabilities: data.capabilities.map((item) => ({ ...item, name })),
      }),
    });
    expect(result.takeaways[0]?.found).toContain(`${name.slice(0, 120)}…`);
    expect(result.takeaways[0]?.found.length).toBeLessThan(300);
    expect(result.takeaways[0]?.evidence.some((item) => item.value.includes(name))).toBe(true);
  });

  it("distinguishes an imported report with zero matches from an absent report", () => {
    const data = reported();
    const result = summary({
      integrations: reported({
        capabilities: [],
        reports: data.reports.map((report) => ({ ...report, capability_count: 0 })),
        counts: { components: 0, capabilities: 0, reports: 1 },
      }),
    });
    expect(result.takeaways.some((card) => card.id === "reported-no-matches")).toBe(true);
    expect(result.unknowns.join(" ")).toContain(
      "does not establish what the software can do or whether it is safe",
    );
    expect(summary().takeaways.some((card) => card.id === "reported-no-matches")).toBe(false);
  });

  it("counts component records without implying distinct installed libraries", () => {
    const components = ["manifest", "lockfile", "supplied"].map((basis, index) => ({
      id: `component-${index}`,
      name: "react",
      version: "19",
      ecosystem: "npm",
      purl: "pkg:npm/react@19",
      basis,
      source_name: "report.json",
      evidence_ids: [],
    })) as IntegrationsResponse["components"];
    const result = summary({
      integrations: {
        ...INTEGRATIONS,
        components,
        counts: { components: 3, capabilities: 0, reports: 0 },
      },
    });
    const card = result.takeaways.find((item) => item.id === "components");
    expect(card?.found).toContain("3 component records");
    expect(card?.meaning).toContain("Several records can refer to the same package");
    expect(card?.unknown).toContain("claims from an imported report");
    expect(card?.evidence.map((item) => item.value).join(" ")).toContain(
      "Declared in a package file",
    );
    expect(card?.evidence.map((item) => item.value).join(" ")).toContain(
      "Version listed in a lockfile",
    );
  });

  it("keeps manually associated report limitations visible", () => {
    const data = reported();
    const result = summary({
      integrations: reported({
        reports: data.reports.map((report) => ({ ...report, binding: "user-associated" })),
      }),
    });
    expect(result.unknowns.join(" ")).toContain("linked to this file by the person importing it");
  });

  it("shows incomplete import and preview limits while capping the main summary", () => {
    const data = reported();
    const result = summary({
      analysis: { ...ANALYSIS, ecosystem: ECOSYSTEM, mobile: MOBILE, container: CONTAINER },
      integrations: reported({
        reports: data.reports.map((report) => ({
          ...report,
          status: "partial",
          gaps: ["A supported record was omitted"],
        })),
        counts: { components: 0, capabilities: 200, reports: 50 },
        truncated: { components: false, capabilities: true, reports: true },
      }),
    });
    expect(result.takeaways).toHaveLength(3);
    expect(result.takeaways[0]?.id).toBe("reported-capabilities");
    expect(result.moreCount).toBeGreaterThan(0);
    expect(result.unknowns).toHaveLength(3);
    expect(result.unknowns.join(" ")).toContain("limited preview");
    expect(result.unknowns.join(" ")).toContain("Some imported report content");
    expect(result.unknowns.join(" ")).toContain("do not show that an action happened");
    expect(result.status.label).toBe("Some report information is missing");
  });

  it.each(["loading", "error"] as const)(
    "does not use stale imported data while the request is %s",
    (integrationState) => {
      const result = summary({ integrations: reported(), integrationState });
      expect(result.takeaways.some((card) => card.id === "reported-capabilities")).toBe(false);
      expect(result.unknowns.join(" ")).toContain(
        integrationState === "loading" ? "still loading" : "could not be loaded",
      );
    },
  );

  it("recommends comparison and explicitly case-wide review only after checks are available", () => {
    const comparison = summary({ goal: "compare" }).nextStep;
    expect(comparison.view).toBe("comparisons");
    expect(comparison.label).toBe("Review saved version changes");
    expect(comparison.reason).toContain("Open saved comparisons");
    const review = summary({ goal: "review" });
    expect(review.nextStep.view).toBe("findings");
    expect(review.nextStep.reason).toContain("whole case");
    expect(summary({ analysis: null, goal: "review" }).nextStep.view).toBe("start");
  });

  it.each(["loading", "error", "unavailable"] as const)(
    "suppresses stale matching analysis content while the selected check is %s",
    (analysisState) => {
      const result = summary({ analysisState, analysis: { ...ANALYSIS, ecosystem: ECOSYSTEM } });
      expect(result.takeaways).toEqual([]);
      expect(JSON.stringify(result)).not.toContain("sample");
      expect(JSON.stringify(result)).not.toContain("react");
      expect(result.nextStep.view).toBe("artifacts");
    },
  );

  it("distinguishes an unavailable selected check from a file with no saved checks", () => {
    const result = summary({
      analysis: null,
      analysisState: "unavailable",
      integrations: reported(),
    });
    expect(result.status.label).toBe("Selected check unavailable");
    expect(result.nextStep.label).toBe("Choose an available check");
    expect(result.nextStep.view).toBe("artifacts");
    expect(result.nextStep.workflowStep).toBeUndefined();
    expect(result.unknowns.join(" ")).toContain("Other saved checks may still be available");
    expect(result.takeaways[0]?.id).toBe("reported-capabilities");
    expect(JSON.stringify(result)).not.toContain("Run the first checks");
  });

  it("does not claim that an unrecognized file was identified", () => {
    const result = summary({ artifact: { ...ARTIFACT, format: null }, analysis: null });
    expect(result.status.description).toContain("file has been added");
    expect(result.status.description).toContain("type still needs review");
    expect(result.status.description).not.toContain("has been identified");
  });

  it("explains package identity and requested software without unexplained tool terms", () => {
    const result = summary({ analysis: { ...ANALYSIS, ecosystem: ECOSYSTEM } });
    const identity = result.takeaways.find((card) => card.id === "package");
    const dependency = result.takeaways.find((card) => card.id === "dependencies");
    expect(identity?.found).toContain("“sample”, version 1.0");
    expect(identity?.meaning).toContain("groups software for sharing or installation");
    expect(identity?.evidence.some((item) => item.label === "package.json")).toBe(true);
    expect(dependency?.meaning).toContain("Dependencies are other software packages");
    expect(dependency?.meaning).toContain("versions it accepts");
    expect(dependency?.found).toContain("“react”");
  });

  it("keeps package identity, inventory, and report content without repeating declared dependencies", () => {
    const result = summary({
      analysis: { ...ANALYSIS, ecosystem: ECOSYSTEM },
      integrations: reported({
        components: [
          {
            id: "package-self",
            name: "sample",
            version: "1.0",
            ecosystem: "npm",
            purl: "pkg:npm/sample@1.0",
            basis: "manifest",
            source_name: "package.json",
            evidence_ids: [],
          },
        ],
        counts: { components: 1, capabilities: 1, reports: 1 },
      }),
    });
    expect(result.takeaways.map((card) => card.id)).toEqual([
      "reported-capabilities",
      "package",
      "components",
    ]);
    expect(result.takeaways.find((card) => card.id === "components")?.title).toBe(
      "Software packages are listed",
    );
    const componentBoundary = result.takeaways.find((card) => card.id === "components")?.unknown;
    expect(result.takeaways.find((card) => card.id === "package")?.unknown).toBe(componentBoundary);
    expect(result.unknowns.filter((unknown) => unknown === componentBoundary)).toHaveLength(1);
    expect(result.unknowns).toHaveLength(2);
    expect(result.moreCount).toBe(0);
  });

  it("shows both imported behavior and package-presence limits for compiled software", () => {
    const result = summary({
      integrations: reported({
        components: [
          {
            id: "supplied-package",
            name: "helper",
            version: "1.0",
            ecosystem: "pypi",
            purl: "pkg:pypi/helper@1.0",
            basis: "supplied",
            source_name: "inventory.json",
            evidence_ids: ["package-evidence"],
          },
        ],
        counts: { components: 1, capabilities: 1, reports: 1 },
      }),
    });
    const pattern = result.takeaways.find((card) => card.id === "reported-capabilities");
    const component = result.takeaways.find((card) => card.id === "components");
    expect(result.unknowns).toContain(pattern?.unknown);
    expect(result.unknowns).toContain(component?.unknown);
    expect(result.unknowns.filter((unknown) => unknown === pattern?.unknown)).toHaveLength(1);
    expect(result.unknowns.filter((unknown) => unknown === component?.unknown)).toHaveLength(1);
    expect(result.unknowns).toHaveLength(3);
  });

  it("keeps availability warnings first when several limits compete for the short summary", () => {
    const result = summary({
      analysisState: "partial-list",
      analysis: { ...ANALYSIS, status: "partial" },
      integrationState: "error",
    });
    expect(result.unknowns).toHaveLength(3);
    expect(result.unknowns[0]).toContain("Only part of the saved check list");
    expect(result.unknowns[1]).toContain("At least one saved check is incomplete");
    expect(result.unknowns[2]).toContain("could not be loaded");
    expect(result.takeaways[0]?.unknown).toContain("does not show which paths actually ran");
  });

  it("explains missing package, mobile, and container identities explicitly", () => {
    const packageResult = summary({
      analysis: { ...ANALYSIS, ecosystem: { ...ECOSYSTEM, packages: [] } },
    });
    expect(packageResult.takeaways[0]?.title).toBe("Package details were found");
    expect(packageResult.takeaways[0]?.found).toContain(
      "does not identify a package name or version",
    );
    const mobileResult = summary({
      analysis: {
        ...ANALYSIS,
        mobile: {
          ...MOBILE,
          application: { ...MOBILE.application, name: null, bundle_id: null, version: null },
        },
      },
    });
    expect(mobileResult.takeaways[0]?.title).toBe("The app's identity could not be recovered");
    expect(mobileResult.takeaways[0]?.found).toContain(
      "name, identifier, and version were not recovered",
    );
    const containerResult = summary({
      analysis: { ...ANALYSIS, container: { ...CONTAINER, images: [] } },
    });
    expect(containerResult.takeaways[0]?.title).toBe("The container's setup was not recovered");
    expect(containerResult.takeaways[0]?.meaning).toContain(
      "packages a program's running environment",
    );
  });
});
