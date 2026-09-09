import type { AnalysisRecord, ArtifactRecord } from "../../api/types";
import type { ViewKey } from "../../app/routes";
import { formatBytes } from "../../lib/display";

export type SoftwareKind =
  | "binary"
  | "archive"
  | "package"
  | "mobile"
  | "container"
  | "text"
  | "unknown";

export interface Explanation {
  readonly id: string;
  readonly title: string;
  readonly found: string;
  readonly meaning: string;
  readonly relevance: string;
  readonly unknown: string;
  readonly evidence: readonly { readonly label: string; readonly value: string }[];
  readonly action?: { readonly label: string; readonly view: ViewKey };
}

export interface SoftwarePresentation {
  readonly kind: SoftwareKind;
  readonly label: string;
  readonly description: string;
  readonly cards: readonly Explanation[];
}

/** An explicit artifact link takes precedence over a content-digest fallback. */
export function analysisMatchesArtifact(
  analysis: AnalysisRecord,
  artifact: ArtifactRecord,
): boolean {
  if (analysis.artifact_id !== null && analysis.artifact_id !== artifact.id) return false;
  if (
    analysis.artifact_sha256 !== null &&
    artifact.sha256 !== null &&
    analysis.artifact_sha256 !== artifact.sha256
  )
    return false;
  return (
    analysis.artifact_id === artifact.id ||
    (artifact.sha256 !== null && analysis.artifact_sha256 === artifact.sha256)
  );
}

export function hasAnalysisGaps(analysis: AnalysisRecord): boolean {
  const statuses = [
    analysis.status,
    ...analysis.analyzers.map((item) => item.status),
    analysis.ecosystem?.status,
    analysis.mobile?.status,
    analysis.container?.status,
    analysis.ghidra.selected ? analysis.ghidra.status : null,
  ];
  return (
    statuses.some(
      (status) =>
        status !== null &&
        status !== undefined &&
        ["partial", "failed", "unavailable", "error", "timed-out"].includes(status),
    ) ||
    (analysis.mobile?.gaps.length ?? 0) > 0 ||
    (analysis.container?.gaps.length ?? 0) > 0 ||
    (analysis.ecosystem?.stop_reason ?? null) !== null
  );
}

export function presentSoftware(
  artifact: ArtifactRecord,
  suppliedAnalysis: AnalysisRecord | null,
): SoftwarePresentation {
  const analysis =
    suppliedAnalysis !== null && analysisMatchesArtifact(suppliedAnalysis, artifact)
      ? suppliedAnalysis
      : null;
  const format = artifact.format?.toLowerCase() ?? "";
  const kind = softwareKind(format, analysis);
  const profile =
    kind === "binary" && format === "pe"
      ? {
          ...PROFILES.binary,
          label: "Windows software file",
          description:
            "This file uses a format for Windows programs and libraries. The format alone does not tell us what the software does.",
        }
      : PROFILES[kind];
  const evidence = [
    { label: "File record", value: artifact.id },
    { label: "Detected format", value: artifact.format ?? "Not identified" },
    {
      label: "File size",
      value: artifact.size === null ? "Not recorded" : formatBytes(artifact.size),
    },
    { label: "File fingerprint (SHA-256)", value: artifact.sha256 ?? "Not recorded" },
    ...(analysis === null ? [] : [{ label: "Supporting analysis", value: analysis.id }]),
  ];
  const cards: Explanation[] = [
    {
      id: "identity",
      title: profile.title,
      found: `${artifact.label}${artifact.architecture === null ? "" : ` · ${artifact.architecture} architecture`}.`,
      meaning: profile.description,
      relevance: profile.relevance,
      unknown: profile.unknown,
      evidence,
      action: { label: "View file details", view: "artifacts" },
    },
  ];

  if (analysis !== null) {
    const source = [
      { label: "Analysis record", value: analysis.id },
      { label: "Recorded status", value: analysis.status },
      { label: "Result fingerprint (SHA-256)", value: analysis.result_sha256 ?? "Not recorded" },
    ];
    const ecosystem = analysis.ecosystem;
    if (ecosystem?.applicable) {
      cards.push({
        id: "package",
        title: "Package information found",
        found:
          ecosystem.packages.length > 0
            ? ecosystem.packages
                .slice(0, 3)
                .map(
                  (item) =>
                    `${item.name}${item.version === null ? "" : ` ${item.version}`} (${item.ecosystem})`,
                )
                .join("; ")
            : `${ecosystem.manifests.length} manifest file${ecosystem.manifests.length === 1 ? "" : "s"} in the loaded preview.`,
        meaning:
          "Manifest files describe a package's name, version, dependencies, and declared commands.",
        relevance:
          "Use this information to identify the release and decide which components to review.",
        unknown:
          "These declarations do not establish what was installed, loaded, or used when the software ran.",
        evidence: [
          ...source,
          ...ecosystem.manifests.slice(0, 8).map((item) => ({ label: item.path, value: item.id })),
          {
            label: "Preview",
            value: Object.values(ecosystem.truncated).some(Boolean)
              ? "Some package records are omitted from this preview."
              : "All records returned in this package summary.",
          },
        ],
        action: { label: "Explore package details", view: "artifacts" },
      });
      if (ecosystem.dependencies.length > 0) {
        cards.push({
          id: "dependencies",
          title: "Dependencies are declared",
          found: ecosystem.dependencies
            .slice(0, 5)
            .map((item) => item.name)
            .join(", "),
          meaning:
            "The package asks for these other packages. The full metadata view includes version constraints and dependency scopes.",
          relevance:
            "Declared dependencies provide a starting point for component review and release comparisons.",
          unknown:
            "A declaration alone does not show that a component is present or that an advisory applies to this software.",
          evidence: [
            ...source,
            ...ecosystem.dependencies.slice(0, 5).map((item) => ({
              label: `${item.name} · ${item.scope}`,
              value: `${item.declaration ?? "Version constraint not recorded"} · manifest ${item.manifest_id}`,
            })),
          ],
          action: { label: "See dependency declarations", view: "artifacts" },
        });
      }
    }
    const mobile = analysis.mobile;
    if (mobile !== null) {
      const app = mobile.application;
      cards.push({
        id: "mobile",
        title: "Mobile package inspected",
        found:
          [
            mobile.platform,
            app.name,
            app.bundle_id,
            app.version === null ? null : `version ${app.version}`,
          ]
            .filter(Boolean)
            .join(" · ") || "A mobile package summary is recorded; app identity was not recovered.",
        meaning:
          "The saved check describes app packaging and any identity metadata it could recover.",
        relevance:
          "Check that the app identity and version match the software you intended to review.",
        unknown:
          "App behavior and granted permissions are not established by this package summary.",
        evidence: [
          ...source,
          { label: "Package format", value: mobile.packaging ?? "Not recovered" },
          {
            label: "Privacy description keys",
            value:
              app.permission_keys.join(", ") ||
              "None recovered; requested permissions remain unknown.",
          },
          {
            label: "Recorded gaps",
            value: mobile.gaps.join(", ") || "None listed in this summary",
          },
          {
            label: "Signing validation",
            value: mobile.security.signing_validation ?? "Not performed",
          },
        ],
        action: { label: "Explore app details", view: "artifacts" },
      });
    }
    const container = analysis.container;
    if (container !== null) {
      cards.push({
        id: "container",
        title: "Container configuration inspected",
        found:
          container.images.length === 0
            ? "An image check is recorded, but no image configuration is available in its summary."
            : container.images
                .slice(0, 3)
                .map(
                  (item) =>
                    `${item.references[0] ?? "Unlabelled image"} (${[item.os, item.architecture].filter(Boolean).join(" / ") || "platform not declared"})`,
                )
                .join("; "),
        meaning:
          "Image metadata describes the intended platform, startup configuration, and layer references.",
        relevance:
          "Review the expected deployment platform and configuration before comparing image versions.",
        unknown:
          "This metadata does not establish the contents of extracted layers or the behavior of a running container.",
        evidence: [
          ...source,
          ...container.images
            .slice(0, 3)
            .map((item) => ({ label: "Image record", value: item.id })),
          {
            label: "Recorded gaps",
            value: container.gaps.join(", ") || "None listed in this summary",
          },
        ],
        action: { label: "Explore image details", view: "artifacts" },
      });
    }
    if (kind === "binary" && analysis.ghidra.selected && analysis.ghidra.available) {
      cards.push({
        id: "code",
        title: "Code is available to inspect",
        found: "A saved Ghidra code view is available for this file.",
        meaning:
          "Ghidra translates machine instructions into a browsable view of functions and reconstructed code.",
        relevance:
          "A specialist can follow the supporting code when a finding needs closer review.",
        unknown:
          "Reconstructed code is an interpretation of the file. It does not show which paths actually ran.",
        evidence: [
          ...source,
          { label: "Ghidra version", value: analysis.ghidra.version ?? "Not recorded" },
          { label: "Execution receipt", value: analysis.ghidra.receipt_sha256 ?? "Not recorded" },
        ],
        action: { label: "Inspect supporting code", view: "code" },
      });
    }
    if (hasAnalysisGaps(analysis)) {
      cards.push({
        id: "gaps",
        title: "Some checks need follow-up",
        found: "This saved analysis includes an incomplete check or a recorded gap.",
        meaning: "Some questions could not be answered by the checks that were run.",
        relevance: "Review the missing information before making a decision about this software.",
        unknown:
          "The missing results remain unanswered; a partial result does not imply a pass or a failure of the software.",
        evidence: [
          ...source,
          ...analysis.analyzers.map((item) => ({ label: item.name, value: item.status })),
          ...(analysis.ghidra.selected
            ? [{ label: "Code inspection status", value: analysis.ghidra.status ?? "Not recorded" }]
            : []),
          ...(ecosystem === null
            ? []
            : [{ label: "Package check status", value: ecosystem.status }]),
          ...(mobile === null ? [] : [{ label: "Mobile check status", value: mobile.status }]),
          ...(container === null ? [] : [{ label: "Image check status", value: container.status }]),
          ...[...(analysis.mobile?.gaps ?? []), ...(analysis.container?.gaps ?? [])]
            .slice(0, 8)
            .map((gap) => ({ label: "Gap", value: gap })),
          {
            label: "Package analysis stop reason",
            value: ecosystem?.stop_reason ?? "None recorded",
          },
        ],
        action: { label: "Review unanswered questions", view: "investigation" },
      });
    }
  }

  const infrastructure = artifact.infrastructure;
  if (infrastructure.leads.length > 0) {
    cards.push({
      id: "addresses",
      title: "Domain or URL references found",
      found: `${infrastructure.leads.length} reference${infrastructure.leads.length === 1 ? "" : "s"} in the loaded preview.`,
      meaning:
        "Text associated with this file contains domain names or URLs that can be reviewed as clues.",
      relevance:
        "These references can help explain configuration or external service names found in the file.",
      unknown:
        "Whether this software contacts these addresses, and what it would send, remain unknown.",
      evidence: [
        { label: "File record", value: artifact.id },
        ...infrastructure.leads.slice(0, 5).map((lead) => ({
          label: lead.value,
          value: `${lead.id} · ${lead.source.label} · ${lead.source.location}`,
        })),
        {
          label: "Preview",
          value: infrastructure.truncated
            ? "More references were omitted."
            : "All references returned in this summary.",
        },
      ],
      action: { label: "See referenced addresses", view: "artifacts" },
    });
  }
  return { kind, label: profile.label, description: profile.description, cards };
}

function softwareKind(format: string, analysis: AnalysisRecord | null): SoftwareKind {
  if (
    ["android_apk", "android_app_bundle", "ios_ipa", "apk", "aab", "ipa"].includes(format) ||
    analysis?.mobile
  )
    return "mobile";
  if (["docker_image_archive", "oci_image_archive"].includes(format) || analysis?.container)
    return "container";
  if (["python_wheel", "java_archive"].includes(format) || analysis?.ecosystem?.applicable)
    return "package";
  if (["elf", "pe", "macho", "mach-o", "mach_o", "macho_fat", "macho_universal"].includes(format))
    return "binary";
  if (["zip", "tar", "gzip", "bzip2", "xz", "7z"].includes(format)) return "archive";
  if (["text", "json"].includes(format)) return "text";
  return "unknown";
}

const PROFILES: Readonly<
  Record<
    SoftwareKind,
    {
      readonly label: string;
      readonly title: string;
      readonly description: string;
      readonly relevance: string;
      readonly unknown: string;
    }
  >
> = {
  binary: {
    label: "Compiled software",
    title: "A compiled software file",
    description:
      "This file contains computer instructions. Special tools can help inspect them, but the file type alone does not tell us what the software does.",
    relevance: "The file format and architecture help identify which tools can inspect it.",
    unknown: "The software's purpose and runtime behavior are not established by its file format.",
  },
  archive: {
    label: "File archive",
    title: "An archive of files",
    description:
      "An archive packages files together. It may contain source code, compiled software, or other data.",
    relevance:
      "Inspect the recorded contents and package metadata to understand what was supplied.",
    unknown: "The contents and their purpose are not established by the archive format alone.",
  },
  package: {
    label: "Software package",
    title: "A software package",
    description:
      "Its format or saved package information identifies it as part of a software package. The checks below explain what was found inside.",
    relevance: "Package identity and declared components help organize a review of the release.",
    unknown: "The package's real behavior needs evidence beyond its name and declarations.",
  },
  mobile: {
    label: "Mobile app package",
    title: "A mobile app package",
    description:
      "This is a package for a mobile app. Checks can help identify the app and the files included with it.",
    relevance: "Review app identity and package details before inspecting lower-level code.",
    unknown: "Packaging alone does not establish permissions, app behavior, or publisher identity.",
  },
  container: {
    label: "Container image archive",
    title: "A packaged container image",
    description:
      "This file packages information for a container: an environment used to run software with its required files and settings.",
    relevance:
      "The recorded platform and configuration help explain how the image is intended to be deployed.",
    unknown: "The image format alone does not establish installed components or runtime behavior.",
  },
  text: {
    label: "Readable text file",
    title: "A readable text file",
    description:
      "This file contains readable text. It could be program code, settings, package information, or other text.",
    relevance: "Recorded package metadata can add context when the file is a supported manifest.",
    unknown:
      "Language, code structure, and program purpose are not established by text recognition alone.",
  },
  unknown: {
    label: "File type needs review",
    title: "A file has been supplied",
    description:
      "The saved identity does not provide a supported software category for this summary.",
    relevance: "Review the file details and available analyses to choose the next check.",
    unknown: "The file's purpose and behavior have not been established.",
  },
};
