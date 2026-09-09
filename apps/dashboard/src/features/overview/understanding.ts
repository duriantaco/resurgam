import type { AnalysisRecord, ArtifactRecord, IntegrationsResponse } from "../../api/types";
import type { ViewKey } from "../../app/routes";
import {
  analysisMatchesArtifact,
  type Explanation,
  hasAnalysisGaps,
  presentSoftware,
} from "./presentation";

export interface UnderstandingInput {
  readonly artifact: ArtifactRecord;
  readonly analysis: AnalysisRecord | null;
  readonly analysisState: "loading" | "error" | "ready" | "unavailable" | "partial-list";
  readonly integrations: IntegrationsResponse | null;
  readonly integrationState: "loading" | "error" | "ready";
  readonly goal: "understand" | "compare" | "review";
}

export interface UnderstandingSummary {
  readonly status: { readonly label: string; readonly description: string };
  readonly takeaways: readonly UnderstandingTakeaway[];
  readonly unknowns: readonly string[];
  readonly nextStep: {
    readonly label: string;
    readonly reason: string;
    readonly view: ViewKey;
    readonly workflowStep?: "notes" | "checks";
  };
  readonly moreCount: number;
}

export interface UnderstandingTakeaway extends Explanation {
  readonly sourceLabel: string;
}

/** Summarize only saved evidence linked to the selected file; never infer a safety verdict. */
export function buildUnderstanding(input: UnderstandingInput): UnderstandingSummary {
  const { artifact, analysisState, integrationState, goal } = input;
  const analysisCanDisplay = analysisState === "ready" || analysisState === "partial-list";
  const analysisMismatch =
    analysisCanDisplay &&
    input.analysis !== null &&
    !analysisMatchesArtifact(input.analysis, artifact);
  const analysis = !analysisCanDisplay || analysisMismatch ? null : input.analysis;
  const integrationMismatch =
    input.integrations !== null &&
    (input.integrations.artifact.id !== artifact.id ||
      (artifact.sha256 !== null && input.integrations.artifact.sha256 !== artifact.sha256));
  const integrations =
    integrationMismatch || integrationState !== "ready" ? null : input.integrations;
  const presentation = presentSoftware(artifact, analysis);
  const incompleteChecks = analysis !== null && hasAnalysisGaps(analysis);
  const partialReports = integrations?.reports.some((report) => report.status !== "complete");
  const candidates: UnderstandingTakeaway[] = presentation.cards
    .filter((card) => !["identity", "gaps"].includes(card.id))
    .filter((card) => card.id !== "dependencies" || !integrations?.counts.components)
    .map((card) => plainTakeaway(card, analysis));

  if (integrations !== null) {
    const components = componentTakeaway(integrations);
    const capabilities = capabilityTakeaway(integrations);
    if (components !== null) {
      for (const [index, card] of candidates.entries()) {
        if (["package", "dependencies"].includes(card.id)) {
          candidates[index] = { ...card, unknown: components.unknown };
        }
      }
      candidates.push(components);
    }
    if (capabilities !== null) candidates.push(capabilities);
  }
  candidates.sort((left, right) => priority(left.id) - priority(right.id));
  const takeaways = candidates.slice(0, 3);

  const availability: string[] = [];
  if (analysisMismatch) {
    availability.push(
      "The available check belongs to another file. Its results are left out of this summary.",
    );
  } else if (analysisState === "error") {
    availability.push(
      "Saved checks could not be loaded. We cannot tell from this page which checks have run.",
    );
  } else if (analysisState === "loading") {
    availability.push(
      "Saved checks are still loading. This does not mean a new analysis is running.",
    );
  } else if (analysisState === "unavailable") {
    availability.push(
      "The selected check is unavailable for this file in the loaded results. Other saved checks may still be available.",
    );
  } else if (analysisState === "partial-list") {
    availability.push(
      "Only part of the saved check list was loaded. Other results may be missing from this summary.",
    );
  } else if (analysis === null) {
    availability.push(
      "No saved analysis is available for this file in the loaded results. Its contents need checking.",
    );
  }
  if (incompleteChecks) {
    availability.push(
      "At least one saved check is incomplete or has missing information. Review its details before relying on the result.",
    );
  }
  if (integrationMismatch) {
    availability.push(
      "The available component or ability results do not match this file. They are left out of this summary.",
    );
  } else if (integrationState === "error") {
    availability.push(
      "Component and imported report results could not be loaded. Their availability remains unknown.",
    );
  } else if (integrationState === "loading") {
    availability.push("Component and imported report results are still loading.");
  }
  if (partialReports) {
    availability.push(
      "Some imported report content could not be included. The report details explain what is missing.",
    );
  }
  if (
    integrations !== null &&
    (Object.values(integrations.truncated).some(Boolean) ||
      integrations.counts.components > integrations.components.length ||
      integrations.counts.capabilities > integrations.capabilities.length ||
      integrations.counts.reports > integrations.reports.length)
  ) {
    availability.push(
      "This is a limited preview. Some component, ability, or report records are not shown here.",
    );
  }
  if (integrations?.reports.some((report) => report.binding === "user-associated")) {
    availability.push(
      "An imported report was linked to this file by the person importing it. A matching file fingerprint was not established for that report.",
    );
  }

  // Show availability gaps first, then each distinct evidence boundary only once.
  const boundaries =
    takeaways.length > 0
      ? takeaways.map((card) => card.unknown)
      : [
          presentation.cards.find((card) => card.id === "identity")?.unknown ??
            "The file's purpose and behavior have not been established.",
        ];
  const unknowns = [...new Set([...availability, ...boundaries])].slice(0, 3);

  let status: UnderstandingSummary["status"];
  let nextStep: UnderstandingSummary["nextStep"];
  if (analysisMismatch || analysisState === "error") {
    status = {
      label: "Results need confirmation",
      description: "The selected file's saved checks could not be confirmed.",
    };
    nextStep = {
      label: "Confirm saved results",
      reason: "Open this file's details to check which results are available.",
      view: "artifacts",
    };
  } else if (analysisState === "loading") {
    status = {
      label: "Loading saved results",
      description: "The summary will update when the saved checks are available.",
    };
    nextStep = {
      label: "Review file details",
      reason: "You can review the file's identity while its saved results load.",
      view: "artifacts",
    };
  } else if (analysisState === "unavailable") {
    status = {
      label: "Selected check unavailable",
      description: "The selected check could not be found in the loaded results for this file.",
    };
    nextStep = {
      label: "Choose an available check",
      reason: "Open this file's details to see which saved checks you can review.",
      view: "artifacts",
    };
  } else if (analysisState === "partial-list" || incompleteChecks) {
    status = {
      label: "Some questions remain unanswered",
      description: "Available results are shown below, with limits on what they can explain.",
    };
    nextStep = {
      label: "Review unanswered checks",
      reason: "Find out which checks are incomplete or missing before drawing a conclusion.",
      view: "artifacts",
    };
  } else if (analysis === null) {
    const hasImported =
      integrations !== null &&
      (integrations.counts.reports > 0 || integrations.counts.capabilities > 0);
    status = hasImported
      ? {
          label: "Imported results available",
          description:
            "Saved reports add context. No analysis of this file is available in the loaded results.",
        }
      : {
          label: "Ready for first checks",
          description:
            presentation.kind === "unknown"
              ? "The file has been added. Its type still needs review; the available checks can help identify its contents."
              : "The file has been identified. Run the available checks to learn more about its contents.",
        };
    nextStep = {
      label: "Run the first checks",
      reason: "The Start page offers checks for the selected file and explains their progress.",
      view: "start",
      workflowStep: "checks",
    };
  } else {
    status = partialReports
      ? {
          label: "Some report information is missing",
          description:
            "Saved checks are available, but an imported report could only be partly included.",
        }
      : {
          label: "Saved results available",
          description:
            "Use these results and their unanswered questions to decide what needs closer review.",
        };
    if (integrationMismatch || integrationState === "error") {
      nextStep = {
        label: "Check imported results",
        reason: "Confirm whether component and ability reports are available for this file.",
        view: "integrations",
      };
    } else if (goal === "compare") {
      nextStep = {
        label: "Review saved version changes",
        reason:
          "Open saved comparisons to review recorded changes between versions. Each comparison identifies the files it covers.",
        view: "comparisons",
      };
    } else if (goal === "review") {
      nextStep = {
        label: "Review case findings",
        reason: "Check the findings for the whole case and confirm which ones relate to this file.",
        view: "findings",
      };
    } else if (integrations !== null && integrations.counts.capabilities > 0) {
      nextStep = {
        label: "Review reported abilities",
        reason:
          "Read the imported report's claims and supporting evidence before deciding what they mean.",
        view: "integrations",
      };
    } else {
      nextStep = {
        label: "Save a review note",
        reason:
          "Record what you learned and which unanswered question you want to investigate next.",
        view: "start",
        workflowStep: "notes",
      };
    }
  }
  return {
    status,
    takeaways,
    unknowns,
    nextStep,
    moreCount: Math.max(0, candidates.length - takeaways.length),
  };
}

function plainTakeaway(card: Explanation, analysis: AnalysisRecord | null): UnderstandingTakeaway {
  const result: UnderstandingTakeaway = {
    ...card,
    sourceLabel: ["package", "dependencies"].includes(card.id)
      ? "From recorded package information"
      : "From saved file inspection",
  };
  switch (card.id) {
    case "package": {
      const names =
        analysis?.ecosystem?.packages
          .slice(0, 3)
          .map(
            (item) =>
              `“${item.name}”${item.version === null ? " (version not recorded)" : `, version ${item.version}`}`,
          ) ?? [];
      return {
        ...result,
        title: names.length > 0 ? "The package identifies itself" : "Package details were found",
        found:
          names.length > 0
            ? `Saved package information names ${names.join("; ")}.`
            : "Package information files were found, but this preview does not identify a package name or version.",
        meaning:
          "A package groups software for sharing or installation. Its information files describe its name, release, and the other packages it asks to use.",
        relevance:
          "Check that the recorded name and version match the software you meant to review.",
      };
    }
    case "dependencies":
      return {
        ...result,
        title: "The package asks to use other software",
        found: `The package lists ${
          analysis?.ecosystem?.dependencies
            .slice(0, 5)
            .map((item) => `“${item.name}”`)
            .join(", ") ?? "other packages"
        } among its requirements.`,
        meaning:
          "Dependencies are other software packages this package asks to reuse. Its information files may list the versions it accepts; those requests do not show what was installed.",
        relevance:
          "Review these requested packages and versions when checking what a release depends on.",
      };
    case "mobile": {
      const app = analysis?.mobile?.application;
      const identity =
        app === undefined
          ? []
          : [
              app.name === null ? null : `name “${app.name}”`,
              app.bundle_id === null ? null : `app identifier “${app.bundle_id}”`,
              app.version === null ? null : `version ${app.version}`,
            ].filter((item) => item !== null);
      return {
        ...result,
        title:
          identity.length > 0
            ? "The app's recorded identity is available"
            : "The app's identity could not be recovered",
        found:
          identity.length > 0
            ? `The saved app package lists ${identity.join(", ")}.`
            : "The app's name, identifier, and version were not recovered in this saved check.",
        meaning:
          "An app package groups the files needed to install a mobile app. Its information can help identify the app and release.",
        relevance:
          identity.length > 0
            ? "Check that this is the app and version you intended to review."
            : "Review the missing information before deciding which app or release this file represents.",
      };
    }
    case "container":
      return {
        ...result,
        title: analysis?.container?.images.length
          ? "The container's saved setup is available"
          : "The container's setup was not recovered",
        meaning:
          "A container image packages a program's running environment. Its saved settings describe where it is intended to run and how it starts.",
        relevance:
          "Check whether the declared platform and setup fit the environment where you expect to use it.",
      };
    case "code":
      return {
        ...result,
        title: "A developer can inspect the code",
        found: "A saved view of the machine code is available for this file.",
        meaning:
          "A developer can use this view to investigate how the software may work. It reconstructs readable code from the compiled file.",
        relevance:
          "Use this supporting view when a question about the software needs a developer's closer inspection.",
      };
    case "addresses":
      return {
        ...result,
        title: "Website addresses appear in the saved text",
        meaning:
          "Text associated with this file contains website names or web addresses. They may be settings or clues to outside services.",
        relevance: "Review the surrounding text to understand why each address appears.",
      };
    default:
      return result;
  }
}

function componentTakeaway(data: IntegrationsResponse): UnderstandingTakeaway | null {
  const count = data.counts.components;
  if (count === 0) return null;
  const supplied = data.components.some((component) => component.basis === "supplied");
  const packageFiles = data.components.some((component) => component.basis !== "supplied");
  const previewOnly = data.truncated.components || count > data.components.length;
  return {
    id: "components",
    sourceLabel: previewOnly
      ? "From saved component records"
      : supplied
        ? packageFiles
          ? "From package files and imported reports"
          : "From an imported report"
        : "From recorded package information",
    title: "Software packages are listed",
    found: `${count} component record${count === 1 ? " is" : "s are"} saved for this file.${previewOnly ? ` This preview shows ${data.components.length}.` : ""}`,
    meaning:
      "Components are software packages named in package files or imported reports. Several records can refer to the same package.",
    relevance:
      "Use the names and recorded versions to decide which parts of the software need closer review.",
    unknown: supplied
      ? "Some entries are claims from an imported report. These records do not establish which packages are present or used when the software runs."
      : "These package records do not establish which packages are present or used when the software runs.",
    evidence: data.components.slice(0, 6).map((component) => ({
      label: component.name ?? "Unnamed package record",
      value: `${component.version ?? component.declaration ?? "Version not recorded"} · ${component.basis === "supplied" ? "Imported report claim" : component.basis === "lockfile" ? "Version listed in a lockfile" : "Declared in a package file"} · ${component.source_name ?? "Source name not recorded"}`,
    })),
    action: { label: "Review listed packages", view: "integrations" },
  };
}

function capabilityTakeaway(data: IntegrationsResponse): UnderstandingTakeaway | null {
  const count = data.counts.capabilities;
  const reports = data.reports.filter((report) => report.format === "capa");
  if (count === 0 && reports.length === 0) return null;
  const labels = data.capabilities
    .flatMap((capability) => (capability.name === null ? [] : [capability.name]))
    .slice(0, 3)
    .map((name) => `“${name.length > 120 ? `${name.slice(0, 120)}…` : name}”`);
  return {
    id: count === 0 ? "reported-no-matches" : "reported-capabilities",
    sourceLabel: "From an imported report",
    title:
      count === 0
        ? "An imported report has no summarized matches"
        : "An imported report describes possible abilities",
    found:
      count === 0
        ? "A saved code-pattern report is attached, with no matching patterns recorded in this inventory."
        : `Imported results contain ${count} code-pattern record${count === 1 ? "" : "s"} for this file.${labels.length > 0 ? ` The report labels patterns as ${labels.join(", ")}.` : ""}`,
    meaning:
      "A code-pattern check looks for features that may suggest what software could do. This summary describes the imported results.",
    relevance:
      count === 0
        ? "Review the report's coverage and limits before deciding whether a different check would help."
        : "Use the report's descriptions as questions to investigate, with the supporting evidence close at hand.",
    unknown:
      count === 0
        ? "No recorded matches does not establish what the software can do or whether it is safe. A check only covers the patterns it knows about."
        : "Reported patterns do not show that an action happened when the software ran, or whether that action would be harmful.",
    evidence: [
      ...reports.slice(0, 3).map((report) => ({
        label: "Imported report",
        value: `${report.name ?? "Unnamed report"} · ${report.tool_name ?? "Tool not recorded"} · ${report.sha256}`,
      })),
      ...data.capabilities.slice(0, 3).map((capability) => ({
        label: "Report wording",
        value: `${capability.name ?? "Unnamed pattern"} · ${capability.match_count} saved match${capability.match_count === 1 ? "" : "es"}`,
      })),
    ],
    action: { label: "Review the imported report", view: "integrations" },
  };
}

function priority(id: string): number {
  const position = [
    "reported-capabilities",
    "mobile",
    "container",
    "package",
    "components",
    "addresses",
    "dependencies",
    "reported-no-matches",
    "code",
  ].indexOf(id);
  return position < 0 ? 10 : position;
}
