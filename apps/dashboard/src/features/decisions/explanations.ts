import type { ComparisonChangeRecord, CompatibilitySummary } from "../../api/types";

interface ChangeExplanation {
  readonly title: string;
  readonly meaning: string;
  readonly check: string;
}

const EXPLANATIONS: Readonly<Record<string, ChangeExplanation>> = {
  "dependency declarations": {
    title: "Dependency requirements changed",
    meaning: "The package information lists different dependency requirements.",
    check:
      "If your build installs these dependencies, check the versions it resolves and run the affected integration tests.",
  },
  "locked packages": {
    title: "Recorded package versions changed",
    meaning:
      "A lockfile records a different package selection. This does not establish which packages run in your application.",
    check:
      "If you install from this lockfile, check the affected packages against your compatibility tests.",
  },
  "package scripts": {
    title: "Package commands changed",
    meaning: "The package's declared commands differ between versions.",
    check:
      "If your setup or build calls these commands, review the changed command and check that workflow in your existing test environment.",
  },
  "entry points": {
    title: "Declared entry points changed",
    meaning: "The package lists different ways to start or import its functionality.",
    check:
      "If your application uses one of these entry points, check that the same invocation or import still works.",
  },
  exports: {
    title: "Exported symbol names changed",
    meaning:
      "The analyses recovered different exported names. This does not establish compatible argument types or behavior.",
    check: "If callers depend on these names, check linking and the interfaces those callers use.",
  },
  imports: {
    title: "Imported symbol names changed",
    meaning:
      "The analyses recovered different names for external functionality referenced by the software.",
    check:
      "If you deploy this component, check whether its required libraries are available in your environment.",
  },
  functions: {
    title: "Recovered function names changed",
    meaning:
      "The analyses list different function names. Names alone do not describe the implementation changes.",
    check:
      "If these functions are relevant to your use, inspect their code evidence and test the affected behavior.",
  },
  "shipped file content": {
    title: "Files inside the release changed",
    meaning: "The compared archive members differ in content or presence.",
    check:
      "If your application uses these files, inspect the changed content and check the behavior it supports.",
  },
  "artifact identity": {
    title: "The files contain different bytes",
    meaning:
      "The file fingerprints differ. A rebuild or packaging change can change the fingerprint without changing behavior.",
    check:
      "Use the other recorded differences and compatibility tests to determine what affects your use.",
  },
  "artifact envelope": {
    title: "File properties changed",
    meaning: "Recorded properties such as size, format, or architecture differ.",
    check:
      "If format or architecture changed, check that the candidate fits your deployment environment. Size alone does not explain behavior.",
  },
  "declared packages": {
    title: "Package metadata changed",
    meaning: "The package's recorded identity or metadata differs.",
    check:
      "If your build depends on these package declarations, review the changed fields and check installation or resolution.",
  },
  "technology signals": {
    title: "Detected technology information changed",
    meaning: "The analyses recorded different technology indicators.",
    check:
      "If a detected technology matters to your deployment, confirm the underlying evidence before changing your requirements.",
  },
  "static inventory": {
    title: "Binary inventory information changed",
    meaning: "The binary analyses recorded different structural properties.",
    check:
      "Inspect the changed fields to identify what is relevant to your environment; these fields alone do not describe runtime behavior.",
  },
};

export function explainChange(dimension: string): ChangeExplanation {
  return (
    EXPLANATIONS[dimension] ?? {
      title: `${dimension.charAt(0).toUpperCase()}${dimension.slice(1)} changed`,
      meaning: "The compared analyses recorded different values in this area.",
      check:
        "Review the before and after evidence. If your use depends on these fields, add the relevant case to your compatibility checks.",
    }
  );
}

export function groupChanges(changes: readonly ComparisonChangeRecord[]) {
  const groups = new Map<string, ComparisonChangeRecord[]>();
  for (const change of changes) {
    const group = groups.get(change.dimension) ?? [];
    group.push(change);
    groups.set(change.dimension, group);
  }
  // Keep the byte fingerprint after the field explanations. Neither group size
  // nor this presentation order is an importance score.
  return Array.from(groups, ([dimension, items]) => ({
    dimension,
    changes: items,
    ...explainChange(dimension),
  })).sort(
    (left, right) =>
      Number(left.dimension === "artifact identity") -
      Number(right.dimension === "artifact identity"),
  );
}

export function compatibilityOutcome(summary: CompatibilitySummary | null) {
  if (summary === null) return "missing";
  if (
    summary.status === "differences-reported" ||
    summary.reports.some((report) => report.mismatched > 0)
  ) {
    return "differences";
  }
  if (summary.status === "matches-reported") return "matches";
  if (summary.reports.some((report) => report.cases > 0)) return "unchecked";
  if (summary.truncated) return "untested";
  return "empty";
}
