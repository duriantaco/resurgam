# External evidence integration plan

This increment connects the selected-software review to component inventories
and capability reports produced by other tools. A person should be able to
answer what a file contains, inspect the source of that answer, and share a
readable review without navigating raw JSON.

Implementation completed on 2026-09-08. Open **Components & capabilities** in
the dashboard for the selected software. Detailed source limitations and
identifiers expand on demand; import status and preview omissions stay visible.

## Implementation order

1. Add exact artifact associations to supplied CycloneDX imports. Existing
   case-wide imports and exports keep their current semantics. A selected-file
   export must filter both membership and evidence before generating a document.
2. Import static capa JSON as supplied capability claims. Require the report's
   sample SHA-256 to match the selected artifact, retain the original report and
   provenance, and expose bounded names, descriptions, scopes, and match counts.
3. Add a Components & capabilities page with search, readable evidence-basis
   labels, import history, explicit gaps, and expandable technical identifiers.
   The selected file stays consistent with the summary and code views.
4. Add authenticated report upload and download routes. Reuse local workflow
   limits and case authorization; accept file bytes and typed artifact IDs.
   Imports are explicit actions. Preview, download, and export remain read-only.
5. Download a selected-software Markdown review and CycloneDX component inventory.
   Preserve supplied assertions and missing coverage in exports. Include saved
   review notes without treating them as observed evidence.
6. Add matching CLI import/export commands and a local build-pipeline example so
   external tools can hand their results to a case without browser automation.
7. Verify artifact isolation, malformed and oversized reports, provenance,
   escaped untrusted text, import failures, downloads, and browser navigation.
   Rebuild the packaged dashboard and record actual test results here.

## Scope and compatibility

- Syft integration uses its CycloneDX JSON output. This increment accepts the
  repository's existing CycloneDX 1.4–1.6 subset; unsupported component identities
  remain explicit omissions. It does not claim complete Syft-native or SPDX
  format support.
- capa integration imports static JSON reports. A matching digest associates a
  report with bytes; it does not authenticate the report author or prove runtime
  behavior. Dynamic reports and mismatched samples are rejected.
- External reports remain supplied assertions. Locally inspected manifests and
  lockfiles have their own evidence labels. Component membership never follows
  unrelated package-version edges from another artifact in the case.
- No scanner, external service, provider key, or GitHub connection is required
  for this workflow. Automated isolated tool execution, source indexing,
  signatures, and remote build-service synchronization are later increments.

## Acceptance criteria

- A user can select a file, import a supported report, find components or
  capabilities, inspect provenance, and download the matching review.
- A report for another file cannot be silently attributed to the selection.
  Selecting a file during an import/download does not show a late response as
  belonging to the new selection.
- A selected-file inventory never includes another artifact's versions or
  evidence. Exports state truncation and missing information.
- Failed imports do not leave partially attached component or capability claims.
- A CLI workflow can import and export the same data offline for a build job.

## Primary format references

- [Syft output formats](https://oss.anchore.com/docs/guides/sbom/formats/)
- [capa result-document model](https://github.com/mandiant/capa/blob/master/capa/render/result_document.py)

## Validation

- Backend regression: `pytest -q` passed 899 tests and 389 subtests.
- Frontend CI: 140 tests across 19 files passed, plus Biome, TypeScript, and
  the Vite production build. The packaged dashboard assets were rebuilt.
- A real Firefox session passed imports of CycloneDX and static capa fixtures,
  persistence after reload, search, artifact switching, authenticated Markdown
  and CycloneDX downloads, wrong-file digest rejection, and optional assistant
  context. Desktop and 390 px mobile layouts were inspected with no horizontal
  overflow. No scanner or model provider was invoked.
- Regression coverage checks matching and missing root digests, exact artifact
  membership and source-specific versions, malformed and oversized input,
  transaction rollback, authentication before body reads, helper-session
  restrictions, deterministic exports, escaped Markdown, and selected notes.
- Assistant integration context keeps complete source rows within byte and
  record limits, marks omissions, and includes only the selected file's reports.
- The local pipeline example was exercised through real CLI subprocesses.
- Ruff and `git diff --check` pass.

## Use in a build pipeline

The artifact must already be attached to the named case. Both an entity ID and
its SHA-256 digest are accepted by the CLI. Import reports produced for that
build, then publish the exported files as ordinary build artifacts:

```sh
python3 -m resurgam integrations import components.json --format cyclonedx --case release-review --artifact ARTIFACT_SHA256
python3 -m resurgam integrations import capabilities.json --format capa --case release-review --artifact ARTIFACT_SHA256
python3 -m resurgam integrations export --case release-review --artifact ARTIFACT_SHA256 --format markdown --output review.md
python3 -m resurgam integrations export --case release-review --artifact ARTIFACT_SHA256 --format cyclonedx --output components.cdx.json
```

Add `--workspace PATH` when the case is outside `.resurgam`. The existing
`sbom import` command also accepts `--artifact` for explicit file association;
its case-wide default is preserved. The new `integrations export` command
requires a selected artifact and also supports a machine-readable `json` format.

[The pipeline example](../examples/integrations/import_build_reports.py) imports
one or both report formats and creates `review.md`, `components.cdx.json`, and
`evidence.json`:

```sh
python3 examples/integrations/import_build_reports.py --case release-review --artifact ARTIFACT_SHA256 --cyclonedx components.json --capa capabilities.json --output-dir build-review
```

This example runs locally and fails if an import or export fails. It does not
publish to GitHub, contact an external service, or make a release approval
decision. Scanner installation and report generation stay in the producing
build's own tool setup.
