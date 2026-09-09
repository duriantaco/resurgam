# Dashboard workflow implementation plan

The first increment now lets someone review supplied software without reading
assembly or configuring an AI provider. Existing technical evidence stays
available underneath the explanation. This increment is implemented and has
passed automated checks and a real browser workflow check.

## Implementation

1. Add a guided start screen for understanding software, comparing versions, or
   reviewing a finding. Accept a bounded local file upload into the selected case.
2. Connect explicit analysis, archive inspection, and version comparison requests
   to background jobs.
   Persist their status, expose failures and interrupted work, and allow queued
   jobs to be cancelled. Run existing fixed, offline artifact operations. Compare
   two distinct artifacts after inspecting both, publish the existing comparison
   record, and show recorded differences and unavailable comparison dimensions.
3. Add saved, artifact-specific review notes and follow-up outcomes. These are
   analyst decisions, separate from original observations and assessed findings.
4. Keep selected software and review goal in the URL across navigation. Bind code
   analysis and assistant context to that selection; show case-wide views as such.
5. Replace the generic home page with software-specific explanations derived from
   recorded results: what was found, what it means, supporting evidence, and what
   remains unknown. Reveal technical identifiers and records on demand.
6. Make the assistant optional and improve the context around code inspection.
7. Test the workflow, selection boundaries, meaningful explanations, failure
   states, and API authorization. Build and verify the packaged dashboard assets.

## Launch and review

Run `resurgam dashboard --new-case NAME` to create a case and open guided Start.
Use `resurgam dashboard --case CASE` to reopen a case at its usual summary.
Both accept `--workspace PATH`; `--no-open` prints the launch link for manual use.

Upload a file, request inspection, review its explanation and supporting
evidence, then save a review note or follow-up outcome. For a version comparison,
upload and inspect both files, choose a baseline and candidate, and run Compare.
Comparison records describe observed differences and gaps; they do not establish
runtime behavior, vulnerability applicability, or replacement equivalence.

Supplied filenames persist through their linked observations and appear as safe
display labels after reopening the case. Selection stays in the URL. Active and
recently finished jobs remain visible within the bounded history response.
The launch token is removed from the URL and retained in case-scoped tab session
storage so refreshing can resume the local session. Blocking session storage
still allows a fresh launch, but then a reload requires reopening the launch link.

## Validation checkpoint

- Frontend: 121 tests passed; lint, TypeScript checks, and production build passed.
- Python: 749 tests passed in the broader run; a newer targeted dashboard run
  passed 91 tests.
- Backend checks cover authentication before upload bodies, case isolation,
  filename projection, queue limits and cancellation, recovery after restart,
  persisted review notes, and the fixed offline comparison pipeline.
- A real offline text-inspection and comparison test publishes saved case
  analyses and a comparison without Docker or external network access.
- Real Firefox browser check passed using two local package fixtures: upload,
  offline analysis, saved notes and filenames across refresh, software summaries,
  optional assistant context without a provider call, and a saved version
  comparison. Desktop (1440 px) and mobile (390 px) layouts were inspected.
  This is implementation validation, not a user study. Live AI-provider responses,
  Docker/Ghidra native analysis, and new third-party integrations were not part of
  the browser check.

## Acceptance criteria

- A user can upload a file, request analysis, observe completion or a meaningful
  failure, open the software summary, and save a review note in one local session.
- Refreshing preserves selection; browser history restores the same review goal
  and software. Selecting a different artifact never displays another artifact's
  code or claims as its own.
- Someone unfamiliar with binaries can identify the input type, state a supported
  conclusion and an unanswered question, and choose a next action without AI.
- Existing read requests remain nonmutating. New writes require the dashboard's
  selected-case authorization, strict request bounds, and explicit user action.
- Background work is bounded and does not accept arbitrary commands, paths, tool
  configurations, or network targets. Running jobs are not falsely presented as
  cancelled when the underlying analyzer cannot be interrupted safely.
- Native Ghidra's assistant bridge remains explanation-only.

## Follow-on integrations

After this workflow is usable, add capa capability evidence and Syft component
inventories through the existing typed analyzer contracts. Source indexing,
source-linked review findings, build/release integration, deeper Android metadata,
and signature verification are subsequent increments. They should all populate
the same case, explanation, comparison, and review model.

Repository import, new third-party analyzer adapters, case-bound behavioral
verification, and a multi-user review service are outside this first increment.
