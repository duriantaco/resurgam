# Understand the results before opening technical details

This increment makes the selected-file summary useful to a person who does not
read code, binary formats, or analysis reports. It builds on the existing local
workflow and imported evidence without requiring an AI provider.

Implemented on 2026-09-09. Reopen the local dashboard and select **Understand
this software** (or **Summary** on mobile) to use the new explanation screen.

## Implementation

1. Lead with the file identity in ordinary language and an honest check status.
   Loading, unavailable results, incomplete checks, and checks that were never
   run must not appear as a clean result.
2. Show at most three evidence-backed takeaways. Each explains the result, why
   it matters, its source, and its limits. Imported descriptions remain claims
   from their report; a pattern match does not establish running behavior.
3. Show a short set of unanswered questions and one relevant next action.
   Choose the action from the saved state and the user's current review goal.
   Note and check actions open the matching workflow step and focus its heading;
   navigation never submits a note or starts an inspection.
4. Move full analysis cards, identifiers, counts, and findings for other files
   into expandable supporting sections. Keep file and analysis selection intact.
5. Explain the component and capability records in the detailed inventory page.
   Preserve original report text, rule names, and evidence references on demand.
6. Let the optional assistant see the selected inventory evidence used in the
   summary, subject to strict byte bounds and explicit omissions.

## Acceptance checks

- A new file, a completed inspection, an incomplete inspection, and an imported
  report with zero matches each produce a different, truthful explanation.
- Selecting a different file never reuses the previous file's results.
- Names, version declarations, strings, and code-pattern matches do not become
  claims about installed components, actual execution, or safety.
- The main screen has one recommended action and understandable takeaways;
  technical details remain accessible with keyboard and pointer controls.
- Desktop and mobile layouts fit their viewport; no AI request is needed.
- Automated checks establish correctness of the display rules. A human review
  is still needed to establish comprehension: after a minute, an unfamiliar
  reader should identify the file, one result, one uncertainty, and a next step.

## Validation

- Backend regression: `pytest -q` passed 904 tests and 389 subtests.
- Summary rules have focused coverage for text, compiled files, archives,
  software packages, mobile packages, and container archives. Tests distinguish
  missing, loading, failed, partial, and mismatched evidence, including reports
  with zero summarized code patterns.
- The assistant includes only this file's inventory evidence. Whole records are
  omitted when needed to keep the selected review context under its byte budget;
  omissions are explicit. It still receives a bounded set of matching saved
  analyses, because selecting a single analysis in assistant requests remains a
  code-view feature.
- Frontend CI passed 194 tests across 20 files, plus Biome and TypeScript. The
  Vite production build rebuilt the packaged dashboard.
- A real Chrome session passed package and compiled-file summaries, 390 px
  mobile layout, both evidence disclosure levels, selected-file isolation,
  empty-report versus uninspected-file wording, navigation history and reload,
  direct note/check heading focus, detailed inventory, and optional assistant
  context. Navigation made no POST requests, and no model provider was invoked.
- Ruff and `git diff --check` passed.
- These checks validate behavior and layout. They do not replace the unfamiliar
  reader's comprehension check described above.
