# Software change review implementation

Date: 2026-09-09

The first product milestone is a maintainer reviewing two versions of a
component: understand the recorded changes, inspect their evidence, and see
whether supplied compatibility tests found differences for that exact pair.

## Work and acceptance criteria

1. Correct reconstruction reporting. Count actual training agreement, retain
   failures, and reserve independent final inputs within the existing probe
   budget. Distinguish learned JSON rules from generated-program verification.
2. Attach saved Resurgam differential verification reports to a comparison.
   Validate both artifact digests, policies, per-case outcomes, and totals.
   Preserve the original supplied document as evidence. Importing a report
   must not run either program. Report claims retain supplied attribution.
3. Make the comparison page explain concrete recorded changes and their
   conditional relevance, show reported compatibility disagreements with
   before/after evidence, and disclose omitted checks and untested inputs.
   Detailed identifiers and raw records remain available on demand.
4. Run a reproducible static pilot on pinned public package releases against
   an independent archive/metadata baseline. Exercise behavioral differences
   using an owned fixture. Record failures as well as matches.

## Verification

- Regression tests for reporting arithmetic, independent evaluation, invalid
  and contradictory imports, exact pair binding, empty/restricted policies,
  bounded previews, and preserved conflicting reports.
- HTTP checks for the existing authenticated import boundary and read-only
  sessions, plus UI tests for the review and import lifecycle.
- Existing Python and frontend checks and a browser check of the complete flow.

## Evidence limits

The static pilot measures a bounded task, not general binary understanding.
The owned behavioral fixture measures wiring and known outcomes, not performance
on unseen applications. Human comprehension, time saved, and competitive
state-of-the-art performance require subsequent independent evaluation with
intended users. This implementation must not present those outcomes as proven.

## Completed milestone

- Reconstruction now reports actual training, adaptive, and independent matches,
  preserving failures and unavailable evaluations. The existing shipping fixture
  exposes two failed independent inputs that the previous evaluation obscured.
- Release comparisons accept bounded, supplied verification JSON for the exact
  ordered artifact pair. Counts and policy consistency are validated; conflicting
  reports remain visible. Imports leave static comparison evidence unchanged,
  and rejected case-limit admissions remove only newly created raw payloads.
- Compatibility differences appear first, with the first input/output example
  visible, readable process results, enabled checks, and expandable exact evidence.
- The pinned HTTPX pilot correctly reports 19 file changes and one dependency
  change. It exposed and removed two false entry-point changes caused by wheel
  version-directory naming. The owned config fixture reports three matches and
  one deliberate mismatch. See [the evaluation](RELEASE_REVIEW_EVALUATION.md).
- Validation: 959 Python tests plus 396 subtests; 229 frontend tests; Ruff,
  Biome, TypeScript, and the production frontend build. A real Chrome browser
  check covered wrong-pair rejection, import, readable failure results, mobile
  layout, persistence after reload, and preservation of a failure after a later
  matching-subset import. Navigation issued no program-execution requests.

The completed milestone is the bounded review workflow and pilot. Broader
competitive benchmarks and studies with intended users remain future work.
