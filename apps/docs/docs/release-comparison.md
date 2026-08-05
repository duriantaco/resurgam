---
title: Compare two software releases
description: Reproduce an evidence-preserving release review from two exact artifacts and interpret the observed deltas, coverage, and unknown gates.
---

# Compare two software releases

Use this workflow when the practical question is not “what tools can inspect
this file?” but **“what changed between the exact build we accepted and the
exact build we are considering now?”**

Resurgam compares two case-attached artifacts after both have completed
analysis. It records the exact SHA-256 values, selected analysis-result
digests, evidence observations, observed field deltas, coverage gaps, and next
bounded checks in one immutable case record.

The free-text question is review context. This first slice does not understand
or adjudicate arbitrary prose, assign risk, approve a release, prove that a CVE
applies, or prove behavioural equivalence.

## Reproduce the public urllib3 example

The [interactive demo](/demo) uses the published, MIT-licensed `urllib3`
`2.6.3` and `2.7.0` wheels. Download the same two releases from PyPI without
installing them. Run these commands from a Resurgam checkout with Python 3.11
or newer. This wheel comparison uses in-process analysis only: **Docker and
Ghidra are not required**.

```bash
python3 -m pip install .

TUTORIAL_WORKSPACE="$(mktemp -d "${TMPDIR:-/tmp}/resurgam-urllib3.XXXXXX")"
mkdir -p \
  "$TUTORIAL_WORKSPACE/downloads/baseline" \
  "$TUTORIAL_WORKSPACE/downloads/candidate"

python3 -m pip download --no-deps --only-binary=:all: \
  urllib3==2.6.3 --dest "$TUTORIAL_WORKSPACE/downloads/baseline"
python3 -m pip download --no-deps --only-binary=:all: \
  urllib3==2.7.0 --dest "$TUTORIAL_WORKSPACE/downloads/candidate"
```

`TUTORIAL_WORKSPACE` is a disposable case root unique to this run. Create one
case inside it and attach both exact files. Keep using the same shell so the
variable remains set; when the tutorial is over, the entire temporary root can
be discarded:

```bash
resurgam case create urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"

resurgam artifact add \
  "$TUTORIAL_WORKSPACE/downloads/baseline/urllib3-2.6.3-py3-none-any.whl" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
resurgam artifact add \
  "$TUTORIAL_WORKSPACE/downloads/candidate/urllib3-2.7.0-py3-none-any.whl" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
```

The known PyPI files used for the public replay have these identities:

```text
urllib3 2.6.3  bf272323e553dfb2e87d9bfd225ca7b0f467b919d7bbd355436d3fd37cb0acd4
urllib3 2.7.0  9fb4c81ebbb1ce9531cce37674bbc6f1360472bc18ca9a553ede278ef7276897
```

If your files have different hashes, stop treating them as the same evidence.
Use the digests printed by `artifact add` and investigate the mismatch rather
than silently substituting them.

Analyse and depth-one decompose both artifacts, then compare them:

```bash
BASELINE_SHA=bf272323e553dfb2e87d9bfd225ca7b0f467b919d7bbd355436d3fd37cb0acd4
CANDIDATE_SHA=9fb4c81ebbb1ce9531cce37674bbc6f1360472bc18ca9a553ede278ef7276897

resurgam artifact analyse "$BASELINE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
resurgam artifact analyse "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"

resurgam artifact decompose "$BASELINE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --max-depth 1
resurgam artifact decompose "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --max-depth 1

resurgam artifact compare "$BASELINE_SHA" "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --question "What changed in the shipped urllib3 wheel?"
```

No package is imported, installed, or executed by this example. Depth-one
decomposition streams safe members into content-addressed storage without
writing archive paths to disk. The comparison reopens the exact artifacts and
validates the selected analysis receipts, decomposition receipts, child CAS
objects, graph lineage, and evidence links before publishing its result.

## What you should see

For those exact wheels, the bounded comparison reports 21 observed field
deltas instead of turning the versioned `.dist-info` directory into a noisy
remove/add cascade:

| Dimension | Before | After | Meaning |
| --- | --- | --- | --- |
| Artifact identity | baseline SHA-256 | candidate SHA-256 | The artifacts are provably different byte streams; this does not explain the internal difference |
| Artifact envelope | `131584` bytes | `131087` bytes | The exact candidate wheel is 497 bytes smaller; size alone says nothing about quality or safety |
| Shipped members | 42 members | 42 members | 18 exact unpacked member hashes/sizes changed: 15 `.py` files and three `.dist-info` documents; zero were added or removed |
| Declared package | `urllib3 2.6.3`, Python `>=3.9` | `urllib3 2.7.0`, Python `>=3.10` | Python 3.9 is no longer in the declared runtime range |

An independent ZIP inventory matched Resurgam exactly: 18 modified members,
zero added, and zero removed. Twenty-four unchanged members and five unchanged
dependency declarations are suppressed. Versioned metadata roots are matched
as `urllib3-<version>.dist-info`, retaining the canonical distribution identity
so another distribution cannot collapse into the same comparison key. This is
still not an SBOM: transitive dependencies were not resolved and installed
files were not reconstructed.

An analyst might interpret the runtime declaration this way: if the product
still supports Python 3.9, hold the candidate; if every consumer is already on
Python 3.10 or newer, run the normal test corpus across the supported matrix
before approval. That is **analyst-authored acceptance advice**, not an engine
verdict and not one of the comparison record's generated `next_steps`.
Resurgam's current `next_steps` are generic bounded follow-ups for vulnerability
applicability, reachability, and differential behaviour. Because wheel records
are not directly runnable targets, this comparison offers no automatic behavior
command; an owned entry point or target-specific harness must come first. The
engine does not encode your runtime-support policy.

The member dimension proves which top-level shipped byte streams differ; it
does not explain the Python edits, build an import/call graph, recover code
semantics, or identify reachability. Inspect or route the 15 changed source
members through a suitable language-aware analyser before making a risk claim.

## Read the coverage and verification gates

Launch the local dashboard and open **Release comparisons**:

```bash
resurgam dashboard \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
```

Read the view in this order:

1. **Exact anchors** — confirm the baseline and candidate artifact hashes and
   their analysis-result digests.
2. **Observed comparison outcome** — this summarises field deltas in the
   implemented scope. The analyst question beside it is context, not an
   automatically answered policy rule.
3. **Coverage** — inspect each dimension independently. Partial or unavailable
   coverage prevents absence from becoming a fact. The method status shows
   whether analyzer, tool, semantic-configuration, capability, and limit
   fingerprints matched across both sides.
4. **Observed changes** — inspect before/after values and the evidence IDs that
   support them.
5. **Independent verification** — `not run` means exactly that. Static
   agreement cannot become behavioural equivalence.
6. **Generated next steps** — use these generic missing-capability prompts to
   choose a bounded check; the engine does not write your acceptance policy.

Vulnerability applicability, reachability, and runtime behaviour are explicit
unknown gates in this release. A future policy gate may consume these evidence
records, but the current comparison does not emit a machine approval or signed
human disposition.

## Compare a different target

The same command works across two supported package archives, native binaries,
container-image archives, APK/AAB/IPA files, or other supplied artifacts. The
depth is determined by the analysers that actually selected and completed for
both sides—not by the file extension or the subject you hoped to investigate.

For example, two container archives can currently compare declared image
metadata and layer descriptors; they cannot compare installed packages or
runtime network behaviour. Two APKs can compare the currently recovered
structural/mobile metadata; they cannot compare decoded Android permissions or
DEX semantics. The dashboard keeps those missing layers visible.

If an artifact has several completed analyses, choose the intended evidence
explicitly:

```bash
resurgam artifact compare BASELINE_SHA CANDIDATE_SHA \
  --case CASE \
  --baseline-analysis BASELINE_ANALYSIS_ID \
  --candidate-analysis CANDIDATE_ANALYSIS_ID \
  --question "Which observed release fields changed?"
```

Use `--json` when another local workflow needs the versioned comparison record.
Do not turn a lack of additional semantic or metadata deltas into an automatic
green gate. The required dimensions still need complete, comparable coverage,
and a separate acceptance policy must define exactly what that result means.
