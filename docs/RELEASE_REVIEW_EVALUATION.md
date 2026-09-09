# Release-review pilot

Executed on 2026-09-09. This pilot measures a narrow release-comparison workflow
against an independent static baseline and a deliberately changed, owned
behavior fixture. It does not establish state-of-the-art performance or human
usefulness.

## Measured results

The public corpus is the `httpx` 0.27.2 → 0.28.1 universal Python wheel pair.
The original wheel bytes were downloaded from official PyPI, checked against
PyPI's published SHA-256 values, and analyzed without installing, importing, or
executing their code. ZIP member names were checked before analysis; neither
wheel contains a README member. The oracle parses only metadata headers, not
the long description.

| Scored question | Independent expected changes | Correct reported changes | Missed | Unsupported after fix |
| --- | ---: | ---: | ---: | ---: |
| Which shipped file contents changed? | 19 | 19 | 0 | 0 |
| Which declared dependencies changed? | 1 | 1 | 0 | 0 |
| Which command entry-point targets changed? | 0 | 0 | 0 | 0 |

The removed dependency is `sniffio`; the removed source file is
`httpx/_compat.py`. Eighteen files have changed bytes. This establishes recorded
static differences, not their behavioral consequences. Runtime compatibility of
HTTPX was **not tested**.

The pilot exposed a real defect: an unchanged `console_scripts:httpx` entry point
was reported as removed and added when its enclosing `.dist-info` directory
changed version. The recorded pre-fix run has two unsupported entry-point change
claims; the current run has zero. The fix aligns entry-point metadata by
distribution and logical path, preserves actual target changes, and suppresses
addition/removal conclusions when multiple source paths collide after
normalization. Regression tests cover both directions of that ambiguity.

The owned config fixture supplies four explicit inputs. Three match; the
omitted-timeout input `{}` reveals the deliberate regression:

| Observation | Baseline | Candidate |
| --- | --- | --- |
| JSON output for `{}` | `{"timeout": 30}` | `{"error": "timeout is required"}` |
| Exit code | 0 | 2 |

The actual `DifferentialVerifier` v1 report was attached to the comparison of
those exact source hashes. The dashboard projection retained the input and both
differences, reported `differences-reported`, and did not change the case graph
when read. This validates attachment and presentation data, not independent
attestation of an arbitrary supplied report.

## Baseline and scoring

The oracle in `examples/release_review/evaluate.py` uses Python's standard-library
ZIP, email-header, and INI parsers; it does not call Resurgam's inventory parsers
to derive expected answers. It compares member SHA-256 and sizes, grouped raw
`Requires-Dist` declarations, and entry-point group/name/target values.

Raw ZIP paths produce 26 file additions, removals, or modifications. The declared
comparison policy aligns only the exact distribution/version `.dist-info`
prefix, yielding 19 logical file changes. Both releases' original paths and
hashes remain in `httpx-oracle.json`; no source path or file content is normalized.
This policy avoids counting every metadata file as replaced solely because its
version directory changed.

A reported change is correct only when its change kind, subject, and both values
match the independent expectation. A wrong value counts as both an unsupported
claim and a missed expected fact. A metric with a zero denominator is `null`,
not an invented 100% score. The five offline evaluator tests also check wrong
values, invented/missed changes, path normalization, digest pinning, and exclusion
of metadata body text and README member contents.

## Reproduction and artifacts

The exact filenames, release metadata URLs, download URLs, sizes, and hashes are
locked in [corpus.json](../examples/release_review/corpus.json). The publisher
metadata comes from [PyPI HTTPX 0.27.2](https://pypi.org/pypi/httpx/0.27.2/json)
and [PyPI HTTPX 0.28.1](https://pypi.org/pypi/httpx/0.28.1/json).

Obtain the two pinned wheels using those URLs and put them in one directory.
The harness intentionally does not download anything or install packages. From
the repository root, run:

```sh
python3 -m examples.release_review.evaluate \
  --wheel-dir /path/to/pinned-wheels \
  --output /tmp/resurgam-release-review-results
python3 -m unittest tests.test_release_review_evaluation tests.test_intelligence_comparison
```

The harness executes only the two repository-owned config fixture paths using
the existing local runner. It provides no executable target argument and never
passes wheel members to a runner. Each of eight fixture executions has a
two-second timeout and 4 KiB input/output capture budget. Static inputs are
limited to 2 MiB per wheel, 1,000 ZIP members, 2 MiB per member, and 32 MiB
expanded content. Existing bounded analysis/decomposition limits also apply.

Saved artifacts under [examples/release_review/results](../examples/release_review/results):

- `static-evaluation.json`: current scores, scope checks, runtime, platform,
  corpus pins, and relevant implementation hashes.
- `before-fix-static-evaluation.json`: measured pre-fix scores, including the two
  unsupported entry-point changes. This is a historical result, not the output
  expected from the current implementation.
- `httpx-oracle.json`: independent inventory with original archive paths.
- `httpx-comparison.json`: actual saved comparison, including coverage gaps.
- `owned-config-verification.json`: actual version-1 verification report.
- `owned-config-evaluation.json`: owned fixture hashes, expected/observed
  mismatch, import receipt, dashboard projection, and read-only check.

The run uses temporary cases which are removed on completion; stored graph IDs
are receipts for that run, not links to a case kept in the repository. Runtime,
timestamps, and observation IDs can vary between repetitions. On the recorded
macOS ARM/Python 3.14 run, case analysis and comparison took under one second,
and the owned fixture executions took under half a second. These are single-run
cost observations, not statistically controlled speed benchmarks.

## What remains unmeasured

One public release pair and four owned examples are a pilot. They do not measure
API change detection, transitive dependency resolution, vulnerability relevance,
native binary analysis, reconstruction quality, or coverage of the complete
configuration input space. Other comparison dimensions are retained in the raw
report but are outside the static score. No users participated; no comprehension
or time-saving claim is supported. No competing analysis product was benchmarked;
the external baseline is the independent raw ZIP/metadata comparison.

The next evaluation should preselect diverse release pairs and labeled
compatibility concerns before implementation, keep final cases separate from
development examples, compare equivalent workflows in existing tools, and measure
whether intended users reach correct answers faster. Improvement on this pilot
alone is not evidence of generalization.
