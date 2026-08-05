---
title: CLI map
description: Find the Resurgam command family for cases, collection, artifacts, findings, agents, and reconstruction.
---

# CLI map

Use `resurgam COMMAND --help` as the exact installed-version reference. This
page maps the main workflows so you know where to start.

## Cases

```text
resurgam case create CASE
resurgam case list
resurgam case show CASE
resurgam case export CASE --output PATH
```

Case-scoped leaf commands accept `--workspace PATH`. The default workspace is
`.resurgam`. Human-readable `case show` output includes counts for stable
subjects, timestamped claims, and coverage records in addition to the
compatible graph counts.

## Technical collection

```text
resurgam collect KIND SEED \
  --case CASE \
  [--collector auto|dns|web-surface|osv|github-releases]
```

Use `domain`, `cve`/`vulnerability`, or `repository` seeds with their compatible
collectors. For a domain, `auto` selects passive DNS only. Explicitly select
`web-surface` to start a bounded fetch at the concrete domain's HTTPS root;
repeat `--collector` to combine it with DNS. Add `--json` for machine-readable
output.

```bash
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface
```

Every successful invocation is a one-shot, timestamped capture. Repeating the
same bounded command later adds another observation, another set of
evidence-bound claims, and another coverage record. It does not create a
scheduled monitor. Human output prints each coverage capability, status, and
known gaps; `--json` also includes the complete declared scope.

## Artifacts

```text
resurgam artifact add PATH --case CASE
resurgam artifact list --case CASE
resurgam artifact show DIGEST_OR_ENTITY --case CASE
resurgam artifact plan DIGEST_OR_ENTITY --case CASE \
  --capability CAPABILITY [--tool REGISTERED_ANALYSER]
resurgam artifact decompose DIGEST_OR_ENTITY --case CASE [--max-depth N]
resurgam artifact analyse PATH_OR_DIGEST --case CASE [--ghidra]
resurgam artifact compare BASELINE CANDIDATE --case CASE \
  --question "Which observed release fields changed?" \
  [--baseline-decomposition RECEIPT] \
  [--candidate-decomposition RECEIPT]
```

`plan` explains typed tool applicability. It does not run the analyser.
`analyse` automatically scans supported ZIP/TAR/gzip or direct JSON/text inputs
for npm/Python manifests. Structurally recognised Docker-save/OCI TAR archives
also receive bounded image/config/layer metadata analysis; APK/AAB/IPA inputs
receive bounded mobile metadata/member-evidence analysis. Applicable profiles
emit immutable result/receipt records and evidence-linked graph facts.
Decomposition and analysis never execute an extracted child, package script,
import, build backend, container image, or mobile application.

`compare` requires two distinct case-attached artifacts and one completed
analysis for each side. It revalidates the exact artifact and selected analysis
evidence. If both artifacts have one verified depth-one `decompose` receipt,
it also compares exact top-level member hashes/sizes; several receipts require
the explicit decomposition selectors shown above. Missing, partial, or
method-incompatible decomposition evidence cannot create directional member
absence claims. The command publishes a bounded before/after record and leaves vulnerability
applicability, reachability, and runtime behaviour as explicit unknown gates.
The free-text question is preserved as analyst context; it is not automatically
adjudicated. When several completed analyses exist, select them with
`--baseline-analysis` and `--candidate-analysis`. See the reproducible
[release comparison tutorial](/docs/release-comparison).

## Graph and findings

```text
resurgam graph show --case CASE
resurgam graph export --case CASE --output PATH
resurgam graph export --case CASE --output PATH --with-knowledge

resurgam finding list --case CASE
resurgam finding add --case CASE \
  --title TITLE --category CATEGORY \
  --entity ENTITY_ID --evidence OBSERVATION_ID \
  --details-file PATH
resurgam finding show FINDING_ID --case CASE
```

The default graph export preserves the compatible entity/relationship graph.
`--with-knowledge` adds a top-level `knowledge` document containing stable
subjects, their immutable entity snapshots, timestamped claims and claim
evidence links, and declared coverage. Use it when chronology and known gaps
must travel with an export. `graph show` does not render a dossier; launch the
dashboard and select a graph node for that bounded view.

`finding add` requires existing entity and observation identifiers and defaults
to a conservative candidate state.

## Agents and dashboard

```text
resurgam agent list
resurgam agent run public-surface --case CASE
resurgam dashboard --case CASE [--no-open] [--port PORT]
```

The implemented agent is deterministic and network-free. The dashboard is a
read-only local projection.

## Standalone reconstruction

```text
resurgam observe --target TARGET --stdin JSON
resurgam analyse TARGET
resurgam explore TARGET --schema PATH --runs N
resurgam reconstruct TARGET --schema PATH --runs N --output PATH
resurgam verify TARGET CLONE --schema PATH --runs N
resurgam explain GENERATED_FILE:LINE
resurgam report [--path REPORT_PATH]
```

These commands support additional transports and safety options; inspect each
command's `--help` before applying it to an authorised target.

## Case-bound reconstruction planning

```text
resurgam reconstruct --plan --case CASE --artifact DIGEST_OR_ENTITY \
  --schema PATH [--json]
```

This is planning only. The standalone reconstruction command above is the
currently executable and verifiable route.

## Sandbox setup

```text
resurgam sandbox build
resurgam sandbox ghidra-build
resurgam sandbox dockerfile --output PATH
resurgam sandbox ghidra-context --output PATH
```

Ghidra is optional. The base sandbox is required for production-intended target
execution and the supported isolated native route.
