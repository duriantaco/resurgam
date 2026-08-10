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
  [--collector auto|certificate-transparency|dns|web-surface|osv|osv-package|github-releases]
```

Use `domain`, `cve`/`vulnerability`, `package`, `package-version`, or
`repository` seeds with their compatible collectors. For a domain, `auto`
selects passive DNS only. Explicitly select `web-surface` to perform DNS
resolution, a separate verified TLS probe, and a bounded retrieval starting at
the concrete domain's HTTPS root; repeat `--collector` to combine it with the
separate DNS collector. Same-origin HTTPS redirects may add transport requests.
Add `--json` for machine-readable output.

`certificate-transparency` (library alias `ct`) contacts crt.sh, never the
domain, with two bounded queries: the exact name and the `%.` subdomain
wildcard, both excluding expired certificates. It is also opt-in, because one
query can add thousands of candidate names to a case graph. It records
issuance, not current existence, and emits no findings.

`osv-package` (library alias `vulnerability.osv-package`) accepts either a
versionless Package URL as a `package` seed or a versioned Package URL as a
`package-version` seed. The first performs package-identity advisory discovery;
the second sends the exact versioned PURL to OSV. Both remain opt-in because one
artifact can produce hundreds of package subjects and each is a separate
query. Findings remain `candidate`: even an exact OSV version match does not by
itself establish that the version is in the reviewed artifact, reachable,
exploitable, or remediated. Supported PURL types are `npm`, `pypi`, `cargo`,
`golang`, `maven`, `gem`, and `nuget`.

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
resurgam artifact pivot-plan DIGEST_OR_ENTITY --case CASE \
  [--collector dns|web-surface]
resurgam artifact pivot-run DIGEST_OR_ENTITY --case CASE \
  [--collector dns|web-surface] --approve-plan SHA256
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

`pivot-plan` is an offline projection over supported native URL/domain strings
and iOS ATS exception domains. Its canonical public-looking filter rejects
known local/reserved forms but does not prove public DNS delegation. It
defaults to DNS, derives one bounded action per canonical domain, and prints
the bound source basis/location, contact mode, fixed limits, and plan digest.
`pivot-run` recomputes the artifact, full exported graph, complete coverage
snapshot, bounded indicator projection, candidates, collector selection,
action scope, and limits, then rejects a missing, mismatched, or stale
`--approve-plan` digest before invoking a collector. The approval retains the
explicit satisfied/retryable/blocked/unavailable/not-applicable posture and
full ordered calls. Repeat the exact `--collector` selection used during
planning. DNS uses
the system resolver and may disclose the reviewed name to it. `web-surface` is
opt-in and performs DNS resolution, a separate verified TLS probe, and one
HTTPS-root retrieval operation that may follow bounded same-origin HTTPS
redirects. Successful and failed attempts retain typed outcomes and exact
capability fingerprints; successful results connect IP, web-service, and
certificate records back to the artifact while retaining the endpoint as a
static/declarative candidate.

Pivot posture is stricter than the general investigation ledger's legacy
compatibility path: only coverage with all three exact capability fingerprints
and linked observation evidence can suppress a pivot action. A standalone or
legacy collection may appear on the Artifact card but remains insufficient for
this exact approved profile. The committed candidate publication retains the
complete approval preimage and one typed outcome per action. Case publication
is atomic; DNS, TLS, and HTTP side effects are not rollbackable if a concurrent
write makes the final commit stale after contact.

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

## Gap-driven investigation

```text
resurgam investigate plan   --case CASE [REQUEST OPTIONS] [--json]
resurgam investigate run    --case CASE --plan-digest SHA256 \
  [REQUEST OPTIONS] [--allow-network] [--max-steps N] \
  [--plan-max-steps N] [--plan-max-network-steps N] [--json]
resurgam investigate report --case CASE [REQUEST OPTIONS] \
  [--output PATH] [--json]
```

Request options shared by `plan`, `report`, and `run` are:

```text
--goal TEXT
--target-kind KIND --target-key KEY
--allow-capability NAME       # repeatable
--allow-provider NAME         # repeatable
--allow-provider-kind analyzer|collector  # repeatable
--allow-risk-class CLASS                   # repeatable
--deny-network
--allow-active
```

The target pair selects one exact subject already present in the graph. Empty
allowlists mean all registered values, not arbitrary planner-supplied values.
`--max-steps` and `--max-network-steps` on `plan`/`report` default to 64 and 16.
`--deny-network` removes network calls from the plan; it is different from
omitting execution approval.

`investigate plan` reads the graph and coverage ledger from one snapshot. A
status describes the latest compatible provider run; a disposition decides
what happens next. `ready` and bounded `retryable` states become immutable
calls. `blocked`, `unavailable`, `unsupported`, `not-applicable`, and
`satisfied` states are not executed, but unknown states remain visible. The
plan fixes the exact target, provider, tool/version, mode, risk, approval,
command, limits, scope, and fingerprints, then binds them with the graph,
ledger, request, and budgets into the plan digest. Planning writes nothing.

Coverage satisfies the current route only when its coordinator fingerprints
match, or, for older records, when a linked observation has the exact
registered tool name, version, and mode. The latest compatible `finished_at`
determines status; Resurgam does not retain the best result ever. Incompatible
coverage IDs and historical gaps remain visible.

`investigate run` recomputes that exact request and plan from current state and
refuses a stale or mismatched digest. Repeat the same goal, target, allowlists,
network policy, `--plan-max-steps`, and `--plan-max-network-steps` used for
planning. `run --max-steps` is a separate execution bound (default 8, maximum
64). Network calls are recorded as refused unless `--allow-network` is present;
`--deny-network` and `--allow-network` together are rejected. Successful
collector batches commit in one transaction bound to both the planned graph
and coverage snapshot, while failures create fingerprinted attempt coverage
for bounded retry accounting.

The transaction protects case publication, not external side effects. A
concurrent graph or coverage write can reject the final commit after an
approved collector already made its request.

The runner executes collectors only. Registered analyser calls, including
artifact static analysis, are returned as `deferred` with the exact command to
run separately. Supplying `--github-token-env` is currently rejected because
authenticated GitHub investigation is not registered; the coordinator exposes
only the approved public release route.

`investigate report` projects known subjects, every unresolved disposition,
unrouted kinds, recorded gaps, canonical next actions, and graph/coverage-
snapshot/ledger/plan digests. The dashboard's **Investigation** view renders a
bounded current default whole-case request as a case-wide projection through a
GET/HEAD-only API. It cannot approve or run a plan; custom requests and all
execution are CLI-only. See
[Investigation coordinator](/docs/investigation).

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

## SBOM interchange

```text
resurgam sbom export --case CASE \
  [--format cyclonedx-1.6] \
  [--root DIGEST_OR_ENTITY] \
  [--timestamp ISO8601] \
  [--output PATH]
resurgam sbom import PATH --case CASE \
  [--format auto|cyclonedx] \
  [--source-uri URI]
```

Without `--output`, `sbom export` writes the document to **stdout** and the
human summary — including every coverage gap — to **stderr**, so a pipe receives
only the document while the gaps stay visible. With `--output` both the summary
and the gaps go to stdout. `--json` is unaffected.

`sbom export` renders the case package graph as CycloneDX 1.6 JSON. Every
`bom-ref` is the case entity identifier. Each component carries deterministic
`resurgam:evidence-observation` properties with the exact linked observation
ID, mode, and source URI. Observation modes are collection provenance, not
CycloneDX analysis techniques, so export does not fabricate
`evidence.identity` methods or confidence scores. Each coverage record whose
subject is an exported component becomes an annotation carrying its declared
gaps. `--format` accepts only `cyclonedx-1.6`; any other value is rejected with
the supported list rather than half-implemented.

Two exports of an unchanged case are byte-identical: the `serialNumber` is
derived by digest rather than generated at random, and `metadata.timestamp` is
omitted unless `--timestamp` is supplied. Without `--output` the document goes
to stdout; with `--output` it is written atomically and stdout carries the
counts, digest, and every coverage gap.

`sbom import` accepts CycloneDX 1.4, 1.5, and 1.6. Components are identified by
Package URL only; one without a `purl` is skipped, counted, and named in a
coverage gap. The document is recorded with observation mode `supplied`, which
maps to claim basis `asserted` — an imported SBOM is a claim about components,
not an observation of them, and no artifact is inspected. Caps are enforced by
rejection, never by silent truncation. See [SBOM interchange](/docs/sbom).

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
