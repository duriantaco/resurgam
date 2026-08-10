---
title: SBOM interchange
description: Export a case as CycloneDX 1.6 carrying per-component evidence and coverage gaps, and import a third-party SBOM as an explicit assertion.
---

# SBOM interchange

Resurgam exchanges software bills of materials in **CycloneDX 1.6 JSON**.
Export is the interesting direction: the document is a standard SBOM that other
tools read, and it additionally carries the provenance and the coverage gaps
that produced each component. Import is deliberately the weaker direction: a
supplied SBOM is an *assertion* about components, never an observation of them.

## Export

```bash
resurgam sbom export --case CASE \
  [--root DIGEST_OR_ENTITY] \
  [--timestamp 2026-08-06T00:00:00Z] \
  [--output case.cdx.json] \
  [--json]
```

Without `--output` the document is printed to **stdout** and the short human
summary — component, dependency, and annotation counts, plus **every coverage
gap the document annotates** — goes to **stderr**. Piping the document into
another tool therefore still works byte-for-byte, and the gaps are still on
screen:

```bash
resurgam sbom export --case scratch > case.cdx.json
# stderr, not the file:
#   Components:    3
#     Gap: No lockfile was present, so no concrete version was resolved.
```

With `--output` the document is written atomically and the same summary goes to
stdout instead. `--json` always emits one JSON result object on stdout. Without
`--output`, that object embeds the document; with `--output`, it reports the
output path instead. Both forms include the gaps under `coverage_gaps`.

The gaps are the part of this export that a normal SBOM cannot state, so no
default invocation hides them.

Components come from the case package graph: one per `package` identity and one
per distinct `package-version` identity. Keeping both is deliberate. A
package-level dependency is not proof that a version observed elsewhere in the
case satisfied it, so export never chooses an arbitrary recorded version.
`--root` names a case-attached artifact, which becomes the document's
`metadata.component` with its SHA-256.

### What the document carries that a normal SBOM does not

**Every `bom-ref` is the case entity identifier.** A component in the exported
file is `entity_<64 hex>` — the same content-addressed identifier the case
graph uses. Any line of the SBOM can be traced back into the case that produced
it.

**Linked observation provenance travels without changing its meaning.** Each
component carries one repeated `resurgam:evidence-observation` property per
linked case observation. Its value is canonical JSON containing the exact
observation `id`, Resurgam `mode`, and `source_uri`, for example:

```json
{"id":"observation_<64 hex>","mode":"derived","source_uri":"urn:resurgam:artifact:<digest>"}
```

Resurgam modes describe how evidence entered the case. In particular,
`passive`, `authenticated`, and `active` are collection postures; they do not
mean CycloneDX `source-code-analysis` or `dynamic-analysis`. The case also does
not record a calibrated identity-confidence score. Export therefore omits
CycloneDX `evidence.identity` instead of inventing a technique or confidence.
Use the observation ID to resolve the complete provenance record in the source
case when it is available.

**Coverage records become annotations.** Each `Coverage` record whose subject is
an exported component — or the root — becomes a CycloneDX annotation whose text
carries the capability, its status, its details, and every declared gap. The
usual SBOM failure mode is a confident list of components with no statement of
what was not examined. Here the gaps travel with the file.

Top-level `properties` carry `resurgam:case-slug`, `resurgam:graph-digest`, and
`resurgam:coverage-gap-count`.

### Reproducibility

Two exports of an unchanged case are **byte-identical**.

- `serialNumber` is derived from the components and dependencies by digest, not
  from `uuid4()`. It is formatted as an RFC 4122 version-5-shaped URN.
- `metadata.timestamp` is **omitted** unless you pass `--timestamp`. A
  wall-clock stamp would make every export differ; CycloneDX permits omitting
  it.
- Components, dependency references, annotations, and object keys are all
  sorted.
- With `--output`, the reported `sha256:` value is the digest of the exact file
  bytes written, so it can be checked directly with a standard SHA-256 tool.

### Dependencies are stated only where the graph establishes them

CycloneDX reads a *missing* `dependencies` entry as "unknown" and an *empty*
`dependsOn` array as "this component has no dependencies". Those are different
claims, so Resurgam emits an entry only for components where the graph actually
establishes an outgoing dependency set. Components with no such evidence are
omitted from `dependencies` and counted in the export warnings rather than
being asserted to have none.

## Import

```bash
resurgam sbom import ./supplied.cdx.json --case CASE \
  [--source-uri https://example.invalid/supplied.cdx.json] \
  [--json]
```

CycloneDX `1.4`, `1.5`, and `1.6` are accepted. Anything else — a different
`bomFormat`, an unsupported `specVersion`, a non-object document, invalid JSON —
is rejected with a message naming what was found.

:::caution[An imported SBOM is an assertion, not an observation]
The document is recorded with observation mode `supplied`, which the case store
maps to claim basis **`asserted`**. Nothing in an imported SBOM is treated as
observed. No artifact was inspected, and no version, hash, or licence was
verified against one. Every import writes a coverage record that says exactly
this.
:::

The document itself becomes an `sbom-document` entity keyed on its SHA-256, and
every imported component gets a `declares-component` edge from it, so the file
that asserted a component is always recoverable.

### Identity convergence

Components are identified by **Package URL only**. A component without a `purl`
is skipped, recorded in `skipped` with a reason, counted in the warnings, and
named in a coverage gap — purl is the only identity that can converge with a
Resurgam-derived entity.

Where it does converge, it converges exactly. `pkg:pypi/urllib3@2.0.7` imported
into an empty case produces the *same* `package` and `package-version` entity
identifiers that manifest analysis of a real artifact would produce, because
both paths go through the same canonicalisation. Round-tripping a case through
export and import therefore yields identical entity IDs rather than a forked
graph.

Every cap is enforced by rejection, not truncation: an over-size document,
too many components, or too many dependency edges raise an error naming the cap.
A silently truncated import would misrepresent what the file said.

Explicit `bom-ref` values must be unique. If one component's `bom-ref` collides
with a different component's Package URL, the document is rejected instead of
allowing iteration order to misattribute dependency edges. A Package URL is
used as a dependency-reference fallback only when it resolves unambiguously.

### What does not resolve

`dependencies` entries whose `ref` or `dependsOn` values do not match an
imported component are skipped and counted. This includes the exporting case's
root artifact: it is the document's `metadata.component`, not a library
component, and it has no purl, so its dependency reference is deliberately left
unresolved rather than invented.

## Deliberately not implemented

- **SPDX.** `--format` rejects it with the list of supported values rather than
  half-implementing a second format.
- **VEX.** An affected/not-affected disposition needs a model the case store
  does not have. Faking one from `Coverage` would be a false statement about
  exploitability.
- **Licences, CPEs, and per-package hashes.** Resurgam does not currently record
  per-package digests except through `locks-dependency.integrity`, so the export
  does not claim them.
