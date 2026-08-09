---
slug: /
title: What Resurgam is
description: Understand Resurgam's investigation subjects, concrete inputs, analysis depths, and current product boundary.
---

# What Resurgam is

Resurgam is a **local, artifact-centric workbench for authorised reverse
engineering, technical OSINT, and bounded software reconstruction**. It turns
public technical records and supplied software bytes into a provenance-linked
case: artifacts, observations, tool receipts, graph facts, findings, and
explicit unknowns.

## Subject is not input

A website, server, frontend, package, mobile app, container, firmware image, or
device is the **subject** you want to understand. Resurgam works on the
**concrete input** you give it: a domain, GitHub repository identifier, CVE or
GHSA, versionless or exact package PURL, supplied file or SBOM document, or
runnable narrow CLI.

That distinction defines the honest boundary:

- a domain exposes a bounded system-resolver lookup, separate TLS probe, and
  HTTPS-root retrieval that may follow same-origin redirects, plus references
  found in the returned root document; an explicit Certificate Transparency
  route instead queries crt.sh without resolving or contacting the target;
- a repository identifier exposes published GitHub release metadata;
- a CVE/GHSA exposes an attributed OSV record;
- a versionless package PURL exposes OSV advisory leads, while an exact
  package-version PURL asks OSV about that specific published version;
- an archive or binary exposes facts recoverable from those exact bytes;
- a runnable supported CLI exposes behaviour observed under executed probes.

A domain cannot reveal a private backend or source repository by itself. An
archive cannot prove which server deployed it. A package declaration cannot
prove runtime use. Resurgam keeps those joins absent until evidence supports
them.

## Implemented coordination and the remaining boundary

The product direction is a coordinator for authorised software investigations:
route concrete inputs to specialist analysers and collectors, normalise their
outputs into one software knowledge graph, and propose bounded next actions
across artifact, package, native, mobile, container, infrastructure,
vulnerability, release, and behaviour layers.

Two coordination slices are implemented. The artifact-pivot path turns
directly linked, non-truncated native strings and decoded iOS ATS exception
domains into canonical public-looking URL/domain candidates and digest-bound
DNS or opt-in HTTPS-root actions. The case investigation harness reads the
case's capability ledger, reports completed, partial, failed, unavailable, and
unrouted work, produces a deterministic plan, and can run approved registered
collector steps. It does not yet execute analyser, decomposition, comparison,
or reconstruction steps as one artifact workflow.

Known local/reserved endpoint forms are rejected, but an accepted name is not
proven to have public DNS delegation. Source archives, JavaScript bundles,
Android manifests, decompiler prose, and package scripts do not currently feed
the endpoint bridge. The older `public-surface` agent still reviews existing
DNS graph facts without invoking tools. No model or agent-framework download is
required, and no planner receives a general shell.

## What a case remembers across captures

The graph still contains immutable entity snapshots and relationships. The
history-bearing knowledge layer adds:

- a **stable subject** for one canonical kind and key, joining its snapshots;
- immutable, timestamped **claims** with an explicit basis and evidence links;
- **coverage** records naming the capability, declared scope, status, and known
  gaps for each recorded bounded operation.

Repeat the same authorised collection later to add another point in the
evidence chronology, then select a graph node in the local dashboard to open
its subject dossier. Differing values are displayed as observed changes, not
automatically as contradictions. No coverage record means “not recorded,” not
“absent.” Resurgam does not schedule monitoring, calculate a semantic diff, or
resolve conflicting observations.

## Five analysis depths

| Depth | What it means | Current examples |
| --- | --- | --- |
| 1. Public surface | Attributed records gathered from a scoped public identifier | System-resolver A/AAAA, a separate verified TLS leaf probe, one HTTPS-root retrieval that may follow bounded same-origin redirects, opt-in Certificate Transparency, GitHub releases, OSV record |
| 2. Archive structure | Identity and containment of supplied bytes | SHA-256, bounded ZIP/TAR traversal, deduplication, member lineage |
| 3. Format-specific metadata | What supported manifests/configuration and package members state | npm/Python declarations, Docker/OCI image configuration and layers, IPA plist declarations, APK/AAB structural member evidence |
| 4. Native semantics | Static meaning recovered from compiled native bytes | ELF symbols/imports/exports; optional Ghidra functions, calls, CFG, decompilation, p-code |
| 5. Observed behaviour | What a supported executable did for concrete inputs | JSON-compatible probes, generated Python replacement, differential comparison |

These are evidence depths, not a universal ladder. Recognition of a format
does not mean every deeper analyser exists for it.

## Exactly what works now

| Subject | Input | Current depth and boundary |
| --- | --- | --- |
| Two software releases | Two distinct case-attached artifacts with completed analyses; depth-one decomposition receipts add shipped-member scope | Evidence-preserving comparison of exact anchors, verified top-level archive-member hashes/sizes, recovered manifest/static/container/mobile fields, observed deltas, comparable methods, coverage gaps, and next bounded checks. Partial member coverage suppresses unsafe absence claims. Member hashes do not explain source semantics; SBOM/advisory applicability, reachability, runtime behaviour, and policy approval remain unknown |
| Website or web app | Concrete domain | Depth 1: system-resolver A/AAAA plus an explicitly selected separate TLS probe and bounded HTTPS-root retrieval operation that may follow same-origin HTTPS redirects; selected headers/TLS facts; referenced scripts/styles/manifests/icons/origins; inline hashes; narrow technology indications. DNS may disclose the name to the configured resolver. References are not fetched; no crawl, browser execution, port scan, or backend access |
| Certificate-history/name surface | Concrete domain with explicit collector selection | Depth 1: two bounded crt.sh queries merge logged certificate, issuer, and candidate-name records without resolving or contacting the target. Issuance is not existence; malformed or conflicting rows make coverage partial |
| Live server or device | Domain or lawfully supplied software/firmware | Public HTTPS edge or offline byte analysis only. No login, service/OS enumeration, network discovery, origin attribution, or control |
| Deployed frontend | Concrete domain | Depth 1 reference inventory from the returned root HTML only. No bundle/source-map retrieval, JavaScript execution, rendered DOM, route/API discovery, or source recovery |
| Frontend/npm project | ZIP/TAR/gzip or direct npm JSON | Depth 2–3: manifests, declared dependencies, lock records present in the input, scripts, entry points, and dependency-derived technology signals. No JS AST, source-map, route, API, transitive-resolution, or runtime analysis |
| Python project/wheel | ZIP/TAR/gzip, `pyproject.toml`, or wheel metadata | Depth 2–3: identity, `Requires-Dist`, build/runtime declarations, wheel tags, and entry points. No import graph, transitive resolution, registry lookup, or execution |
| SBOM interchange | Existing case package graph, or supplied CycloneDX 1.4–1.6 JSON | Deterministic CycloneDX 1.6 export preserves base and versioned package identities, provenance, and coverage annotations. Import records purl identities and dependencies as assertions. No installed-file discovery, package-hash verification, VEX, SPDX, or automatic CVE applicability |
| GitHub project | `OWNER/REPOSITORY` | Depth 1: first bounded page of public releases and assets. No source, commits, issues, or provenance proof |
| CVE/GHSA | Public identifier | Depth 1: OSV record, aliases, references, and affected-package declarations. No artifact applicability or exploitability proof |
| Package advisory leads | Canonical versionless package PURL for npm, PyPI, Cargo, Go, Maven, RubyGems, or NuGet | Depth 1: one opt-in bounded OSV package query and candidate `potentially-affects` links. No exact version applicability, artifact presence, reachability, or exploitability proof |
| Exact package-version advisory matches | Canonical PURL containing one exact version in a supported ecosystem | Depth 1: one opt-in exact OSV query and candidate advisory links to that package-version subject. It still does not prove the version is shipped, reachable, or exploitable |
| ELF | Supplied bytes | Depth 2–4: isolated native inventory and optional Ghidra enrichment. Directly linked, exact non-truncated native strings can yield reviewable canonical public-looking URL/domain leads for the narrow DNS/HTTPS-root bridge; this does not prove runtime use or public delegation |
| PE/Mach-O | Supplied bytes | Generic inventory and optional Ghidra enrichment; not the same isolated inventory depth as ELF. Supported native strings can feed the same narrow reviewed infrastructure bridge |
| APK/AAB | Supplied bytes | Depth 2–3: opaque manifest/module evidence, DEX/native member paths and hashes/magic, and signing-material markers. No manifest permission/component decoding, resources, DEX semantics, signature validation, or runtime |
| IPA | Supplied bytes | Depth 2–3: bounded app/extension plist declarations, URL schemes/ATS, framework/native member and signing-material evidence, and limited executable-encryption evidence. Decoded ATS exception domains can feed the narrow reviewed DNS/HTTPS-root bridge. No entitlements/provisioning decode, signature validation, decompilation, or runtime |
| Docker-save/OCI image-layout TAR | Supplied bytes | Depth 2–3: image references/digests, platform and declared runtime configuration, and ordered layer descriptors/lineage. No rootfs/whiteout/package inventory, layer-content verification, image execution, or SBOM |
| Firmware/DEX/Wasm | Supplied bytes | Identity, shallow header information, and strings only; no carving, semantic disassembly, or emulation |
| Narrow JSON CLI | Runnable authorised program | Depth 5 in the standalone reconstruction engine; case-bound execution remains planning-only |

## Package analysis is real, but declarative

`artifact analyse` automatically scans supported archive and direct-document
inputs for npm `package.json`, `package-lock.json`, `npm-shrinkwrap.json`,
Python `pyproject.toml`, and wheel `METADATA`, `WHEEL`, and
`entry_points.txt`.

It emits package/dependency/lock/script/entry-point/technology records,
immutable analysis output, a receipt, and evidence-linked graph entities and
relationships. It does not install packages, execute scripts, import Python,
run a build backend, or contact a registry. A technology signal means “declared
by this manifest,” not “observed running in production.”

## Product surfaces and coordination state

| Product surface | Current state |
| --- | --- |
| Case and evidence workbench | Local SQLite cases, bounded public collectors, content-addressed artifacts, immutable graph snapshots, stable subjects, timestamped claims, declared coverage and gaps, findings, one deterministic review agent, and a read-only React dashboard |
| Artifact reverse engineering | Identification, bounded decomposition, generic inventory, npm/Python manifests, Docker/OCI metadata, APK/AAB/IPA metadata/member evidence, isolated ELF inventory, and optional native Ghidra enrichment |
| Cross-layer coordination | The artifact bridge turns supported native strings and iOS ATS declarations into reviewable, graph-bound DNS or opt-in HTTPS-root actions. The deterministic case investigation harness reports capability state and can run approved registered collectors. Analyser, decomposition, comparison, reconstruction, and model-selected steps are not yet one end-to-end workflow |
| Package-intelligence interchange | CycloneDX 1.6 export of recorded case package claims and supplied CycloneDX 1.4–1.6 import. This exchanges the graph; it does not create facts absent from the case or verify imported claims |
| Behavioural reconstruction | A separate engine for narrow deterministic Linux x86-64 JSON-compatible CLIs, with generated Python and differential verification |

Case-bound reconstruction currently stops at static eligibility planning. It
does not yet run a case artifact, publish a clone into the case, or attach an
independent verification result to that graph.

## What it is not

Resurgam is not currently an Nmap/Naabu wrapper, active network scanner,
arbitrary crawler, browser automation system, account/private-backend reader,
malware sandbox, full mobile/firmware/container laboratory, automatic
installed-file SBOM or artifact-to-CVE engine, exploit discovery system,
zero-day detector, or
shell-enabled general AI agent. Its mobile and container routes are bounded
metadata inventories, not device emulators or runtime sandboxes.

Ghidra is one optional backend for compiled native code. It is not used to
inspect a website or package manifest and is not the definition of Resurgam.

:::warning[Alpha and authorised use]
Use Resurgam only on data, systems, and software you own or are authorised to
assess. Case databases and derived artifacts can contain sensitive material.
:::

## Choose a first path

- See a real release comparison and public technical-reconnaissance evidence in
  the [interactive investigation replays](/demo).
- To reproduce the OSINT replay locally, follow the
  [Juice Shop investigation tutorial](/docs/getting-started).
- To plan the next bounded action for an existing case, follow the
  [investigation coordinator guide](/docs/investigation).
- Comparing an accepted build with a candidate: follow the real
  [urllib3 release-comparison tutorial](/docs/release-comparison).
- Holding a package, source archive, mobile/container file, or binary: read
  [artifact analysis](/docs/artifact-analysis).
- Starting from a domain, CVE, or GitHub repository: read
  [technical OSINT](/docs/technical-osint).
- Reproducing a narrow CLI: read [behavioural reconstruction](/docs/reconstruction).
- Need the blunt implementation matrix: read
  [capabilities and limits](/docs/capabilities).
