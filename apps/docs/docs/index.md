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
GHSA, supplied file, or runnable narrow CLI.

That distinction defines the honest boundary:

- a domain exposes a bounded public DNS/TLS/HTTPS-root surface and references
  found in that one returned root document;
- a repository identifier exposes published GitHub release metadata;
- a CVE/GHSA exposes an attributed OSV record;
- an archive or binary exposes facts recoverable from those exact bytes;
- a runnable supported CLI exposes behaviour observed under executed probes.

A domain cannot reveal a private backend or source repository by itself. An
archive cannot prove which server deployed it. A package declaration cannot
prove runtime use. Resurgam keeps those joins absent until evidence supports
them.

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
| 1. Public surface | Attributed records gathered from a scoped public identifier | DNS A/AAAA, verified TLS leaf, one HTTPS-root response, GitHub releases, OSV record |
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
| Website or web app | Concrete domain | Depth 1: system-resolver A/AAAA and an explicitly selected, bounded HTTPS-root observation; selected headers/TLS facts; referenced scripts/styles/manifests/icons/origins; inline hashes; narrow technology indications. References are not fetched; no crawl, browser execution, port scan, or backend access |
| Live server or device | Domain or lawfully supplied software/firmware | Public HTTPS edge or offline byte analysis only. No login, service/OS enumeration, network discovery, origin attribution, or control |
| Deployed frontend | Concrete domain | Depth 1 reference inventory from the returned root HTML only. No bundle/source-map retrieval, JavaScript execution, rendered DOM, route/API discovery, or source recovery |
| Frontend/npm project | ZIP/TAR/gzip or direct npm JSON | Depth 2–3: manifests, declared dependencies, lock records present in the input, scripts, entry points, and dependency-derived technology signals. No JS AST, source-map, route, API, transitive-resolution, or runtime analysis |
| Python project/wheel | ZIP/TAR/gzip, `pyproject.toml`, or wheel metadata | Depth 2–3: identity, `Requires-Dist`, build/runtime declarations, wheel tags, and entry points. No import graph, transitive resolution, registry lookup, or execution |
| GitHub project | `OWNER/REPOSITORY` | Depth 1: first bounded page of public releases and assets. No source, commits, issues, or provenance proof |
| CVE/GHSA | Public identifier | Depth 1: OSV record, aliases, references, and affected-package declarations. No artifact applicability or exploitability proof |
| ELF | Supplied bytes | Depth 2–4: isolated native inventory; optional Ghidra enrichment |
| PE/Mach-O | Supplied bytes | Generic inventory and optional Ghidra enrichment; not the same isolated inventory depth as ELF |
| APK/AAB | Supplied bytes | Depth 2–3: opaque manifest/module evidence, DEX/native member paths and hashes/magic, and signing-material markers. No manifest permission/component decoding, resources, DEX semantics, signature validation, or runtime |
| IPA | Supplied bytes | Depth 2–3: bounded app/extension plist declarations, URL schemes/ATS, framework/native member and signing-material evidence, and limited executable-encryption evidence. No entitlements/provisioning decode, signature validation, decompilation, or runtime |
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

## The three product surfaces

| Product surface | Current state |
| --- | --- |
| Case and evidence workbench | Local SQLite cases, bounded public collectors, content-addressed artifacts, immutable graph snapshots, stable subjects, timestamped claims, declared coverage and gaps, findings, one deterministic review agent, and a read-only React dashboard |
| Artifact reverse engineering | Identification, bounded decomposition, generic inventory, npm/Python manifests, Docker/OCI metadata, APK/AAB/IPA metadata/member evidence, isolated ELF inventory, and optional native Ghidra enrichment |
| Behavioural reconstruction | A separate engine for narrow deterministic Linux x86-64 JSON-compatible CLIs, with generated Python and differential verification |

Case-bound reconstruction currently stops at static eligibility planning. It
does not yet run a case artifact, publish a clone into the case, or attach an
independent verification result to that graph.

## What it is not

Resurgam is not currently an Nmap/Naabu wrapper, active network scanner,
arbitrary crawler, browser automation system, account/private-backend reader,
malware sandbox, full mobile/firmware/container laboratory, automatic SBOM or
artifact-to-CVE engine, exploit discovery system, zero-day detector, or
shell-enabled general AI agent. Its mobile and container routes are bounded
metadata inventories, not device emulators or runtime sandboxes.

Ghidra is one optional backend for compiled native code. It is not used to
inspect a website or package manifest and is not the definition of Resurgam.

:::warning[Alpha and authorised use]
Use Resurgam only on data, systems, and software you own or are authorised to
assess. Case databases and derived artifacts can contain sensitive material.
:::

## Choose a first path

- See a real release comparison and public technical-OSINT evidence in the
  [interactive replays](/demo).
- To reproduce the OSINT replay locally, follow the
  [Juice Shop investigation tutorial](/docs/getting-started).
- Comparing an accepted build with a candidate: follow the real
  [urllib3 release-comparison tutorial](/docs/release-comparison).
- Holding a package, source archive, mobile/container file, or binary: read
  [artifact analysis](/docs/artifact-analysis).
- Starting from a domain, CVE, or GitHub repository: read
  [technical OSINT](/docs/technical-osint).
- Reproducing a narrow CLI: read [behavioural reconstruction](/docs/reconstruction).
- Need the blunt implementation matrix: read
  [capabilities and limits](/docs/capabilities).
