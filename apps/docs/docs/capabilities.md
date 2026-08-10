---
title: Capabilities and limits
description: The exact current support matrix by investigation subject, concrete input, evidence depth, and missing analyser.
---

# Capabilities and limits

This is the public current-state map. “Supports websites, servers, packages,
mobile and containers” is too vague: support means a specific analyser can
recover a specific class of evidence from a concrete input. It does not mean
every target receives the same depth.

## Depth key

| Depth | Evidence recovered |
| --- | --- |
| 1 — Public surface | Attributed DNS/TLS/HTTPS-root, Certificate Transparency, GitHub release, or OSV records |
| 2 — Archive structure | Content identity, safe members, deduplication, and containment lineage |
| 3 — Format-specific metadata | npm/Python declarations, container image metadata, or mobile package metadata and member evidence |
| 4 — Native semantics | Compiled symbols/functions/imports/calls/CFG/decompilation/p-code where supported |
| 5 — Observed behaviour | Executed probes and original-versus-clone comparison for a narrow CLI |

Depth is input-specific. A public page observation does not become source-code
analysis. Recognising an APK, image archive, or firmware file does not imply a
decompiler or full platform laboratory exists for it.

## Public and live subjects

| Subject | Accepted input | Current capability | Depth | Not currently established |
| --- | --- | --- | --- | --- |
| Public website/web app | Concrete domain | System-resolver A/AAAA plus an explicitly selected separate TLS probe and one retrieval operation starting at the HTTPS root. That retrieval may follow bounded same-origin HTTPS redirects. The evidence includes the final same-origin URL, status, body size/digest, selected headers, supported HTML resource references/origins, inline-script hashes, generator markers and rule-based technology indications. DNS may disclose the name to the configured resolver | 1 | Other routes, fetched assets, bundle/source-map contents, rendered DOM, JavaScript execution, API discovery, accounts, private source/backend/database |
| Certificate-history/name surface | Concrete domain with explicit `certificate-transparency` selection | Two bounded crt.sh queries for apex and wildcard records; deterministic log-entry, issuing-authority, and recovered-name nodes. The target is neither resolved nor contacted. Skipped rows, invalid/overlong names, truncation, or conflicting duplicates make coverage partial | 1 | Current DNS existence, service reachability, certificate bytes/trust validation, ownership, runtime use, complete historical coverage |
| Live server/backend | Domain or lawfully supplied server bytes | The same public HTTPS-edge observation for the domain; offline analysis of supplied bytes follows the applicable artifact route | 1–4 depending on bytes | Open ports/services, server OS/version, origin infrastructure, processes, authentication, database or internal network. A `server` header is only a returned header value |
| Deployed frontend | Concrete domain | Selected script, stylesheet, module-preload, web-manifest, icon and script/style-preload references from the returned root HTML; referenced origins; generator and supported framework/build markers | 1 | Referenced resources are not fetched; no chunks, sources, imports, routes, endpoints, source maps, browser state or runtime behaviour |
| Public GitHub project | `OWNER/REPOSITORY` | First 100 public releases and release-asset records, with continuation metadata in the immediate result | 1 | Source/commits/issues/PRs, repository-wide search, ownership proof, tag-to-byte or build provenance |
| Published vulnerability | CVE or GHSA | One attributed OSV record, aliases, references, and published affected-package declarations | 1 | Match to a supplied artifact, reachability, exploitability, remediation validation, novelty |
| Published package advisory leads | Canonical versionless package PURL for npm, PyPI, Cargo, Go, Maven, RubyGems, or NuGet | One opt-in bounded OSV package query; advisory nodes and `potentially-affects` relationships remain candidate leads | 1 | Which version is present, range applicability, artifact presence, reachability, exploitability |
| Exact package-version advisory matches | Canonical package-version PURL with an exact version in a supported ecosystem | One opt-in bounded exact OSV query; returned advisories target the exact package-version subject and remain candidate findings | 1 | Whether that version is actually shipped or deployed, reachability, exploitability, remediation validation |

The TLS leaf is obtained through a separate verified TLS probe that may try at
most 16 resolved addresses. The evidence explicitly says it is not
cryptographically bound to the subsequent HTTP connection. The root retrieval
may make at most 11 HTTP requests across ten allowed same-origin redirects and
at most 176 pinned-address connection attempts. TLS and HTTP use a ten-second
timeout ceiling per blocking I/O operation, not an end-to-end action deadline;
the system resolver call has no Resurgam-enforced wall-clock timeout. Each
response read is capped at 512 KiB plus a one-byte overflow check, and the
final inventoried body may not exceed 512 KiB. The body is not retained;
resource queries are represented by hashes rather than exposed query values.
Redirect history is not retained.

## Supplied artifact subjects

| Subject | Accepted input | Current capability | Depth | Not currently established |
| --- | --- | --- | --- | --- |
| Two software releases | Two distinct case-attached artifacts with completed analyses; optional verified depth-one decompositions on both sides | Exact artifact/analysis anchors; deterministic comparison of recovered artifact-envelope, top-level archive-member hashes/sizes, manifest-derived composition, static, container, and mobile fields where selected; duplicate paths as multisets; evidence-linked deltas, method equivalence, coverage gaps, and bounded next actions | Depends on both inputs | Source semantics/import/call graphs, recursive installed-file/SBOM comparison, automatic adjudication of the free-text question, CVE applicability, reachability, runtime equivalence, policy approval, or signed disposition |
| Frontend/npm project | ZIP/TAR/gzip or direct npm JSON | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`; identity, engine/package-manager declarations, dependency scopes/constraints, lock records present in the input, scripts, binary/module entry points and dependency-derived technology indications | 2–3 | JavaScript/TypeScript AST, imports, route/API extraction, source-map or bundle analysis, transitive resolution, install or runtime use |
| Python project/wheel | ZIP/TAR/gzip, `pyproject.toml`, or wheel | Project/wheel identity, version, Python requirement, build backend/requirements, dependencies and optional groups, wheel tags, console/GUI/plugin entry points and dependency-derived technology indications | 2–3 | Python imports/call graph, code semantics, dynamic metadata evaluation, build execution, registry lookup, transitive resolution |
| Native ELF | Supplied bytes | Generic identity/strings; fixed network-disabled Docker inventory for symbols/imports/exports; optional Ghidra functions/calls/CFG/decompilation/p-code; reviewable DNS/HTTPS-root plans for exact canonical public-looking URL/domain strings | 2–4 plus optional depth 1 pivot | Dynamic execution/tracing, proof an endpoint ran, proof a candidate name has public DNS delegation, perfect source recovery, guaranteed complete decompilation |
| PE/Mach-O | Supplied bytes | Generic inventory/strings, optional Ghidra native enrichment, and reviewable DNS/HTTPS-root plans for exact canonical public-looking URL/domain strings | 2–4 plus optional depth 1 pivot | Proof an endpoint ran, proof a candidate name has public DNS delegation, ELF-equivalent isolated inventory, dynamic platform behaviour, signing/trust decisions |
| APK | Supplied APK | Bounded ZIP evidence; opaque `AndroidManifest.xml`; DEX/native-library paths, hashes and content-magic classification; legacy signature-container and APK signing-block-marker presence; encrypted-member evidence | 2–3 | Manifest permissions/components/SDK decoding, resources, DEX semantics/decompilation, signature identity/validity, runtime behaviour |
| AAB | Supplied AAB | Bounded module/manifest layout; module names; opaque protobuf/XML documents; DEX/native-library paths, hashes and content-magic classification; signing-material presence | 2–3 | Protobuf metadata, permissions/components/resources, DEX semantics, generated APK set, signature validity, runtime behaviour |
| IPA | Supplied IPA | Bounded plist parsing for app/extension identity, version, minimum OS, executable, URL schemes, usage-description keys, ATS, background modes and device families; framework/native-member evidence; signing-material presence; limited main Mach-O encryption-command evidence; reviewable public-looking infrastructure plans for ATS exception domains | 2–3 plus optional depth 1 pivot | Public DNS delegation proof, entitlements/provisioning-profile decoding, signing identity/validity, Objective-C/Swift semantics, complete Mach-O analysis, proof an endpoint ran, runtime behaviour |
| Docker-save archive | Supplied uncompressed TAR | Image references, config digest, platform/created values, declared entrypoint/command with recognised secret-shaped values redacted, environment key names (values omitted from this inventory), workdir/user/ports/volumes, ordered layer paths/digests and archive sizes | 2–3 | Layer-content verification, whiteout-aware root filesystem, installed packages, SBOM, image execution/runtime topology |
| OCI image layout | Supplied uncompressed TAR | `oci-layout`, bounded index/manifest/config traversal, references, descriptor and config metadata, platform/runtime declarations and ordered layer descriptors. Manifest/config blob integrity and descriptor size are checked where read | 2–3 | Layer payload digests are not verified; no rootfs projection, package inventory, SBOM, execution or registry access |
| Firmware | Supplied bytes | Digest, shallow identification/header inventory, bounded strings | shallow 2 | Filesystem carving, compression/encryption recovery, CPU/platform model, disassembly, emulation, device behaviour |
| DEX/WebAssembly/Java archive | Supplied bytes | Identification, generic strings; archive traversal for Java archives | shallow 2 | Method/function semantics, calls/CFG/decompilation for these formats, VM/runtime behaviour |
| Narrow authorised CLI | Runnable deterministic Linux x86-64 program with JSON-compatible I/O | Observation, schema-guided exploration, Python generation, and differential verification | 5 | GUI/network protocols, arbitrary argument parsers, nondeterministic systems, original source, proof over all inputs |

Android manifest records are called **opaque** because their contents are not
decoded. “Signing evidence present” means a recognised container or marker was
observed; validation is explicitly `not-performed`. iOS usage-description keys
are declarations, not granted permissions or signed entitlements. A container
port is declared configuration, not evidence of a listening process.
Credential-shaped container command values in recognised assignment/flag forms
are replaced with `<redacted>`; the diagnostic and partial status make that
loss visible rather than exposing those values in the result or digest.
This protection applies to the container metadata projection only. The exact
supplied archive remains in the case, and generic strings or other analysis
output may still contain sensitive material; Resurgam is not a secret scanner.

## Platform capabilities

| Platform feature | State | Boundary |
| --- | --- | --- |
| Local cases and evidence graph | Implemented | Single-user SQLite; immutable entity snapshots and relationships remain compatible; `graph export --with-knowledge` adds subjects, claims, claim evidence, and coverage; exports are plaintext |
| Subject dossiers and chronology | Implemented | The dashboard groups recorded snapshots, claims, coverage, and evidence by stable kind/key identity; captures must be run explicitly and differing values are not adjudicated |
| Exact-artifact release comparison | Implemented first slice | Revalidates two case artifacts, selected analysis evidence, and any selected depth-one decomposition lineage; publishes exact top-level member and recovered-field deltas plus unknown gates; renders a release review in the local dashboard. It does not interpret source edits, make an automatic risk/policy decision, or perform behavioural verification |
| Content-addressed artifact store | Implemented | A digest identifies bytes, not origin, safety, or permission |
| Read-only React dashboard | Implemented | Loopback and token-bound; not hosted and cannot mutate a case |
| DNS/web-surface/Certificate-Transparency/OSV/GitHub collectors | Implemented | Fixed-purpose and bounded; CT is opt-in scope expansion and issuance is not existence; no general research browser |
| Artifact-driven infrastructure pivots | Implemented first slice | Native string and iOS ATS leads only; canonical public-looking filter rejects known local/reserved forms but does not prove delegation; deterministic DNS/HTTPS-root actions bind the full exported graph, complete coverage snapshot, bounded indicator projection, prior-action posture, candidate set, selected actions, scope and fixed limits; stale-plan rejection, atomic case publication, and read-only artifact UI. External contact is not rollbackable. No source-archive endpoint mining or general coordinator |
| `public-surface` review agent | Implemented | Deterministic, network-free, DNS graph review only |
| ZIP/TAR recursive decomposition | Implemented | Shared count/depth/byte/ratio/time budgets; members never auto-execute |
| npm/Python ecosystem inventory | Implemented | In-process bounded parsing; declarations only, no package code or package manager execution |
| CycloneDX SBOM interchange | Implemented | Deterministic CycloneDX 1.6 export of recorded package/package-version claims with provenance and coverage annotations; supplied 1.4–1.6 import is `asserted`. No installed-file discovery, package-hash verification, VEX, SPDX, or automatic applicability |
| Docker/OCI metadata inventory | Implemented | In-process bounded metadata route; no layer extraction, rootfs projection, package inventory, execution or SBOM |
| APK/AAB/IPA metadata inventory | Implemented | In-process bounded metadata/member-evidence route; Android documents remain opaque and signatures are not validated |
| Native ELF inventory | Implemented route | Fixed Docker image; fails closed when unavailable |
| Ghidra enrichment | Implemented optional route | Native formats only; partial decompilation stays partial |
| Standalone JSON CLI reconstruction | Implemented narrow route | Agreement covers executed probes only |
| Case-bound reconstruction | Planning only | No case artifact execution, clone publication, or verification |
| Installed-file/artifact-complete SBOM and automatic CVE applicability | Not implemented | Case package claims can be exchanged as CycloneDX, but Resurgam does not yet discover a complete installed inventory or join it to OSV as an applicability verdict |
| Active Nmap/Naabu discovery | Not implemented | Requires a separate signed-scope, approval, rate, and audit model |
| Case investigation coordinator | Collector-only deterministic scaffold | `investigate` can scope, plan, report, and run approved registered collector work. Analyser, decomposition, comparison, reconstruction, and model-selected steps are not yet one end-to-end artifact workflow; no shell is exposed |
| Zero-day classification/disclosure | Not implemented | Novelty and disclosure require separate human research and review |
| Multi-user hosted platform | Not implemented | No RBAC, tenant isolation, credential vault, or retention service |

## Subject, claim, and coverage model

The case knowledge layer preserves history without pretending it knows more
than the evidence:

| Record | Meaning | What it does not mean |
| --- | --- | --- |
| **Subject** | Stable identity derived from a canonical kind and key, such as one normalised domain or package identity | A claim that two merely similar names refer to the same real-world system |
| **Entity snapshot** | Immutable graph representation of one recorded state; changed properties may produce a new entity identifier | The permanent identity of the subject |
| **Claim** | One timestamped predicate/value with a stated basis and links to the evidence that supported it | A timeless truth, a vulnerability verdict, or a replacement for an earlier claim |
| **Coverage** | One capability attempt with declared scope, status, timestamps, evidence, and known gaps | Proof that anything outside that bounded scope was checked |

The supported coverage statuses are `complete`, `partial`, `failed`,
`unavailable`, and `not-applicable`. They apply to the record's declared
scope. A completed HTTPS-root capture, for example, does not cover every path,
asset, API, port, or backend. When no coverage record exists, the only safe
conclusion is **no coverage was recorded**—not that the searched-for property
is absent.

Running a compatible collector again later creates another timestamped
capture. The dossier can then group values by predicate and label differing
values as observed changes. This is chronology, not automatic contradiction
detection, cause analysis, conflict resolution, continuous monitoring, or a
scheduled diff service.

## What `artifact analyse` does automatically

For a supported archive or direct manifest document it runs generic static
inventory and the applicable format profiles. The ecosystem profile scans
ZIP/TAR/gzip members without extracting them to paths and recognises supported
npm and Python manifest records. It produces:

- parsed manifests and diagnostics;
- package identities and PURLs;
- dependency declarations and npm lock records;
- package scripts and Python/npm entry points;
- technology signals whose basis is a declared dependency or package manager;
- immutable output and tool receipts;
- evidence-linked `package-manifest`, `package`, `package-version`,
  `package-script`, `package-entry-point`, and `technology` graph entities.

It never treats a manifest command as executable instructions. It does not run
scripts, imports, build backends, lockfile installers, or registry requests.

Structurally recognised Docker/OCI archives also receive the container profile;
APK/AAB/IPA inputs receive the mobile profile. Their result documents and tool
receipts live in the immutable analysis tree:

```text
ecosystem/manifest-inventory.json
container/inventory.json
mobile/metadata.json
receipts/ecosystem.json
receipts/container.json
receipts/mobile.json
```

Only applicable profiles are selected. Each result reports `complete`,
`partial`, or `failed`, along with limits hit, diagnostics/warnings and known
gaps. Format-specific graph normalisation adds image/layer or mobile
application/component relationships with evidence links; it does not convert
metadata into runtime proof.

## Evidence language

- **Observed** means a collector or analyser returned the stored fact under a
  recorded request, limit set, and tool version.
- **Declared** means a manifest or public record stated it; it is not runtime
  proof.
- **Indicates** means a bounded heuristic has an explicit basis; it is not a
  hidden architecture claim.
- **Evidence present** means matching bytes or structure were observed; it does
  not mean cryptographic validity or operational use was established.
- **Observed change** means two evidence-bound captures recorded different
  values for the same subject and predicate; it is not automatically a
  contradiction or proof that either capture is wrong.
- **No coverage recorded** means no bounded coverage record exists in the case;
  it is not evidence of absence.
- A digest identifies exact bytes; it does not prove origin, safety, ownership,
  or authorisation.
- A published affected-package range does not prove a case artifact is
  affected, reachable, or exploitable.
- `ready` in case-bound planning means statically eligible, not reconstructed
  or verified.
- `100% observed agreement` is scoped to executed probes.
- Unavailable evidence stays unavailable; Resurgam should not fabricate it.

Ghidra is one optional backend for native-code depth. It is not a website
reader, Android/Dex analyser, network scanner, package analyser, container
runtime, or the product itself.

## Permitted targets

Use Resurgam only on systems and bytes you own or are authorised to assess.
Public reachability is not blanket authorisation for active investigation:
`web-surface` makes direct target contact and must be selected explicitly. DNS
collection can disclose the reviewed name to the configured resolver.
Prefer your own systems, lawfully obtained applications/images, permissively
licensed open-source releases, and intentionally vulnerable training targets
whose rules allow the work. Do not use the project as permission to bypass
accounts, access private backends, scan unrelated infrastructure, exploit a
service, or publish sensitive findings.
