---
title: Capabilities and limits
description: An honest matrix of implemented, partial, planned, and unsupported Resurgam surfaces.
---

# Capabilities and limits

This page is the public current-state map. Update it alongside implementation
and tests whenever a capability boundary changes.

## Current matrix

| Surface | State | Important boundary |
| --- | --- | --- |
| Local cases and evidence graph | Implemented | Local, single-user, SQLite-backed; exports are plaintext |
| Read-only React dashboard | Implemented | Loopback and token-bound; not a hosted or mutating platform |
| Public website/domain surface | Implemented | Passive DNS plus an explicitly selected, bounded request to one concrete HTTPS root; no crawling, port scan, or private-backend access |
| OSV and GitHub releases | Implemented | Fixed-purpose public metadata sources, not general research or applicability analysis |
| `public-surface` review agent | Implemented | Deterministic, network-free, DNS surface only |
| ZIP/TAR decomposition | Implemented | Bounded streaming; members are never automatically executed |
| Generic artifact identification | Implemented | Identity and shallow metadata do not imply deep analysis |
| Native ELF inventory | Implemented route | Requires the fixed Docker image and fails closed when unavailable |
| Optional Ghidra enrichment | Implemented route | Native-code backend only; separately built image and real-tool gate caveats apply |
| APK/AAB, IPA, wheel metadata | Partial | Bounded structural subset; no full platform laboratory |
| Containers, firmware, WebAssembly | Partial | Identification/decomposition varies; no universal semantic recovery |
| Standalone JSON CLI reconstruction | Implemented narrow scope | Agreement covers executed probes, not all possible behaviour |
| Case-bound reconstruction | Planning only | Does not yet execute, publish a clone, or independently verify it in the case |
| Artifact SBOM and CVE applicability | Planned | A component or OSV record is not proof of reachability or exploitability |
| Arbitrary website crawling and remote artifact acquisition | Not implemented | `web-surface` observes one scoped HTTPS root and does not follow site links or download artifacts |
| Nmap, Naabu, active discovery | Not implemented | Awaits explicit signed scope, policy, budgets, and approval gates |
| General model-driven investigation agents | Planned | Agents will receive typed capabilities, never a general shell |
| Zero-day classification or disclosure | Not implemented | Novelty requires separate human research and disclosure review |
| Multi-user hosted platform | Not implemented | No RBAC, tenant isolation, credential vault, or retention service |

## Supported does not mean equivalent

Resurgam can identify many artifact families because safe identity and routing
must come before deeper tooling. Recognition of ELF, PE, Mach-O, WebAssembly,
DEX, APK/AAB, IPA, Python wheels, Java archives, containers, or firmware does
not mean they all receive the same analysis depth.

Ghidra is one optional backend for supported native code. It is not the product,
not an Android analyser, not a website reader, and not a scanner.

## Target boundary in one table

| Input | In scope now | Not implied |
| --- | --- | --- |
| Website/domain | Public DNS, verified TLS leaf, bounded HTTPS-root response metadata/digest, supported direct technology signals | Origin server, private backend, database, accounts, arbitrary paths, open ports |
| Repository/release/CVE | Published GitHub or OSV records | Source-to-artifact provenance, affected/reachable code, exploitability |
| Supplied package/archive/native/mobile/firmware/container bytes | Content identity, safe decomposition, available structural metadata and typed analysers | Equal semantic depth for every format, safety, origin, or vulnerability |
| Narrow authorised deterministic CLI | Probe-scoped behavioural reconstruction and verification | Original source recovery or proof over unexecuted inputs |

## Evidence language

- A digest identifies bytes; it does not prove safety, origin, ownership, or permission.
- A collector observation records what a source returned at a time; it is not universal truth.
- A finding is a cited analyst or collector claim; its state does not imply novelty.
- `ready` in case-bound planning means statically eligible, not reconstructed or verified.
- `100% observed agreement` is scoped to executed probes.
- Unavailable data stays unavailable; Resurgam should not fabricate it.
