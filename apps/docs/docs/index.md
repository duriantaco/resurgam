---
slug: /
title: What Resurgam is
description: A concise guide to Resurgam's purpose, current product surfaces, and honest boundaries.
---

# What Resurgam is

## What this is for

Resurgam is a **local, case-based workbench for authorised technical OSINT and
software reverse engineering**. Its inputs are public-facing technical
identifiers and software bytes you are allowed to inspect. It keeps evidence,
artifacts, tool runs, relationships, and analyst findings together instead of
leaving you with loose output and unexplained claims.

## Exactly what can be a target?

| Target you provide | Current Resurgam scope |
| --- | --- |
| Website or domain | Passive A/AAAA answers and an explicit bounded fetch starting at the concrete domain's HTTPS root: verified leaf certificate, selected response metadata, body digest, and direct web-technology signals |
| Public GitHub repository | Public release and release-asset metadata |
| Public CVE/GHSA identifier | An attributed OSV record, aliases, affected-package declarations, and references |
| Supplied package, archive, native/mobile binary, firmware, or container | Content identity, bounded decomposition and structural metadata, typed inventory, and an applicable isolated analyser |
| Narrow authorised CLI program | Observed deterministic JSON-compatible behaviour, a generated Python replacement, and differential verification |

Websites are therefore first-class targets. Servers and devices are targets
only through their scoped, publicly observable website/domain surface, or when
you supply firmware/software bytes. Resurgam does not currently scan their
ports, enumerate their networks, log into them, or control them.

Three product surfaces exist today:

| Surface | What works now |
| --- | --- |
| Case and evidence workbench | Local cases, bounded DNS/web-surface/OSV/GitHub release collection, content-addressed artifacts, a provenance graph, findings, one deterministic review agent, and a read-only dashboard |
| Artifact reverse engineering | Format recognition, bounded ZIP/TAR decomposition, typed analyser planning, dependency-light inventory, isolated ELF inventory, and optional isolated Ghidra enrichment |
| Behavioural reconstruction | A separate engine for narrow deterministic Linux x86-64 JSON command-line programs, with generated Python and differential verification |

Case-bound reconstruction currently stops at **eligibility planning**. It does
not yet run a target from a case, publish a clone into that case, or attach an
independent verification result to the case graph.

## The mental model

```text
technical seed or supplied artifact
                ↓
      immutable source evidence
                ↓
  typed collection / decomposition / analysis
                ↓
       provenance-linked case graph
                ↓
       analyst review and next action

supported standalone JSON CLI
                ↓
 observations → learned model → Python clone
                ↓
     original-versus-clone verification
```

## What it is not

Resurgam is not currently an active port/network/device scanner, arbitrary
website crawler, account or private-backend reader, people-search platform,
malware sandbox, automatic artifact-to-CVE applicability engine, exploit
discovery system, or zero-day detector. Recognising an APK, firmware image, or
container does not imply deep analysis of that format. A public vulnerability
record does not prove that a supplied artifact is affected or exploitable.

Ghidra is optional enrichment for compiled native binaries. It is not used to
inspect a website and is not useful for a pure-Python wheel.

:::warning[Alpha and authorised use]
Use Resurgam only on data, systems, and software you own or are authorised to
assess. Case databases and generated artifacts can contain sensitive material.
:::

## Choose a first path

- New to the project: explore the [live OWASP Juice Shop example](/demo), then
  [reproduce it locally](/docs/getting-started).
- Holding a wheel, archive, or binary: follow [artifact analysis](/docs/artifact-analysis).
- Starting from a domain, CVE, or repository: use [technical OSINT](/docs/technical-osint).
- Reproducing a narrow CLI behaviour: read [reconstruction](/docs/reconstruction).
- Unsure whether a claim is implemented: check [capabilities and limits](/docs/capabilities).
