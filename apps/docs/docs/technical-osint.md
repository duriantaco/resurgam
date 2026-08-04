---
title: Technical OSINT
description: Collect bounded public domain, release, and vulnerability evidence, then connect it to supplied artifacts only when evidence supports the join.
---

# Technical OSINT

Technical OSINT is Resurgam's **lead and public-context surface**. It starts
from a concrete public identifier, records what an attributed source returned,
and puts that evidence beside supplied software analysis. It does not turn a
domain into an unbounded instruction to investigate a company or network.

## Subject versus collection input

| Investigation subject | Input | Implemented public collection | Important missing evidence |
| --- | --- | --- | --- |
| Website/web app | Concrete domain | Current A/AAAA plus an explicitly selected observation starting at one HTTPS root: final URL, selected headers/status/size/body digest, separately verified TLS leaf, bounded HTML resource/origin references, inline-script hashes and narrow technology indications | Other paths, fetched assets, browser-rendered application, source maps, APIs, private backend, accounts |
| Live server/device | Domain | The same bounded public HTTPS edge only | Ports, services, operating system, origin host, network topology, authenticated state, device control |
| Public software project | GitHub `OWNER/REPOSITORY` | First bounded page of public releases and release assets | Commits, source analysis, issues/PRs, tag/build/artifact provenance |
| Published vulnerability | CVE or GHSA | One attributed OSV record, aliases, affected-package declarations, references | Whether a case artifact is affected, code is reachable, or exploitation is possible |

OSINT can tell you **where to look next**. Reverse engineering starts when you
also provide software bytes. If the same case contains a domain, repository,
OSV record, and archive, Resurgam still does not invent relationships among
them. Matching names and versions are leads until provenance or applicability
evidence establishes the join.

## Real domain example: Juice Shop public site

```bash
resurgam case create juice-shop-public
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface
resurgam graph show --case juice-shop-public
```

The collectors cross different contact boundaries:

- `dns` uses the system resolver and records current global A/AAAA answers. It
  does not obtain authoritative TTLs or a CNAME chain.
- `web-surface` directly contacts the concrete target. It validates global
  resolution, pins transport to that address set, verifies the TLS peer, and
  requests only `https://juice-shop.github.io/` with a ten-second timeout and
  512 KiB response limit. Redirects may not leave that HTTPS origin.

The retained evidence contains resolved addresses, final URL,
response status/size/body digest, selected bounded delivery/security headers,
verified leaf-certificate fields, and supported direct technology signals. It
also parses the returned HTML for supported script, stylesheet,
module-preload, web-manifest, icon and script/style-preload references;
referenced origins; generator declarations; and inline-script byte counts and
hashes. Query values are represented by hashes.

The collector does **not** retain the body or inline script text, fetch any
referenced resource, follow page links, request arbitrary paths, execute
browser JavaScript, enumerate subdomains, or scan the addresses. The
certificate comes from a separate verified TLS probe, so the evidence marks it
as not bound to the HTTP connection. Redirect history is not retained.

The `2026-08-03T13:45:20Z` reference capture observed HTTP 200, four public
IPv4 answers, a `GitHub.com` server header, and a verified Let's Encrypt YR2
leaf. It emitted no supported technology signal. That establishes a public
HTTPS root with those captured properties. Calling it the project's
documentation site relies on separate public project context, not the retained
HTTP body.

:::note[Why explicit selection matters]
For a domain seed, `auto` remains DNS-only. `web-surface` makes a direct target
request, so select it explicitly only when that contact is within scope.
:::

## Public GitHub release metadata

```bash
resurgam collect repository juice-shop/juice-shop \
  --case juice-shop-public \
  --collector github-releases
```

The reference run retained 100 releases and 1,715 release-asset records from
the first bounded GitHub API page. The immediate CLI result reports
continuation metadata when present; the case export does not currently persist
that continuation field.

Collection is unauthenticated by default. When authorised, a token can be read
from a named environment variable:

```bash
resurgam collect repository OWNER/REPOSITORY \
  --case release-case \
  --collector github-releases \
  --github-token-env GITHUB_TOKEN
```

The token value is not intentionally persisted, but Resurgam has no credential
vault. A release tag and asset URL are published metadata; they do not by
themselves prove that separately supplied bytes came from that tag or build.

## Published vulnerability record

Use a separate case for an unrelated record:

```bash
resurgam case create osv-example
resurgam collect cve CVE-2021-44228 \
  --case osv-example \
  --collector osv
resurgam finding list --case osv-example
```

This establishes that OSV returned the stored record, aliases, references, and
published affected-package declarations. It does not prove another case's
artifact contains the package, satisfies the affected range, reaches the code,
or can be exploited.

The new npm/Python artifact analyser can create canonical package nodes from
supplied manifests, but Resurgam does **not** yet turn coexistence of that node
and an OSV record into an automatic applicability verdict. That requires
version resolution, provenance, applicability logic, and reachability evidence
that are not implemented.

## Collector map

| Seed kind | Collector | Contact and retained evidence |
| --- | --- | --- |
| `domain` | `dns` | System-resolver current global A/AAAA answers; selected by `auto` |
| `domain` | `web-surface` | Explicit request starting at one HTTPS root; selected headers/body digest; separate verified TLS leaf; root-HTML resource/origin inventory and narrow rule-based indications. Referenced resources are not fetched |
| `cve`, `vulnerability` | `osv` | Fixed-purpose OSV API request for one published record, aliases, affected packages, references, and linked finding |
| `repository`, `github-repository` | `github-releases` | Fixed-purpose GitHub API request for the first 100 public releases and asset records |

Store unrelated investigations in separate cases. A shared case can hold
several leads, but a collector or analyst must cite evidence for every
relationship or finding it adds.

## One-shot captures and chronology

Collection is explicit and one-shot. If a fresh capture is authorised and
useful, repeat the same bounded command later:

```bash
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface

resurgam graph export \
  --case juice-shop-public \
  --output juice-shop-public-with-history.json \
  --with-knowledge
```

Each successful run records new timestamped observations, immutable claims
linked to that evidence, and coverage for the capabilities attempted. Stable
subjects join entity snapshots that share the same canonical kind and key;
they do not make an older claim disappear. In the local dashboard, open
**Graph** and select a map node or node-list row to read that subject's latest
facts, observed changes, coverage and gaps, and evidence timeline.

Coverage is always limited to its declared scope. `complete` for
`web.https-root` means that bounded root operation completed; it says nothing
about unrequested paths, referenced assets, APIs, ports, accounts, or the
private backend. `partial` preserves a bounded result with known gaps, such as
release metadata with another page available. No coverage record means only
that coverage was not recorded, not that the property is absent.

Different values across captures are observed changes, not automatically
contradictions. Resurgam does not currently schedule collection, continuously
monitor a target, calculate a semantic diff, explain the cause of a change, or
decide which observation is correct.

## Deterministic review agent

```bash
resurgam agent run public-surface --case juice-shop-public
resurgam finding list --case juice-shop-public
```

The implemented agent performs no collection, model call, or shell execution.
It reviews the existing graph for evidence-backed domain-to-global-IP DNS
edges and may add cited informational findings. These describe observed public
surface area, not vulnerability, exploitability, ownership, or permission to
scan.

## Move from OSINT to reverse engineering

When public release metadata leads to an archive you may inspect, acquire and
verify it outside the collector, then add the exact bytes:

```bash
resurgam artifact add ./verified-release.tar.gz \
  --case release-case \
  --source-uri https://example.invalid/pinned-release.tar.gz

resurgam artifact analyse "$DIGEST" --case release-case
```

For npm/Python source or distribution archives, analysis can recover declared
package identities, dependencies, locks, scripts, entry points, and technology
signals. Docker/OCI archives can yield bounded image/config/layer metadata;
APK/AAB/IPA files can yield bounded mobile metadata and member evidence; and
native code can route to isolated native analysis. The source URI records
acquisition context; it is not a cryptographic publisher attestation.

## Not performed today

Technical OSINT does not currently perform active port/network/device scans,
Nmap/Naabu discovery, subdomain enumeration, arbitrary crawling, account
access, private-backend inspection, browser automation, remote artifact
acquisition, exploitation, novel-vulnerability research, or zero-day
classification. Those activities require different authorisation, isolation,
rate/budget, and review controls that are not implemented.

Use public collection only where direct contact is permitted. A publicly
reachable hostname is not blanket permission to crawl, scan, authenticate or
exploit it; Resurgam does not provide those actions. Prefer owned systems,
explicitly authorised assessments, and training targets whose published rules
allow the intended request.
