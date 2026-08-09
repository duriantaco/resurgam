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
| Website/web app | Concrete domain | Current system-resolver A/AAAA plus an explicitly selected separate TLS probe and one retrieval operation starting at the HTTPS root, which may follow bounded same-origin redirects: final URL, selected headers/status/size/body digest, bounded HTML resource/origin references, inline-script hashes and narrow technology indications | Other paths, fetched assets, browser-rendered application, source maps, APIs, private backend, accounts |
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

- `dns` uses the system resolver and records current parseable A/AAAA answers,
  annotating whether each address is globally routable. It can disclose the
  reviewed name to the configured resolver and does not obtain authoritative
  TTLs or a CNAME chain.
- `web-surface` directly contacts the concrete target. It validates global
  resolution, pins transport to that address set, performs a separate verified
  TLS probe, and starts one root retrieval at
  `https://juice-shop.github.io/`. TLS may try at most 16 resolved addresses;
  HTTP may make at most 11 requests across the root request and ten same-origin
  redirects, with at most 176 pinned-address connection attempts. Both phases
  use a ten-second timeout ceiling per blocking I/O operation, not an
  end-to-end action deadline. Each response read is capped at 512 KiB plus a
  one-byte overflow check; only a final body of at most 512 KiB is inventoried.
  The system resolver call follows the host operating system's resolver policy
  and has no Resurgam-enforced wall-clock timeout.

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
contact, so select it explicitly only when DNS resolution, the separate TLS
probe, and the HTTPS-root retrieval are within scope.
:::

## Certificate Transparency name surface

```bash
resurgam collect domain example.com \
  --case example-public \
  --collector certificate-transparency
```

The `certificate-transparency` collector reads the public crt.sh index. It
never contacts the domain: it issues two bounded HTTPS GETs to `crt.sh`, one
for the exact name and one for the `%.` subdomain wildcard, because a single
crt.sh wildcard query requires a literal dot and therefore silently drops the
apex. Both queries exclude expired certificates.

Retained evidence is a merged canonical document that keeps each upstream
response's own SHA-256 next to the merged view, plus one canonical row per log
entry: entry ID, issuing CA ID and name, common name, sorted unique names,
validity window, serial number, and entry timestamp. The graph gains an
`x509-certificate` node per log entry, a `certificate-authority` node per
issuer, and a `domain` node per recovered name, joined by `certifies`,
`issued-by`, and — only for names that are proper subdomains of the seed —
`has-subdomain`.

The same log-entry ID can appear in both upstream responses. Names are unioned
deterministically. Scalar fields are retained only when the responses agree;
conflicts are withheld, issuer edges are suppressed when the CA identity is
disputed, and coverage becomes partial with the conflicting fields named.
Malformed or missing-ID rows likewise produce a persisted partial-coverage gap.
So do non-string, invalid, or overlong SAN/common-name values and any configured
entry/name cap: the gap records unique affected entry counts and the relevant
limit instead of silently calling the recovered name surface complete.

The collector emits **no findings**. A name in a certificate log is a lead.

:::caution[Issuance is not existence]
Certificate Transparency records that a certificate was *issued* and logged. It
does not show that a name resolves, that a host answers, or that the name is
still in use. The collector contacts the fixed crt.sh service for two queries;
it does not resolve or contact the reviewed domain, and every coverage record
says so. Certificates also routinely carry names for unrelated domains; those
names become `domain` nodes with a `certifies` edge and deliberately no
`has-subdomain` edge.
:::

The `x509-certificate` node carries `identity_basis: "crt.sh-log-entry-id"`.
crt.sh's search API does not return the certificate's SHA-256, so the node is
keyed on a third-party database identifier, not on the certificate bytes. That
is stated in the data rather than implied away.

:::note[Why explicit selection matters]
For a domain seed, `auto` stays DNS-only. The Certificate Transparency
collector contacts no target, but one query can add thousands of candidate
names to a case graph, so that scope expansion is the analyst's choice.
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

## Advisories for a package identity or exact version

The reverse direction starts from package evidence the analyser or an imported
SBOM already produced. A versionless package asks OSV which advisories name the
package:

```bash
resurgam collect package pkg:npm/next \
  --case scratch-osv \
  --collector osv-package
```

The query is a single bounded request to the
[OSV query API](https://google.github.io/osv.dev/api/) and it is
**versionless on purpose**. A `package` entity carries no version by design, so
supplying one would invent specificity that the subject does not contain. Its
relationships are `potentially-affects`, not `affects`.

When the graph contains an exact `package-version` identity, query that exact
version separately:

```bash
resurgam collect package-version pkg:npm/next@15.2.4 \
  --case scratch-osv \
  --collector osv-package
```

This sends the canonical versioned Package URL to OSV and records capability
`vulnerability.osv-package-version-query` on the exact version subject. The
supported Package URL types are npm, PyPI, Cargo, Go, Maven, RubyGems, and
NuGet. Unsupported or malformed types are rejected before network contact.

Everything this collector writes is scoped accordingly:

- Findings are **`candidate`**, never `confirmed`. For a versionless query,
  version applicability was not evaluated. For an exact query, OSV matched the
  supplied version, but the query itself did not prove that version is present
  in a reviewed artifact.
- Both routes keep reachability and exploitability unknown and state that only
  advisories indexed by OSV at retrieval time are represented.
- Advisory identity, severity, and references are retained; affected ranges,
  aliases, and database-specific detail are not. The coverage record says so and
  names the `osv` collector as the way to get the full record for any
  identifier.

The `vulnerability` entities it creates are byte-identical to the ones the `osv`
record collector produces for the same advisory, so collecting from either
direction converges on one node instead of forking the graph.

The collector is **not** part of `auto`. One artifact can carry hundreds of
package or package-version entities, and each is a separate upstream query, so
the scope is the analyst's choice — the same treatment Certificate
Transparency gets. The investigation coordinator prefers exact-version steps
when a package is linked to an exact package-version subject by `has-version`;
mere coexistence of an unrelated version node does not suppress the broad
route. It does not need both a broad package query and an exact query for the
same linked lead.

## Collector map

| Seed kind | Collector | Contact and retained evidence |
| --- | --- | --- |
| `domain` | `dns` | Current parseable system-resolver A/AAAA answers with a global-routability annotation; selected by `auto`; may disclose the reviewed name to the configured resolver |
| `domain` | `web-surface` | Explicit DNS resolution, separate verified TLS probe, and one retrieval operation starting at the HTTPS root that may follow bounded same-origin redirects; selected headers/body digest; root-HTML resource/origin inventory and narrow rule-based indications. Referenced resources are not fetched |
| `domain` | `certificate-transparency` | Two bounded crt.sh queries for the exact name and its `%.` subdomain wildcard, excluding expired certificates; log-entry, issuer, and recovered-name records. The target is never contacted and no name is resolved; issuance is not existence |
| `cve`, `vulnerability` | `osv` | Fixed-purpose OSV API request for one published record, aliases, affected packages, references, and linked finding |
| `package` | `osv-package` | One bounded, versionless OSV package query; `potentially-affects` relationships and one `candidate` finding per advisory. Opt-in, never in `auto`; version applicability, reachability, and exploitability are not evaluated |
| `package-version` | `osv-package` | One bounded exact versioned-PURL query for a supported ecosystem; `affects` targets the exact version, but artifact presence, reachability, and exploitability remain unevaluated |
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
It reviews the existing graph for recorded domain-to-global-IP DNS edges and
may add cited informational findings. These describe observed public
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

The implemented artifact-to-infrastructure bridge is narrower than that broad
workflow: only supported native strings and decoded iOS ATS exception domains
currently produce canonical public-looking leads. Known local/reserved forms
are rejected, but the filter does not prove public delegation. Follow the
[PE endpoint tutorial](/docs/artifact-analysis#tutorial-move-from-a-shipped-pe-endpoint-to-infrastructure)
for the exact reviewed plan and approval flow.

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
