---
title: Technical OSINT
description: Collect bounded public website, DNS, vulnerability, and release evidence into a provenance-linked local case.
---

# Technical OSINT

Technical OSINT starts from a public technical identifier, not from an
unbounded instruction to “investigate everything.” Resurgam currently accepts:

| Public target | Implemented collection |
| --- | --- |
| Concrete domain / public website | Passive A/AAAA resolution and an explicitly requested, bounded observation of the HTTPS root, verified TLS leaf, and direct technology signals |
| CVE or GHSA | One attributed OSV vulnerability record and its published references/package declarations |
| GitHub repository | Public release and release-asset metadata |

Store unrelated investigations in separate cases. A shared case can hold
several leads, but Resurgam creates a relationship only when the collected or
supplied evidence supports one.

## Real website example: Juice Shop documentation

```bash
resurgam case create juice-shop-public
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface
resurgam graph show --case juice-shop-public
```

The two collectors have different contact boundaries:

- `dns` uses the system resolver and records current global A/AAAA answers.
- `web-surface` directly contacts the concrete target. It validates global
  resolution, pins the request to that address set, verifies the TLS peer, and
  requests only `https://juice-shop.github.io/` with a ten-second timeout and
  512 KiB response limit. Redirects may not leave that HTTPS origin.

`web-surface` stores a compact evidence document containing the resolved
addresses, response status/size/digest, selected bounded headers, verified leaf
certificate fields, and supported technology signals. It does not retain the
response body, crawl arbitrary paths, run browser JavaScript, enumerate
subdomains, or scan the resolved addresses.

The `2026-08-03T13:45:20Z` reference capture observed HTTP 200, four GitHub
Pages IPv4 addresses, a `GitHub.com` server header, a verified Let's Encrypt YR2
leaf, and no supported technology signals. No signal is not evidence that no
framework or hosting stack exists. See the
[full reproducible case](/docs/getting-started) or
[interactive result](/demo).

:::note[Why explicit selection matters]
For domain seeds, `auto` remains DNS-only. `web-surface` makes a direct request
to the target, so select it explicitly when that contact is within your scope.
:::

## Public release example

```bash
resurgam collect repository juice-shop/juice-shop \
  --case juice-shop-public \
  --collector github-releases
```

The reference run retained 100 releases and 1,715 assets from the first bounded
GitHub API page. The immediate CLI result reported continuation metadata; the
current case export does not persist it. `v20.1.1`, published at
`2026-06-23T23:08:27Z`, was newest on that page.

Public GitHub release collection is unauthenticated by default. When authorised,
a token can be read from a named environment variable:

```bash
resurgam case create release-case
resurgam collect repository OWNER/REPOSITORY \
  --case release-case \
  --collector github-releases \
  --github-token-env GITHUB_TOKEN
```

The token value is not intentionally persisted, but Resurgam has no credential
vault or broad authenticated-collector approval system. Matching a release tag
and separately supplied source URL is useful corroboration, not automatic
byte-to-commit provenance.

## Published vulnerability example

Use a separate case for an unrelated published record:

```bash
resurgam case create osv-example
resurgam collect cve CVE-2021-44228 \
  --case osv-example \
  --collector osv
resurgam finding list --case osv-example
```

This confirms that OSV returned an attributed public record. It does not prove
that another case's artifact contains the affected component, that code is
reachable, or that exploitation is possible.

## Current collector map

| Seed kind | Collector | Contact and evidence |
| --- | --- | --- |
| `domain` | `dns` | System-resolver lookup for current global A/AAAA answers; selected by `auto` |
| `domain` | `web-surface` | Explicit direct request to one verified HTTPS root; selected headers, body digest, TLS leaf fields, and supported direct technology signals |
| `cve`, `vulnerability` | `osv` | Fixed-purpose OSV API request for one published record, aliases, affected packages, references, and linked finding |
| `repository`, `github-repository` | `github-releases` | Fixed-purpose GitHub API request for the first 100 public releases and their assets; the immediate CLI result reports continuation metadata when present, but the case export does not yet persist it |

## Deterministic review agent

```bash
resurgam agent run public-surface --case juice-shop-public
resurgam finding list --case juice-shop-public
```

The implemented agent performs no collection and uses no language model. It
reviews the current graph for evidence-backed domain-to-global-IP DNS edges and
may add cited informational findings. These describe observed public surface
area, not vulnerability, exploitability, or permission to scan.

## Why the shared live application is not the baseline

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is deliberately
insecure training software under the MIT License. Resurgam did not discover its
documented vulnerabilities. The shared `demo.owasp-juice.shop` application
returned HTTP 503 during a separate availability check; that failed request is
not one of the five committed case observations. It remains an optional,
separately authorised target and is never required by the tutorial or CI. The
`juice-shop.github.io` documentation root is the reproducible baseline for the
captured example.

## Not performed today

Technical OSINT does not currently perform active port/network/device scanning,
arbitrary website crawling, account access, private-backend inspection,
subdomain enumeration, remote artifact acquisition, exploitation, novel
vulnerability research, or zero-day discovery. Nmap and Naabu are not wrapped
or silently invoked. Those activities require different authorisation,
isolation, budgets, and review controls that are not implemented yet.
