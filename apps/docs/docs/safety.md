---
title: Safety model
description: Understand Resurgam's authorisation, data, parsing, execution, network, and dashboard boundaries.
---

# Safety model

Use Resurgam only for systems, evidence, and software you own or are authorised
to assess. It handles untrusted data and can execute supported targets, so the
boundary of each command matters.

## Data to protect

Treat these as potentially sensitive:

- case databases and graph exports;
- supplied artifacts and derived strings;
- raw public-source responses and authenticated metadata;
- decompiler output, generated code, probes, and counterexamples;
- target stdout, stderr, and filesystem effects;
- dashboard launch URLs and tokens.

Local cases use private filesystem modes, but they are not encrypted,
multi-tenant, role-controlled, or retention-managed. Graph exports are
plaintext.

## Parsing versus execution

Artifact ingestion, archive recognition, npm/Python manifest parsing,
Docker/OCI metadata parsing, APK/AAB/IPA metadata parsing, and generic fallback
inventory still parse untrusted bytes in the host process.
Safe archive traversal avoids materialising member paths and applies shared
depth, count, byte, ratio, and time budgets. The ecosystem route adds bounded
manifest/document/dependency/script/entry-point budgets and never invokes a
package manager, build backend, import, or script. Container/mobile routes do
not execute an image or application, but their archive/JSON/plist parsing is
still in-process and their timeouts are cooperative.

Supported ELF inventory and optional Ghidra run in fixed, network-disabled,
read-only Docker profiles. They do not execute the target. Use a disposable VM
or dedicated lab for hostile artifacts or malware; a container is a hardening
layer, not a malware-analysis guarantee.

Reconstruction does execute a target. The Docker backend is the
production-intended boundary. The explicit local backend is only for reviewed,
trusted fixtures.

## Network boundary

Current collection reaches only fixed-purpose DNS, OSV, GitHub release, and
opt-in crt.sh sources plus an explicitly selected concrete-domain HTTPS root.
`web-surface` rejects wildcard/IP seeds and non-global resolved addresses, pins
the HTTP transport to the validated public address set, verifies the TLS peer,
allows at most ten redirects within the same HTTPS origin, and makes at most 11
HTTP requests and 176 pinned-address connection attempts. The separate TLS
probe may try at most 16 resolved addresses. TLS and HTTP use a ten-second
timeout ceiling per blocking I/O operation, not an end-to-end action deadline;
the system resolver call has no Resurgam-enforced wall-clock timeout. Each
response read is capped at 512 KiB plus a one-byte overflow check, and the final
inventoried body may not exceed 512 KiB. It retains selected bounded metadata
and a body digest rather than the body.
Supported resource references are inventoried from the root HTML but are not
fetched. The certificate is collected through a separate verified probe and is
not bound to the HTTP connection. Both the standalone DNS collector and the
web-surface resolution step can disclose the reviewed name to the configured
resolver. This is direct target contact even though it is read-only and
bounded.

Artifact-derived DNS/HTTPS-root pivots are planned offline. Their approval
digest binds the exact artifact, full exported graph, complete coverage
snapshot, recovered candidate set, collector profile, contact scope, limits,
and prior-action posture. Execution refuses a stale digest and commits only if
both graph and coverage still match. Failed contacts are retained as bounded
attempt records; an identical fixed-profile partial result is not silently
retried forever. Atomicity covers case publication only: a rejected final
commit cannot undo DNS, TLS, or HTTP contact that already occurred, and two
concurrent local executors can both contact a target before a commit wins.

The opt-in `certificate-transparency` collector does not resolve or contact the
reviewed domain. It sends the name to the fixed crt.sh host in exactly two
bounded queries: the apex and its `%.` subdomain wildcard. Each response is
capped at 8 MiB and 2,000 rows per query before the two result sets are merged
and deduplicated. Up to 256 names per retained entry and 4,096 domain entities
are projected. This can still expand a case substantially, which is why it is
outside `auto`. A logged certificate records issuance, not current DNS
existence, host availability, ownership, or permission to make a follow-up
request.

There is no arbitrary crawler, port/network/device scanner, subdomain
enumerator, or exploitation path. A public server or device is visible only
through the scoped website/domain surface. Authenticated sources require
permission, and a provided token must be acceptable for the requested metadata
access. Resurgam does not access accounts or private backends.

Public availability alone is not authorisation. Prefer owned systems,
explicitly authorised engagements, permissively licensed open-source
artifacts, and intentionally vulnerable training systems whose rules permit
the intended request. Acquiring a mobile package or container image does not
automatically grant permission to redistribute its bytes or derived sensitive
metadata.

The container metadata inventory omits environment values and redacts
recognised secret-shaped entrypoint/command arguments, but this is not a secret
scanner. Resurgam retains the supplied archive by design, and generic strings
or other analyser output may expose the original values. Protect the entire
case and its exports as sensitive.

## Dashboard boundary

The dashboard serves one case over loopback with a short-lived bearer token and
allowlisted read-only routes. It is not safe to expose through a tunnel, proxy,
or network bind. The static GitHub Pages documentation site contains no runtime
case data and cannot connect to this API.

## Findings and disclosure

A published CVE is not a zero-day. A matching name or version is not proof of
reachability or exploitation. Analyst findings should cite stored observations,
start conservatively, and pass separate human review before any disclosure.

For the detailed assumptions and abuse cases, read the repository's
`SECURITY.md` and `docs/THREAT_MODEL.md`.
