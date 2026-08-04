---
title: Local analyst dashboard
description: Launch and interpret the private, read-only React workbench for one local case.
---

# Local analyst dashboard

The dashboard is a packaged React and TypeScript workbench for reading one
local case. It is not the GitHub Pages site and it is not a hosted multi-user
application.

The public [OWASP Juice Shop example](/demo) is a separate static guided replay
of a sanitised reference case. It is useful for learning what Resurgam records,
but it cannot collect a target, open your local case, or replace the private
dashboard described here.

## Launch it

```bash
resurgam dashboard --case CASE
```

Useful options:

```bash
resurgam dashboard --case CASE --no-open
resurgam dashboard --case CASE --port 8765
```

The Python process binds to loopback, creates a process-bound bearer token, and
serves packaged assets plus allowlisted `GET` endpoints. The browser consumes
the token from the URL fragment, removes it from browser history, and retains
it only in memory.

## Five views

| View | Question it answers |
| --- | --- |
| Overview | What is in this case, by count and type? |
| Graph | Which entities are connected by evidence-backed relationships? |
| Artifacts | What bytes and analysis results are attached, which npm/Python, container, or mobile metadata was recovered, which gaps remain, and which tools ran? |
| Findings | Which analyst or collector claims exist, with what state and evidence? |
| Evidence | Which observations and immutable tool receipts support the graph? |

Package/source cases show bounded manifest, package, dependency, lock, script,
entry-point, and declared-technology summaries. Container cases show image
references/platform, declared runtime configuration, layers and explicit gaps.
Mobile cases show application identity where decoded, component/module counts,
security-evidence state and missing-analysis gaps. Native/Ghidra cases can
additionally browse manifest-verified functions, imports, strings, call edges,
decompilation, CFG blocks, and p-code. Documents are paged and bounded;
decompilation is capped.

The package summary reports what npm/Python metadata declared. It does not
assert that a dependency or framework ran, was deployed, or is vulnerable.
Likewise, container ports/commands and mobile URL schemes/security material are
shipped metadata or structure, not observed runtime behaviour or validation.

## Projection, not authority

The visual graph selects at most 42 nodes for readability. API responses are
also bounded and paginated. This does not delete or weaken the case: use
`resurgam graph export` for the deterministic authoritative representation.

## Why this stays local

Case projections can contain proprietary logic, public-source snapshots,
findings, target strings, and other sensitive material. The dashboard excludes
raw artifact bytes, private stored paths, raw collector bodies, and arbitrary
analysis files, but displayed semantic data may still be sensitive.

Do not put the dashboard behind a proxy or tunnel and do not expose it on a
network. GitHub Pages publishes only the separate static documentation app; it
never receives a case database, launch token, artifact, or dashboard API.

## Read-only means read-only

The dashboard cannot collect, analyse, start Ghidra, run agents, execute
targets, edit findings, or mutate a case. Use the CLI for those explicit
operations and refresh the view afterward.
