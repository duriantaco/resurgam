---
title: Local analyst dashboard
description: Launch and interpret the private, read-only React workbench for one local case.
---

# Local analyst dashboard

The dashboard is a packaged React and TypeScript workbench for reading one
local case. It is not the GitHub Pages site and it is not a hosted multi-user
application.

The public [release-comparison and technical-OSINT replays](/demo) are separate
static guided examples. They are useful for learning what Resurgam records,
but they cannot collect a target, open your local case, or replace the private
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

## Seven views

| View | Question it answers |
| --- | --- |
| Overview | What is in this case, by count and type, including subjects, claims, and coverage states? |
| Graph | Which entity snapshots are connected, and what does the evidence history say about the stable subject behind a selected node? |
| Investigation | What goal and policy bound the current plan, what is complete, what is ready or retryable, what is blocked/unavailable/unsupported, and which exact capability calls come next? |
| Artifacts | What bytes and analysis results are attached, which npm/Python, container, or mobile metadata was recovered, which infrastructure leads connect outward, which gaps remain, and which tools ran? |
| Release comparisons | Which fields changed between two exact analysed artifacts, what evidence supports each delta, and which coverage or verification gates remain unknown? |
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

The **Investigation** view is the control-plane readout. It projects the
current request, case or subject target, contact policy, step budgets,
compatible completed coverage, explicit unknowns, and registry-bound next
actions. Each action names the provider, exact tool/version/mode, risk class,
approval requirement, fixed limits/scope, command, and call fingerprint. The
request and plan digests make it clear which approved question and case
snapshot the queue belongs to. A partial fixed-profile result is shown as
blocked instead of being proposed forever; transient failures can be shown as
retryable up to their registered attempt bound. Unsupported package forms,
missing providers, policy omissions, and entity kinds with no route remain
visible rather than being presented as clean results.

This view cannot run the queue. Use `resurgam investigate plan`, then invoke
`resurgam investigate run --plan-digest DIGEST` while repeating the exact goal,
target, allowlists, policy, and plan-budget flags; add the required network
permission only after review. An action card's collector command is review
metadata, while analyser commands are deferred work—it is not a substitute for
the coordinator's digest-gated run. There is deliberately no browser execution
API.

When a supported native string or iOS ATS declaration contains a canonical
public-looking URL/domain, the artifact card adds **Recovered infrastructure**.
Known local/reserved forms are rejected, but this does not prove public DNS
delegation. Each row shows the recovered value, exact source type/location,
candidate status, collection coverage, uncertainty, a copyable DNS-only
`artifact pivot-plan` command, and up to 16 connected
domain/IP/web-service/TLS-certificate records. The local API
projection strips URL user information, query strings, and fragments before a
value reaches the browser. It retains the URL path, which can itself contain
sensitive identifiers. The panel does not expose raw analyser documents or
graph properties, but this sanitisation is not a promise that displayed case
data is non-sensitive.

The panel is intentionally read-only. Run the suggested plan in the CLI,
inspect its risk and limits, approve the exact digest with `artifact pivot-run`,
then refresh the dashboard. The Artifact card can display any matching
domain-capability coverage, including a legacy standalone collection; inspect
its status, timestamps, and gaps to see what that record declared. Run
`artifact pivot-plan` to see whether exact fingerprints make the current pivot
profile satisfied, retryable, or blocked. It does not prove the artifact used
that endpoint, that results were returned, or that an observed CDN address is
the private backend.

The package summary reports what npm/Python metadata declared. It does not
assert that a dependency or framework ran, was deployed, or is vulnerable.
Likewise, container ports/commands and mobile URL schemes/security material are
shipped metadata or structure, not observed runtime behaviour or validation.

The **Release comparisons** view is populated by `resurgam artifact compare`.
It shows exact baseline/candidate and analysis digests, treats the analyst's
free-text question as non-adjudicated context, and separates observed deltas
from coverage. A partial or unavailable dimension cannot support an absence
claim. The independent-behaviour gate remains `not run` until a compatible
differential execution result is explicitly attached; a static zero-delta
result is not safety or behavioural equivalence. The current view is a release
review, not a typed policy-decision engine. Follow the
[release-comparison tutorial](/docs/release-comparison) for a real example.

## Open a subject dossier

Open **Graph**, then select a node in the relationship map or its row in the
node list. The panel beside the list loads a dossier with five bounded views of
that identity:

1. **Stable subject** — the canonical kind and key shared by every linked
   entity snapshot.
2. **Latest observed facts** — timestamped claims with their basis and linked
   evidence count.
3. **Observed changes** — predicates for which recorded captures contain more
   than one value.
4. **Coverage & known gaps** — the capability attempted, its declared scope,
   status, evidence, and explicit gaps.
5. **Evidence timeline** — the collector observations supporting those claims
   and coverage records.

The selected graph node is an immutable entity snapshot. If later evidence
changes its properties, Resurgam may create a different snapshot while keeping
both linked to the same stable subject. It does not overwrite the earlier
claim. A changed value is an observed change, not automatically a
contradiction; the dashboard does not resolve conflicts or infer a cause.

Coverage is bounded to the scope shown in each record. `complete` means that
declared scope completed, not that every possible surface of the subject was
examined. `partial`, `failed`, `unavailable`, and `not-applicable` preserve
other outcomes and gaps. If the dossier says **No coverage recorded**, read it
literally: no applicable coverage record is in the case. It is never evidence
that a technology, service, vulnerability, route, or other property is absent.

To add another point to the evidence timeline, stop the dashboard and repeat
the same authorised, bounded collection command later, then relaunch it. This
is a second one-shot capture; Resurgam does not schedule or continuously
monitor the target.

## Projection, not authority

The visual graph selects at most 42 nodes for readability. API responses are
also bounded and paginated. This does not delete or weaken the case: use
`resurgam graph export` for the compatible deterministic graph representation.
To include the history-bearing knowledge layer, use:

```bash
resurgam graph export \
  --case CASE \
  --output case-with-history.json \
  --with-knowledge
```

That export retains the compatible graph fields and adds a top-level
`knowledge` document containing stable subjects, subject-to-snapshot links,
timestamped claims and their evidence links, and coverage records.

## Why this stays local

Case projections can contain proprietary logic, public-source snapshots,
findings, target strings, and other sensitive material. The dashboard excludes
raw artifact bytes, private stored paths, raw collector bodies, and arbitrary
analysis files, but displayed semantic data may still be sensitive.

Do not put the dashboard behind a proxy or tunnel and do not expose it on a
network. GitHub Pages publishes only the separate static documentation app; it
never receives a case database, launch token, artifact, or dashboard API.
Recovered paths and other projected facts remain inside the local,
token-bound dashboard unless the operator deliberately exports or shares them.

## Read-only means read-only

The dashboard cannot collect, analyse, start Ghidra, run agents, execute
targets, edit findings, or mutate a case. Use the CLI for those explicit
operations and refresh the view afterward. It also does not poll a target,
generate diffs on a schedule, or decide which of two differing observations is
correct.
