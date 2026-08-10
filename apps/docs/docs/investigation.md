---
title: Investigation coordinator
description: Turn a bounded analyst goal and the current case state into immutable capability calls, approve the exact plan, and keep unresolved work visible.
---

# Investigation coordinator

`resurgam investigate` is the control loop above Resurgam's analysers and
collectors. Give it a goal, an optional graph subject, and a contact policy. It
reads the case, decides which registered checks are still useful, and returns
an ordered plan that names the exact tool, version, mode, limits, scope, risk,
and approval requirement for every call.

It is not a shell-enabled agent and it does not let a planner invent a command.
The current runner executes registered **collectors** only. Registered analyser
work is shown in the plan but deferred to its printed CLI command.

## Start with a bounded request

The same request options are accepted by `plan`, `report`, and `run`:

```text
--goal TEXT
--target-kind KIND --target-key KEY
--allow-capability NAME       # repeatable
--allow-provider NAME         # repeatable
--allow-provider-kind KIND    # analyzer or collector; repeatable
--allow-risk-class CLASS      # repeatable
--deny-network
--allow-active
```

`--target-kind` and `--target-key` must be supplied together, and that exact
subject must already exist in the case graph. An empty capability, provider, or
risk allowlist means all registered values in that category; it never permits
an arbitrary value supplied by a planner. Active-risk routes remain excluded
unless `--allow-active` is present. There is no built-in active-risk route at
the time of writing, so the flag does not manufacture one.

Valid risk classes are `offline`, `resolver-query`, `third-party-api`,
`scope-expansion`, `direct-target`, `authenticated`, and `active`. A valid class
is only a policy filter; it does not add a capability definition that is absent
from the registry.

Planning has two independent budgets:

- `--max-steps` bounds the complete plan; the default is 64.
- `--max-network-steps` bounds calls that leave the host; the default is 16
  and zero is valid.

`--deny-network` removes every network-requiring call from the proposed plan.
Without it, network calls may be **proposed**, but they are still marked as
approval-required and are not executed unless `run` also receives
`--allow-network`.

For example, this request asks one narrow question about one existing domain
subject and permits only the system-resolver route:

```bash
resurgam investigate plan \
  --case review \
  --goal "Resolve the selected domain without expanding scope" \
  --target-kind domain \
  --target-key example.test \
  --allow-capability dns.resolve-addresses \
  --allow-provider dns \
  --allow-risk-class resolver-query \
  --max-steps 1 \
  --max-network-steps 1
```

The request document and its digest are embedded in both the plan and report.
Policy, target, goal, and budget therefore cannot change between approval and
execution without changing the plan digest.

## One shared capability contract

Every coordinator route is an immutable `CapabilityDefinition`. The definition
fixes all execution-sensitive fields:

- capability and applicable subject kind;
- provider and provider kind (`analyzer` or `collector`);
- tool name, tool version, and observation mode;
- risk class, network requirement, and approval requirement;
- retry policy and maximum attempts;
- command template, limits, and contact scope.

Binding a definition to one case subject creates a `CapabilityCall`. The call
contains the rendered command, exact target, fixed limits and scope, its
definition digest, and an execution fingerprint. A planner may select and
order canonical calls, but it cannot alter the target, provider, tool version,
mode, risk, approval, command, limits, scope, or fingerprints. Such a plan is
rejected before execution.

Run records use typed `CapabilityOutcome` documents bound to the exact call
digest. Current executions report calls as `executed`, `failed`, `refused`,
`deferred`, or `skipped`; those run outcomes are distinct from the ledger
dispositions below.

## Status is not the same as disposition

A coverage **status** describes what a compatible provider run recorded:

| Status | Meaning |
| --- | --- |
| `complete` | The provider finished its declared scope. Any declared gaps still apply. |
| `partial` | The provider finished only part of its declared scope and named the omissions. |
| `failed` | The provider did not return a valid result; its failure is recorded as a gap. |
| `unavailable` | The provider could not run in that environment. |
| `not-applicable` | The registered route does not apply to this subject in the current graph. |
| `absent` | No compatible run exists. Nothing has performed this registered check. |

A **disposition** says what the coordinator can do next:

| Disposition | Coordinator decision |
| --- | --- |
| `ready` | No compatible run exists; emit the registered call. |
| `retryable` | A transient failure remains below the route's bounded attempt limit; emit the same registered call. |
| `blocked` | Repeating the fixed profile cannot make progress. Partial results and exhausted failures land here. Change scope, limits, or capability profile before retrying. |
| `satisfied` | A compatible run is complete for its declared scope. |
| `unavailable` | The check could not run in the recorded environment, so an identical call is not proposed. |
| `unsupported` | The provider does not support this target representation, so there is no valid call to propose. |
| `not-applicable` | Another registered route is the correct one, or this route does not apply. |

Only `ready` and `retryable` states become plan steps. `blocked`, `unavailable`,
`unsupported`, and unrouted entity kinds remain visible under `unknown`; they
must not be read as a clean result. `satisfied` and `not-applicable` are the
only dispositions that count toward a fully covered routed subject.

## Matching the current execution profile

Coordinator-run coverage carries the definition, call, and execution
fingerprints. It satisfies a route only when all three match the route that
would be issued now. Older coverage without those fields is accepted only when
its linked observation has the exact registered tool name, tool version, and
mode. Non-matching records are retained as `incompatible_coverage_ids`; they do
not silently satisfy the current route.

When several compatible records exist, the run with the latest `finished_at`
is the current status, with deterministic tie-breaking. Resurgam does **not**
keep the best status ever observed. This matters when a later retry fails after
an earlier success. Gap text and compatible coverage IDs remain available for
review instead of disappearing with the older run.

Each state exposes `last_finished_at` and a temporal basis. Network collection
is `historical`: it says what the provider returned at that retrieval time, not
what is true now. Offline analysis tied to immutable artifact bytes is
`artifact-bound`.

## Built-in investigation routes

| Subject kind | Capability | Provider | Risk/contact |
| --- | --- | --- | --- |
| `artifact` | `analysis.resurgam.static` | `resurgam.static` analyser | offline |
| `domain` | `certificate.transparency-enumeration` | `certificate-transparency` collector | scope expansion through `crt.sh` |
| `domain` | `dns.resolve-addresses` | `dns` collector | system-resolver query |
| `package` | `vulnerability.osv-package-query` | `osv-package` collector | third-party API |
| `package-version` | `vulnerability.osv-package-version-query` | `osv-package` collector | third-party API |
| `repository` | `release.github-metadata` | `github-releases` collector | third-party API |
| `vulnerability` | `vulnerability.osv-record` | `osv` collector | third-party API |

The package routes require Package URLs. Supported types are `npm`, `pypi`,
`cargo`, `golang`, `maven`, `gem`, and `nuget`. An unsupported PURL is reported
with disposition `unsupported`, not sent upstream and not treated as covered.

The `package` route performs versionless advisory discovery and keeps findings
as candidates. The `package-version` route sends the exact versioned PURL to
OSV and creates an `affects` relationship for OSV's exact version match, but
the finding remains a candidate because artifact presence, reachability,
exploitability, and remediation are separate questions. When a package has a
linked exact `package-version` subject, the versionless route is marked
`not-applicable` as superseded and the exact route is planned instead.

Entity kinds without a registered route produce no invented action. They are
counted under `unknown.unrouted_kinds`, included in the ledger digest, and
printed by both `plan` and `report`:

```text
Unrouted:    2 entity kinds have no built-in capability
  [unrouted] package-manifest: 1 entities, 1 subjects — nothing examined them
  [unrouted] technology: 2 entities, 2 subjects — nothing examined them
```

## Plan, approve, run, report

```text
resurgam investigate plan   --case CASE [REQUEST OPTIONS] [--json]
resurgam investigate run    --case CASE --plan-digest SHA256 \
                            [REQUEST OPTIONS] [--allow-network] \
                            [--max-steps N] [--plan-max-steps N] \
                            [--plan-max-network-steps N] [--json]
resurgam investigate report --case CASE [REQUEST OPTIONS] \
                            [--output FILE] [--json]
```

### 1. Plan

`plan` reads the graph and coverage records from one case snapshot, computes
the ledger, applies the request policy and budgets, and prints the exact calls
plus the plan digest. It does not collect or write anything.

Every step shows its provider, provider kind, tool and version, mode, risk
class, approval flag, execution fingerprint, limits, contact scope, and command
in JSON output. The plan also counts calls omitted by policy, by a custom
planner, and by budget.

### 2. Approve and run

Pass the exact digest back to `run` and repeat the request that produced it:

```bash
resurgam investigate run \
  --case review \
  --plan-digest SHA256_FROM_PLAN \
  --goal "Resolve the selected domain without expanding scope" \
  --target-kind domain \
  --target-key example.test \
  --allow-capability dns.resolve-addresses \
  --allow-provider dns \
  --allow-risk-class resolver-query \
  --plan-max-steps 1 \
  --plan-max-network-steps 1 \
  --max-steps 1 \
  --allow-network
```

`run` rebuilds the ledger and canonical plan from current case state. A changed
case, request, profile, or budget produces a different digest and is refused;
the tool never refreshes approval automatically. The final commit checks both
the planned graph digest and the complete coverage-snapshot digest, so a
concurrent graph or coverage change aborts the transaction.

That atomicity protects case publication, not external side effects. A
concurrent write can reject the final commit after an approved DNS or public-
source request already occurred; the contact cannot be rolled back.

On `run`, `--plan-max-steps` and `--plan-max-network-steps` must match the
planning budgets. `run --max-steps` is a separate execution bound, defaulting
to 8 and capped at 64; runnable calls beyond it are recorded as `skipped`.
Network calls are recorded as `refused` unless `--allow-network` is supplied.
`--deny-network` and `--allow-network` are contradictory and rejected.

Authenticated GitHub investigation is not registered. Although the installed
help reserves `--github-token-env`, supplying it to `investigate run` is
rejected; use the approved public `github-releases` route. This does not affect
the separate explicit `resurgam collect` command.

### 3. Run analysers explicitly

The investigation runner currently executes collectors, not analysers. An
artifact static-analysis call appears under `deferred`, along with the exact
`resurgam artifact analyse` command. Run that command separately, then plan
again. The next ledger will recognise its compatible analyser coverage.

### 4. Report

```bash
resurgam investigate report --case review --output report.json
```

The deterministic report contains:

- `known`: routed subjects, complete capabilities, and graph/coverage counts;
- `unknown`: ready and retryable calls, blocked, unavailable and unsupported
  states, unrouted kinds, incompatible profile IDs, and every recorded gap;
- `next_actions`: the request, omission counts, and canonical plan steps;
- `provenance`: graph, coverage-snapshot, ledger, and plan digests plus
  observation tool/version/mode counts.

The run commits successful collector batches, failed-attempt accounting, and
the harness batch in one transaction. It writes one
`investigation.gap-driven-run` coverage record for the run itself; that record
is `partial` if any approved work was deferred, refused, failed, or skipped. A
collector failure also creates a fingerprinted failed-attempt record for that
exact target and call so bounded retry policy can work on the next plan. The
harness record is accounting for orchestration, not a claim about the target.

## Read-only dashboard

Launch `resurgam dashboard --case CASE` and open **Investigation** to inspect the
current case-wide request, answered and open questions, blocked/unavailable/
unsupported states, ordered calls, tool profiles, risk and approval fields,
omission counts, and request/plan digests.

The dashboard route is GET/HEAD-only. It does not approve or execute work, and
it currently renders the default case-wide request rather than accepting
custom request flags. Planning with a custom goal or target and all execution
remain CLI operations.

## Planner extension point

`build_case_investigation_plan` accepts an implementation of:

```python
class Planner(Protocol):
    name: str
    version: str

    def propose(
        self,
        ledger: CoverageLedger,
        graph: Mapping[str, Any],
        request: InvestigationRequest,
    ) -> tuple[InvestigationStep, ...]: ...
```

The built-in `CoverageGapPlanner` is deterministic. A custom or model-driven
planner may return a subset or different ordering of the canonical calls
allowed by the request. Resurgam validates every returned step against the
registry, target, open ledger state, and request before budgeting it. The
planner cannot expand scope or turn its proposal into a finding, claim, or
coverage record.

## Related

- [Technical OSINT](/docs/technical-osint) — what each collector observes and
  what remains unknown.
- [Artifact analysis](/docs/artifact-analysis) — the analyser behind deferred
  artifact calls.
- [Safety](/docs/safety) — contact and approval boundaries.
