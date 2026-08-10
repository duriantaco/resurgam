# Resurgam dashboard

The dashboard is a read-only React and TypeScript analyst workbench. It is served by the
process started with `resurgam dashboard --case CASE`; it does not read SQLite, artifacts, or
analysis directories directly.

## Development

The supported runtime is Node.js 20.19 or newer.

```bash
npm ci
npm run dev
```

For development, Vite proxies `/api` to `http://127.0.0.1:8765`. Override that loopback target
with `RESURGAM_DASHBOARD_API_PROXY` when the Python server uses another port.

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

The production build writes hashed assets to `../../resurgam/dashboard/assets` for Python
packaging. There are no CDN resources, telemetry calls, or active-operation controls.

## Browser contract

The Python launcher opens `/?case={slug}#token={token}`. The app accepts only a 43-character
base64url launch token, removes it from browser history immediately, and retains it in memory
only. Every API request sends the token as a bearer credential to the same origin.

The versioned, case-scoped API is GET-only:

| Route | Dashboard projection |
| --- | --- |
| `/api/v1/cases/{slug}` | Case summary and counts |
| `/api/v1/cases/{slug}/graph` | Bounded overview or one-hop focused neighborhood |
| `/api/v1/cases/{slug}/investigation` | Bounded goal/target/policy, answered/open/blocked/unavailable/unsupported questions, unrouted entity types, call-profile excerpts, ordered next actions, and request/plan identity |
| `/api/v1/cases/{slug}/entities/{id}/dossier` | Stable subject identity, latest claims, observed changes, declared coverage/gaps, and evidence history for one entity snapshot |
| `/api/v1/cases/{slug}/artifacts` | Content-addressed artifact summaries |
| `/api/v1/cases/{slug}/analyses` | Analyzer and Ghidra status summaries |
| `/api/v1/cases/{slug}/findings` | Assessed claims and evidence identifiers |
| `/api/v1/cases/{slug}/observations` | Collection provenance |
| `/api/v1/cases/{slug}/tool-runs` | Bounded execution receipts |
| `/api/v1/cases/{slug}/analyses/{id}/ghidra/...` | Verified semantic functions, imports, strings, calls, decompilation, CFG, and p-code |

List responses use opaque cursor pagination. Browser projections are allowlisted and exclude
private filesystem paths, artifact bytes, raw tool streams, and arbitrary analysis files. Ghidra
views resolve only case-bound analysis and indexed function identifiers after manifest validation;
decompilation is capped and the structured documents are paged. Subject dossiers are bounded and
redact non-display-safe entity properties; missing coverage is not represented as evidence of
absence, and differing recorded values are not automatically treated as contradictions.

The Investigation view is a read-only projection of the current case graph, request, and compatible
coverage ledger. It makes the planner's ordered suggestions visible but deliberately exposes no
execution endpoint or run control. Each proposed call shows its registered tool/version/mode,
contact and risk class, approval requirement, bounded command/limits/scope rendering, and execution
fingerprint. The fingerprint binds the full call; the browser rendering is not an approval
preimage, so use CLI JSON when reviewing the complete command, limits, and scope. A missing next
action is not presented as a clean result: the response counts blocked, unavailable, unsupported,
policy-omitted, and unrouted work. Bounded record-list omissions are flagged; per-field renderings
remain excerpts rather than a claim that the full value is displayed.
