# Resurgam dashboard

The dashboard is a case-read-only React and TypeScript analyst workbench. It is served by the
process started with `resurgam dashboard --case CASE`; the browser does not read SQLite,
artifacts, or analysis directories directly.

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

Case projections use versioned, case-scoped `GET` routes. There is one explicit `POST` route for
optional, no-tool AI explanation; it does not mutate the case:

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
| `/api/v1/cases/{slug}/analyses/{id}/ghidra/...` | Verified semantic functions, imports, strings, calls, decompilation, disassembly, CFG, p-code, and function-to-case context |
| `/api/v1/cases/{slug}/assistant/status` | Keyring/provider readiness without credential material |
| `/api/v1/cases/{slug}/assistant/context?view=...` | The labels and source IDs in the active bounded context; no provider call |
| `POST /api/v1/cases/{slug}/assistant/chat` | One explicit question over a server-resolved page/function descriptor and bounded alternating history |

List responses use opaque cursor pagination. Browser projections are allowlisted and exclude
private filesystem paths, artifact bytes, raw tool streams, and arbitrary analysis files. The
browser never accepts, stores, or transmits the provider key. Configure it with
`resurgam ai configure --provider openai`; the Python process retrieves it from the
operating-system keyring only for a submitted question. Page loads do not contact the provider.
Requests use a fixed HTTPS provider origin, no model tools, structured output, and `store: false`.
Every answer is rendered as plain text, maps only predeclared source IDs, is marked non-authoritative,
and is never written to findings or evidence. Case and analyser text is untrusted prompt data.

The default **Review summary** states the software-review question, prioritises unresolved assessed
findings, and presents the next decision path. Navigation uses analyst outcomes—what needs
attention, inspect code, what to do next, what changed, relationships, software, and evidence.
The always-visible **Ask Resurgam** rail describes what each page can answer before offering
suggested or free-form follow-ups.

The **Code evidence** workspace is a bounded, read-only review surface. It shows
verified decompilation, instruction listing, CFG, and p-code while joining the
selected function to Resurgam findings, observations, graph relationships, and
digest provenance. It intentionally provides no renaming, retyping, patching,
debugging, or arbitrary file access. Completed analyses may also show the
`resurgam ghidra open` handoff to Ghidra's native desktop CodeBrowser. The
installed native **Resurgam Results** provider displays the case's own findings,
graph records, evidence, claims, and coverage there. Its native Swing **Ask** tab follows the
active CodeBrowser function and launches the same assistant backend as a process-bound,
authenticated loopback helper. The helper, results snapshot, and assistant context are bound to
the exact artifact SHA-256 and analysis; the key remains in the OS keyring and is not passed to
Ghidra. Ghidra APIs resolve only
case-bound analysis and indexed function identifiers after manifest validation;
decompilation is capped and structured documents are paged. Subject dossiers are bounded and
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
