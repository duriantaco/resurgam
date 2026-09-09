# Changelog

All notable changes to Resurgam will be documented in this file.

The format follows Keep a Changelog, and version numbers follow Semantic
Versioning. Before version 1.0, persisted formats remain explicitly versioned
but the Python and command-line APIs may change between minor releases.

## [Unreleased]

### Added

- Local, single-user SQLite technical-intelligence cases with content-derived
  entity, relationship, observation, and finding identifiers; foreign-key
  checked evidence links; transactions; summaries; and deterministic graph
  export.
- Content-addressed raw collector-payload retention and supplied-artifact
  storage with private filesystem modes, symlink rejection, bounded stable
  copies, and integrity verification.
- Typed seed-identifier normalisation and atomic validation and commit of
  collector batches.
- Passive system-resolver DNS collection, single-record OSV vulnerability
  retrieval, and public or token-authenticated GitHub release metadata
  collection.
- A fixed-host HTTPS collector client with TLS, default-port and redirect-host
  restrictions, time and response-byte limits, and strict JSON parsing.
- Dependency-free recognition of supplied native binaries, WebAssembly, DEX,
  APK/AAB, IPA, Python wheels, Java archives, common firmware files, and
  supported container archives.
- Bounded APK/AAB DEX and native-library layout, IPA bundle metadata, and
  Python wheel identity, dependency, and compatibility-tag inspection.
- A case-artifact bridge to the existing static inventory and optional Ghidra
  enrichment backend.
- Canonical digest-based artifact identity, filename-independent derived
  identification, a versioned typed analyser contract, and deterministic
  side-effect-free capability routing.
- Safe one-level and recursive ZIP/TAR decomposition that streams regular
  members directly into content-addressed storage, records hostile members,
  shares depth/count/attempted-byte/root-ratio/time budgets across layers,
  suppresses duplicate work by digest, and commits evidence-linked lineage.
- Immutable analysis publication below a result digest with canonical tree
  manifests, configuration-separated static/Ghidra results, bounded external-
  tool diagnostics, and graph-failure cleanup.
- A fixed Docker-only ELF inventory adapter with strict request/result schemas,
  exact read-only mounts, no caller-controlled command data, bounded streams,
  immutable image/input/configuration/plan receipts, verified cleanup, and
  retained evidence for receipt-bearing failures.
- A separately pinned Ghidra 12.1.2 image, safe checksum-verifying release
  extractor, fixed four-mount adapter/exporter profile, strict bounded document
  bundle, immutable tool receipts, safe materialisation, and a non-skippable
  owned-ELF CI integration job.
- Isolated Ghidra case and standalone CLI routes with exact request/plan/image/
  exporter binding, failed-run evidence, per-function partial-decompilation
  reporting, and image-ID-backed native-graph provenance.
- Native Ghidra desktop handoff: isolated runs now retain a bounded,
  digest-verified `program.gzf` through a disposable anonymous Docker volume;
  `resurgam ghidra open` verifies case evidence,
  imports it into a separate mutable 12.1.2 project, and launches the official
  desktop UI. A packaged Java/Swing extension adds a native, dockable
  **Resurgam Results** provider for findings, graph records, evidence, stable
  subjects, claims, coverage, and provenance, including CodeBrowser address
  navigation.
- A first-class, read-only **Code evidence** dashboard workspace for verified
  Ghidra functions, decompilation, bounded disassembly, CFG, and p-code, joined
  to Resurgam graph entities, assessed findings, cited observations, source
  document digests, and native desktop handoff. It deliberately omits editing,
  retyping, patching, debugging, and arbitrary analyser-file access.
- A task-oriented software-review home and navigation model that states the
  review question, prioritises unresolved assessed findings, and guides the
  analyst from claim to exact code to remaining uncertainty.
- An optional evidence-grounded **Ask Resurgam** panel for every review page,
  backed by an OS-keyring credential, fixed-host no-tool Responses API client,
  typed server-resolved context, strict structured output, mapped source IDs,
  bounded follow-up history, plain-text rendering, and no case mutation or
  automatic provider call.
- A native Swing **Ask** tab in the Ghidra extension that follows the active
  function, uses the same bounded assistant backend through an authenticated
  process-bound loopback helper, keeps the provider key out of Ghidra, binds
  results and context to the exact artifact SHA-256, and tears the helper down
  when the program changes.
- Deterministic native-analysis graph normalisation for functions, imports,
  strings, call edges, and control flow, with manifest-verified source files,
  per-object provenance, evidence links, hard graph bounds, and no behavioural
  evidence claims.
- Separate `static/`, optional `ghidra/`, and `receipts/` analysis namespaces,
  an installed-wheel analysis smoke, and an owned compiled-ELF Docker CI gate.
- A planning-only `reconstruct --plan --case CASE --artifact REF` route with
  strict versioned request, schema, interface, budget, policy, eligibility, and
  plan records; case/CAS integrity revalidation; deterministic plan digests;
  bounded schema parsing; and explicit `ready` or `not-applicable` decisions
  without target execution or case mutation.
- Planner hardening for canonical eligibility claims, exact private CAS modes,
  stable-descriptor identification, executable ELF entry/PIE checks, strict
  implemented schema keywords, and generated-input feasibility budgets.
- A real-repository wheel self-audit with a byte-for-byte member/source oracle,
  documented false-positive review and capability gaps, and an installed-wheel
  dashboard walkthrough.
- Connectivity-aware bounded graph selection that retains high-degree hubs,
  focused entities, and low-frequency relationship endpoints deterministically.
- Repeated-build package cleanup and an exact wheel-versus-source dashboard
  asset gate so removed hashed bundles cannot leak from setuptools' incremental
  build tree.
- Human-assessed finding creation and lookup tied to existing entity and
  observation evidence, with `candidate` as the conservative default.
- The deterministic, network-free `public-surface` agent, including input
  graph digests, versioned proposal payloads, evidence-linked informational
  findings, unknown-entity rejection, and idempotent no-change behaviour.
- `case`, `collect`, `artifact`, `graph`, `finding`, and `agent` CLI families
  with machine-readable output.
- A technical OSINT plan and expanded threat model separating the implemented
  local baseline from future multi-user, active, and model-driven controls.
- Least-privilege CI for lint, Python 3.11–3.14 tests, distribution smoke, and
  real Docker sandbox execution.
- Security reporting guidance and a documented sandbox threat model.
- Contributor and release-check instructions.
- A wheel-packaged, versioned `linux/amd64` sandbox builder with a
  digest-pinned Python base image.
- Atomic artifact publication, configuration-separated project identities,
  non-blocking writer locks, and pinned target digests.
- Immutable per-runner Docker image resolution, bounded `/tmp`, and verified
  container cleanup.
- Strict structured-JSON comparison that distinguishes booleans from numbers
  and rejects non-finite values.
- An opt-in Certificate Transparency collector that reads the public crt.sh
  index with two bounded queries, never contacts the domain, and publishes
  log-entry, issuing-authority, and recovered-name records as candidate
  infrastructure with coverage stating that issuance is not existence.
- Byte-reproducible CycloneDX 1.6 export of a case package graph, with case
  entity identifiers as component references, exact linked observation IDs,
  modes, and source URIs carried in namespaced properties without fabricating
  CycloneDX identity techniques or confidence, coverage records carried as
  annotations with their declared gaps, a digest-derived serial number, and an
  omitted metadata timestamp unless one is explicitly supplied.
- Supplied CycloneDX 1.4/1.5/1.6 import that recovers package identity from
  Package URLs through the same canonicalisation as manifest analysis, so
  imported and derived entity identifiers converge instead of forking the
  graph, and records everything as `asserted` claims with mandatory
  nothing-was-verified coverage gaps and rejection rather than truncation on
  every cap.
- `resurgam sbom export` and `resurgam sbom import` commands.
- A gap-driven investigation harness that reads the coverage ledger back: a
  per-subject account of which applicable capability is complete, partial,
  failed, unavailable, not applicable, or entirely absent, computed from a
  declarative capability matrix whose capability strings are drift-tested
  against the collectors that emit them.
- One immutable, registry-backed capability definition/call/outcome contract
  shared by case investigation and artifact infrastructure pivots. Bound calls
  fix the target, provider, tool version, mode, contact/risk class, approval
  requirement, limits, scope, command, and execution fingerprint before a
  planner can propose them.
- A strict investigation request with an analyst goal, optional exact subject
  target, capability/provider/provider-kind/risk allowlists, active/network
  policy, and total/network step budgets. Custom planners can only subset or
  reorder the canonical eligible calls; target expansion or call mutation is
  rejected.
- A pluggable `Planner` protocol with a shipped deterministic coverage-gap
  planner, producing bounded, digest-gated investigation plans that order
  absent before retryable failure and offline before network work; planner
  output is a plan, never evidence, and always passes registry, request, and
  digest validation before execution.
- A deterministic investigation report whose centrepiece is what is not known:
  every ready/retryable capability, fixed-profile block, unavailable provider,
  unsupported target, unrouted kind, and verbatim coverage gap with the
  coverage identifiers behind it, plus known counts, next actions, freshness,
  and digest provenance.
- `resurgam investigate plan`, `resurgam investigate run`, and
  `resurgam investigate report` commands. Runs reject stale plans instead of
  refreshing them, refuse network steps unless explicitly allowed, defer
  analyser steps with the command that performs them, commit successful
  collector batches in one transaction bound to the planned graph and complete
  coverage-snapshot digests, and record one `investigation.gap-driven-run`
  coverage record accounting for everything they did not do.
- Disclosure of entity kinds that have **no** capability route. The coverage
  ledger counts their entities and subjects, the count is inside the ledger
  digest, the report carries them under `unknown.unrouted_kinds` with a fixed
  explanation, and both `investigate plan` and `investigate report` print them,
  so an empty open-capability list can never be read as "everything is
  covered".
- Capabilities recorded `unavailable` are reported under
  `unknown.unavailable_capabilities` with their gaps. They remain deliberately
  unplanned — a provider that could not run would fail identically on a
  re-proposed step — but they are no longer invisible between `complete` and
  `absent`.
- A bounded read-only **Investigation** view in the packaged React dashboard,
  showing the default whole-case goal/policy, compatible completed work,
  blocked/unavailable/unsupported questions, registry-bound calls with exact
  tool profiles and fingerprints, and request/plan digests. The dashboard has
  no execution endpoint; approval and execution remain CLI-only.
- An opt-in `osv-package` collector that asks OSV which published advisories
  name a package identity or match an exact package-version identity, closing
  the loop between an artifact's dependency inventory and known
  vulnerabilities. Versionless package queries remain lead discovery; exact
  package-version queries map supported PURL ecosystems to OSV coordinates and
  match published advisory ranges. Both remain `candidate` findings because
  artifact presence, reachability, and exploitability are separate questions. Its
  `vulnerability` entities are identical to the ones the `osv` record collector
  produces for the same advisory, and separate `package` and `package-version`
  routes make the dependency surface visible to `resurgam investigate`.
- `BoundedHTTPClient.post_json`: a bounded canonical-JSON POST reusing every
  existing control, with the request body capped before anything is sent and a
  redirect on a request that carries a body refused rather than followed.

### Changed

- Investigation coverage now matches the registered capability profile by
  definition/call/execution fingerprints (with a strict metadata-compatible
  legacy path) and uses the latest compatible outcome, not the best status ever
  observed. Fixed-profile partial results become blocked, while transient
  failures receive only their registered bounded retries.
- Artifact-derived pivot approval now binds the graph, complete coverage
  snapshot, explicit prior-action posture, indicators, candidates, and exact
  capability calls. The committed publication retains the full approval
  preimage plus typed successful/failed outcomes and exact fingerprints;
  concurrent graph or coverage changes abort publication, transient failures
  are retry-bounded, and unchanged fixed-profile partial results are blocked
  instead of repeated.
- `resurgam sbom export` without `--output` now writes the document to stdout
  and the human summary, including every coverage gap, to stderr. Piping the
  document is unchanged; the gaps are no longer hidden by the default
  invocation. `--output` and `--json` behave as before.
- Dashboard and documentation lockfiles now use patched `nanoid` 3.3.18. The
  documentation audit continues to fail on every new high/critical advisory
  while narrowly recording Docusaurus's two no-fix, build-time `image-size`
  advisories; that exception verifies the exact advisory roots and dependency
  version and refuses ICNS/JPEG XL/HEIF documentation inputs.

- The former host-process Ghidra backend is retired and fails closed; callers
  can no longer select `analyzeHeadless`, `GHIDRA_HOME`, arbitrary scripts, or
  host-side Ghidra arguments.
- Product metadata and documentation now present the coordinated
  technical-OSINT and verified-reconstruction scopes.
- Technical-intelligence scope remains deliberately bounded: GitHub collection
  records first-page release metadata; OSV retrieves a published record rather
  than proving artifact applicability; mobile, firmware, and container support
  stops at bounded identification and archive metadata rather than deep
  platform analysis; and active collection, model-driven agents, and
  case-bound reconstruction execution, publication, and verification are not
  implemented. Case-bound request and eligibility planning is implemented, but
  a `ready` plan does not run or verify the target.
- Observation schema v2 hashes fixed arguments and explicit environment
  values instead of persisting them as plaintext.
- Docker aggregate statuses such as `137` remain exit codes unless Resurgam
  independently knows that its own timeout caused termination. Such statuses
  are marked ambiguous and cannot pass differential verification.

## [0.1.0] - 2026-07-31

### Added

- Fail-closed Docker observation runner and explicit unsafe local backend.
- Bounded capture of output, termination, replay stability, and filesystem
  effects.
- Deterministic structured-input generation, mutation, and integer-boundary
  refinement.
- Versioned Behaviour Evidence Graph and behavioural intermediate
  representation.
- Evidence-carrying arithmetic and decision-rule synthesis.
- Deterministic Python and pseudocode generation with source maps.
- Counterexample-guided reconstruction and differential verification.
- Dependency-light static binary inventory and optional Ghidra headless
  enrichment.
- Complete shipping-calculator reconstruction walkthrough.
