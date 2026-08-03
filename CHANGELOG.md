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

### Changed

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
