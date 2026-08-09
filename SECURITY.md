# Security policy

Resurgam has two security surfaces: it collects external technical-intelligence
data and parses supplied artifacts on the host, and it executes supported
reconstruction targets inside a Docker sandbox. Security reports about
collector destinations, redirects, credentials, case isolation, provenance,
artifact ingestion and parsing, graph or agent integrity, reconstruction
containment, dashboard API authentication or case isolation, browser rendering,
packaged frontend assets, path handling, resource limits, command construction,
or unsafe defaults are especially important.

## Supported versions

Before version 1.0, only the most recent published release and the current
development branch receive security fixes. Older alpha releases may be asked
to upgrade before a report is investigated.

## Reporting a vulnerability

Do not disclose a suspected vulnerability in a public issue.

If the repository exposes GitHub private vulnerability reporting, use
**Security → Report a vulnerability**. Otherwise, contact the repository owner
through a private channel they publish on their GitHub profile or repository.
Include:

- the affected Resurgam version or commit;
- the affected command, collector, agent, or execution backend;
- for dashboard reports, the affected route, request method, browser version,
  and whether the default loopback bind and packaged assets were used;
- the host platform and, for collectors, the collector name, version, mode,
  seed kind, and source endpoint;
- the case schema version when relevant;
- the smallest safe reproduction;
- the expected and observed security boundary; and
- any evidence of host, credential, filesystem, or artifact exposure.

Never include a token, private case database, raw sensitive response,
proprietary target program, secret, personal data, or embargoed finding in the
initial report. A maintainer may request a synthetic reproducer instead.

## Safe-use boundary

- Collect only public data you may lawfully access, use authenticated sources
  only with permission, and inspect only artifacts or software you own or are
  authorised to analyse.
- Current network collection is limited to system-resolver DNS; fixed-host
  OSV, GitHub release, and opt-in crt.sh queries; and an explicitly selected
  concrete domain's bounded HTTPS root. Certificate Transparency collection
  discloses the reviewed name to crt.sh but neither resolves nor contacts that
  domain. Resurgam does not crawl arbitrary websites, acquire remote artifacts,
  run Nmap or Naabu, or perform active scanning.
- Artifact-derived DNS/HTTPS-root pivots require the exact offline plan digest,
  which binds the artifact, full exported graph, complete coverage snapshot,
  recovered candidates, prior-action posture, collector profile, limits, and
  contact scope. The final transaction rechecks graph and coverage before case
  publication. That atomicity cannot undo DNS, TLS, or HTTP contact already
  made; concurrent local runners can both contact a target before one commit
  wins. Cases remain a trusted single-user boundary.
- A GitHub token can be read from a named environment variable and is not
  intentionally persisted, but Resurgam has no credential vault or general
  authenticated-collector approval system.
- Technical-intelligence cases are local, single-user files protected by host
  filesystem modes. They are not encrypted, multi-tenant, role-controlled,
  retention-managed, or backed by a tamper-evident event log. Graph exports are
  plaintext.
- The dashboard is a read-only convenience view over one local case. Its
  server binds to loopback, grants a freshly generated process-bound bearer
  token through the URL fragment, and serves packaged local assets and
  allowlisted `GET` APIs only. The browser consumes the fragment without
  storing the token in cookies or web storage. This is not remote-user
  authentication, TLS, tenant isolation, or protection from malicious software
  running as the same operating-system account. Do not put the dashboard behind
  a proxy, tunnel it, or change the bind address to expose it on a network.
- Dashboard projections omit raw artifact bytes, private stored paths, raw
  collector bodies, and arbitrary analyser files. For completed Ghidra runs,
  semantic routes first verify the immutable publication manifest and then
  expose only indexed, bounded functions, imports, strings, call edges,
  decompilation, CFG blocks, and p-code. These projections can contain secrets
  or proprietary logic. Displaying them in a browser does not make them public
  or sanitized.
- The dashboard cannot start collectors, agents, scanners, reconstruction
  targets, or Ghidra. Continue to use explicit CLI commands for mutations and
  execution; the local workbench is not the future Phase 12 administration or
  multi-user service boundary.
- A content digest establishes artifact identity, not safety, provenance truth,
  ownership, licence permission, or authority to analyse.
- `reconstruct --plan --case ... --artifact ...` is a read-only planning route,
  not target execution. It resolves only an artifact attached to the selected
  case, revalidates its content-addressed object and byte-derived metadata, and
  binds the current case-graph digest into a versioned request. It creates no
  probe, clone, verification result, published output, or graph fact.
- The planning request is path-free and does not accept a caller-selected target
  executable, target arguments, environment variables, known-good inputs, or an
  output path. The CLI reads the input schema from a stable non-symlink regular
  file, but records its bounded exact bytes and digest rather than its host path.
  Phase 5A accepts only newline-terminated `stdin_json` input and `stdout_json`
  output and records a mandatory Docker/`linux/amd64` policy for future
  execution plus `image_resolution_required: true`; it does not start or
  inspect Docker during planning. Future approval must bind an immutable image
  ID rather than trust a mutable tag.
- The case planner rejects schema keywords the current generator does not
  implement and preflights deterministic generated inputs against structural
  node and `max_stdin_bytes` limits. Unsupported, unsatisfiable, or
  multiplicatively explosive schema shapes fail before eligibility is `ready`.
- A `ready` case plan is an eligibility decision, not proof that the target is
  safe, implements the declared interface, has been reconstructed, or has been
  verified. The plan binds one case snapshot, artifact, schema, interface,
  budgets, and runner policy. Any later executor must reject a stale plan and
  revalidate every digest and policy immediately before use. Encrypted-target
  classification is not implemented, so the broader Phase 5 eligibility
  gate remains incomplete. The planner itself executes, publishes, and mutates
  no graph data, although opening an owned case may normalise private file
  permissions.
- Artifact identification, archive recognition, and the generic fallback
  inventory still parse untrusted bytes in the Resurgam host process. The
  case-attached ELF inventory uses the fail-closed Docker tool executor; it
  mounts a digest-verified copy read-only and never executes the ELF. Optional
  Ghidra analysis uses a separate fixed Docker profile with the input, adapter,
  request, and reviewed exporter mounted read-only. The Ghidra project and
  output remain on bounded tmpfs and only validated JSON documents return to
  the host.
  Use a disposable VM or dedicated lab for hostile artifacts or malware; a
  container is a hardening layer, not a malware-analysis guarantee.
- ZIP/TAR decomposition never writes archive member paths to the filesystem.
  Recursive traversal shares depth, entry, expanded-byte, root-ratio, and time
  budgets across layers, reserves attempted member bytes even when parsing
  fails, suppresses duplicate-digest work, and never executes children.
  Parser timeouts remain cooperative until archive parsing moves behind an
  isolated worker boundary.
- Docker is the production-intended backend, but a container is not a virtual
  machine or a malware-analysis guarantee. It protects supported target
  execution during observation/reconstruction and the isolated ELF/Ghidra
  analysis profiles; it does not wrap collectors, archive parsing, or generic
  host-side inventory.
- The local backend is not an isolation boundary. It is only for reviewed,
  trusted fixtures and requires explicit opt-in.
- The behavioural reconstruction scope excludes arbitrary malware, drivers,
  obfuscated applications, and programs with broad side effects. Recognition
  of a wider artifact format is not a claim of deep or safe analysis.
- Treat case databases, DNS results, raw API responses, graph exports,
  observations, strings, generated code, counterexamples, and supplied
  artifacts as sensitive. They can contain public-source snapshots, inputs,
  outputs, filesystem effects, or target-derived material. Fixed arguments
  and explicit environment values are hashed in reconstruction request
  provenance, but the target can still echo them into captured output.
- Do not pass credentials or secrets to a target unless exposure to the target
  and possible persistence in target-produced artifacts is acceptable.
- An OSV finding marked `confirmed` confirms that OSV returned an attributed
  published record; it does not establish that a case artifact is affected,
  reachable, or exploitable.
- A manually added `candidate` finding is an analyst research lead tied to
  stored evidence. It is not proof of novelty and must not be presented as a
  zero-day without the separate human review and disclosure process.
- The deterministic `public-surface` agent performs no network activity and
  reports informational DNS surface only. It does not establish ownership,
  vulnerability, or authorisation to scan.
- Active collection, model-driven agents, and automatic zero-day
  classification or disclosure are not implemented.

The detailed security assumptions and known limitations are documented in
[the threat model](docs/THREAT_MODEL.md). Public capability claims and operating
instructions are documented in the README and documentation site.
