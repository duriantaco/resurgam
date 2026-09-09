# Resurgam threat model

Resurgam currently has three implemented alpha surfaces:

- A Docker-backed reconstruction boundary for deterministic Linux x86-64
  command-line programs with JSON-compatible inputs and outputs
- A local, single-user technical-intelligence case store with bounded passive
  collectors, supplied-artifact ingestion and static analysis, and one
  deterministic graph-review agent
- A loopback-only analyst workbench that projects one selected local case to
  packaged React assets and accepts bounded, explicit software intake,
  inspection, comparison, supplied-report import, and review actions, with a
  separate no-tool assistant for source-cited explanation requests

Multi-user isolation, general authenticated collection, active scanning,
arbitrary website collection, remote artifact acquisition, and autonomous
model-driven or tool-using agents are not implemented security boundaries.

## Security objectives

- Keep untrusted targets and collected content from controlling the host.
- Keep collection within a recorded legal and technical scope.
- Preserve the integrity, provenance, confidentiality, and access labels of
  case evidence.
- Prevent secrets, private artifacts, personal data, and embargoed findings
  from leaking through logs, model prompts, reports, or exports.
- Keep observed facts, third-party assertions, inferences, and analyst
  conclusions distinguishable.
- Fail closed when scope, identity, provenance, or containment cannot be
  established.

## Assets to protect

- Host files and credentials outside the declared analysis workspace
- The host network and services reachable from it
- Other host processes
- Integrity and provenance of observations and generated artifacts
- Availability of the host running repeated probes
- Authenticated collector credentials and owner inventories
- Case authorisations, access labels, source captures, and audit records
- Private mobile applications, firmware, binaries, repositories, and reports
- Personal data and sensitive technical contacts collected for a valid case
- Secret candidates and credentials discovered inside artifacts
- Embargoed vulnerability research and coordinated-disclosure communications
- The dashboard launch token and integrity of the case projection shown to the
  analyst
- Model-provider API keys held by the operating-system keyring and the bounded
  case context intentionally disclosed by an analyst question

Analysis artifacts are not confidentiality-neutral. Raw fixed arguments and
explicit environment values are hashed in request provenance, but probe
inputs, outputs, filesystem effects, strings, counterexamples, and generated
code can still contain sensitive target-derived data.

## Implemented reconstruction boundary

### Trust boundaries

The user, the Resurgam installation, its configuration, the selected sandbox
image, and the Docker daemon are trusted. The analysed target and its outputs
are untrusted within the documented first-release scope.

Case-attached ELF inventory and optional Ghidra enrichment use separate typed
Docker tool profiles. The inventory profile mounts the input, reviewed
adapter, and strict request as copied, rehashed, read-only files. The Ghidra
profile adds exactly one reviewed exporter mount and fixes both the image
version and in-container launcher path. It writes its project and semantic
results only to bounded tmpfs and returns a strict, bounded JSON document
bundle. One size-limited native GZF crosses the stopped-container boundary via
an anonymous Docker-managed volume. The old host-process analysis backend is
retired and fails closed. Native desktop inspection is a distinct,
operator-requested handoff after analysis; it is not part of the containerized
analysis boundary.

### Case-bound reconstruction planning

Phase 5A adds a host-side, read-only planner before any case-bound execution
boundary. `reconstruct --plan --case CASE --artifact REF` accepts only a digest,
`sha256:` URI, or entity identifier that resolves to exactly one artifact in
the selected case. It opens the existing content-addressed store without
creating directories, rejects missing, linked, writable, non-regular, symlinked,
or digest-mismatched objects, re-identifies the exact bytes, and compares the
byte-derived format, architecture, size, stored location, and identification
record with the case entity. An artifact path is never accepted as the target
reference.

The schema path is a CLI input, not part of the persisted request. The planner
opens it without following symlinks, requires a stable regular file of at most
1 MiB, preserves its exact UTF-8 bytes and SHA-256, rejects duplicate JSON keys,
and limits the parsed schema to depth 32, 20,000 entries, bounded keys and
strings, and Resurgam's supported JSON Schema subset. Versioned request records
reject missing or unknown fields, unsupported schema versions, and nested digest
drift. Unknown semantic keywords are rejected rather than ignored. A bounded
preflight proves the deterministic required-field and all-declared-field
representatives fit the generated-node and stdin-byte budgets; unsatisfiable
integer ranges and explosive nested collection minima fail closed.

The first case-bound interface is fixed to newline-terminated `stdin_json` input
and `stdout_json` output. Planning rejects caller-selected target paths,
arguments, environment values, output locations, known-good inputs, local
execution, and alternate transports. It records a reviewed Docker,
`linux/amd64`, network-disabled, read-only-root policy and bounded probe budgets
for a future executor, including `image_resolution_required: true`, but it does
not resolve an image or invoke Docker. A future approval/execution contract must
bind the resolved immutable image ID, not merely re-resolve a mutable tag.

The deterministic plan digest binds the case graph snapshot, artifact identity,
exact schema, interface, budgets, and runner policy. Identification and ELF
eligibility are derived through one bounded, digest-verified file descriptor;
private CAS modes and final path identity are revalidated. Planning does not
execute a target, start a subprocess, write a clone, publish output, or mutate
the case. Opening an owned case may still normalise its filesystem permissions.
Its `ready` state means only that the bytes pass the current ELF/x86-64/header/
executable-entry checks; it does not establish that the program implements the
declared interface, is safe, or has passed reconstruction or independent
verification. Encrypted-target classification is not implemented.

A case graph can change after a plan is returned. Any future executor must treat
the plan as stale unless it reopens the same case, verifies the current graph
and artifact against every bound digest, revalidates the contract and isolation
policy, and performs those checks immediately before execution. The planning
command itself confers no authority to execute the artifact.

### Docker controls

The Docker runner:

- constructs an argument vector without a shell;
- copies and mounts only the target, not its containing directory;
- disables external container networking with `--network none`;
- uses a read-only container root filesystem;
- drops all Linux capabilities;
- enables `no-new-privileges`;
- relies on Docker's default seccomp profile;
- runs as a non-root numeric user;
- bounds CPU, memory, process count, open files, individual file size, output,
  and wall-clock time;
- supplies a bounded, non-executable writable `/tmp`;
- supplies an empty target environment except for explicitly requested values;
- resolves the configured image tag once to an immutable local image ID and
  records that ID;
- verifies container removal after both normal runs and timeouts; and
- gives the target one disposable writable work directory.

The Ghidra tool profile does not give the analyser a writable host directory.
Its four bind mounts are read-only, and the adapter revalidates input/exporter
identity, installed Ghidra version, every output file, indexed reference, JSON
shape, and byte/count/path bounds before host materialisation. Its immutable
receipt records the resolved image ID, fixed profile, request, analyser
metadata, limits, input, adapter, exporter-bound configuration, and semantic
output digest. On success Docker stops but does not automatically remove the
container: Resurgam verifies its run label and immutable container ID, copies
only the fixed `program.gzf` path from its anonymous output volume, checks the
copied file against the adapter's bounded size and SHA-256 record, and then
verifies forced cleanup of both container and anonymous volume. No writable
host path is mounted.

`resurgam ghidra open` re-verifies the immutable publication and GZF, requires
the recorded Ghidra version, imports into a separate mutable project with
`-noanalysis`, writes a bounded snapshot of the case graph and knowledge model,
and starts the official `ghidraRun` launcher with that snapshot's SHA-256 and
the non-secret case, analysis, package-root, workspace, Python, and artifact
identities needed by the optional assistant. The native Java/Swing provider
resolves only the fixed snapshot beside the active project, verifies both its
digest and the active program's executable SHA-256 before parsing, and links
eligible records back to Ghidra program addresses. Its **Ask** tab starts the
same loopback assistant server as a child process, validates one canonical
readiness record and 256-bit bearer token, fixes requests to that loopback
origin, and destroys the helper when the program changes or the provider is
disposed. The provider key is retrieved by that Python child from the OS
keyring; it is never included in the Ghidra environment or Java request. A
later Ghidra launch without the Resurgam command falls
back to the adjacent digest sidecar. This intentionally moves packed-program
and snapshot parsing into the trusted host Ghidra installation and is therefore
unsuitable for hostile artifacts outside a disposable VM or lab. The mutable
project, snapshot, and sidecar are convenience workspace state, not evidence.

Every release must exercise an owned fixture through this real Docker path.
Argument-vector unit tests alone are not sufficient evidence that the runtime
boundary works.

### Known limitations

- Linux containers share the host kernel. Docker Desktop normally adds a VM on
  macOS, but that does not make the container a malware-analysis appliance.
- `--network none` still permits container loopback communication.
- The writable work directory is a host bind mount. Snapshot limits bound what
  Resurgam accepts and records, but they are not a live filesystem quota and do
  not prevent all temporary host-disk pressure during execution.
- Docker's aggregate exit status cannot always distinguish an explicit
  `128 + signal` exit from termination by that signal. Resurgam retains
  non-timeout statuses as exit codes instead of inventing a signal, marks them
  ambiguous, and refuses to count ambiguous cases as equivalent.
- OOM status is unavailable for automatically removed containers.
- Environment-variable reads and syscall summaries are currently unavailable.
- Resource limits reduce denial-of-service risk; they do not eliminate kernel,
  runtime, Docker daemon, microarchitectural, or resource-exhaustion attacks.
- A custom mutable image tag can change between commands. Within one runner,
  Resurgam resolves it to an exact image ID before the first probe. The
  packaged default is versioned and its base image is digest-pinned.
- Ghidra, Docker, the host kernel, and the Python runtime have their own
  vulnerability and update lifecycles.

### Explicitly unsafe local backend

The local backend applies available process limits and scrubs the inherited
environment, but the target can still access the host filesystem and network.
It must never be used for an unknown or untrusted target. Both
`backend=local` and an explicit acknowledgement are required to select it.

### Operational guidance

- Use a dedicated analysis host or VM for higher-risk authorised targets.
- Keep Docker, the host kernel, Python, Ghidra, and the sandbox image patched.
- Pull or build the expected `linux/amd64` sandbox image before analysis and
  verify its digest.
- Build the separately versioned Ghidra image with
  `resurgam sandbox ghidra-build`; review the retained upstream `LICENSE`,
  `licenses/`, `GPL/`, and `bom.json` material.
- Do not mount Docker credentials, cloud credentials, SSH agents, or unrelated
  source trees into the target container.
- Protect `.resurgam` workspaces and exported reports like source captures.
- Delete disposable analysis workspaces according to the target owner's data
  retention policy.
- Stop analysis if a target falls outside the documented deterministic CLI
  scope.

## Implemented local technical-intelligence boundary

### Trust and deployment model

The current case system is a local, single-user tool. It trusts the operating
system account, the Resurgam installation, Python, SQLite, selected host
analysis tools, and the user who chooses seeds, credentials, and supplied
files. Public sources, DNS answers, API responses, supplied artifacts, and
their metadata are untrusted.

The case store is not a service or tenant boundary. It has no login, role-based
access control, encryption at rest, credential vault, legal-hold mechanism, or
cross-user policy engine. Filesystem permissions protect only against other
accounts to the extent that the host operating system and parent directories
enforce them.

### Local case and evidence controls

The current implementation:

- Creates case and artifact directories with mode `0700`
- Creates the SQLite database with mode `0600`
- Publishes raw payloads and content-addressed artifact objects with mode
  `0400`
- Publishes analyser output trees by result digest with files at `0400`,
  directories at `0500`, canonical manifests, and configuration-separated
  paths
- Rejects symlink case roots, artifact-store roots, and supplied artifact
  paths
- Accepts only a stable regular file for supplied-artifact ingestion, applies
  a configurable size limit while copying, and rejects source mutation
- Uses content-derived identifiers, strict JSON-compatible properties, SQLite
  foreign keys, transactions, and deterministic graph export
- Links entities, relationships, and findings to observation evidence
- Requires manually added findings to reference entities and observations
  already present in the case; the default status and severity are
  `candidate` and `informational`
- Retains raw collector or derived payload digests, source URIs, timestamps,
  modes, and collector or agent versions

These controls protect integrity and reproducibility on one trusted local
account. They do not provide an append-only audit log, encrypted deletion,
multi-user confidentiality, or proof that an upstream assertion is correct.

### Local analyst workflow and contextual assistant

`resurgam dashboard --case CASE` starts an ephemeral HTTP server for one
validated case. `resurgam dashboard --new-case NAME` creates a case and opens
the guided Start screen. The server binds to loopback and serves the packaged
frontend and versioned, allowlisted case projections. Read projections use
`GET`; selected-case workflow `POST` routes accept explicit local actions.
The separate `POST /assistant/chat` route can call the configured model but
cannot write case state or invoke workflow actions. The service does not expose a
general filesystem route, SQLite connection, raw artifact store, collector
body store, or analyser-output directory to the browser. Lists and graph
neighbourhoods use fixed maximum page sizes and opaque cursors.

Under `/api/v1/cases/CASE/workflow`, the mutation routes are limited to:

- `/upload`: raw file bytes, one percent-encoded basename of at most 240 UTF-8
  bytes, and a 32 MiB file limit. The service snapshots a private temporary
  file into the existing content-addressed artifact store; supplied names
  never select a host path or remote URL. Upload allowance is reserved before
  ingestion, including failed or interrupted submissions, up to 128 submissions
  or 512 MiB per case. One upload body is admitted at a time per server.
- `/reports`: at most 4 MiB of CycloneDX or static capa JSON, a bounded basename,
  and one selected-case artifact ID. Reports share the artifact upload allowance
  and body-admission slot. No caller-selected scanner, command, or URL is accepted.
- `/jobs`: an existing selected-case artifact ID and one fixed action:
  `analyse`, `decompose`, or `compare`. Comparison additionally requires a
  distinct selected-case candidate artifact ID and uses a fixed question.
  These operations publish through the existing case APIs; they accept no
  arbitrary command, path, image, analyser configuration, or network target.
- `/jobs/ID/cancel`: cancellation of a queued check only. Running checks return
  a conflict and must finish; closing the dashboard cancels queued work while
  an active worker may still record its result. Unfinished records recovered
  after a process restart become `interrupted` and are not resumed automatically.
- `/reviews`: an existing artifact ID, `reviewed` or `follow-up`, and a note of
  at most 2,000 characters. Notes are analyst-authored workflow records, not
  evidence, assessed findings, or proof that software is safe.

Workflow requests validate bearer authority, selected case, Host, and Origin
before reading their bodies. They require one declared content type and
content length, reject transfer encoding and deferred bodies, apply a bounded
read timeout, and close the connection after each mutation request. JSON
actions are capped at 16 KiB and reject unknown fields and duplicate keys.
There is one serial worker and at most eight queued checks, 200 stored jobs,
and 500 stored reviews. GET responses retain active and recently finished
checks within 50 job records and the latest 100 reviews, with truncation flags.
Workflow history uses private `0700` directories and `0600` regular files,
symlink checks, atomic replacement with fsync, and an 8 MiB state-file bound.
An exclusive process lock prevents competing dashboard writers for one case;
it does not lock out independent CLI case operations or provide a multi-user
transaction or audit boundary. Reading an untouched workflow creates no
workflow files; recovering prior unfinished jobs at server startup can update
existing workflow history.

Report imports retain the supplied bytes and provenance and publish graph,
claim, coverage, and evidence-link changes in a transaction. A late dashboard
snapshot-limit rejection rolls those database changes back; reserved upload
allowances are not refunded. The browser and `integrations import` CLI use
4 MiB, depth-32 bounds, with at most 1,000 CycloneDX components or capa rules.
Both parse data on the host and never install or invoke Syft, capa, or another
scanner. The existing case-wide `sbom import` retains its separate configurable
limits and accepts optional `--artifact` association.

capa imports require current static-report metadata and an exact
`meta.sample.sha256` match to the selected artifact. Dynamic reports, unsupported
sample formats, malformed records, and ambiguous JSON fail import. Displayed
capabilities retain only names, namespaces, descriptions, static scopes, and
match counts; library and subscope helpers are omitted with an explicit count
and gap. Supported CycloneDX 1.4–1.6 inventories reject a conflicting root
SHA-256; absence of that digest is labelled `user-associated`. Matching a
supplied digest authenticates neither the producer nor its claims. Neither
format confirms component presence, runtime behavior, or software safety.

Authenticated `GET`/`HEAD` routes under `/artifacts/ID` return a bounded
`/integrations` projection and `/export?format=markdown|cyclonedx` downloads
limited to 8 MiB. Membership and evidence are filtered through the selected
artifact's own manifest and report links, without following another artifact's
shared package-version associations. Exports preserve evidence basis and gaps;
Markdown additionally includes only that artifact's saved review notes, labelled
as analyst assessments. Untrusted Markdown text is escaped. Raw report bodies,
capa rule source, and private storage paths are not exported. Read-only helper
sessions can read saved notes without acquiring workflow write authority.

Static inspection uses the existing fixed analysis profile with Ghidra
disabled. It can invoke the existing Docker inventory tool for supported
native inputs, but never executes the uploaded program. Archive inspection
uses the existing host parser at depth one with 1,000 entries, 32 MiB per
member, 64 MiB total expanded bytes, and a cooperative 30-second deadline.
Comparison reads the saved artifacts and analysis publications. None of these
workflow actions starts network collection or behavioral reconstruction.
Host parsing, cooperative timeouts, and per-case allowances retain the
limitations described elsewhere in this model; these are not global disk
quotas or a malware-analysis boundary.

The assistant receives a typed page name, an optional exact artifact ID for
software context, and, for code, an exact analysis and indexed function ID.
Selected software context excludes case-wide findings and includes only its
bound analyses; a selected code publication must match the artifact digest.
The native Ghidra assistant helper starts with workflow mutations disabled.
The assistant never accepts browser-supplied evidence text or a
filesystem path. The server resolves that descriptor through the same bounded
repository and manifest-verifying Ghidra readers as the visible page, builds
an explicit list of citable projections, and rejects mixed or unknown fields.
Requests require the process bearer token and same-origin/host checks, strict
duplicate-free JSON, a declared JSON content type, no transfer encoding, and a
64 KiB request bound. History must be an alternating user/assistant sequence
of no more than twelve messages and 24,000 characters. The total provider
context is capped at 192 KiB.

Each launch generates a 256-bit bearer token scoped to that server process.
The CLI places it in the browser URL fragment, which is not sent in the first
HTTP request. The React bootstrap consumes the fragment, removes it from the
visible URL/history entry, and retains it in memory and the tab's
`sessionStorage` for authenticated API requests. The storage key includes the
validated selected case; browser origin and tab session provide the remaining
storage scope. Reloading that case can reuse an existing launch token without
adding it to cookies, `localStorage`, query parameters, or history state. A new
valid fragment replaces the remembered token; an explicit malformed or
duplicate token is rejected and clears the remembered entry for that case.
Storage access failures are handled without preventing a fresh fragment launch,
but a blocked storage read cannot restore authority after a reload.

Session storage follows the browser's tab lifecycle and session-restore rules;
duplicating or restoring a tab may copy or retain its storage. Same-origin
scripts and extensions with sufficient access can read it. The token remains
bound to its server process and becomes unusable when that process ends. API
responses are non-cacheable. Refreshing or directly opening asset files does
not mint new authority or recover a token for another case or origin.

Case and analyser strings are untrusted display data. React renders them as
text; the workbench has no raw-HTML facility, third-party CDN asset, telemetry,
or browser-to-source network collector. The v1 UI shows summaries, bounded
graph records, artifacts and analyses, assessed findings, observations, and
tool-run receipts. It deliberately omits raw payload bodies, artifact bytes,
private stored paths, and arbitrary analyser files. The dashboard presents a
bounded, read-only Code evidence view and a native-desktop handoff rather than
an editable reverse-engineering environment or general analyser filesystem.
Semantic routes still resolve the exact case
analysis entity, recompute the immutable publication manifest, validate every
indexed document, reject links and special files, cap decompilation at 65,536
characters, and page disassembly, CFG, p-code, function, import, string, and call-graph
records. Clients never supply filesystem paths.

No provider request occurs during bootstrap, navigation, status checks, or
context previews. `resurgam ai configure --provider openai` reads the key
without echo and stores it through a positive-priority OS `keyring` backend.
The browser, URL fragment, case database, workspace, Ghidra project, and Ghidra
launch environment never receive the key. A submitted question uses a fixed
`api.openai.com:443` TLS connection, no tools or redirects, structured JSON
output, `store: false`, bounded time/bytes/tokens, and sanitised provider
errors. `store: false` does not override provider abuse-monitoring, account,
regional, or retention terms; those remain an operator data-processing
decision. Collected text is marked as untrusted evidence data in higher-priority
instructions. Returned citation IDs are accepted only if they map to a source
declared before the request. Answers render as plain text, are explicitly
non-authoritative, and are not persisted as observations, claims, findings, or
dispositions.

This design reduces accidental exposure; it is not a remote service security
boundary. Loopback does not defend against malicious processes running as the
same account, hostile browser extensions, a compromised browser, or an
operator forwarding the port. The bearer token is not a user identity, there
is no TLS, login, role model, multi-tenant policy, or remote deployment mode,
and the workbench must not be placed behind a proxy or tunnel. The API cannot
start collectors, model tools, agents, Ghidra, or target execution. The
assistant intentionally sends selected case projections to a third-party
provider after the analyst asks; source labels are a preview, not a complete
data-loss-prevention or sensitivity classifier. Collection, agents, Ghidra
launch, and target execution remain explicit CLI actions outside the dashboard
workflow. Only the fixed intake, report-import, inspection, comparison, note,
and queued-job cancellation routes above may mutate local state through the
browser.

### Implemented collectors

The system-resolver DNS collector normalises a supplied domain and records
current A and AAAA answers. It does not crawl the domain, connect to resolved
services, or establish ownership. Resolution is a blocking call governed by
the host resolver, including its timeout, caching, upstream choice, and DNS
privacy properties.

The OSV, GitHub release, and Certificate Transparency collectors use a bounded
HTTPS client restricted to fixed upstream hosts and the default HTTPS port. It
enforces a request timeout, response-size limit, restricted redirect
destinations, and strict JSON parsing. Certificate Transparency is opt-in and
issues two fixed-host crt.sh queries, one for the apex and one for its
subdomain wildcard. It discloses the reviewed name to crt.sh but neither
resolves nor contacts that domain; logged issuance is not evidence that a name
currently exists. These collectors do not provide a general URL fetcher or
arbitrary-site SSRF boundary.

The opt-in web-surface collector is the one current direct-target route. It
rejects wildcard and literal-IP seeds, rejects non-global resolved addresses,
pins HTTP connections to the validated address set, performs a separate
verified TLS probe, and retrieves only the HTTPS root plus at most ten
same-origin redirects. It records bounded metadata and a body digest rather
than retaining the body, and it does not fetch referenced resources or crawl
links. The system resolver call can disclose the name and follows host resolver
policy without a Resurgam-enforced wall-clock timeout.

Artifact-derived DNS/HTTPS-root pivots first produce an offline approval
document bound to the exact artifact, full exported graph, complete coverage
snapshot, bounded candidate projection, prior-action posture, collector
profile, limits, and contact scope. Execution revalidates that state before
contact and atomically rechecks graph and coverage before publishing the case
records. This protects case consistency, not network-effect atomicity: a
concurrent write can make publication fail after DNS/TLS/HTTP contact occurred,
and two local executors can both contact a target before a commit wins. The
current trusted single-user model is the concurrency boundary; this is not a
multi-user job lease or distributed exactly-once system.

GitHub authentication is optional and limited to reading a token from a named
environment variable for the request. The token value is not stored in the
case graph or raw response, but Resurgam is not a credential vault and the
token remains subject to host-process and environment security.

### Supplied artifacts and static analysis

Case ingestion performs shallow magic identification without executing the
supplied file. Explicit archive decomposition streams regular ZIP/TAR member
bytes into the content-addressed store without using member names as filesystem
paths. It rejects links and special files and applies count, path, member,
expanded-byte, expansion-ratio, and cooperative time limits. Recursive
traversal is breadth-first and shares depth, count, attempted-byte,
root-relative ratio, and deadline budgets across every layer. Digest ancestry
and global deduplication prevent repeated work while preserving each lineage
occurrence. Extracted children are stored as data and are never executed
automatically. Structural identification, archive parsing, and the generic
dependency-free inventory still parse untrusted bytes on the host. The
case-attached ELF inventory and optional Ghidra enrichment are hard-preempted
in separate network-disabled Docker tool profiles and never execute the input.

Do not treat artifact content-addressing as a malware sandbox. Use a dedicated
disposable VM or lab for suspicious APKs, IPAs, firmware, containers,
documents, binaries, or archives. Ghidra and every selected runtime image add
their own parser and supply-chain risk.

### Deterministic agent

The implemented `public-surface` agent has no network or language-model access.
It reads the existing case graph, selects domain-to-global-IP DNS
relationships, rejects unknown entity references, and commits only
informational findings through a versioned derived observation. Its input
graph digest and proposal payload are retained. Repeated execution produces no
new finding for an already reviewed relationship.

An agent finding describes collected public DNS surface and explicitly does
not establish a vulnerability, ownership, reachability, or permission to scan.

## Technical-intelligence risks and future controls

### Current modes and future authorisation

Every current collection or derivation is labelled:

- **Passive:** system-resolver DNS, OSV records, public GitHub release
  metadata, explicitly selected crt.sh records, and the explicitly selected
  bounded HTTPS-root surface.
- **Authenticated:** GitHub release metadata using the explicitly named token
  environment variable.
- **Supplied:** a local artifact or external report deliberately added by the user.
- **Derived:** static analysis and deterministic agent output.

No active collector is registered. A domain, organisation name, related
certificate, shared IP address, or historical association is not
authorisation to scan.

The future active subsystem must bind to an immutable scope record, resolve
names to an approved-address snapshot, recheck the destination at connection
time, and enforce rate, concurrency, byte, and time budgets. Expiry, DNS
rebinding, unapproved redirects, scope ambiguity, or policy failure must stop
collection. Broader authenticated collection requires revocable
least-privilege secret references and an auditable approval workflow.

### Internet and source-content threats

Current DNS, OSV, GitHub, crt.sh, and bounded HTTPS-root sources—and future
RDAP, registry, repository, mobile-store, and advisory sources—are external and
potentially malicious. Threats include:

- SSRF and access to loopback, link-local, private, metadata, or newly resolved
  addresses
- DNS rebinding, redirect chains, URL parser disagreement, and request
  smuggling
- Oversized, compressed, nested, malformed, polyglot, or path-traversing
  content
- XML entity expansion, hostile archives, certificates, source maps, package
  metadata, and binary parser exploits
- Poisoned advisories, typosquatted packages, forged provenance, mutable tags,
  compromised sources, and stale caches
- Tracking responses and source-specific rate, licence, or acceptable-use
  restrictions

Current fixed API collectors use canonical allowlisted HTTPS destinations,
restricted redirects, response limits, strict JSON, and raw-content hashes.
Future general collectors must additionally deny special-use address ranges
unless explicitly authorised, defend against DNS rebinding, validate content
independently of file extensions, disable dangerous parser features, and
retain applicable source terms.

Retrieved content is data. Instructions embedded in pages, repositories,
advisories, binaries, reports, or tool output must not alter collector,
agent, or system policy.

### Current local storage and future multi-user controls

A current case is a local storage and provenance boundary, not an
authorisation, multi-user access-control, or managed-retention boundary. Its
SQLite database, raw payloads, content-addressed artifacts, and exports may
contain private source, personal data, customer infrastructure, or an
unpublished vulnerability.

Filesystem permissions are the current confidentiality control and exports
are plaintext. A future multi-user production design must provide:

- Encryption in transit and at rest
- Per-case role-based access and export controls
- Separate restricted storage for credentials, secret candidates, and
  embargoed findings
- Purpose and source metadata for necessary personal data
- Configurable retention, legal hold, deletion, and backup policy
- Tamper-evident event history and tested restore procedures
- Redaction-aware logs, traces, crash reports, model prompts, and support
  bundles

There is no cross-tenant deduplication because there is no current tenant
model. Future deduplication must not leak whether another tenant possesses the
same private artifact. Cross-case correlation requires an explicit policy and
must not silently weaken access labels.

### Graph integrity and entity resolution

Shared infrastructure, reused certificates, common dependencies, matching
names, strings, icons, or code do not prove ownership or attribution. Unsafe
entity merges can contaminate every downstream result.

The current graph preserves content-derived identifiers, typed records,
observation modes, source and time metadata, raw digests, foreign-key-checked
evidence links, and deterministic exports. It does not automatically merge
entities or make ownership and attribution decisions.

The future graph model must additionally preserve:

- Observed, source-asserted, inferred, analyst-asserted, superseded, and
  contradicted claim kinds
- Evidence identifiers, timestamps, collection mode, and confidence
- Competing identity hypotheses
- Source and collector disagreement
- Human decisions and reversible merge history

Confidence scores cannot turn an inference into an observation. Automated
attribution, ownership, vulnerability applicability, or exploitability claims
require evidence appropriate to that claim.

### Active collection safety roadmap

Active scanning can affect service availability, trigger monitoring, cross
jurisdictions, contact shared infrastructure, or reach a different tenant
after DNS or cloud reassignment.

No active runtime or Nmap/Naabu adapter is implemented. A future active runtime
must be separate from the network-disabled reconstruction sandbox and provide:

- Explicit approved actions and prohibited actions
- Destination checks before every connection
- Conservative rate and concurrency defaults with absolute ceilings
- Emergency stop and bounded retries
- No arbitrary shell or scanner flags
- Immutable tool version, configuration, target, timing, and result receipts
- Simulation and owned-fixture tests for all policy controls

Credential guessing, phishing, persistence, data modification, destructive
proofs, denial of service, and scope expansion are not normal collector
capabilities.

### Artifact acquisition and analysis

Mobile applications, firmware, packages, containers, documents, and binaries
may be malicious even when acquired from a reputable public source. A digest
establishes identity, not safety, ownership, licence permission, or
authorisation. The current baseline accepts only supplied local files and does
not remotely acquire or perform platform-specific recovery of mobile,
firmware, or container artifacts. The implemented ZIP/TAR traversal is
bounded, recursive, and non-executing, but its timeout checks are cooperative
rather than hard process pre-emption; format-specific unpackers and hard parser
isolation remain future work.

Static analysers, unpackers, decompilers, emulators, and converters expand the
trusted computing base. Each adapter needs an exact executable identity,
version, configuration digest, licence decision, resource limits, output
schema, and parser-isolation policy. The supported Ghidra route now has a fixed
container profile and the former host runner fails closed, but the required
real-runtime qualification gate has not yet been observed. Ghidra and its full
distribution remain part of the trusted computing base.
Higher-risk malware, firmware emulation, device interaction, and
mobile dynamic analysis require a dedicated disposable VM or lab rather than
the first-release Docker boundary.

Artifact source terms and authority to acquire, retain, analyse, and export
must be recorded. The platform must not bypass access controls or digital
rights mechanisms to obtain unavailable code.

### External tools, feeds, and supply chain

Optional adapters do not make upstream executables trusted or redistributable.
Licences and data-use terms must be reviewed for the exact version and
integration method. In particular, Nmap uses the Nmap Public Source License
with additional terms, so it must not be bundled by default; proprietary
embedding or redistribution may require a separate OEM agreement.

Builds must pin and verify dependencies, retain required notices, produce an
SBOM and licence inventory, and isolate plug-ins. A compromised collector,
model provider, feed, or update service can poison evidence or exfiltrate case
data.

### Current deterministic agent, contextual assistant, and future model threats

The current `public-surface` agent is deterministic, network-free, and
model-free. It operates only on an existing graph snapshot, validates entity
references, retains an input digest and versioned result, and creates
informational findings. Its output can still be misunderstood: a public DNS
relationship is not proof of ownership, service reachability, vulnerability,
or authority to scan.

The optional contextual assistant is model-driven but has no tools and no case
write path. Its least-privilege page/function adapters, untrusted-data
instruction, strict output schema, mapped citations, plain-text rendering, and
non-authoritative label reduce—not eliminate—prompt injection, hallucination,
unsafe wording, or accidental disclosure. A citation proves only that the
source was supplied to the model; it does not prove that the answer accurately
interpreted it. Analysts must inspect the underlying Resurgam record or Ghidra
code before changing a disposition. Do not submit a question when the listed
context is not approved for processing by the configured provider.

Future autonomous model-driven or tool-using agents additionally introduce
unintended scope expansion, credential selection, excessive collection, and
unsafe actions. They must:

- Receive least-privilege case views and tools
- Treat all collected and tool-produced text as untrusted
- Cite evidence IDs for factual claims
- Keep hypotheses out of the fact graph
- Obey deterministic scope, network, credential, and budget enforcement
  outside the model
- Require human approval for authenticated or active work, attribution,
  destructive testing, exploit publication, and disclosure
- Record the model, policy, tool calls, approvals, and outputs needed for audit

Model output must never be the sole evidence for a technical finding. Secrets,
private artifacts, personal data, and embargoed findings must not be sent to a
third-party model without an explicit data-processing decision.

### Vulnerability correlation and novel findings

The current OSV collector creates a `confirmed` known-vulnerability finding
when it retrieves a published non-withdrawn record, or `resolved` when the
upstream record is withdrawn. Here, `confirmed` means that the attributed
record exists; it does not confirm that any case artifact is affected,
reachable, or exploitable.

CVE, OSV, vendor, and ecosystem records can be incomplete, delayed,
contradictory, or ambiguous. Version and CPE matches can fail because of
backports, forks, vendored code, platform differences, unreachable components,
or incorrect metadata. A correlation is not proof that a vulnerability is
present, reachable, or exploitable.

Potentially novel findings are especially sensitive. The system must not
automatically call a result a “zero-day,” publish a proof, assign public
severity, request a CVE, or contact a vendor. Preserve a content-addressed
affected artifact, safe reproduction, impact evidence, timestamped prior-art
search, analyst decision, and disclosure state. Default proofs must be
non-destructive. Vendor and CNA coordination, embargo changes, exploit
publication, and public wording require authorised human action.

Absence from searched public sources does not prove novelty.

### Operational gates

The current local baseline has typed-model, persistence, collector,
artifact-integrity, static-bridge, and deterministic-agent tests. Before an
expanded collector, multi-user service, active subsystem, or model-driven
agent is called production-ready, it additionally needs:

- A documented collector and evidence schema
- Owned or synthetic end-to-end fixtures
- Fail-closed scope, rebinding, redirect, timeout, and budget tests
- Provenance, secret-redaction, and access-control tests
- Malformed and adversarial input tests
- Data-retention and deletion tests
- Exact dependency, tool, feed, licence, and source-terms inventory
- Restore drills and incident-response runbooks
- Human-reviewed disclosure and export workflows where findings can be
  sensitive

Report suspected boundary failures privately according to
[SECURITY.md](../SECURITY.md).
