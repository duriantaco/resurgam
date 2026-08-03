<p align="center">
  <img src="asset/logo.png" alt="Resurgam phoenix logo" width="360">
</p>

# Resurgam

**Case-based technical OSINT and behaviourally verified software
reconstruction.**

Resurgam builds provenance-linked intelligence cases from **public-facing
technical identifiers** and **software artifacts you supply**. Its targets are
deliberately concrete:

| Target | What Resurgam examines today |
| --- | --- |
| Public website or domain | The concrete domain's passive DNS answers plus an explicit bounded fetch starting at its HTTPS root, its verified leaf certificate, selected response metadata, a body digest, and direct web-technology signals |
| Public repository or CVE identifier | Published GitHub release metadata or an attributed OSV vulnerability record |
| Supplied package, archive, native/mobile binary, firmware, or container | The exact local bytes: content identity, bounded structure/decomposition, typed inventory, and applicable isolated analysers |
| Narrow authorised command-line program | Observed JSON-compatible behaviour, a generated Python replacement, and differential verification |

A server or device is therefore a target only through what it exposes publicly
at the scoped website/domain, or through firmware/software bytes supplied by
the operator. Resurgam does **not** currently log into devices, enumerate a
network, scan ports, crawl arbitrary paths, access accounts or private
backends, discover exploits, or claim zero-days.

Resurgam observes a deterministic command-line program, explores its structured
input space, learns an evidence-backed behavioural model, emits a runnable
Python replacement, and differentially verifies the replacement against the
original.

These are complementary surfaces. Their case-bound integration is still under
construction, so the current product boundary is:

```text
website/domain / CVE / repository / supplied artifact
                    ↓
       case graph and immutable evidence
                    ↓
      artifact identification and analysis

       supported standalone JSON CLI
                    ↓
 observations → generated Python replacement
                    ↓
 original-versus-clone differential verification
```

Case-bound reconstruction currently creates a static eligibility plan only; it
does not yet execute the artifact, publish a clone into the case, or attach an
independent verification result to the case graph.

It does not claim that public website signals reveal a private backend or that
decompilation recovers original source. Compilation discards names, comments,
types, and high-level structure; multiple source programs can exhibit the same
behaviour. Resurgam records what was actually observed and labels inference
separately. For supported CLI targets it produces a clean replacement together
with the probes, evidence, counterexamples, and confidence scope behind it.

> Make lost software rise again.

## Documentation

Start with the [interactive OWASP Juice Shop case](https://duriantaco.github.io/resurgam/demo)
to see the evidence model in a browser, then reproduce the
[real Juice Shop investigation](apps/docs/docs/getting-started.md) locally. The
tutorial captures the public documentation site's bounded web surface,
the public `juice-shop/juice-shop` release metadata, and the checksum-pinned
GitHub-generated archive for the official `v20.1.1` tag. It then decomposes the supplied archive and
shows exactly which conclusions are observed, attributed, or still unproven.

The rest of the guide separates the current workflows for
[artifact analysis](apps/docs/docs/artifact-analysis.md),
[technical OSINT](apps/docs/docs/technical-osint.md), and
[behavioural reconstruction](apps/docs/docs/reconstruction.md), with an honest
[capability matrix](apps/docs/docs/capabilities.md) and
[CLI map](apps/docs/docs/reference/cli.md).

Preview the React/Docusaurus site locally:

```bash
npm --prefix apps/docs ci
npm --prefix apps/docs run dev
```

The checked-in GitHub Pages workflow builds the locked site for the repository's
actual Pages base path and publishes only `apps/docs/build`. It never publishes
case data or the token-protected local dashboard. See the
[Pages maintainer guide](apps/docs/docs/maintainers/docs-site.md) for the one-time
repository setting and deployment checks.

## Status

This repository is an alpha implementation with two coordinated scopes. The
lists below describe the public, tested product boundary; internal planning and
audit workpapers are intentionally excluded from the repository distribution.

Implemented technical-intelligence foundations:

- Private SQLite-backed cases with deterministic graph export
- Versioned entities, relationships, observations, findings, and evidence
  links
- Raw collector-payload hashing and retention with collector name, version,
  mode, timestamp, and source URI
- Passive system-resolver DNS collection for current A and AAAA answers
- Bounded public web-surface collection for one concrete domain's HTTPS root,
  verified TLS leaf certificate, selected response metadata, response-body
  digest, and direct Vercel/Next.js signals
- Published CVE and GHSA record collection through OSV
- Public GitHub release and release-asset metadata collection
- Content-addressed ingestion and dependency-free identification of local
  software artifacts
- Initial artifact recognition covering native binaries, WebAssembly, DEX,
  APK/AAB, IPA, Python wheels, Java archives, firmware files, and supported
  container archives
- Bounded structural metadata for APK/AAB DEX and native-library layout, IPA
  bundle identity/framework counts, and wheel identity/dependency tags
- A versioned typed analyser registry and tool-execution-free capability planner
- Pathless ZIP/TAR streaming with deterministic recursive traversal, shared
  depth/count/byte/ratio/time budgets, digest deduplication, and lineage edges
- Fixed, typed Docker-isolated ELF inventory with immutable run receipts;
  dependency-free non-ELF inventory remains in-process
- Native functions, imports, strings, call edges, and CFG relationships
  normalised into the case graph with source-file and tool provenance
- Optional Ghidra 12.1.2 enrichment in a pinned, network-disabled Docker
  profile with immutable receipts
- Immutable, digest-addressed analysis trees with canonical output manifests
- Execution-, publication-, and graph-mutation-free case-bound reconstruction
  planning that binds a verified case artifact, exact schema bytes, the narrow
  JSON interface, budgets, and future Docker policy into a versioned,
  digest-addressed request
- Human-assessed findings tied to existing entities and observation evidence,
  with conservative candidate defaults
- Deterministic, network-free `public-surface` agent that derives
  provenance-bound informational findings from collected public DNS edges
- Local read-only React analyst workbench for case summaries, bounded graph
  navigation, artifacts, analyses, findings, observations, and tool receipts
- Separate React/Docusaurus public documentation source with a linear tutorial,
  current capability boundaries, locked build, CI gate, and GitHub Pages workflow
- `case`, `collect`, `artifact`, `graph`, `finding`, `agent`, and `dashboard`
  commands

The reconstruction first release supports:

- Deterministic Linux x86-64 command-line targets
- JSON-compatible input and output
- No graphical or network-dependent interface
- Limited filesystem effects in a disposable working directory
- Verified Python reconstruction

Implemented today:

- Fail-closed Docker observation runner with bounded output, time, memory,
  process, file, and CPU limits
- Explicit unsafe local runner for trusted tests and development
- Binary-safe stdout/stderr capture, exit/signal/timeout recording, and stable
  behavioural digests
- Created, modified, and deleted file detection without following symlinks
- Deterministic JSON Schema input generation, mutation, invalid cases, and
  active integer-threshold bisection
- Stable binary inventory, an isolated ELF adapter, and an optional isolated
  Ghidra headless enrichment backend
- Versioned Behaviour Evidence Graph and language-neutral behavioural IR
- Exact affine-expression and evidence-carrying decision-tree synthesis
- Deterministic Python and pseudocode generation with source maps
- Counterexample-guided reconstruction and regression retention
- Differential stdout, stderr, structured JSON, termination, and filesystem
  verification
- Atomic artifact publication, per-project writer locks, target digest pinning,
  and redacted request provenance
- Versioned, packaged `linux/amd64` sandbox build with a digest-pinned base
- `observe`, `analyse`, `explore`, `reconstruct`, `verify`, `explain`, and
  `report` commands, plus `sandbox build` for runtime setup

Mobile, firmware, and container files can be ingested, identified, hashed, and
represented in the graph now; APK/AAB, IPA, and wheel archives also expose a
bounded structural metadata subset. Full manifest/entitlement parsing,
platform-specific extraction, dependency recovery, emulation, and deeper
mobile or firmware analysis remain roadmap work. Active scanners such as Nmap
and Naabu also remain behind the planned
authorisation and policy boundary; they are not bundled or silently invoked.

Public websites are first-class **web-surface** targets, but the present scope
is intentionally one verified HTTPS-root fetch—not a crawler or a remote
server analyser. A public framework or hosting signal describes shipped bytes
and response metadata. It does not prove the private application architecture,
origin server, database, internal network, or source repository.

Dynamic basic-block coverage, trace-guided repair, constrained LLM fallback,
source retrieval, broader model-driven investigation agents, and a complete
embargo/disclosure workflow for novel-vulnerability research remain later
phases. Analysts can record an evidence-linked `candidate` now, but Resurgam
does not advertise a zero-day feed or automatically classify a finding as a
zero-day. Reports mark unavailable facilities as unavailable; they do not
fabricate observations.

## Install

Resurgam requires Python 3.11 or newer and has no runtime Python dependencies.
From a source checkout:

```bash
python -m pip install .
resurgam sandbox build
# Optional native decompilation/image build (downloads the pinned Ghidra release):
resurgam sandbox ghidra-build
```

Docker is required for production-intended reconstruction target execution,
case-attached ELF inventory, and optional Ghidra analysis. If Docker or a
configured image is unavailable, those routes fail closed; non-ELF
dependency-free inventory does not silently replace an isolated route.
`sandbox build` creates the
versioned image expected by the installed CLI
(`resurgam-sandbox:0.1.0`) for `linux/amd64`, including on Apple Silicon. The
Dockerfile is packaged in the wheel and can also be exported:

```bash
resurgam sandbox dockerfile --output ./Resurgam.Dockerfile
resurgam sandbox ghidra-context --output ./resurgam-ghidra-context
```

For contributor setup, editable installation, and the release gates, see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Real OWASP Juice Shop investigation

The primary tutorial uses three distinct public or supplied surfaces:

1. `juice-shop.github.io` as a public documentation website;
2. `juice-shop/juice-shop` as a public release-metadata target; and
3. the checksum-pinned GitHub-generated archive for the official `v20.1.1`
   tag as supplied bytes.

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is intentionally
vulnerable training software under the MIT License. Resurgam does not claim to
have discovered its documented vulnerabilities, and this collection creates no
vulnerability finding.

First install Resurgam and collect the public surfaces:

```bash
python -m pip install .
resurgam case create juice-shop-public
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface
resurgam collect repository juice-shop/juice-shop \
  --case juice-shop-public \
  --collector github-releases
```

`web-surface` resolves the concrete domain, refuses non-global answers, pins the
connection to that validated public address set, verifies the TLS peer, and
fetches only `https://juice-shop.github.io/` with a ten-second timeout and
512 KiB response limit. It retains selected bounded metadata and the body
digest, not the response body. It does not crawl links, run JavaScript, scan the
resolved addresses, enumerate subdomains, or access a private backend.

Now download the exact tag archive and verify it before supplying it:

```bash
python - <<'PY'
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

url = "https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz"
expected = "4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911"
archive = Path("juice-shop-v20.1.1-source.tar.gz")
if archive.exists():
    raise SystemExit(f"refusing to overwrite existing path: {archive}")
payload = urlopen(url, timeout=30).read(20 * 1024 * 1024 + 1)
if len(payload) > 20 * 1024 * 1024:
    raise SystemExit("archive exceeds the tutorial's 20 MiB download limit")
actual = sha256(payload).hexdigest()
if actual != expected:
    raise SystemExit(f"archive digest mismatch: {actual}")
archive.write_bytes(payload)
print(f"verified {archive}: sha256:{actual}")
PY

DIGEST=4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911
SOURCE_URL=https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz
resurgam artifact add juice-shop-v20.1.1-source.tar.gz \
  --case juice-shop-public \
  --source-uri "$SOURCE_URL"
resurgam artifact decompose "$DIGEST" \
  --case juice-shop-public \
  --max-depth 1
resurgam graph export --case juice-shop-public --output juice-shop-public.json
resurgam case show juice-shop-public
resurgam dashboard --case juice-shop-public
```

GitHub [generates source archives on request](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives),
and tag movement or future compression changes can alter downloaded bytes. A
digest mismatch is therefore a stop condition, not permission to replace the
expected hash silently; record a new capture if the upstream archive changes.

The capture completed at `2026-08-03T13:45:20Z` with this graph shape:

```text
Case:          juice-shop-public
Entities:      3066
Relationships: 3096
Observations:  5
Findings:      0
```

The 17,315,630-byte source archive contains 1,450 entries. Bounded decomposition
emitted 1,274 regular/member occurrences representing 1,241 unique child
digests, retained 33 duplicate occurrences, expanded 28,534,420 bytes, skipped
nothing, and completed successfully.

Ghidra is deliberately absent from these commands. It applies to supported
compiled native binaries, not the website or this JavaScript/TypeScript source
archive. Running
`resurgam artifact analyse "$DIGEST" --case juice-shop-public` is an optional extra
static-inventory step; it should report `Ghidra: not selected` and will add an
analysis entity and derived observation beyond the reference counts above.

The website returned HTTP 200 with four public IPv4 answers, a
`GitHub.com` server header, a verified Let's Encrypt YR2 certificate, and no
supported technology signal. No signal is not proof of no framework. The
release collector retained 100 releases and 1,715 assets from its first bounded
page, warned about continuation pages, and observed `v20.1.1`—published at
`2026-06-23T23:08:27Z`—as newest.

```text
IPv4:                 185.199.108.153, 185.199.109.153
                      185.199.110.153, 185.199.111.153
Response bytes:       16149
Response SHA-256:     4349bc4b78b66cedc80465022f3ebd1fd39e4cbcdb021afa9aeb0a347f958db4
TLS leaf SHA-256:     32491b26bfaf7bfb556029ef32299ac4374db34d09eecd4ffd01f21b2c5a8567
```

Those facts do **not** establish the private hosting architecture, origin
server, database, source commit used to build the archive, or an exact
site-to-artifact dependency. The shared case records the investigation;
Resurgam does not invent relationships between similarly named public sources.
No vulnerability or zero-day follows from a technology signal, release tag, or
package string. OWASP's documented training vulnerabilities remain attributed
upstream; Resurgam did not discover them.

The shared live application at `demo.owasp-juice.shop` returned HTTP 503 during
a separate availability check. That failed request is not one of the five case
observations, and the live application is never a tutorial or CI dependency.
The reproducible target is the static documentation site. The public `/demo`
page is a static replay, while the final command opens the private,
token-protected local dashboard.

## Real-repository self-audit

To prove the packaged path against a repository whose source is known, build a
fresh Resurgam wheel, treat that wheel as an unknown supplied artifact, and
open the resulting case in the same packaged React dashboard:

```bash
python -m pip install -e '.[dev]'
AUDIT_ROOT="$(mktemp -d)"
python -m build --wheel --outdir "$AUDIT_ROOT/dist"
WHEEL="$(find "$AUDIT_ROOT/dist" -name 'resurgam-*.whl' -print -quit)"

python -m venv "$AUDIT_ROOT/venv"
"$AUDIT_ROOT/venv/bin/python" -m pip install --no-deps "$WHEEL"
CLI="$AUDIT_ROOT/venv/bin/resurgam"

"$CLI" case create resurgam-self-audit --workspace "$AUDIT_ROOT/workspace"
"$CLI" artifact add "$WHEEL" \
  --case resurgam-self-audit --workspace "$AUDIT_ROOT/workspace"
```

Copy the printed SHA-256 into `DIGEST`, then run the package/container-oriented
analysis path:

```bash
"$CLI" artifact plan "$DIGEST" \
  --case resurgam-self-audit --workspace "$AUDIT_ROOT/workspace" \
  --capability artifact.decompose
"$CLI" artifact decompose "$DIGEST" \
  --case resurgam-self-audit --workspace "$AUDIT_ROOT/workspace" --max-depth 3
"$CLI" artifact analyse "$DIGEST" \
  --case resurgam-self-audit --workspace "$AUDIT_ROOT/workspace"
"$CLI" dashboard \
  --case resurgam-self-audit --workspace "$AUDIT_ROOT/workspace"
```

Expect the root to be conservatively identified as a shallow `zip`, every
regular wheel member to become a digest-addressed child with a `contains` edge,
and the fallback analysis to create a receipt without claiming a vulnerability.
Ghidra should be `not selected`: it is for supported native binaries, not a
pure-Python wheel. The Graph view visualises the containment/evidence topology;
Artifacts shows root and children; Findings should remain empty; Evidence shows
the supplied, decomposition, and static-analysis receipts.

This is an artifact audit, not a source-control audit: it cannot see Git
history, ignored files, or files omitted from the wheel. The current shallow
case ingest also does not promote wheel METADATA into package/dependency nodes,
does not recover Python imports or an SBOM, and does not automatically analyse
each decomposed child. Raw strings from compressed ZIP bytes are leads, not
dependencies, secrets, CVEs, or findings. The reproducible commands above are
the public oracle for repeating the byte-for-byte comparison, dashboard review,
and false-positive check.

## Technical OSINT quick start

The technical-intelligence CLI uses cases as its isolation and provenance
boundary. The default workspace is `.resurgam`; case-scoped leaf commands
accept `--workspace PATH` to select another root. `agent list` only displays
the built-in registry and does not open a case.

The implemented command surface is:

```text
resurgam case create CASE
resurgam case list
resurgam case show CASE
resurgam case export CASE --output PATH

resurgam collect KIND SEED \
  --case CASE \
  [--collector auto|dns|web-surface|osv|github-releases]

resurgam artifact add PATH --case CASE
resurgam artifact list --case CASE
resurgam artifact show DIGEST_OR_ENTITY --case CASE
resurgam artifact plan DIGEST_OR_ENTITY --case CASE \
  --capability CAPABILITY [--tool REGISTERED_ANALYSER]
resurgam artifact decompose DIGEST_OR_ENTITY --case CASE [--max-depth N]
resurgam artifact analyse PATH_OR_DIGEST --case CASE [--ghidra]

resurgam reconstruct --plan --case CASE --artifact DIGEST_OR_ENTITY \
  --schema PATH [--json]

resurgam graph show --case CASE
resurgam graph export --case CASE --output PATH

resurgam finding list --case CASE
resurgam finding add --case CASE \
  --title TITLE --category CATEGORY \
  --entity ENTITY_ID --evidence OBSERVATION_ID \
  --details-file PATH
resurgam finding show FINDING_ID --case CASE

resurgam agent list
resurgam agent run public-surface --case CASE

resurgam dashboard --case CASE [--no-open] [--port PORT]
```

The built-in collector map is:

| Seed kind | Collector | Current result |
| --- | --- | --- |
| `domain` | `dns` (`auto`), `web-surface` (explicit) | Public A/AAAA answers plus, when explicitly requested, one bounded verified HTTPS-root fetch |
| `cve` or `vulnerability` | `osv` | One published OSV record, aliases, affected packages, references, and a linked finding |
| `repository` or `github-repository` | `github-releases` | Public GitHub release and release-asset metadata |

For a domain, `auto` remains DNS-only because `web-surface` directly contacts
the target's HTTPS root. Request `--collector web-surface` explicitly; repeat
`--collector` to combine it with DNS in one commit.

`--collector` can be repeated when multiple compatible collectors exist.
GitHub release collection is public and unauthenticated by default; pass
`--github-token-env NAME` to read a token from a named environment variable
without persisting its value. The new commands also accept `--json` for
machine-readable output.

The OSV collector looks up published vulnerability records. A record-to-package
match is not proof that a component is reachable or exploitable. DNS observes
current resolver answers. `web-surface` starts a bounded fetch at the concrete
domain's HTTPS root and records direct response/TLS signals. Neither
collector recovers private source, scans addresses or ports, or establishes
infrastructure ownership.

`finding add` is the human-assessment path for a suspected issue. It requires
existing entity and observation IDs, defaults to `candidate` and
`informational`, and does not confer novelty, exploitability, severity, or
disclosure status merely because a record was added.

### Real public-surface walkthrough

Use the
[real Juice Shop investigation above](#real-owasp-juice-shop-investigation),
or the long-form [reproduction tutorial](apps/docs/docs/getting-started.md), to
combine the `juice-shop.github.io` website surface, public
`juice-shop/juice-shop` releases, and the checksum-pinned GitHub-generated tag archive
without inventing relationships between them.

The optional deterministic review agent operates only on evidence already in a
case:

```bash
resurgam agent run public-surface --case juice-shop-public
resurgam finding list --case juice-shop-public
```

It performs no new collection and uses no language model. It can turn observed
domain-to-global-IP DNS edges into cited informational findings. Those findings
describe public surface area; they are not vulnerability claims.

### Real native-binary walkthrough

On a typical x86-64 GNU/Linux coreutils installation, resolving `/bin/ls`
yields a real regular ELF program rather than a made-up byte fixture. The
following case snapshots its bytes, routes the ELF through Resurgam's reviewed
native-inventory adapter, and records imports, symbols, bounded strings, tool
identity, isolation policy, and result digests. Only inspect software you are
authorised to analyse.

```bash
resurgam sandbox build
resurgam sandbox ghidra-build
resurgam case create native-ls

TARGET="$(readlink -f /bin/ls)"
test -f "$TARGET"
resurgam artifact add "$TARGET" --case native-ls
```

Copy the printed SHA-256 into `DIGEST`, then plan and execute the exact typed
capabilities:

```bash
resurgam artifact plan "$DIGEST" \
  --case native-ls \
  --capability artifact.static-inventory \
  --capability artifact.strings \
  --tool resurgam.native-inventory

resurgam artifact analyse "$DIGEST" \
  --case native-ls \
  --tool-image resurgam-sandbox:0.1.0 \
  --ghidra \
  --ghidra-image resurgam-ghidra:12.1.2 \
  --json > /tmp/resurgam-ls-analysis.json

resurgam graph export \
  --case native-ls \
  --output /tmp/resurgam-ls-case.json
```

Inspect the actual immutable receipt and the graph objects it supports:

```bash
python - <<'PY'
import json
from collections import Counter
from pathlib import Path

run = json.loads(Path("/tmp/resurgam-ls-analysis.json").read_text())
case = Path(".resurgam/cases/native-ls")
output = case / run["analysis"]["properties"]["output_path"]
tools = {item["analyzer"]: item for item in run["tool_runs"]}
native = tools["resurgam.native-inventory"]
ghidra = tools["ghidra.headless"]
native_receipt = json.loads((output / native["receipt_path"]).read_text())
ghidra_receipt = json.loads((output / ghidra["receipt_path"]).read_text())
graph = json.loads(Path("/tmp/resurgam-ls-case.json").read_text())

assert native_receipt["status"] == "complete"
assert native_receipt["isolation"]["filesystem_scope"] == [
    "adapter", "input", "request"
]
assert ghidra_receipt["status"] == "complete"
assert ghidra_receipt["adapter"]["name"] == "ghidra.headless"
assert ghidra_receipt["isolation"]["profile"] == "ghidra-export-v1"
assert ghidra_receipt["isolation"]["network_disabled"] is True
assert ghidra_receipt["isolation"]["read_only_root"] is True
assert ghidra_receipt["isolation"]["filesystem_scope"] == [
    "adapter", "exporter", "input", "request"
]
for relative in (
    "ghidra/functions.json",
    "ghidra/callgraph.json",
    "ghidra/cfg/index.json",
    "ghidra/decompiled/index.json",
    "ghidra/pcode/index.json",
):
    assert (output / relative).is_file(), relative
assert run["normalization"]["selected"] is True

print("Ghidra status:", run["ghidra"]["status"])
print(Counter(entity["kind"] for entity in graph["entities"]))
print(Counter(edge["predicate"] for edge in graph["relationships"]))
PY
```

The inventory container sees only a copied-and-rehashed artifact, exact
packaged adapter, and strict request. The Ghidra container adds exactly one
reviewed exporter mount. All mounts are read-only; both profiles have no
external network, inherited credentials, caller-controlled command, arbitrary
argv, writable root, or writable host directory. Ghidra's temporary project
and exporter output live only in bounded container tmpfs, then the adapter
returns a validated document bundle. Neither adapter executes the target.
Ghidra may report `partial` if one or more functions could not be decompiled;
CFG and p-code output can still be complete, and Resurgam does not relabel the
missing decompilation capability as successful.
Results differ legitimately across Linux distributions because their target
bytes differ. CI therefore repeats this same route with the owned
[`native_calculator`](examples/native_calculator/README.md) source and asserts
specific graph and receipt properties.

For a published CVE, use the passive OSV collector in a separate case:

```bash
resurgam case create osv-example
resurgam collect cve CVE-2021-44228 \
  --case osv-example \
  --collector osv
resurgam finding list --case osv-example
```

Keeping unrelated demonstrations in separate cases avoids implying that the
domain, the locally built wheel, and that example CVE are related.
Production investigations should add relationships only when supported by
evidence and analyst review.

### Case-bound reconstruction planning: ready and ineligible

Phase 5A can plan a future reconstruction from an exact artifact already
attached to a case. It cannot yet execute that plan. This real compiled fixture
accepts JSON on standard input and returns JSON on standard output. On an
x86-64 Linux host with a static C toolchain:

```bash
cc -O2 -static -s \
  examples/native_calculator/target.c \
  -o /tmp/resurgam-native-calculator

resurgam case create native-plan
resurgam artifact add /tmp/resurgam-native-calculator --case native-plan
```

Copy the printed SHA-256 into `DIGEST`, then create the plan:

```bash
DIGEST=replace_with_printed_sha256
resurgam reconstruct \
  --plan \
  --case native-plan \
  --artifact "$DIGEST" \
  --schema examples/native_calculator/schema.json
```

The important output is:

```text
Status:     ready
Reason:     eligible for planning; execution and verification have not started
Target:     elf/x86-64
Interface:  stdin_json -> stdout_json
Execution:  not started
```

`ready` is a static planning result, not a behavioural or safety finding. It
means the verified case bytes are a supported ELF shape and the explicit
contract is accepted; it does not prove that an arbitrary binary really obeys
the declared JSON interface.

The same route represents an ineligible target as `not-applicable` without
executing it. For example:

```bash
resurgam artifact add README.md --case native-plan
TEXT_DIGEST=replace_with_printed_sha256
resurgam reconstruct \
  --plan \
  --case native-plan \
  --artifact "$TEXT_DIGEST" \
  --schema examples/native_calculator/schema.json
```

Expected decision:

```text
Status:     not-applicable
Reason:     only ELF artifacts are supported by the first case-bound route
Execution:  not started
```

`not-applicable` is a successful planning decision and therefore exits normally.
For automation, add `--json` and inspect `plan.status`, `plan.reason`,
`plan.execution_started`, and the top-level `plan_sha256`.

Planning resolves only a digest, `sha256:` URI, or entity identifier attached to
the selected case, then revalidates the content-addressed object and its
byte-derived identity. It rejects artifact paths, target arguments,
environment variables, known-good inputs, output destinations, the local
backend, and every interface except newline-terminated `stdin_json` to
`stdout_json`. The schema file is read as a stable, non-symlink regular file;
its bounded exact bytes are embedded by digest, while its host path is not.
Keywords outside the generator's explicit schema subset are rejected instead
of silently ignored. The planner also preflights deterministic required/all-
property representatives against input-byte and generated-node budgets, so an
unsatisfiable integer range or explosive structural minimum cannot become a
`ready` request.

The plan binds the current case-graph digest, artifact bytes, schema, interface,
budgets, and intended Docker isolation policy. It starts no target, subprocess,
Docker container, clone generation, verification, publication, or graph
mutation. Opening the owned case may normalise its private permissions. The
policy explicitly records that its Docker tag must be resolved to an immutable
image ID before approval or execution; Phase 5A does not perform that
resolution. A later executor must reject a stale plan and revalidate every
bound digest. Encrypted-target classification is not implemented yet.

## Reconstruction quick start

Given an owned or authorised JSON CLI target:

```bash
resurgam observe \
  --target ./shipping-calculator \
  --stdin '{"country":"SG","total":80,"tier":"gold"}'
```

Create a schema:

```json
{
  "type": "object",
  "properties": {
    "country": {"enum": ["SG", "US"]},
    "total": {"type": "integer", "minimum": 0, "maximum": 200},
    "tier": {"enum": ["standard", "gold"]}
  },
  "required": ["country", "total", "tier"],
  "additionalProperties": false
}
```

Explore and reconstruct:

```bash
resurgam analyse ./shipping-calculator

resurgam explore ./shipping-calculator \
  --schema schema.json \
  --runs 100

resurgam reconstruct ./shipping-calculator \
  --schema schema.json \
  --runs 150 \
  --language python \
  --output reconstructed
```

Verify the generated clone:

```bash
resurgam verify \
  ./shipping-calculator \
  reconstructed/main.py \
  --schema schema.json \
  --runs 500
```

Trace a generated line back to its evidence:

```bash
resurgam explain reconstructed/main.py:12
```

Use `--json` on analysis, exploration, reconstruction, verification,
explanation, and report commands for machine-readable output.

## Fully runnable example

The repository includes a complete, real target program
[`shipping_calculator`](examples/shipping_calculator/README.md) walkthrough.
It is deliberately designed to exercise a threshold, categorical branches,
conditional arithmetic, dependent output fields, evidence generation, and
held-out differential verification.

The production-path example uses the real Docker sandbox. From the repository
root:

```bash
resurgam sandbox build

python -m resurgam reconstruct \
  examples/shipping_calculator/target.py \
  --schema examples/shipping_calculator/schema.json \
  --runs 80 \
  --output /tmp/resurgam-shipping-clone \
  --workspace /tmp/resurgam-shipping-workspace

python -m resurgam verify \
  examples/shipping_calculator/target.py \
  /tmp/resurgam-shipping-clone/main.py \
  --cases examples/shipping_calculator/cases.json \
  --workspace /tmp/resurgam-shipping-workspace
```

Expected verification summary:

```text
Cases:                    8
Matched:                  8
Known mismatches:         0
Generated probes:         0
Observed branch coverage: unavailable
Unexplored regions:       0
Observed agreement:       100.00%
```

The example-specific README also includes `observe`, `explore`, and a faster
trusted-local development variant.

CI also compiles and reconstructs the
[`native_calculator`](examples/native_calculator/README.md) C fixture as a
static `linux/amd64` executable through the real Docker backend. This keeps the
native-binary product claim covered in addition to the readable Python
walkthrough.

### Trusted local development

The local backend is intentionally noisy and requires two explicit flags:

```bash
resurgam observe \
  --target ./trusted-fixture.py \
  --stdin '{"x":10}' \
  --backend local \
  --allow-local
```

It applies available POSIX limits and scrubs the environment, but it does not
disable networking or prevent host filesystem access. Never use it for an
untrusted target.

## Reconstruction execution safety

The Docker command is constructed as an argument vector, never a shell string.
It mounts a copied target rather than its containing directory and applies:

- `--network none`
- A read-only root filesystem
- No Linux capabilities
- `no-new-privileges`
- Default Docker seccomp
- A non-root user
- CPU, memory, process, open-file, file-size, and wall-time limits
- A disposable writable work directory and bounded, non-executable `/tmp`
- An empty target environment except explicitly supplied values
- An exact local image ID resolved once and retained in observation provenance
- Verified container removal after normal execution and timeouts

This is a strong development sandbox, not a malware-analysis guarantee:

- Linux containers share the host kernel; Docker Desktop adds a VM on macOS.
- `--network none` still leaves container loopback.
- Filesystem-effect claims cover only the declared writable work directory.
- The writable work directory is a bind mount. Post-run snapshot limits are
  not a live aggregate disk quota.
- Environment reads are currently reported as unavailable. `getenv` is a
  userspace operation and cannot be inferred from syscalls.
- Basic syscall summaries are currently reported as unavailable in the minimal
  image.
- Timing is telemetry and is excluded from the stable behavioural digest.
- Output is continuously drained and hashed, but only a bounded prefix is
  retained.
- Docker cannot reliably distinguish an explicit exit such as `137` from
  signal termination, so non-timeout Docker statuses remain exit codes and
  are marked ambiguous; differential verification will not claim those cases
  equivalent.

Only collect data you are permitted to access and only analyse software you own
or are authorised to inspect. The reconstruction scope explicitly excludes
arbitrary malware, drivers, obfuscated applications, and large programs with
broad side effects. See [`SECURITY.md`](SECURITY.md) and the detailed
[`threat model`](docs/THREAT_MODEL.md).

## Input transports

The common `--input-transport` option supports:

- `stdin_json` — canonical JSON on standard input
- `argv_json` — one canonical JSON argument
- `cli_flags` — object keys translated to repeated `--key value` arguments
- `structured_file` — JSON staged in a disposable relative file

Deterministic reconstruction currently emits clones for `stdin_json`,
`argv_json`, and `structured_file`. CLI-flag observation and exploration are
supported, while general flag-parser reconstruction is a later synthesis
feature.

The Phase 5A case planner is intentionally narrower than these standalone
commands: it accepts only newline-terminated `stdin_json` input and
`stdout_json` output, with no target arguments, environment values, or
caller-selected executable path.

The schema engine intentionally implements a bounded JSON Schema subset:
objects, arrays, strings, integers, numbers, booleans, null, enum, required
properties, additional properties, item/property counts, string lengths, and
numeric bounds. Unsupported composition keywords fail clearly.

## Technical-intelligence case contract

Cases are private directories beneath the selected workspace:

```text
.resurgam/cases/<case-slug>/
├── case.sqlite3
├── raw/
│   └── <collector>/<response-sha256>
├── artifacts/
│   └── sha256/<prefix>/<artifact-sha256>
└── analysis/
    └── sha256/<prefix>/<analysis-result-sha256>/
        ├── static/
        │   ├── binary.json
        │   ├── functions.json
        │   ├── imports.json
        │   ├── exports.json
        │   ├── strings.json
        │   ├── result.json          # isolated ELF route
        │   └── cfg/decompiled/pcode placeholders
        ├── ghidra/                  # only when explicitly selected
        │   ├── binary.json
        │   ├── functions.json
        │   ├── imports.json
        │   ├── strings.json
        │   ├── callgraph.json
        │   ├── cfg/
        │   ├── decompiled/
        │   └── pcode/
        └── receipts/
            ├── static.json
            └── ghidra.json          # only when explicitly selected
```

Graph records use deterministic content identifiers. Collector observations
retain the collection mode, source URI, retrieval time, collector version, and
raw payload digest. Supplied files are copied into the case by digest and
checked for mutation during ingestion; graph records refer to the immutable
copy rather than trusting the original path.

Analysis runs use a fresh private stage, bind every output file and directory
into a canonical manifest, and publish read-only trees by the digest of the
versioned result. Static-only and Ghidra-selected configurations therefore
cannot overwrite or leave stale files in one another's evidence. The ELF
worker receives exactly three read-only mounts—copied input, packaged adapter,
and strict request—and runs a fixed command without a shell, network, inherited
credentials, Linux capabilities, or a writable root. Its streams are
continuously drained, bounded, and hashed, and its receipt binds the exact
request, plan, analyser metadata, image ID, limits, input, and output. A
receipt-bearing failed adapter run is retained under `raw/analysis.tool-run`.
The Ghidra profile applies the same controls with one additional reviewed,
read-only exporter mount; its project and output stay on bounded tmpfs and only
a strict document bundle crosses back to the host. Generic non-ELF parsing
still runs in-process and remains outside this isolation boundary.

`graph export` is deterministic for the same stored records. Live collection
timestamps and changing upstream answers are evidence in their own right, so
two collections at different times need not produce the same case.

## Reconstruction artifact contract

Commands create a content-addressed project beneath `.resurgam/` by default:

```text
.resurgam/<target-name>-<sha-prefix>-<configuration-prefix>/
├── .lock
├── manifest.json
├── input-schema.json
├── observations.jsonl
├── analysis/
│   ├── binary.json
│   ├── functions.json
│   ├── imports.json
│   ├── strings.json
│   ├── callgraph.json
│   ├── cfg/
│   ├── decompiled/
│   └── pcode/
├── generated/
│   ├── main.py
│   ├── ir.json
│   ├── evidence.json
│   ├── pseudocode.txt
│   ├── source-map.json
│   ├── input-schema.json
│   ├── corpus.jsonl
│   └── reconstruction.json
├── verification.json
└── counterexamples.jsonl
```

The configuration suffix separates runs that use different arguments,
environment values, or input transports. Target bytes are pinned before a
command starts and every execution rejects digest drift. Writers hold a
non-blocking project lock, and JSON/JSONL artifacts are synced and atomically
replaced so an interrupted command cannot publish a torn file.

Persisted formats are versioned and deterministic. Observation records retain
volatile duration for diagnostics, but `stable_digest` covers only the
canonical request and behaviour. Fixed arguments and explicit environment
values are represented by SHA-256 digests rather than plaintext. Probe inputs,
target outputs, strings, counterexamples, and generated code can still contain
sensitive material, so protect the workspace accordingly.

Confidence is scoped to executed probes. A 100% observed agreement rate is not
a proof over unexplored inputs; reports retain this distinction and list known
counterexamples and unavailable coverage.

## Architecture

### Technical intelligence

```text
typed seed or supplied file
            ↓
 bounded scoped collector / content-addressed ingestion
            ↓
 raw evidence + source, time, mode, digest, and tool version
            ↓
 entities + relationships + findings in one case graph
            ↓
 artifact analysis / vulnerability correlation / case export
```

Collected content never becomes a fact merely because a model says so. Built-in
collectors emit typed records linked to stored evidence. The implemented
`public-surface` agent is deterministic, network-free, and provenance-bound.
Active collection and future model-driven agents must remain behind
deterministic scope enforcement and explicit human approval.

### Reconstruction

```text
safe execution + static inventory + generated probes
                       ↓
              Behaviour Evidence Graph
                       ↓
                 Behavioural IR
                       ↓
        deterministic templates / decision rules
                       ↓
               generated Python clone
                       ↓
          differential verification loop
             ↙ mismatch      match ↘
      retain counterexample   export evidence
```

Code is never generated directly from decompiler prose. Synthesis first creates
a structured learned model, lowers it to the behavioural IR, validates evidence
references, and only then invokes deterministic code generation.

## Ghidra

The dependency-light `analyse` command always writes stable inventory artifacts.
Build the optional pinned image, then explicitly select enrichment:

```bash
resurgam sandbox ghidra-build
resurgam analyse ./owned-native --ghidra
resurgam artifact analyse DIGEST --case CASE --ghidra
```

There is no `--analyze-headless`, `PATH`, or `GHIDRA_HOME` escape hatch. The
fixed Python adapter invokes only `/opt/ghidra/support/analyzeHeadless` and the
reviewed `ExportProgram.java` inside the resolved `linux/amd64` image. It
validates the input, exporter, Ghidra version, every output path, JSON shape,
reference, digest, and aggregate bound before materialising versioned
functions, imports, strings, call graph, per-function CFG, decompiled text,
and p-code artifacts. Failed container runs get typed receipts; incomplete
per-function decompilation is reported as partial.

The image is built from the checksum-pinned official Ghidra 12.1.2 release and
requires JDK 21. Ghidra's main repository is Apache-2.0, not MIT, but the full
distribution contains third-party and separately licensed components. The
image preserves its `LICENSE`, `licenses/`, `GPL/`, and `bom.json`
material; review those files for your use and redistribution.

## Tests

Run the complete standard-library suite:

```bash
ruff check .
PYTHONDONTWRITEBYTECODE=1 python -W error -m unittest discover -s tests -v
```

The suite covers safety arguments, fail-closed execution, output limits,
signals, timeouts, process-group termination, filesystem effects, deterministic
replay, input generation, nested threshold recovery, evidence validation, IR
round trips, code generation, synthesis, reconstruction, differential
comparison, strict JSON semantics, atomic artifacts, project locking, target
digest drift, technical-intelligence case transactions, identifier
normalisation, bounded scoped collectors, artifact ingestion and
identification, typed routing, adversarial one-level and recursive archive
decomposition, immutable analysis publication, deterministic graph export,
provenance-bound agent findings, CLI workflows, packaged resources, and
optional-backend contracts. It also covers the fixed no-shell tool executor,
verified container cleanup, strict native-worker schemas and aggregate bounds,
receipt-to-route binding, failed-receipt retention, native graph
normalisation, provenance digests, and evidence links.

Run the React/TypeScript dashboard gate with the locked dependency graph:

```bash
npm --prefix apps/dashboard ci
npm --prefix apps/dashboard run lint
npm --prefix apps/dashboard run typecheck
npm --prefix apps/dashboard test
npm --prefix apps/dashboard run build
npm --prefix apps/dashboard run audit
```

The build writes reviewed package inputs under
`resurgam/dashboard/assets`. End users install those generated assets from the
wheel and do not need Node.js. Frontend changes must include the updated lock
file and generated bundle; do not edit the bundle by hand.

Run the separate public documentation gate:

```bash
npm --prefix apps/docs ci
npm --prefix apps/docs run audit
RESURGAM_DOCS_BASE=/project-pages/ npm --prefix apps/docs run ci
```

This type-checks the React source and builds every Markdown route using a
non-root Pages base path. Generated documentation output is ignored and is not
included in the Python wheel or source distribution.

Test the exact distributions, rather than an editable checkout:

```bash
python -m build
python -m twine check dist/*
python -m venv /tmp/resurgam-wheel-test
/tmp/resurgam-wheel-test/bin/python -m pip install --no-deps dist/*.whl
(cd /tmp && /tmp/resurgam-wheel-test/bin/resurgam --version)
```

Test the production execution path:

```bash
resurgam sandbox build
resurgam observe \
  --target examples/shipping_calculator/target.py \
  --stdin '{"country":"SG","total":80,"tier":"gold"}'
```

CI runs Python lint, the warning-strict suite on Python 3.11–3.14, locked Node
installation, frontend lint/type/test/build, clean wheel and source-distribution
installation, installed-wheel dashboard-resource and CLI smoke tests,
artifact planning/recursive decomposition/static analysis and
reconstruction/verification smoke tests, a real `linux/amd64` Docker
observation, and an owned compiled ELF routed through the real isolated
inventory adapter. A separate non-skippable job builds the pinned Ghidra image
and routes an owned ELF through both isolated adapters with receipt, output,
merge, and graph-evidence assertions. Local unit tests use strict fakes; they
are not a substitute for that real-tool gate.
