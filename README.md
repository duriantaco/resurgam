<p align="center">
  <img src="asset/logo.png" alt="Resurgam phoenix logo" width="360">
</p>

# Resurgam

**Automated reverse engineering and technical reconnaissance.**

> Resurgam coordinates specialist tools, maps how software works, and connects
> it to packages, infrastructure, vulnerabilities, and releases.

Resurgam is a local-first investigation platform for unfamiliar, third-party,
or source-unavailable software. Give it authorised software bytes or a public
technical lead. Its unit of work is one case, designed to span archive
contents, package dependencies, native functions and calls, mobile or
container metadata, observed behaviour, domains and certificates, published
vulnerabilities, repositories, releases, and changes between versions.

Resurgam does not try to become a worse copy of every specialist tool. Ghidra
can decompile native code; package parsers describe shipped dependencies;
collectors inspect public infrastructure; sandboxes observe behaviour.
Resurgam's job is to select reviewed capabilities, coordinate them, normalise
their results into a software knowledge graph, connect discoveries across
layers, and guide the next useful action.

The target workflow is:

```text
artifact, package, app, container, domain, repository, release, or CVE
                              │
                     profile and route
                              │
       ┌────────────── specialist capabilities ──────────────┐
       │ manifests · native/Ghidra · mobile · container      │
       │ DNS/HTTPS · vulnerability/release data · behaviour  │
       └──────────────────────────┬───────────────────────────┘
                                  │
                       software knowledge graph
                                  │
          code · components · endpoints · infrastructure
              vulnerabilities · releases · behaviour
                                  │
                 dashboard · findings · next actions
```

Use Resurgam when you need to:

- orient yourself inside an unknown software artifact before choosing a deep
  specialist tool;
- move from something found in software—such as a package, URL, domain,
  native function, or mobile declaration—to its wider technical context;
- inspect how a package, application, container, binary, or release is put
  together and compare exact versions;
- retain a navigable case instead of manually reconciling unrelated JSON,
  decompiler, scanner, and OSINT outputs;
- reconstruct and differentially test a narrow authorised program interface
  when original source is unavailable.

Release comparison is one workflow, not the product identity. Resurgam is also
not a people-search platform, a mass Internet scanner, a magic website-to-
source-code converter, or a replacement for Ghidra/JADX and expert analysis.
A website, server, mobile app, package, container, or device is the **subject**;
the domain, repository record, CVE, archive, binary, firmware image, or
runnable program you provide is the **input**. It can only inspect the public
surface or supplied bytes that are actually in scope.

## What is implemented today?

The alpha already implements content-addressed artifact ingestion, bounded
archive decomposition, typed analyser routing, package-manifest analysis,
container and mobile metadata, native inventory, optional isolated Ghidra,
DNS/HTTPS-root/Certificate-Transparency and vulnerability/release collection,
CycloneDX case-graph interchange, a case knowledge graph, a case-read-only
React workbench, exact artifact comparison, and standalone bounded behavioural
reconstruction. It can now recover canonical public-looking
URL/domain candidates from supported native-string graphs and iOS ATS
declarations, turn them into a digest-bound DNS or HTTPS-root plan, reject
stale or unapproved execution, and connect collected IP, web-service, and
certificate records back to the source artifact.

The complete artifact-first coordinator is not implemented yet. The
`investigate` command is the deterministic control-plane scaffold: it reads the
case capability ledger, reports completed, partial, failed, unavailable, and
unhandled work, builds a digest-bound plan, and can run approved registered
collector steps. Analyser, decomposition, comparison, reconstruction, and
model-selected steps are not yet one automatic workflow. The older `agent`
command remains a single network-free DNS graph reviewer. Source packages are
currently mapped at the manifest/dependency layer rather than as Python or
TypeScript symbol/call graphs. No LLM or agent-framework download is required.
An optional no-tool assistant can explain the active review page or exact
Ghidra function from bounded, cited case projections; it is not an autonomous
investigation agent and its output is never case evidence.

## What can I give it?

| Investigation subject | Concrete input Resurgam accepts | What it can establish now |
| --- | --- | --- |
| Unknown software artifact | A lawfully acquired local file, archive, package, executable, mobile application, container export, or firmware image | Stable byte identity, format and architecture hints, safe archive structure, an applicable-analysis plan, and the target-specific layers described below. Supported native strings and iOS ATS declarations can become reviewable canonical public-looking domain/URL leads and approved DNS/HTTPS-root pivots. Known local/reserved forms are rejected, but syntax alone does not prove public DNS delegation. The same case can hold related public technical seeds. Resurgam does not infer code or infrastructure that is absent from the supplied bytes and public observations |
| Two software releases | Two case-attached artifacts with completed analyses; run depth-one decomposition on both to include shipped members | An evidence-preserving comparison of exact byte anchors, artifact-envelope metadata, verified top-level archive-member hashes/sizes, available static binary metadata and recovered symbol names, manifest-derived package/dependency/script/entry-point/technology declarations, container metadata, and mobile metadata. Duplicate member paths are compared as multisets; partial decomposition and incompatible methods suppress unsafe add/remove claims. The comparison does not explain source semantics, build an import/call graph, reconstruct installed files, derive an installed-file SBOM, or establish vulnerability applicability, reachability, runtime behaviour, safety, behavioural equivalence, or automatic approval. The resulting case package graph can be exported separately as scoped CycloneDX interchange |
| Public website or web app | A concrete domain | A system-resolver A/AAAA lookup, a separate verified TLS probe, and one explicitly selected HTTPS-root retrieval operation that may follow bounded same-origin HTTPS redirects: final URL, status, size and body digest; selected delivery/security headers; referenced scripts, styles, manifests, icons and origins from the returned HTML; inline-script hashes; and narrow rule-based technology indications. Referenced resources are inventoried, not fetched. DNS can disclose the reviewed name to the configured resolver |
| Certificate-history/name surface | A concrete domain | An explicitly selected pair of bounded crt.sh queries for the apex and subdomain wildcard, merged into certificate-log-entry, issuing-authority, and recovered-domain records. The target is not resolved or contacted. Logged issuance is not proof that a name exists or is still used; skipped rows, invalid/overlong names, truncation, or conflicting duplicates make coverage partial |
| Live server or backend | A domain, or software/configuration bytes you obtained lawfully | Only the same public HTTPS edge for a domain, plus whatever offline evidence the supplied bytes contain. It does not scan ports, enumerate services, identify the origin host or OS, authenticate, inspect a private backend, or discover an internal network |
| Deployed frontend | A concrete domain | The root document's selected HTML resource references and indicators. It does not download bundles, execute JavaScript, render the DOM, retrieve source maps, discover routes, or turn the public page into its private source repository |
| Frontend or npm project | ZIP/TAR/gzip, or direct `package.json`/`package-lock.json` content | Declared package identity, dependency constraints, locked package versions present in supported lockfiles, scripts, entry points, package manager/runtime declarations, and technology signals derived from declared dependencies |
| Python project or wheel | ZIP/TAR/gzip, direct `pyproject.toml`, or wheel metadata | Declared package identity, `Requires-Dist`, build backend, runtime requirement, optional groups, wheel tags, console/GUI/plugin entry points, and declared technology signals |
| Supplied or case-exported SBOM | CycloneDX 1.4/1.5/1.6 JSON for import, or an existing case package graph for export | Import records Package URL identities and dependency edges as supplied assertions with nothing-verified coverage. Export emits deterministic CycloneDX 1.6 with case entity IDs, linked observation IDs/modes/source URIs in namespaced properties, and coverage annotations; it does not reinterpret collection mode as an analysis technique or confidence score. This is interchange for recorded package claims, not automatic installed-file discovery, hash verification, VEX, or CVE applicability |
| Public GitHub project | `OWNER/REPOSITORY` | The first bounded page of public release and release-asset metadata. No commit history, source analysis, issue search, or release-to-byte provenance |
| Published vulnerability or package advisory lead | CVE/GHSA identifier, canonical package PURL, or exact package-version PURL | The attributed OSV record, a versionless package lead, or an exact OSV version match for npm, PyPI, Cargo, Go, Maven, RubyGems, and NuGet. Versionless relationships remain potential; exact matches remain candidate findings because artifact presence, reachability, and exploitability are separate questions |
| Native executable or library | Supplied ELF, PE, or Mach-O bytes | Generic header/strings inventory; isolated ELF imports/exports/symbols; optional Ghidra functions, disassembly, calls, CFG, decompilation, and p-code for supported native formats. The read-only Code evidence workspace joins an exact function to linked case findings, observation evidence, graph context, and provenance. Exact, non-truncated canonical public-looking URL/domain strings can be planned as DNS/HTTPS-root pivots without claiming the program used them or proving the name is publicly delegated |
| Android application | Supplied APK or AAB | Bounded archive/member evidence; opaque manifest documents; AAB module layout; DEX and native-library paths, hashes and content-magic classification; and signing-material/signing-block presence. It does not decode Android permissions/components/resources, decompile DEX, or validate signatures |
| iOS application | Supplied IPA | Bounded `Info.plist` application and extension metadata, URL schemes, ATS declarations, frameworks, native members, signing-material presence, and limited main Mach-O encryption evidence. ATS exception domains that pass the public-looking filter can become reviewable infrastructure leads. It does not decode entitlements/provisioning profiles, validate signing, decompile Swift/Objective-C, or observe runtime behaviour |
| Container image archive | Supplied Docker-save or OCI image-layout TAR | Bounded layout, image references/digests, platform and created metadata, declared entrypoint/command with recognised secret-shaped values redacted, environment **key names**, workdir/user/ports/volumes, and layer descriptors/lineage. It does not project a root filesystem, process whiteouts, inventory installed packages, verify layer contents, run the image, or derive an installed-package SBOM |
| Firmware, DEX, or WebAssembly | Supplied bytes | Identification, digest, shallow header information, and bounded strings. No filesystem carving, disassembly for these formats, emulation, hardware model, or semantic recovery |
| Narrow authorised CLI | A runnable deterministic Linux x86-64 program with JSON-compatible I/O | Observed behaviour, a generated Python replacement, and original-versus-clone differential verification over executed probes |

If you only supply a domain, Resurgam cannot infer the private repository or
database behind it. If you only supply an archive, it cannot prove which live
server deployed those bytes. Put both in one case when both are in scope; the
graph will keep them separate unless evidence supports a relationship.

## Five investigation layers

Resurgam uses depth labels so “supported” does not imply equal analysis for
every target:

1. **Public surface** — attributed DNS, TLS, HTTP-root, release, and
   vulnerability records.
2. **Archive structure** — content identity, safe member enumeration,
   deduplication, and containment lineage.
3. **Format-specific metadata** — npm/Python declarations, container image
   configuration and layer descriptors, or mobile package metadata and member
   evidence, depending on the selected route.
4. **Native semantics** — symbols, imports/exports, functions, calls, CFG,
   decompilation, and p-code where the selected native analyser supports them.
5. **Observed behaviour** — executed input/output probes and differential
   comparison for the narrow standalone reconstruction interface.

These are capability depths, not a promise that every input reaches level five.
The selected route, receipt, status, and unavailable fields state the actual
depth reached.

## What package analysis produces

`artifact analyse` automatically runs the bounded ecosystem-manifest route for
supplied ZIP, TAR, gzip, JSON, or text inputs. It recognises:

- npm `package.json`, `package-lock.json`, and `npm-shrinkwrap.json`;
- Python `pyproject.toml`;
- wheel `.dist-info/METADATA`, `WHEEL`, and `entry_points.txt`.

The analyser does not install the package, invoke a package manager, import
Python, evaluate a build backend, run npm scripts, or contact a registry. It
emits an immutable `ecosystem/manifest-inventory.json`, a tool receipt, and
evidence-linked graph facts such as:

```text
artifact ──has-manifest──────────▶ package-manifest
manifest ──declares-package──────▶ package
manifest ──declares-dependency───▶ package
package  ──depends-on────────────▶ package
manifest ──locks-dependency──────▶ package-version
manifest ──declares-script───────▶ package-script
manifest/package ─declares-entry-point─▶ package-entry-point
manifest ──indicates-technology──▶ technology
```

A `Next.js` or `Django` technology node means a supported manifest **declared**
the corresponding package. It is useful evidence about shipped metadata, not
proof that the framework executes in production. Dependency constraints are
not resolved transitively, and the analyser result alone is not an
installed-file SBOM or automatic CVE applicability decision. Resurgam can
export the package claims that are actually present in the case as scoped
CycloneDX interchange without upgrading those declarations into installation
or runtime facts.

## SBOM interchange

Export the recorded package graph as deterministic CycloneDX 1.6, optionally
anchored to a case artifact:

```bash
resurgam sbom export --case CASE --root ARTIFACT_SHA256 \
  --output case.cdx.json
```

Import a third-party CycloneDX 1.4, 1.5, or 1.6 document as asserted claims:

```bash
resurgam sbom import supplied.cdx.json --case CASE
```

Export preserves base package and package-version identities separately. A
package-level dependency stays versionless unless the graph itself established
a version-specific edge. Import uses explicit, unique `bom-ref` values first
and rejects reference collisions rather than attaching a dependency to the
wrong component. Neither direction verifies installation, package hashes,
licences, exploitability, or VEX status. See the
[full SBOM tutorial](https://duriantaco.github.io/resurgam/docs/sbom).

## What container and mobile analysis produce

`artifact analyse` also selects a bounded format-specific route when the
supplied bytes are structurally identified as a Docker-save archive, OCI image
layout, APK, AAB, or IPA. These routes parse metadata only; they neither
extract into filesystem paths nor execute an image or application.

- Container results are written to `container/inventory.json`. Image and layer
  entities preserve references, digest basis, platform, declared runtime
  configuration, layer order and descriptor sizes. This metadata inventory
  emits only valid environment **key names**, not their values. Recognised
  credential-shaped command arguments are replaced with `<redacted>` and make
  the result explicitly partial. The supplied archive is still stored, and
  generic strings or other case output may contain sensitive values; this is
  not a secret scanner. Layer payload digests are not verified and no root
  filesystem is reconstructed.
- Mobile results are written to `mobile/metadata.json`. IPA analysis decodes
  bounded plist declarations and records application, extension, framework,
  native-member, signing-material and main-executable encryption evidence.
  APK/AAB analysis records opaque manifest evidence, modules, DEX/native member
  evidence and signing-material markers. It does not decode Android
  permissions/components, validate a signature, or decompile application code.

Both routes publish immutable receipts and evidence-linked graph records. A
field such as a declared container port, iOS URL scheme, or present signature
container describes shipped metadata; it is not proof of a listening service,
runtime use, signature validity, permission grant, reachability, or security.

## Quick start: investigate one artifact

Resurgam requires Python 3.11 or newer and has no runtime Python dependencies.

```bash
python3 -m pip install .
resurgam --help
```

Analyse a package or source archive you are authorised to inspect:

```bash
resurgam case create package-review

resurgam artifact analyse ./package-or-source.tgz \
  --case package-review

resurgam investigate plan \
  --case package-review \
  --goal "Map the supplied software and prioritize bounded follow-up work" \
  --max-steps 16 \
  --max-network-steps 4

resurgam dashboard --case package-review
```

The path form snapshots the artifact into the case before analysis. The CLI
prints the analysis identifier, output tree, manifest/dependency totals,
packages, declared technology signals, receipt digests, and each selected
analyser's coverage status and known gaps. Add `--json` for the versioned
machine-readable result. Use `artifact decompose` separately
when you also want every safe archive member represented by `contains` edges:

```bash
resurgam artifact add ./package-or-source.tgz --case package-review
# Copy the printed SHA-256 into DIGEST.
resurgam artifact decompose "$DIGEST" --case package-review --max-depth 1
resurgam artifact analyse "$DIGEST" --case package-review --json
resurgam graph export --case package-review --output package-review.json
```

The `.tgz` example deliberately uses depth one: the direct decomposer can
stream TAR members through the gzip wrapper, while recursive traversal is
currently registered only for ZIP and uncompressed TAR containers.

`investigate plan` does not run a tool or mutate the case. It turns the case's
missing or retryable coverage into exact registry-bound calls and prints the
goal, tool/version/mode, contact/risk class, approval requirement, fixed
limits, execution fingerprint, and plan digest. Open **Investigation** in the
dashboard to see the default whole-case posture, including work that is
blocked, unavailable, unsupported, omitted by policy, or outside the current
route matrix. A CLI plan with custom goal, target, allowlists, or budgets is
not mirrored there. The detailed
[investigation guide](apps/docs/docs/investigation.md) shows the explicit digest
approval and CLI-only execution flow.

## Tutorial: from a shipped URL to public infrastructure

This controlled smoke test exercises the cross-layer path without Docker,
Ghidra, target execution, or an arbitrary third-party system. It creates a
small PE-shaped inspection fixture containing one URL for the IANA-reserved
documentation domain `example.com`. The file is not an executable program; it
exists only to make the recovered string and source offset deterministic.

```bash
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path

image = bytearray(512)
image[:2] = b"MZ"
image[60:64] = (64).to_bytes(4, "little")
image[64:68] = b"PE" + bytes((0, 0))
image[68:70] = (0x8664).to_bytes(2, "little")
endpoint = b"https://example.com/api/v1/status" + bytes((0,))
image[128 : 128 + len(endpoint)] = endpoint
Path("endpoint-fixture.exe").write_bytes(image)
print("sha256:" + sha256(image).hexdigest())
PY

DIGEST=a0408fb50e0afb3cfb2c31fab216baf506e2db00c8628f36a6157d3d60aeaf28
resurgam case create endpoint-pivot
resurgam artifact analyse endpoint-fixture.exe --case endpoint-pivot
resurgam artifact pivot-plan "$DIGEST" --case endpoint-pivot
```

The plan should recover one URL, derive `example.com`, and print one bounded
`dns.resolve-addresses` action plus an exact plan SHA-256. Planning is offline;
it does not resolve or contact the candidate. Copy the complete printed
`sha256:…` token into the approved run:

```bash
PLAN_SHA=PASTE_THE_PRINTED_PLAN_SHA256
resurgam artifact pivot-run "$DIGEST" \
  --case endpoint-pivot \
  --approve-plan "$PLAN_SHA"

resurgam dashboard --case endpoint-pivot
```

`pivot-run` recomputes the artifact, full exported graph, complete coverage
snapshot, bounded indicator projection, candidate set, collector selection,
action scope, limits, and digest before invoking the system resolver. A change
to any bound input makes the approval stale. The resolver lookup can disclose
the reviewed name to the machine's configured resolver. Once publication
commits, each attempted action is retained with its exact capability
fingerprints and a typed executed/failed outcome; transient failures receive
only their registered retry allowance, while an unchanged partial fixed-profile
result becomes blocked instead of looping. Atomicity applies to case
publication, not external contact: a stale final commit cannot undo DNS, TLS,
or HTTP requests already made. After a successful run, the Artifacts view shows
the source location,
candidate status, collection coverage, uncertainty, and a
path shaped like:

```text
artifact ─references-network-lead─▶ url
   url ─has-host─▶ domain:example.com ─resolves-to─▶ ip
```

The URL remains a recovered static candidate: it may be dead code, test data,
or inactive configuration. Passing the canonical public-looking filter rejects
known local/reserved forms but does not prove that the name is publicly
delegated. The DNS answer is a new resolver observation; it does not prove that
the artifact contacted that address or that the address is a private backend.

To plan the separately scoped HTTPS-root collector, select it explicitly and
approve the newly printed digest. This performs one system-resolver call, a
separate verified TLS probe, and one HTTPS-root retrieval operation. TLS may
try at most 16 resolved addresses; HTTP may make at most 11 requests across ten
same-origin redirects and at most 176 pinned-address connection attempts. Both
phases use a ten-second timeout ceiling per blocking I/O operation, not an
end-to-end action deadline. Each response read is capped at 512 KiB plus a
one-byte overflow check; only a final body of at most 512 KiB is inventoried.
The system-resolver call follows the operating system's resolver policy and has
no Resurgam-enforced wall-clock timeout. Use it only where you are authorised:

```bash
resurgam artifact pivot-plan "$DIGEST" \
  --case endpoint-pivot \
  --collector web-surface

resurgam artifact pivot-run "$DIGEST" \
  --case endpoint-pivot \
  --collector web-surface \
  --approve-plan PASTE_THE_NEW_PLAN_SHA256
```

Today this automatic bridge accepts canonical public-looking domains and
HTTP(S) URLs from directly linked, non-truncated static/Ghidra native-string
records, plus iOS ATS exception domains. It deliberately rejects credentials,
wildcards, literal IPs, known localhost/private/local/reserved forms, malformed
values, and unsupported suffix shapes. This filter does not query DNS and does
not prove that an accepted name is publicly delegated.
It does not yet mine arbitrary source archives, decompiler prose, Android
manifests, JavaScript bundles, container filesystems, or package scripts for
endpoints.

## Real release-comparison tutorial

This example compares two published, MIT-licensed
[`urllib3`](https://pypi.org/project/urllib3/) wheels from PyPI.
It is a useful first run because wheels contain real shipped package metadata,
while remaining small and safe to inspect without importing or executing the
package. Run it from a Resurgam checkout with Python 3.11 or newer. This route
uses only in-process wheel and manifest analysis: **Docker and Ghidra are not
needed**.

```bash
python3 -m pip install .

TUTORIAL_WORKSPACE="$(mktemp -d "${TMPDIR:-/tmp}/resurgam-urllib3.XXXXXX")"
mkdir -p \
  "$TUTORIAL_WORKSPACE/downloads/baseline" \
  "$TUTORIAL_WORKSPACE/downloads/candidate"

python3 -m pip download --no-deps --only-binary=:all: \
  urllib3==2.6.3 --dest "$TUTORIAL_WORKSPACE/downloads/baseline"
python3 -m pip download --no-deps --only-binary=:all: \
  urllib3==2.7.0 --dest "$TUTORIAL_WORKSPACE/downloads/candidate"

resurgam case create urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"

resurgam artifact add \
  "$TUTORIAL_WORKSPACE/downloads/baseline/urllib3-2.6.3-py3-none-any.whl" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
resurgam artifact add \
  "$TUTORIAL_WORKSPACE/downloads/candidate/urllib3-2.7.0-py3-none-any.whl" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
```

Keep using the same shell so `TUTORIAL_WORKSPACE` remains set. The variable
points to a disposable case root; after the tutorial, the whole temporary root
can be discarded.

Copy the two printed SHA-256 values into `BASELINE_SHA` and `CANDIDATE_SHA`,
then analyse and compare the exact bytes:

```bash
resurgam artifact analyse "$BASELINE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
resurgam artifact analyse "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"

resurgam artifact decompose "$BASELINE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --max-depth 1
resurgam artifact decompose "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --max-depth 1

resurgam artifact compare "$BASELINE_SHA" "$CANDIDATE_SHA" \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE" \
  --question "What changed in the shipped urllib3 wheel?"

resurgam dashboard \
  --case urllib3-release-review \
  --workspace "$TUTORIAL_WORKSPACE"
```

Open **Release comparisons** in the dashboard. You should see both exact hashes,
the observed comparison outcome, change totals per analysis dimension, evidence-linked
before/after values, and explicit gaps. In this wheel example, supported wheel
metadata and manifest-derived declarations can be compared, while native symbol recovery remains
partial for these Python wheels. Resurgam has not executed either release,
proved CVE applicability, established reachability, or verified behavioural
equivalence. Those gates therefore stay unknown instead of becoming a misleading
green result. The `--question` text is recorded as review context; the comparison
engine does not adjudicate that free-text question or approve the candidate.

The tutorial was verified against these exact PyPI bytes:

```text
urllib3 2.6.3  bf272323e553dfb2e87d9bfd225ca7b0f467b919d7bbd355436d3fd37cb0acd4
urllib3 2.7.0  9fb4c81ebbb1ce9531cce37674bbc6f1360472bc18ca9a553ede278ef7276897
```

For that pair, the comparison reports **21** observed scoped field deltas:
two artifact fields, 18 top-level shipped members, and one declared-package
record. Both wheels contain 42 regular members. Resurgam reports 15 changed
`.py` files plus changed `METADATA`, `RECORD`, and `WHEEL` documents, with zero
members added or removed; an independent ZIP inventory produced the same
18/0/0 result. Versioned `.dist-info` roots are normalised without discarding
the canonical `urllib3` distribution identity, so a normal release does not
become a noisy remove/add cascade. Twenty-four unchanged members and five
unchanged dependency declarations are suppressed.

The member result establishes exact unpacked-content hashes and sizes, not
what the Python edits mean. Resurgam still does **not** build a Python import or
call graph, recover source semantics, derive an installed-file SBOM, or decide
whether a changed path is reachable or risky. The case's recorded package
claims can be exported as CycloneDX, but that does not deepen this comparison
scope. Treat the 21 deltas as a substantially
deeper but still scoped release-comparison result. The engine's `next_steps` are generic
bounded follow-ups for unknown gates. It does not offer a behavior command for
these non-runnable wheel records; supply an owned entry point or target-specific
harness first. Any runtime-support or release-acceptance recommendation remains
analyst-authored.

Start a bounded public-evidence case:

```bash
resurgam case create public-surface

resurgam collect domain example.org \
  --case public-surface \
  --collector dns \
  --collector web-surface

resurgam collect domain example.org \
  --case public-surface \
  --collector certificate-transparency

resurgam collect repository OWNER/REPOSITORY \
  --case public-surface \
  --collector github-releases

resurgam collect cve CVE-YYYY-NNNN \
  --case public-surface \
  --collector osv
```

`web-surface` directly contacts one concrete domain and must be selected
explicitly. It performs system DNS resolution, a separate verified TLS probe,
and one HTTPS-root retrieval operation that may follow bounded same-origin
HTTPS redirects. It inventories supported references from the returned root
HTML, but does not fetch them, crawl links, enumerate subdomains, run browser
JavaScript, or scan the resolved server. DNS can disclose the reviewed name to
the configured resolver.

`certificate-transparency` is separately opt-in because one crt.sh query can
expand a case by thousands of candidate names. It makes two fixed-host crt.sh
queries and never resolves or contacts the target domain. Certificate issuance
is not proof that a hostname exists; skipped rows, invalid or overlong names,
truncation, and conflicting duplicates make coverage partial rather than
silently disappearing.

Each successful `collect` invocation is one timestamped capture, not a
monitoring job. To build a chronology, deliberately run the same bounded
command again later, while it remains authorised, then export the
history-bearing layer:

```bash
resurgam collect domain example.org \
  --case public-surface \
  --collector dns \
  --collector web-surface

resurgam graph export \
  --case public-surface \
  --output public-surface.json \
  --with-knowledge
```

The second capture adds new timestamped evidence, claims, and coverage. It does
not start a scheduler, and a value that differs between captures is an observed
change—not automatically a contradiction or vulnerability.

## Native analysis and Ghidra

The production-intended ELF inventory and optional Ghidra routes use fixed,
network-disabled Docker profiles and fail closed if their image is unavailable.

```bash
resurgam sandbox build
resurgam case create native-review
resurgam artifact analyse ./owned-program \
  --case native-review \
  --tool-image resurgam-sandbox:0.1.0
```

Ghidra is optional native-code enrichment, not the whole product and not a
website, mobile, or package analyser:

```bash
resurgam sandbox ghidra-build
resurgam artifact analyse "$DIGEST" \
  --case native-review \
  --tool-image resurgam-sandbox:0.1.0 \
  --ghidra \
  --ghidra-image resurgam-ghidra:12.1.2
```

The Ghidra image uses the checksum-pinned official 12.1.2 release and JDK 21.
Ghidra's main repository is Apache-2.0; its distribution also contains
third-party and separately licensed components, whose notices are preserved in
the image. Each successful run preserves both the bounded semantic evidence and
a digest-bound native `program.gzf` packed by Ghidra itself.

To inspect the program and the complete Resurgam case in the same native UI,
install the matching Ghidra 12.1.2 desktop release and build the packaged
extension:

```bash
resurgam ghidra extension \
  --ghidra-home /path/to/ghidra_12.1.2_PUBLIC \
  --output ./dist
```

Install the resulting ZIP with Ghidra's **File -> Install Extensions**, restart
Ghidra, and enable **Resurgam Results Plugin** once under **File -> Configure**
in CodeBrowser. This is Ghidra's normal extension workflow; the provider is
native Java/Swing and does not render HTML.

Optionally configure contextual explanation once. The prompt is read without
echo and the key is stored by the operating-system keyring backend; it is not
written to the workspace, dashboard, Ghidra project, or launch environment:

```bash
resurgam ai configure --provider openai
resurgam ai status
```

Then prepare and open the packed program through Ghidra's own Project Manager
and CodeBrowser:

```bash
resurgam ghidra open \
  --case native-review \
  --analysis ANALYSIS_ID \
  --ghidra-home /path/to/ghidra_12.1.2_PUBLIC
```

If the case contains only one Ghidra analysis, `--analysis` is optional. The
first invocation verifies the immutable case publication, imports the `.gzf`
without re-running analysis into a separate mutable project, and launches
Ghidra. Later invocations reuse only a project whose handoff record still
matches the case evidence. Use `--prepare-only` to import without launching.
The command also writes a bounded, digest-bound case snapshot beside that
project. The native **Resurgam Results** provider shows its findings, entities,
relationships, evidence, subjects, claims, coverage, and provenance links in
filterable docked tables. Selecting a row shows the canonical record;
double-clicking an address-linked row moves CodeBrowser to the corresponding
program address. Its **Ask** tab follows the active CodeBrowser function and
uses the same exact, verified function publication plus linked Resurgam
findings and evidence. It starts an authenticated, process-bound loopback
helper, but contacts the configured model provider only after **Ask** is
pressed. Switching to a different artifact tears that helper down and refuses
to attach the case context.

For the normal review loop, start `resurgam dashboard --case CASE` and open
**Code evidence**. It presents verified Ghidra decompilation, instruction
listing, CFG records, and p-code beside Resurgam's linked findings, evidence,
graph relationships, and digest provenance. It is deliberately a bounded,
read-only triage surface—not a Ghidra clone or code editor. The native command
above remains the handoff for renaming, retyping, patching, debugging, richer
graph interaction, and other deep reverse-engineering work.

End-to-end real-case command sequence:

```bash
# One-time local images (Docker must be running).
resurgam sandbox build
resurgam sandbox ghidra-build

# Analyse a file directly; it is ingested into the case first.
resurgam case create native-review
resurgam artifact analyse ./suspect.bin \
  --case native-review \
  --tool-image resurgam-sandbox:0.1.0 \
  --ghidra \
  --ghidra-image resurgam-ghidra:12.1.2

# Launch the local workbench and choose Code evidence.
resurgam dashboard --case native-review

# Optional: open the same verified program for native deep analysis.
resurgam ghidra open \
  --case native-review \
  --ghidra-home /path/to/ghidra_12.1.2_PUBLIC
```

The Code evidence workspace itself does not require a desktop Ghidra install;
the isolated analysis image supplies its data. Install desktop Ghidra only for
the optional `resurgam ghidra open` deep-analysis handoff. If the publication
predates the disassembly contract, rerun `artifact analyse --ghidra` so its
immutable analysis result contains the indexed `disassembly/` documents.

## Behavioural reconstruction

The executable reconstruction engine is currently separate from the case
artifact workflow. For an owned or authorised deterministic JSON CLI:

```bash
resurgam sandbox build

resurgam reconstruct ./owned-target \
  --schema schema.json \
  --runs 150 \
  --language python \
  --output reconstructed

resurgam verify \
  ./owned-target \
  reconstructed/main.py \
  --schema schema.json \
  --runs 500
```

Agreement is scoped to executed probes. Resurgam does not recover original
source, comments, variable names, or prove behaviour over unseen inputs.
`reconstruct --plan --case ...` currently performs eligibility planning only;
it does not execute the case artifact or publish a verified clone into the
case.

## Cases, knowledge graph, and dashboard

A case stores:

- content-addressed artifacts and immutable analysis trees;
- attributed collector observations and raw-payload digests;
- typed entity snapshots and relationships;
- stable subjects that join snapshots with the same canonical kind and key;
- timestamped claims whose values, basis, and evidence links remain immutable;
- bounded coverage records with the capability, declared scope, status, and
  known gaps for an attempted collection or analysis;
- evidence links from derived graph facts to observations;
- analyst findings and deterministic agent output;
- analyser requests, limits, configurations, receipts, and statuses.

An entity is an immutable snapshot: changing its observed properties can
produce another entity identifier. A subject is the stable identity anchor
across those snapshots. Claims record what a particular capture established;
they are not silently overwritten by a newer value. Coverage records what was
actually attempted. **No coverage record means “not recorded,” not “absent.”**

The packaged React dashboard is a loopback-only review workbench over one
local case. Case records remain read-only; the only non-GET route sends a
bounded assistant request when the analyst explicitly asks a question:

```bash
resurgam dashboard --case CASE
```

It opens with a plain-language software-review question, prioritised findings,
and a concrete decision path: understand the claim, inspect exact code, then
resolve remaining uncertainty. Navigation is phrased by analyst outcome—what
needs attention, inspect code, what to do next, what changed, relationships,
software, and evidence—instead of exposing case tables as the product model.
It also includes recovered infrastructure, ecosystem/container/mobile
summaries, a verified Code evidence workspace, and a native Ghidra handoff when
present. In the Graph view, select a map node or node-list row to open its
subject dossier: stable identity, latest observed facts, values that changed
across captures, declared coverage and gaps, and linked evidence chronology.
The dashboard does not decide whether changed values conflict. The
always-visible **Ask Resurgam** panel first states what the active page can
answer and lists the bounded sources available. It makes no provider request
on page load. When asked, it sends only those server-resolved projections,
returns plain-text explanation with mapped source IDs, supports follow-up
questions, and cannot create, edit, confirm, reject, or resolve a finding. If
no key is configured it shows the keyring setup commands above. For recovered
URLs, the local UI
projection strips user information, query strings, and fragments, but retains
the path; paths can still contain sensitive identifiers. The case and its
token-bound dashboard remain local and should be protected accordingly.

Open **Investigation** to see the default current whole-case goal and target,
request policy, compatible completed work, blocked/unavailable/unsupported
questions, and the ordered registry-bound calls. Every proposed call identifies
its exact tool profile, contact/risk class, approval requirement, limits, scope,
and fingerprint. Custom CLI request flags are not persisted into this view. The
view is read-only; approval and execution stay in the CLI.

The dashboard is not the public GitHub Pages site and should not be exposed
through a proxy or tunnel. `resurgam graph export` remains the compatible
deterministic graph representation; add `--with-knowledge` when the export must
also contain subjects, claims, claim-evidence links, and coverage.

For example, selecting a collected domain should give you something shaped
like this—not a generic node dump:

```text
Stable subject        domain:example.org
Latest facts          resolves-to → ip:<observed address>
Coverage              dns.resolve-addresses (complete for A/AAAA lookup)
Declared scope        system resolver; record types A and AAAA
Known gaps            CNAME chain and TTL not collected
Coverage              web.https-root (one root retrieval; redirects may add requests)
Known gaps            linked resources not fetched; no routes, ports, or backend
Evidence timeline     one row per timestamped DNS or HTTPS-root observation
```

“Complete” applies only to the displayed scope. It does not mean the whole
website or server was examined.

## Current limits

Resurgam does **not** currently provide:

- Nmap/Naabu wrapping, active port or network discovery, or device control;
- arbitrary crawling, browser automation, account access, or private-backend
  inspection;
- remote package/source acquisition from a domain;
- endpoint extraction outside supported native strings and iOS ATS, automatic
  high-volume advisory collection, or a coordinator that can yet execute every
  analyser, comparison, reconstruction, and pivot capability itself;
- general JavaScript/Python AST, import, route, or data-flow analysis;
- decoded Android manifest/resource/DEX semantics, or iOS entitlement,
  provisioning-profile, and signature-validity analysis;
- container root-filesystem projection, whiteout processing, installed-package
  inventory, layer-content verification, image execution, or firmware
  carving/emulation;
- automatic installed-file/artifact-complete SBOM discovery, artifact-to-CVE
  applicability, reachability, or exploitability; scoped CycloneDX case-graph
  import/export is implemented;
- malware detonation, exploit development, zero-day classification, or a
  disclosure service;
- an autonomous multi-step or shell-enabled model agent, installable
  tool-plugin system, or multi-user hosted platform. The optional contextual
  assistant has no tools and cannot mutate a case.

The implemented `public-surface` agent is deterministic, network-free, and
limited to reviewing already collected DNS graph facts. It is a safe proposal
and commit scaffold, not yet the coordinator described at the top of this
README.

## Documentation

- [What Resurgam is](apps/docs/docs/index.md)
- [Capabilities and limits](apps/docs/docs/capabilities.md)
- [Artifact and package analysis](apps/docs/docs/artifact-analysis.md)
- [Gap-driven case investigation](apps/docs/docs/investigation.md)
- [CycloneDX SBOM interchange](apps/docs/docs/sbom.md)
- [Technical OSINT](apps/docs/docs/technical-osint.md)
- [Behavioural reconstruction](apps/docs/docs/reconstruction.md)
- [Local analyst dashboard](apps/docs/docs/dashboard.md)
- [CLI map](apps/docs/docs/reference/cli.md)
- [Interactive release-comparison and technical-OSINT replays](https://duriantaco.github.io/resurgam/demo)

Preview the Docusaurus site locally:

```bash
npm --prefix apps/docs ci
npm --prefix apps/docs run dev
```

The Pages workflow publishes only the static documentation build. It never
publishes a local case database, artifact, or dashboard token.

## Safety

Use Resurgam only on data, systems, and software you own or are authorised to
assess. Generic parsers still inspect untrusted bytes in the host process;
Docker isolation is a hardening layer, not a malware-analysis guarantee.
Reconstruction executes the target, so use the Docker backend for untrusted
inputs. Treat cases, exports, strings, decompilation, probes, and generated code
as potentially sensitive. Read [SECURITY.md](SECURITY.md) and the
[safety guide](apps/docs/docs/safety.md) before handling hostile artifacts.

## Development and verification

```bash
python3 -m pip install -e '.[dev]'
ruff check .
PYTHONDONTWRITEBYTECODE=1 pytest .

npm --prefix apps/dashboard ci
npm --prefix apps/dashboard run ci

npm --prefix apps/docs ci
RESURGAM_DOCS_BASE=/project-pages/ npm --prefix apps/docs run ci
```

Real Docker and Ghidra CI jobs separately build the pinned images and analyse
owned fixtures. Unit-test fakes are not substitutes for those real-tool gates.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules. Resurgam is
licensed under [Apache-2.0](LICENSE).
