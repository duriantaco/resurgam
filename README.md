<p align="center">
  <img src="asset/logo.png" alt="Resurgam phoenix logo" width="360">
</p>

# Resurgam

**Artifact-centric reverse engineering, technical OSINT, and bounded software
reconstruction.**

Resurgam is a local, case-based workbench for answering a practical question:
**what changed in this exact software release, and what evidence is still
missing from the review?** It collects bounded public technical evidence,
analyses supplied bytes, compares releases, links every derived fact to a
receipt, and keeps unknowns explicit.

The useful output is not “eight tools ran.” It is a review another analyst can
challenge: the exact baseline and candidate bytes, observed field deltas in
the covered layers, the evidence behind each change, what was not compared, and
the next bounded test. Resurgam complements Ghidra and other specialist tools;
it does not try to replace them.

It is not a universal scanner. A website, server, mobile app, package, or
device is the **subject** of an investigation. The domain, repository record,
CVE, archive, binary, firmware image, or runnable program you provide is the
**input**. Resurgam can only see the surface represented by that input.

## What can I give it?

| Investigation subject | Concrete input Resurgam accepts | What it can establish now |
| --- | --- | --- |
| Two software releases | Two case-attached artifacts with completed analyses; run depth-one decomposition on both to include shipped members | An evidence-preserving comparison of exact byte anchors, artifact-envelope metadata, verified top-level archive-member hashes/sizes, available static binary metadata and recovered symbol names, manifest-derived package/dependency/script/entry-point/technology declarations, container metadata, and mobile metadata. Duplicate member paths are compared as multisets; partial decomposition and incompatible methods suppress unsafe add/remove claims. It does not explain source semantics, build an import/call graph, reconstruct installed files, emit an SBOM, or establish vulnerability applicability, reachability, runtime behaviour, safety, behavioural equivalence, or automatic approval |
| Public website or web app | A concrete domain | Current system-resolver A/AAAA answers and one explicitly requested HTTPS-root observation: final URL, status, size and body digest; selected delivery/security headers; a separately verified TLS leaf; referenced scripts, styles, manifests, icons and origins from the returned HTML; inline-script hashes; and narrow rule-based technology indications. Referenced resources are inventoried, not fetched |
| Live server or backend | A domain, or software/configuration bytes you obtained lawfully | Only the same public HTTPS edge for a domain, plus whatever offline evidence the supplied bytes contain. It does not scan ports, enumerate services, identify the origin host or OS, authenticate, inspect a private backend, or discover an internal network |
| Deployed frontend | A concrete domain | The root document's selected HTML resource references and indicators. It does not download bundles, execute JavaScript, render the DOM, retrieve source maps, discover routes, or turn the public page into its private source repository |
| Frontend or npm project | ZIP/TAR/gzip, or direct `package.json`/`package-lock.json` content | Declared package identity, dependency constraints, locked package versions present in supported lockfiles, scripts, entry points, package manager/runtime declarations, and technology signals derived from declared dependencies |
| Python project or wheel | ZIP/TAR/gzip, direct `pyproject.toml`, or wheel metadata | Declared package identity, `Requires-Dist`, build backend, runtime requirement, optional groups, wheel tags, console/GUI/plugin entry points, and declared technology signals |
| Public GitHub project | `OWNER/REPOSITORY` | The first bounded page of public release and release-asset metadata. No commit history, source analysis, issue search, or release-to-byte provenance |
| Published vulnerability | CVE or GHSA identifier | The attributed OSV record, aliases, affected-package declarations, and references. No automatic proof that a supplied artifact is affected, reachable, or exploitable |
| Native executable or library | Supplied ELF, PE, or Mach-O bytes | Generic header/strings inventory; isolated ELF imports/exports/symbols; optional Ghidra functions, calls, CFG, decompilation, and p-code for supported native formats |
| Android application | Supplied APK or AAB | Bounded archive/member evidence; opaque manifest documents; AAB module layout; DEX and native-library paths, hashes and content-magic classification; and signing-material/signing-block presence. It does not decode Android permissions/components/resources, decompile DEX, or validate signatures |
| iOS application | Supplied IPA | Bounded `Info.plist` application and extension metadata, URL schemes, ATS declarations, frameworks, native members, signing-material presence, and limited main Mach-O encryption evidence. It does not decode entitlements/provisioning profiles, validate signing, decompile Swift/Objective-C, or observe runtime behaviour |
| Container image archive | Supplied Docker-save or OCI image-layout TAR | Bounded layout, image references/digests, platform and created metadata, declared entrypoint/command with recognised secret-shaped values redacted, environment **key names**, workdir/user/ports/volumes, and layer descriptors/lineage. It does not project a root filesystem, process whiteouts, inventory installed packages, verify layer contents, run the image, or emit an SBOM |
| Firmware, DEX, or WebAssembly | Supplied bytes | Identification, digest, shallow header information, and bounded strings. No filesystem carving, disassembly for these formats, emulation, hardware model, or semantic recovery |
| Narrow authorised CLI | A runnable deterministic Linux x86-64 program with JSON-compatible I/O | Observed behaviour, a generated Python replacement, and original-versus-clone differential verification over executed probes |

If you only supply a domain, Resurgam cannot infer the private repository or
database behind it. If you only supply an archive, it cannot prove which live
server deployed those bytes. Put both in one case when both are in scope; the
graph will keep them separate unless evidence supports a relationship.

## Five analysis depths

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

These are evidence depths, not a promise that every input reaches level five.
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
not resolved transitively, and the result is not yet an SBOM or automatic CVE
applicability decision.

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

## Quick start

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
resurgam artifact decompose "$DIGEST" --case package-review --max-depth 3
resurgam artifact analyse "$DIGEST" --case package-review --json
resurgam graph export --case package-review --output package-review.json
```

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
call graph, recover source semantics, resolve an SBOM, or decide whether a
changed path is reachable or risky. Treat the 21 deltas as a substantially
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

resurgam collect repository OWNER/REPOSITORY \
  --case public-surface \
  --collector github-releases

resurgam collect cve CVE-YYYY-NNNN \
  --case public-surface \
  --collector osv
```

`web-surface` directly contacts one concrete HTTPS root and must be selected
explicitly. It inventories supported references from that returned root HTML,
but does not fetch them, crawl links, enumerate subdomains, run browser
JavaScript, or scan the resolved server.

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
the image.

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

## Cases, evidence, and dashboard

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

The packaged React dashboard is a read-only, loopback-only view of one local
case:

```bash
resurgam dashboard --case CASE
```

It shows overview, graph, artifacts, ecosystem/container/mobile summaries,
analyses, findings, evidence, and native/Ghidra documents when present. In the
Graph view, select a map node or node-list row to open its subject dossier:
stable identity, latest observed facts, values that changed across captures,
declared coverage and gaps, and linked evidence chronology. The dashboard does
not decide whether changed values conflict.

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
Coverage              web.https-root (complete for one GET at crawl depth 0)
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
- general JavaScript/Python AST, import, route, or data-flow analysis;
- decoded Android manifest/resource/DEX semantics, or iOS entitlement,
  provisioning-profile, and signature-validity analysis;
- container root-filesystem projection, whiteout processing, installed-package
  inventory, layer-content verification, image execution, or firmware
  carving/emulation;
- automatic artifact-to-CVE applicability, reachability, exploitability, or
  SBOM generation;
- malware detonation, exploit development, zero-day classification, or a
  disclosure service;
- a general shell-enabled AI agent or multi-user hosted platform.

The implemented `public-surface` agent is deterministic, network-free, and
limited to reviewing already collected DNS graph facts.

## Documentation

- [What Resurgam is](apps/docs/docs/index.md)
- [Capabilities and limits](apps/docs/docs/capabilities.md)
- [Artifact and package analysis](apps/docs/docs/artifact-analysis.md)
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
PYTHONDONTWRITEBYTECODE=1 python3 -W error -m unittest discover -s tests -v

npm --prefix apps/dashboard ci
npm --prefix apps/dashboard run ci

npm --prefix apps/docs ci
RESURGAM_DOCS_BASE=/project-pages/ npm --prefix apps/docs run ci
```

Real Docker and Ghidra CI jobs separately build the pinned images and analyse
owned fixtures. Unit-test fakes are not substitutes for those real-tool gates.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules. Resurgam is
licensed under [Apache-2.0](LICENSE).
