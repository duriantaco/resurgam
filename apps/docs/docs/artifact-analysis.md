---
title: Artifact analysis
description: Analyse supplied packages, container archives, mobile applications, firmware, and native binaries with bounded routes, receipts, and explicit gaps.
---

# Artifact analysis

Use this workflow when you possess software bytes you may lawfully inspect.
Resurgam snapshots the exact file by SHA-256, selects registered routes, writes
immutable outputs and receipts, and links derived graph facts to one analysis
observation.

The subject may be a frontend, Python package, mobile app, container, firmware
image, or native program. The analyser only sees the supplied file. It does not
infer a deployment, private repository, or live backend from those bytes.

## The nine artifact operations

| Operation | What it does | Executes supplied code? |
| --- | --- | --- |
| `artifact add` | Snapshot exact bytes, attach one canonical shallow byte identity, and retain bounded structural identification as supplied-evidence metadata for routing | No |
| `artifact list` | List the artifacts already attached to a case | No |
| `artifact show` | Resolve one attached artifact by digest, URI, or entity identifier | No |
| `artifact plan` | Explain which registered analyser can satisfy requested capabilities | No analyser execution |
| `artifact decompose` | Stream safe ZIP/TAR members into the content-addressed store and add containment lineage | No |
| `artifact analyse` | Run generic inventory plus applicable ecosystem, container, mobile, or native routes and publish receipts | No target execution |
| `artifact compare` | Compare two exact analysed artifacts and retain a conservative release-review record | No target execution |
| `artifact pivot-plan` | Recover supported canonical public-looking URL/domain candidates and produce graph-bound DNS/HTTPS-root actions | No collection or target contact |
| `artifact pivot-run` | Recompute and execute the exact approved pivot plan through registered bounded collectors | DNS query; or, when explicitly selected, DNS plus a separate TLS probe and one HTTPS-root retrieval that may follow bounded same-origin redirects |

`artifact analyse PATH` adds the file when necessary. A digest or artifact
entity ID analyses bytes already present in the case.

## Tutorial: move from a shipped PE endpoint to infrastructure

After analysis, `pivot-plan` inspects only directly linked, bounded sources:
non-truncated static/Ghidra native strings and decoded iOS ATS exception
domains. It accepts canonical public-looking HTTP(S) URLs or domains and
rejects credentials, wildcards, literal IPs, malformed values, and known
localhost/private/local/reserved forms. This is a syntactic safety filter. It
does not query DNS and does not prove that an accepted name is publicly
delegated.

The following controlled fixture is a complete copy/paste workflow. It creates
a harmless PE-shaped file containing one URL for the IANA-reserved
documentation domain `example.com`. It is not an executable program and needs
neither Docker nor Ghidra.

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
CASE=endpoint-pivot
resurgam case create "$CASE"
resurgam artifact analyse endpoint-fixture.exe --case "$CASE"
resurgam artifact pivot-plan "$DIGEST" --case "$CASE"
```

Use a different case name if `endpoint-pivot` already exists. The plan is
offline: it should recover the shipped URL, derive `example.com`, and print one
DNS action. Review its source basis and byte location, resolver contact mode,
risk class, fixed A/AAAA lookup limit, and exact plan SHA-256. A candidate can
be dead code, test data, or inactive configuration.

Copy the complete printed `sha256:…` token only after that review:

```bash
PLAN_SHA=PASTE_THE_PRINTED_PLAN_SHA256
resurgam artifact pivot-run "$DIGEST" \
  --case "$CASE" \
  --approve-plan "$PLAN_SHA"

resurgam dashboard --case "$CASE"
```

Execution recomputes the exact artifact, full exported graph, complete coverage
snapshot, bounded indicator projection, candidate set, collector selection,
action scope, limits, and digest before contact. The final transaction then
rechecks the graph and coverage digests before case publication. A change to
any bound input makes the approval stale. The plan retains explicit satisfied,
retryable, blocked, unavailable, and not-applicable posture instead of hiding
non-runnable candidates. The DNS run can disclose `example.com` to the
machine's configured resolver. Successful output is connected back as:

```text
artifact ─references-network-lead─▶ url/domain
url ─has-host─▶ domain ─resolves-to─▶ ip
```

The recovered value remains a candidate, not proof that the software contacted
the host or that the name was publicly delegated before resolution. The
current IP is a separate timestamped resolver observation, not a claim that it
is an origin or private backend. Once publication commits, its raw payload
retains the full approval preimage and one exact-fingerprinted typed outcome
per attempted call. A transient failure can be proposed only up to its
registered attempt bound; an unchanged partial fixed-profile result is blocked
until the reviewed scope or limits change. Case publication is atomic, but
network effects are not rollbackable: a concurrent case change can reject the
final commit after DNS, TLS, or HTTP contact already occurred.

HTTPS-root collection is separately selected because it directly contacts the
target:

```bash
resurgam artifact pivot-plan "$DIGEST" \
  --case "$CASE" \
  --collector web-surface

WEB_PLAN_SHA=PASTE_THE_NEW_PLAN_SHA256
resurgam artifact pivot-run "$DIGEST" \
  --case "$CASE" \
  --collector web-surface \
  --approve-plan "$WEB_PLAN_SHA"
```

That path performs system DNS resolution, a separate verified TLS probe, and
one HTTPS-root retrieval operation. The retrieval may follow bounded redirects
only within the same HTTPS origin, so it can involve more than one HTTP
request. It can add a web service, verified leaf certificate, public IPs,
referenced resources/origins, and narrow technology signals. It still performs
no crawl, route enumeration, referenced-resource fetch, port scan,
authentication, or backend discovery.

## npm and Python manifest inventory

For supplied ZIP, TAR, gzip, JSON, or text artifacts, analysis automatically
runs the bounded `resurgam.ecosystem-manifest` route. It recognises:

| Manifest | Recovered declarations |
| --- | --- |
| npm `package.json` | Package name/version/private flag, package manager, Node engine, dependency scopes and constraints, scripts, `bin`, `main`/`module`/`browser` entry points |
| npm `package-lock.json` / `npm-shrinkwrap.json` | Lockfile version, root declarations, locked package names/versions/install paths, integrity and development/optional/peer/link flags |
| Python `pyproject.toml` | Project name/version, Python requirement, dependencies, optional groups, build backend/requirements, console/GUI/plugin entry points |
| Wheel `.dist-info/METADATA` | Package identity/version, `Requires-Python`, `Requires-Dist` declarations |
| Wheel `.dist-info/WHEEL` | Wheel version, generator, root-is-purelib flag, tags |
| Wheel `.dist-info/entry_points.txt` | Console, GUI, and other declared entry-point groups and targets |

The parser applies time, archive-entry, manifest-count, per-manifest byte,
aggregate byte, path, expansion-ratio, document-depth/node, dependency, lock,
script, entry-point, and diagnostic limits. Unsafe or ambiguous member paths,
duplicate manifest paths, malformed documents, and exceeded limits remain
explicit diagnostics or partial results.

It never extracts a member path, installs a dependency, invokes npm/pip,
imports Python, evaluates a marker or build backend, runs a script, or contacts
a registry.

## Real open-source example: Juice Shop source archive

The [five-minute tutorial](/docs/getting-started) downloads and checksum-checks
the GitHub-generated source archive for OWASP Juice Shop `v20.1.1`. Juice Shop
is a public, intentionally insecure training project distributed under the MIT
License; this example analyses its published source archive, not a private
project or the shared live application.

```text
juice-shop-v20.1.1-source.tar.gz
sha256:4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911
```

After completing that download, analyse the supplied bytes directly:

```bash
resurgam case create juice-package

resurgam artifact analyse juice-shop-v20.1.1-source.tar.gz \
  --case juice-package

resurgam dashboard --case juice-package
```

With the checksum-pinned archive above, the ecosystem route produced:

```text
Status:                  complete
Archive entries seen:       1450
Supported manifests:           2
Packages:                       2
Dependency declarations:     180
Scripts:                       40
Technology signals:            5

Packages:
  frontend@20.1.1
  juice-shop@20.1.1

Declared technology signals:
  Angular     from @angular/core in frontend/package.json
  Express     from express in package.json
  TypeScript  from typescript declarations
  Vitest      from vitest in frontend/package.json
```

This is materially more than archive filenames and strings: the dependency,
scope, version-constraint, script, runtime, and technology facts come from two
parsed `package.json` documents and are attached to their manifest evidence.

It is still declarative. “Express declared at `^4.22.1`” does not prove that a
production process loaded Express. “Angular declared” does not reveal the
deployed website's private backend. The source archive contained no supported
lockfile, so this run recovered no locked versions. Resurgam does not resolve
the 180 declarations transitively and does not label them vulnerable.

## What appears in the graph

Package analysis adds typed, evidence-linked facts:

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

Relationship properties preserve the manifest ID, raw declaration, dependency
scope, optional/direct state, install path, or execution state as applicable.
Technology edges include their basis and `runtime_proven: false`.

The immutable analysis tree contains:

```text
static/
  inventory.json
  strings.json
ecosystem/
  manifest-inventory.json
receipts/
  static.json
  ecosystem.json
```

Container or mobile inputs add their applicable result and receipt without
creating empty output for the other profile:

```text
container/inventory.json
receipts/container.json

mobile/metadata.json
receipts/mobile.json
```

The local dashboard's artifact analysis card shows bounded package,
dependency, lock, script, entry-point, and technology summaries. Export the
full authoritative graph when you need every record:

```bash
resurgam graph export \
  --case juice-package \
  --output /tmp/juice-package.json
```

## Analyse a wheel

```bash
resurgam case create wheel-review
resurgam artifact analyse ./distribution.whl --case wheel-review
```

A normal wheel can yield its `.dist-info/METADATA`, `WHEEL`, and
`entry_points.txt` records even though the canonical case identity remains a
shallow ZIP classification. Expect declared `Requires-Dist` dependencies,
runtime requirement, wheel tags, and entry points where the wheel contains
them.

This is a distribution audit, not a source-control audit. It cannot see Git
history, ignored files, omitted source, dynamic metadata that was not rendered
into the wheel, or imports performed at runtime.

## Analyse a direct manifest

For direct JSON or text files, Resurgam uses the original supplied basename
from the artifact's linked `artifact.supplied` observation as an
evidence-bound manifest-kind hint. It can therefore analyse a minimal file
actually supplied as `package.json` without treating an unrelated
`profile.json` containing `name` and `version` as npm evidence:

```bash
resurgam case create manifest-review
resurgam artifact analyse ./package.json --case manifest-review --json
resurgam dashboard --case manifest-review
```

The source-name observation does not become part of canonical byte identity;
it is retained in the analysis configuration and receipt. If the same bytes
are linked under conflicting recognised basenames, the hint fails closed as
ambiguous. Without a usable hint, only a strongly shaped direct document is
content-classified. Archive members continue to use their exact retained
member paths.

## Decompose when member lineage matters

Manifest analysis scans the supplied container itself. Run decomposition as a
separate operation when you also need content-addressed member artifacts and
`contains` edges:

```bash
resurgam artifact add ./source-or-package.tgz --case package-review
# Copy the printed SHA-256.
resurgam artifact decompose "$DIGEST" \
  --case package-review \
  --max-depth 1
resurgam artifact analyse "$DIGEST" --case package-review
```

The `.tgz` example uses depth one because direct decomposition can stream TAR
members through the gzip wrapper. Recursive traversal is currently registered
only for ZIP and uncompressed TAR containers; use one of those formats when
you need nested archive traversal.

Decomposition uses shared depth, entry-count, expanded-byte,
per-member-byte, path-length, expansion-ratio, and time budgets. Duplicate
bytes are stored once while each occurrence retains its own containment edge.

## Analyse a container image archive

Supply an uncompressed TAR created in Docker-save format or an OCI image-layout
TAR:

```bash
resurgam case create image-review
resurgam artifact analyse ./image-archive.tar \
  --case image-review --json
resurgam dashboard --case image-review
```

The bounded `resurgam.container-metadata` route reads only the archive layout,
manifest and image-configuration documents needed for metadata. For each image
it can report:

- Docker references or OCI annotations, image/config digest basis and media
  type;
- architecture, operating system, variant and creation declaration;
- declared entrypoint, command, workdir, user, exposed ports and volumes;
- environment **key names only** in this metadata inventory, not their values;
- ordered layers with descriptor/path, media type, declared size and archive
  member size.

Recognised credential-shaped command assignments and flag values are replaced
with `<redacted>`. Each replacement produces a bounded diagnostic and makes the
metadata result partial, so analysts know the projected command is incomplete.
This is a conservative pattern-based safeguard, not a general secret scanner.
Resurgam still stores the supplied archive, and generic strings or other case
output may contain the original sensitive material. Protect the whole case.

The graph adds `container-image` and `container-layer` entities linked by
`contains-image` and `has-layer`. Those edges say the archive metadata
describes that lineage; they do not say a layer was applied or an image ran.

The route does not extract layer files, process whiteouts, reconstruct a root
filesystem, verify layer payload digests, inventory installed packages, route
native children, execute the image, contact a registry, or generate an SBOM.
Docker/OCI runtime fields are configuration declarations, not observations of
a process. Missing, malformed, ambiguous or over-budget required metadata is
reported as `partial`/`failed` with diagnostics rather than silently guessed.

## Analyse an APK or AAB

```bash
resurgam case create android-review
resurgam artifact analyse ./application.apk \
  --case android-review --json
```

The mobile route safely inventories the ZIP structure and retains bounded
evidence for `AndroidManifest.xml` or module manifests, DEX members, native
libraries, Android modules, recognised signature containers/signing-block
markers and encrypted archive members. DEX and native member records carry
path, size, SHA-256 when read, and a content-magic classification basis.

Android manifest/config documents remain opaque. Resurgam does **not** decode
permissions, exported components, SDK levels, resources or AAB protobuf
metadata; decompile DEX; build an APK set; validate a signing certificate; or
emulate the application. “Signing evidence present” means a recognised
container or marker exists, while validation remains `not-performed`.

## Analyse an IPA

```bash
resurgam case create ios-review
resurgam artifact analyse ./application.ipa \
  --case ios-review --json
```

For an unambiguous top-level app plist, the mobile route can recover bounded
bundle/name/version/build/minimum-OS/executable declarations, URL schemes,
usage-description keys, App Transport Security declarations, background modes
and device-family declarations. It also inventories extension plists,
framework paths, native members, signing-material paths, encrypted ZIP members
and limited Mach-O encryption load-command evidence for the declared main
executable.

These are package declarations and structural evidence. Usage-description keys
are not granted permissions; signing material is not signature validity; an
encryption load command is not a full Mach-O analysis. Entitlements,
provisioning profiles, signing identity/trust, Objective-C/Swift semantics,
application endpoints and runtime behaviour are not recovered.

Mobile graph normalisation adds a `mobile-application` plus applicable
extension, module and embedded-component entities. Each record stays tied to
the supplied artifact and analysis observation.

## Native binary analysis and Ghidra

ELF receives the strongest native route. Build the fixed inventory image and
analyse an owned binary:

```bash
resurgam sandbox build
resurgam case create native-review
resurgam artifact analyse /path/to/owned-program \
  --case native-review \
  --tool-image resurgam-sandbox:0.1.0
```

The isolated ELF route inventories symbols, imports, exports, strings, and
header facts without executing the target. It fails closed if Docker or the
fixed image is unavailable.

Request optional Ghidra enrichment only for supported native bytes:

```bash
resurgam sandbox ghidra-build
resurgam artifact analyse "$DIGEST" \
  --case native-review \
  --tool-image resurgam-sandbox:0.1.0 \
  --ghidra \
  --ghidra-image resurgam-ghidra:12.1.2
```

Ghidra can add functions, imports, strings, call edges, control-flow blocks,
decompilation, and p-code for ELF, PE, and Mach-O inputs. Incomplete function
decompilation is reported as partial. Ghidra does not apply to a website,
package manifest, DEX, WebAssembly, firmware image, or container as a whole.

## Formats that remain shallow

Firmware, standalone DEX, WebAssembly, and Java archives currently receive
identification, generic bounded strings/header inventory, and archive
decomposition where applicable. They do not receive filesystem carving,
Java/DEX/Wasm semantic recovery, emulation, hardware discovery or runtime
analysis. Mobile and container metadata support described above is real but
does not fill those missing laboratory capabilities. See the full
[capability matrix](/docs/capabilities) before treating format recognition as
deep support.
