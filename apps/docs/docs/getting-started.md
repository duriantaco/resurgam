---
title: Reproduce the OWASP Juice Shop investigation
description: Build a real evidence case from the Juice Shop documentation site, public releases, and a checksum-pinned source archive.
---

# Reproduce the OWASP Juice Shop investigation

This is the primary Resurgam tutorial. It uses an openly documented,
permissibly licensed project and keeps three evidence sources distinct:

| Input | Why it is a Resurgam target |
| --- | --- |
| `juice-shop.github.io` | The public project documentation site: bounded HTTPS-root, TLS, DNS, and response evidence |
| `juice-shop/juice-shop` | The public repository identifier and its published GitHub release metadata |
| GitHub-generated archive for the official `v20.1.1` tag | Exact software bytes supplied by the operator for content-addressed decomposition |

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is intentionally
vulnerable training software released under the MIT License. That upstream fact
is not a Resurgam discovery. This tutorial performs no exploitation and the
reference case has zero findings.

The [interactive replay page](/demo) includes this captured OSINT case. It
makes no network requests from your browser. The steps below create the
corresponding private local case.

If you want to start from bytes containing an endpoint instead of a domain,
use the self-contained
[PE endpoint-to-infrastructure tutorial](/docs/artifact-analysis#tutorial-move-from-a-shipped-pe-endpoint-to-infrastructure).

## 1. Install Resurgam

Resurgam requires Python 3.11 or newer. From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Docker and Ghidra are not needed. Ghidra is optional enrichment for supported
compiled native binaries; it does not inspect a website and is not useful for
this JavaScript/TypeScript source archive.

## 2. Create the case

```bash
resurgam case create juice-shop-public
```

A case is the local provenance boundary. By default this one lives under
`.resurgam/cases/juice-shop-public` with private filesystem permissions. If it
already exists, choose a new slug and use it consistently below.

## 3. Capture the documentation website

```bash
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface
```

This explicitly performs two operations:

- `dns` asks the system resolver for current A/AAAA answers. That lookup can
  disclose the reviewed name to the machine's configured resolver.
- `web-surface` independently resolves the name, rejects non-global answers,
  performs a separate verified TLS probe, and performs one bounded retrieval
  operation starting at `https://juice-shop.github.io/`. It retains selected
  response metadata and a body digest, not the response body. It also
  inventories supported script/style/manifest/icon references, referenced
  origins, generator markers and inline-script hashes from the returned root
  document.

The root retrieval may follow at most ten redirects within the same HTTPS
origin, for at most 11 HTTP requests and 176 pinned-address connection
attempts. The separate TLS probe may try at most 16 resolved addresses. TLS and
HTTP use a ten-second timeout ceiling per blocking I/O operation rather than an
end-to-end action deadline. Each response read is capped at 512 KiB plus a
one-byte overflow check, and the final inventoried body may not exceed 512 KiB.
The system resolver call has no Resurgam-enforced wall-clock timeout. It does
not fetch referenced resources, crawl links or paths, run JavaScript,
enumerate subdomains, scan ports, or access a private backend. The verified
certificate is explicitly not bound to the HTTP connection. This is direct
target contact, so `web-surface` must be selected explicitly.

The reference capture completed at `2026-08-03T13:45:20Z` and observed:

```text
DNS IPv4 addresses:  185.199.108.153
                     185.199.109.153
                     185.199.110.153
                     185.199.111.153
HTTPS status:        200
Server header:       GitHub.com
Response bytes:      16149
Response SHA-256:    4349bc4b78b66cedc80465022f3ebd1fd39e4cbcdb021afa9aeb0a347f958db4
TLS leaf SHA-256:    32491b26bfaf7bfb556029ef32299ac4374db34d09eecd4ffd01f21b2c5a8567
TLS issuer:          Let's Encrypt YR2
Technology signals: none
```

`Technology signals: none` means only that the current detector found no
supported direct marker in this response. It does not mean the site has no
framework or hosting stack. DNS, certificates, headers, and body digests are
timestamped observations and may change.

## 4. Collect the public release history

```bash
resurgam collect repository juice-shop/juice-shop \
  --case juice-shop-public \
  --collector github-releases
```

The reference capture retained the first bounded page: 100 releases and 1,715
release assets. The collection command reported continuation metadata because
additional pages exist. The newest release on that page was `v20.1.1`, published at
`2026-06-23T23:08:27Z`.

This is release metadata, not proof that separately supplied bytes came from a
particular commit. The current case export does not persist the continuation
warning, so preserve the immediate command result when pagination matters.

## 5. Supply and decompose the pinned source archive

Download GitHub's generated archive for the official tag, enforce a small
bound, and verify the exact bytes before adding them:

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
```

GitHub [generates source archives on request](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives),
and tag movement or future compression changes can alter downloaded bytes. A
digest mismatch is therefore a stop condition, not permission to replace the
expected hash silently; record a new capture if the upstream archive changes.

Add and decompose those verified bytes:

```bash
DIGEST=4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911
SOURCE_URL=https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz

resurgam artifact add juice-shop-v20.1.1-source.tar.gz \
  --case juice-shop-public \
  --source-uri "$SOURCE_URL"
resurgam artifact decompose "$DIGEST" \
  --case juice-shop-public \
  --max-depth 1
```

The bytes pinned by this capture produced this deterministic result:

```text
Compressed bytes:         17315630
Archive entries:              1450
Regular/member occurrences:   1274
Unique child digests:          1241
Duplicate occurrences:          33
Expanded bytes:            28534420
Skipped members:                  0
Status:                     complete
```

Directory and other non-regular archive entries explain why the archive-entry
count is larger than the emitted member count. Duplicate content is stored once
while every occurrence retains its own `contains` relationship. Members are
streamed into the content-addressed store; they are not written to arbitrary
paths or executed.

## 6. Inspect what the case actually proves

```bash
resurgam graph export \
  --case juice-shop-public \
  --output juice-shop-public.json \
  --with-knowledge
resurgam case show juice-shop-public
resurgam dashboard --case juice-shop-public
```

`dashboard` stays in the foreground. Press <kbd>Ctrl</kbd>+<kbd>C</kbd> before
running the optional commands below. In the dashboard, open **Graph**, search
for `juice-shop.github.io`, and select the domain node in the map or node list.
The **Subject dossier** shows its stable identity, latest evidence-bound facts,
observed changes, collection coverage and known gaps, and evidence timeline.

The entity selected in the graph is an immutable snapshot. The subject is the
stable kind-and-key identity that joins snapshots across captures. Claims keep
their observation time, basis, and evidence links instead of being overwritten
by newer values. Coverage records say exactly which capability ran and within
what scope; missing coverage means “not recorded,” never “absent.”

The captured reference case has this compatible graph shape:

```text
Case:          juice-shop-public
Entities:      3066
Relationships: 3096
Observations:  5
Findings:      0
```

Current `case show` output also prints `Subjects`, `Claims`, and `Coverage`.
Use the values from your own case: those knowledge-layer totals reflect the
installed schema and every capture you performed, so they are deliberately not
frozen into this live-data tutorial.

Fresh DNS, TLS, HTTP, and release collection can change these totals. The
current web collector can also add `web-resource` and `web-origin` entities for
supported references in the returned root document, without fetching them;
their count depends on the response at collection time. The archive
decomposition is deterministic only when the downloaded bytes still match the
pinned SHA-256.

The graph contains one domain, four public IP entities, one web service, one
TLS certificate, one repository, 100 releases, 1,715 release assets, 1,242
artifact entities, and one decomposition record. Its relationships include four
`resolves-to`, one `exposes`, one `presents-certificate`, 100 `publishes`,
1,715 `has-asset`, 1,274 `contains`, and one `analysed-by` edge.

Those totals describe the frozen reference capture, not a promise that a fresh
live collection will reproduce an old website response or release page.

The local dashboard is a read-only projection of this private case. Its full
loopback URL contains a temporary token; do not expose it through a proxy or
tunnel. The public `/demo` page is a static replay and never receives your case
database or artifacts.

## 7. Ask the coordinator what should happen next

Stop the dashboard, then scope a network-free plan to the exact supplied
archive. The target key is the artifact's content identity, not its filename:

```bash
TARGET="sha256:$DIGEST"

resurgam investigate plan \
  --case juice-shop-public \
  --goal "Map the structure and declared components of the supplied release" \
  --target-kind artifact \
  --target-key "$TARGET" \
  --allow-provider-kind analyzer \
  --deny-network
```

This command does not analyse the archive. It reads the case graph and
compatible coverage records, then emits an exact registry-bound call. Inspect
the provider, tool/version/mode, offline risk class, approval requirement,
fixed limits, execution fingerprint, and final plan digest. A planner may
remove or reorder eligible steps, but it cannot substitute a target, command,
tool profile, limits, scope, or network classification.

The current coordinator executes collector calls only, so its artifact
analyser step is intentionally deferred. Run the printed command explicitly:

```bash
resurgam artifact analyse "$DIGEST" --case juice-shop-public
```

The bounded ecosystem route finds the two supported `package.json` documents
in the checksum-pinned archive: 2 declared packages, 180 dependency
declarations, 40 scripts, and 5 technology signals (Angular, Express,
TypeScript twice from separate manifests, and Vitest). It should also print
`Ghidra: not selected` because this source archive is not a native binary.

Re-run the same scoped report:

```bash
resurgam investigate report \
  --case juice-shop-public \
  --goal "Map the structure and declared components of the supplied release" \
  --target-kind artifact \
  --target-key "$TARGET" \
  --allow-provider-kind analyzer \
  --deny-network \
  --output juice-shop-investigation.json

resurgam dashboard --case juice-shop-public
```

The compatible static-analysis profile is now satisfied. The JSON file retains
this exact scoped request. The local dashboard's **Investigation** view rebuilds
the default bounded whole-case posture and shows completed work,
blocked/unavailable/unsupported questions, ordered calls, and request/call/plan
fingerprints. It remains read-only; there is no browser execution endpoint and
it does not silently persist or execute the earlier CLI request.

Those package records are declarations, not proof that the deployed service
loaded them. This archive has no supported lockfile, so it does not produce
exact package-version subjects. A whole-case plan can propose versionless OSV
lead queries, whose findings remain candidates; it cannot upgrade those leads
into version applicability, reachability, or exploitability.

## 8. Add a second timestamped capture

After enough time has passed for a fresh observation to be meaningful, and
while the same direct contact remains authorised, stop the dashboard and run
the original bounded domain command again:

```bash
resurgam collect domain juice-shop.github.io \
  --case juice-shop-public \
  --collector dns \
  --collector web-surface

resurgam graph export \
  --case juice-shop-public \
  --output juice-shop-public-with-history.json \
  --with-knowledge
resurgam dashboard --case juice-shop-public
```

Select the domain node again. The evidence timeline now has another capture;
claims and coverage remain attached to their respective timestamps and
evidence. If a recorded value differs, the dossier marks an observed change.
That is not automatically a contradiction, vulnerability, deployment change,
or conclusion about which value is correct. Repeating the command creates one
more capture only—Resurgam does not install a monitor or schedule future runs.

This optional repetition changes the reference counts above. Compare those
counts before running it if you want to validate the frozen baseline first.

## The important truth boundaries

- OWASP documents Juice Shop as intentionally vulnerable. Resurgam did not
  discover those vulnerabilities, and this case makes no vulnerability claim.
- The website observation covers the public documentation root, not the
  running application, every route, every referenced resource, or any private
  service.
- Matching the `v20.1.1` tag name and source URL supports an investigation lead;
  Resurgam does not invent a source-provenance relationship unless stored
  evidence establishes one.
- A header, package string, release name, or known training challenge is not a
  newly discovered exploit or zero-day.

The shared live application at `demo.owasp-juice.shop` returned HTTP 503 during
a separate availability check. That failed request is not one of the five
committed case observations, so it is deliberately not a tutorial or CI
dependency.
It remains an optional, separately scoped target when it is available and when
direct contact is authorised. The reproducible example uses
`juice-shop.github.io` instead.

## Optional next actions

Run the deterministic DNS review agent if you want informational findings
backed by the existing DNS observation:

```bash
resurgam agent run public-surface --case juice-shop-public
resurgam finding list --case juice-shop-public
```

This changes the reference finding count. It performs no new network activity
and does not use a language model. The first artifact-driven infrastructure bridge
currently consumes native-string graph records and iOS ATS declarations; it
does not mine arbitrary JavaScript/TypeScript source archives. Resurgam
therefore keeps the separately supplied `juice-shop.github.io` domain and this
source archive distinct instead of inventing a deployment link. The controlled
endpoint fixture in the
[artifact-analysis tutorial](/docs/artifact-analysis#tutorial-move-from-a-shipped-pe-endpoint-to-infrastructure)
demonstrates `artifact pivot-plan` and `artifact pivot-run` end to end.

Read [Artifact analysis](/docs/artifact-analysis) for the package and pivot
graph model, [Technical OSINT](/docs/technical-osint) for the public-surface
boundary, or the full
[capability matrix](/docs/capabilities).
