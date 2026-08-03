# Contributing

Resurgam currently ships two coordinated alpha surfaces:

- Local, single-user technical-intelligence cases with typed system-resolver
  DNS collection, bounded fixed-host OSV and GitHub release collectors,
  content-addressed supplied artifacts, static analysis, and a deterministic
  graph-review agent
- Behaviourally verified reconstruction of supported deterministic Linux
  x86-64 command-line programs with JSON-compatible interfaces

The case surface also has a local, read-only React analyst workbench. It is a
projection of one selected case, not a separate multi-user service or a place
to start collectors and analysers. Its source stays in `apps/dashboard` in this
repository so API, TypeScript contract, generated bundle, and Python package
changes can be reviewed and released atomically.

Changes must preserve the documented evidence and security boundaries of
whichever shipped surface they affect. Keep internal roadmaps, audit workpapers,
case material, and private research notes outside the public repository and
distribution.

## Development setup

Use Python 3.11 or newer:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m pip install "ruff==0.15.6" "build==1.5.0" "twine==6.2.0"
```

Resurgam has no runtime Python dependencies. Docker is required to exercise the
production-intended execution backend. Ghidra is optional and is built into a
separate pinned image; a host `analyzeHeadless` executable is never selected.

Dashboard contributors additionally need Node.js 20.19 or newer. From the
repository root, install the exact locked frontend dependencies:

```bash
npm --prefix apps/dashboard ci
```

End users do not need Node.js: release wheels contain the reviewed, generated
dashboard bundle. Do not hand-edit `resurgam/dashboard/assets`; change the
React/TypeScript source and rebuild it instead.

For hot-reload development, create a disposable case and run the Python API on
Vite's default proxy port in one terminal:

```bash
resurgam dashboard --case CASE --port 8765 --no-open
```

Start Vite in another terminal:

```bash
npm --prefix apps/dashboard run dev
```

Take the `?case=...#token=...` suffix from the Python command's printed URL and
append it to Vite's `http://127.0.0.1:5173/` URL. The token is a temporary
credential; do not paste it into logs or commit it. Set
`RESURGAM_DASHBOARD_API_PROXY` only to another loopback Python-server origin
when port 8765 is unavailable.

The public documentation is a separate React/Docusaurus application. It never
connects to the case API and is not included in the Python package. Install its
locked dependencies and start it from the repository root:

```bash
npm --prefix apps/docs ci
npm --prefix apps/docs run dev
```

Keep public examples owned, deterministic, or clearly passive. Never add case
databases, artifacts, collector bodies, dashboard tokens, proprietary tool
output, or private screenshots to `apps/docs`.

## Required checks

Run lint and the standard-library test suite:

```bash
ruff check .
PYTHONDONTWRITEBYTECODE=1 \
  python -W error -m unittest discover -s tests -v
```

CI repeats the tests on Python 3.11, 3.12, 3.13, and 3.14.

Run the complete frontend gate:

```bash
npm --prefix apps/dashboard run lint
npm --prefix apps/dashboard run typecheck
npm --prefix apps/dashboard test
npm --prefix apps/dashboard run build
npm --prefix apps/dashboard run audit
```

`npm run build` writes the packaged Vite bundle to
`resurgam/dashboard/assets`. Commit `package-lock.json` and the regenerated
bundle with every frontend dependency or source change. CI repeats lint,
type-checking, browser-component tests, and the production build from
`npm ci`, then rejects a missing, changed, or extra generated bundle in the
wheel. The packaging hook clears only Resurgam's package roots below
setuptools' incremental `build_lib` directory before copying, so a previous
hashed frontend filename or removed Python module cannot leak into a later
local wheel.

Run the public documentation gate independently:

```bash
npm --prefix apps/docs run audit
RESURGAM_DOCS_BASE=/project-pages/ npm --prefix apps/docs run ci
```

The subpath build catches links or assets that would work at `/` but fail on a
GitHub project Pages URL. CI builds documentation on pull requests; the
separate Pages workflow deploys only from the default branch or an explicit
manual dispatch.

Build and check both distribution formats:

```bash
npm --prefix apps/dashboard ci
npm --prefix apps/dashboard run build
python -m build
python -m twine check dist/*
```

Wheel and source-distribution tests must confirm that the dashboard entry
document and hashed JavaScript/CSS assets are installed package resources.

Build the sandbox for the supported target platform:

```bash
resurgam sandbox build
resurgam sandbox ghidra-build
```

The CI Docker job runs the checked-in shipping fixture and compiled native
fixture through the actual sandbox. A separate required Ghidra job builds the
pinned official release image and analyses an owned ELF through the real fixed
adapter/exporter path. Local-backend tests are acceptable only for reviewed
fixtures and must retain both explicit unsafe opt-in flags. Fake Ghidra tests
do not replace the real-tool gate.

## Engineering expectations

- Preserve deterministic ordering and version persisted formats.
- Fail closed when an isolation or evidence facility is unavailable.
- Never turn a command into a shell string.
- Keep input, output, filesystem, process, and memory work bounded.
- Preserve collector mode, source URI, retrieval time, raw digest, and
  collector or agent version.
- Keep current API destinations fixed and HTTPS-only, with host-restricted
  redirects, response-byte limits, and timeouts.
- Never persist or log credential values; tests must use fake tokens.
- Treat external text, metadata, archives, and binaries as untrusted data.
- Keep the dashboard API read-only, case-bound, paginated, and loopback-only;
  UI controls must not silently grow into execution or collection authority.
- Render case and analyser text as text. Do not add raw-HTML rendering, remote
  scripts, CDN assets, telemetry, or direct browser access to SQLite and case
  files.
- Ghidra browser routes must remain semantic and index-bound. Never accept an
  analyser path or add a general output-file/download route; retain manifest,
  response-size, text, page, symlink, hard-link, and special-file checks.
- Keep the versioned Python dashboard responses and TypeScript response types
  synchronized, including malformed-response and pagination tests.
- Use mocked network responses in the standard test suite. Unit and
  distribution tests must not depend on live public services.
- Keep supplied artifacts content-addressed and linked to their evidence.
- Keep case-bound reconstruction planning execution-free, publication-free,
  graph-mutation-free, and path-free. It may resolve only an artifact attached
  to the selected case and must revalidate the existing CAS object and
  byte-derived metadata before returning a plan. Do not describe the entire CLI
  as filesystem-write-free: opening an owned case may normalise permissions.
- Preserve strict versioned planning records and stable digests over the case
  snapshot, artifact, exact bounded schema, interface, budgets, and runner
  policy. A future executor must reject stale plans rather than treating a
  previous `ready` decision as approval or proof.
- Do not add arbitrary target paths, executable names, arguments, environment
  values, or shell fragments to an agent-callable or case-bound reconstruction
  contract. Changes to schema parsing need byte, structure, duplicate-key,
  malformed-input, unsupported-keyword, feasibility, generated-size, and
  source-race tests.
- Findings must cite stored evidence. A published advisory record must not be
  represented as artifact applicability or exploitability.
- Do not add active collectors before the scoped active-run and authorisation
  subsystem exists.
- Keep deterministic agents network-free unless a future reviewed policy
  explicitly grants typed tools; model-only claims are not graph facts.
- Retain counterexamples and evidence references rather than hiding
  mismatches.
- Describe agreement only over executed probes; do not imply proof over
  unexplored inputs.
- Add focused tests for every behavior or safety-boundary change.
- Avoid new runtime dependencies unless their value to a shipped OSINT or
  reconstruction path justifies the added trusted-computing-base, licensing,
  and supply-chain cost. Keep external analysers and scanners optional.

## Pull requests

Keep changes narrow and include:

- the problem and intended outcome;
- the shipped OSINT or reconstruction capability affected;
- tests and commands used for validation;
- persisted-format or compatibility impact;
- collector source, authentication mode, data terms, or case-migration impact
  when applicable;
- sandbox or threat-model impact; and
- dashboard API, generated-asset, or browser-security impact when applicable;
- documentation updates for user-visible behavior.

Do not include proprietary analysis targets, credentials, customer
infrastructure, personal data, embargoed findings, or generated artifacts
containing sensitive data. Use synthetic artifacts and API fixtures.

Report security issues privately according to [`SECURITY.md`](SECURITY.md),
not in a pull request or public issue.

## Maintainer release checklist

1. Update `CHANGELOG.md`.
2. Update `resurgam.__version__`; verify the generated package metadata,
   default sandbox tag, and Docker OCI version label match it.
3. Run the complete Python matrix, distribution smoke, the Docker
   reconstruction/native gate, the frontend gate, and the separate real-Ghidra
   Docker gate.
4. Rebuild the dashboard from `npm ci`, verify the generated bundle is clean,
   then build wheel and source distribution once from a clean checkout.
5. Run `python -m twine check dist/*` and install both artifacts in clean
   environments.
6. From an installed wheel, create a temporary case, ingest and analyse a
   synthetic artifact, run `public-surface` against fixture-backed graph data,
   and export the graph. On Linux, also plan an owned case-attached x86-64 ELF
   and check both `ready` and `not-applicable` planning results without target
   execution or case mutation. Collector tests must continue to use fake
   network responses.
7. Verify the sandbox image is `linux/amd64` and record its immutable digest.
8. From the installed wheel, launch a read-only dashboard for the temporary
   case and verify that no source checkout or Node.js installation is needed.
9. Tag the exact tested commit and publish only the already-tested artifacts.

Publication credentials and private reporting contacts must never be committed
to the repository.
