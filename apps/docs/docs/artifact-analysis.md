---
title: Artifact analysis
description: Ingest, plan, safely decompose, and analyse a supplied artifact with provenance-bound results.
---

# Artifact analysis

Use this workflow when you already have software bytes you may lawfully inspect.
Resurgam snapshots the file by digest, routes only registered capabilities, and
keeps decomposition and analyser receipts attached to the case.

For a pinned public artifact rather than a self-build, the primary
[OWASP Juice Shop tutorial](/docs/getting-started) decomposes the official
`v20.1.1` source tarball and checks its result against a captured reference
case.

## The four operations

| Operation | Purpose | Executes the artifact? |
| --- | --- | --- |
| `artifact add` | Snapshot exact bytes and identify their shallow format | No |
| `artifact plan` | Explain which registered tools can satisfy typed capabilities | No tool execution |
| `artifact decompose` | Stream safe ZIP/TAR members into the content-addressed store | No |
| `artifact analyse` | Run bounded inventory; supported ELF routes fail closed without isolation | No target execution |

## Real repository self-audit: analyse the wheel

This example builds this repository into a wheel, then treats the wheel as an
unknown supplied artifact. Run it from the repository root:

```bash
python -m pip install -e '.[dev]'
python -m build --wheel
WHEEL="$(find dist -maxdepth 1 -name 'resurgam-*.whl' -print -quit)"
test -n "$WHEEL"

resurgam case create wheel-lab
resurgam artifact add "$WHEEL" --case wheel-lab
```

Copy the printed SHA-256 into `DIGEST`, then plan and traverse the archive:

```bash
DIGEST=replace_with_printed_sha256

resurgam artifact plan "$DIGEST" \
  --case wheel-lab \
  --capability artifact.decompose

resurgam artifact decompose "$DIGEST" \
  --case wheel-lab \
  --max-depth 3

resurgam artifact analyse "$DIGEST" --case wheel-lab
resurgam dashboard --case wheel-lab
```

You should see the root artifact, digest-addressed child artifacts, `contains`
relationships with member paths as data, an analysis entity, observations, and
tool receipts. Findings should remain empty unless an analyst or collector has
added an evidence-linked claim.

### What this proves—and what it does not

This route proves that the built wheel members match what Resurgam stored and
represented. It is an **artifact audit**, not a source-control audit: it cannot
see Git history, ignored files, or source files omitted from the distribution.

The canonical case artifact is deliberately classified from a shallow,
filename-independent read, so this wheel is recorded as `zip`. Resurgam's
bounded structural inspector can recognise a wheel and read its declared
`Requires-Dist` metadata, but the case workflow does not yet promote that
result into package or dependency graph nodes. Python import analysis,
transitive dependency resolution, SBOM generation, and automatic
applicable-CVE matching are not implemented. Strings found in compressed bytes
are leads, not proof of dependencies, secrets, vulnerabilities, or
exploitability.

## Native binary analysis and Ghidra

For a supported ELF, first build the fixed native inventory image:

```bash
resurgam sandbox build
resurgam case create native-lab
resurgam artifact add /path/to/owned-program --case native-lab
```

Copy the digest, inspect the route, and analyse:

```bash
resurgam artifact plan "$DIGEST" \
  --case native-lab \
  --capability artifact.static-inventory \
  --capability artifact.strings \
  --tool resurgam.native-inventory

resurgam artifact analyse "$DIGEST" \
  --case native-lab \
  --tool-image resurgam-sandbox:0.1.0
```

Ghidra is optional enrichment for supported native code. Build its separately
pinned image and request it explicitly:

```bash
resurgam sandbox ghidra-build
resurgam artifact analyse "$DIGEST" \
  --case native-lab \
  --tool-image resurgam-sandbox:0.1.0 \
  --ghidra \
  --ghidra-image resurgam-ghidra:12.1.2
```

The isolated routes inventory or decompile bytes; they do not execute the
target. Ghidra can add functions, imports, strings, call edges, control-flow
blocks, decompilation, and p-code. Incomplete decompilation is reported as
partial rather than silently relabelled successful.

## Export the authoritative graph

```bash
resurgam graph export \
  --case wheel-lab \
  --output /tmp/resurgam-wheel-case.json
```

The export is the deterministic case representation. The dashboard is a
bounded visual projection of it.
