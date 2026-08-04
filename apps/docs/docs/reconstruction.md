---
title: Behavioural reconstruction
description: Observe a narrow JSON CLI, generate a Python replacement, and differentially verify executed behaviour.
---

# Behavioural reconstruction

Reconstruction learns from a program's observed input/output behaviour, emits
a Python replacement, and compares the original and clone under the same
policy. It does not recover original source code, variable names, comments, or
all unobserved behaviour.

Here the investigation subject and concrete input are the same executable
program: Resurgam must be allowed to run it repeatedly. A package archive,
website domain, CVE record, mobile app, container archive, or firmware image is
**not** automatically a reconstruction target. Those inputs use public-surface
or static artifact analysis until a separately authorised, compatible runnable
interface is provided.

This is analysis depth 5—observed behaviour. It complements declared package
metadata and native static analysis; it does not upgrade their declarations or
decompilation into runtime proof.

## Do not confuse the two modes

| Mode | Current state |
| --- | --- |
| Standalone `reconstruct TARGET` and `verify` | Executes supported targets, generates a clone, and performs differential comparison |
| Case-bound `reconstruct --plan --case ...` | Static eligibility planning only; no target execution, clone publication, or verification |

The executable route is deliberately narrow: deterministic Linux x86-64
command-line targets with JSON-compatible input and output, no required
network or GUI, and limited filesystem effects in a disposable work directory.

## Runnable shipping-calculator example

The repository contains an owned Python target with categorical branches,
arithmetic, and a threshold. Build the production sandbox first:

```bash
resurgam sandbox build
```

Then reconstruct and verify it from the repository root:

```bash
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

Expected summary:

```text
Cases:                    8
Matched:                  8
Known mismatches:         0
Generated probes:         0
Observed branch coverage: unavailable
Unexplored regions:       0
Observed agreement:       100.00%
```

`100.00%` means the clone matched the original over those eight executed cases.
It is not proof over every possible input. Unavailable coverage remains
explicitly unavailable.

It also does not mean that Resurgam recovered the original implementation. Two
different programs can agree on the executed probes.

## Observe before reconstructing

For an owned or authorised JSON CLI target:

```bash
resurgam observe \
  --target ./owned-target \
  --stdin '{"country":"SG","total":80,"tier":"gold"}'

resurgam analyse ./owned-target

resurgam explore ./owned-target \
  --schema schema.json \
  --runs 100
```

Then reconstruct, verify, and trace generated source to evidence:

```bash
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

resurgam explain reconstructed/main.py:12
```

## Case-bound planning

Planning binds an exact case artifact, schema bytes, interface, budgets, graph
digest, and intended isolation policy without executing anything:

```bash
resurgam reconstruct \
  --plan \
  --case native-plan \
  --artifact "$DIGEST" \
  --schema examples/native_calculator/schema.json
```

A `ready` result means only that the artifact shape and declared contract are
statically eligible for the future case-bound route. It does not prove the
program implements that interface, is safe, has been reconstructed, or has
been verified.

Case-bound reconstruction does not yet consume npm/Python manifest entry
points, execute a case artifact, publish a generated clone, or add differential
verification evidence to the case graph.

## Execution safety

The Docker backend is the production-intended boundary. The local backend is
only for reviewed, trusted fixtures and requires `--backend local
--allow-local`. Never use that opt-in for unknown or untrusted code.

Execution is not malware detonation. The sandbox constrains the supported
interface; it is not a general mobile, firmware, container, browser, or hostile
sample laboratory.
