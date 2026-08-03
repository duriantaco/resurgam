# Native Linux calculator fixture

This tiny C target is the release gate for a real native `linux/amd64`
executable. It accepts canonical JSON on standard input and returns an affine
JSON result.

On an x86-64 Linux host with a static C toolchain:

```bash
cc -O2 -static -s \
  examples/native_calculator/target.c \
  -o /tmp/resurgam-native-calculator

resurgam sandbox build

resurgam reconstruct \
  /tmp/resurgam-native-calculator \
  --schema examples/native_calculator/schema.json \
  --runs 24 \
  --output /tmp/resurgam-native-clone

resurgam verify \
  /tmp/resurgam-native-calculator \
  /tmp/resurgam-native-clone/main.py \
  --cases examples/native_calculator/cases.json
```

CI compiles the fixture statically, runs reconstruction through the real
Docker sandbox, and requires all five checked-in cases to match.
