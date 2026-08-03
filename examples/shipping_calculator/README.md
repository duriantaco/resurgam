# Shipping calculator walkthrough

This deliberately small target contains:

- An integer threshold at `total = 100`
- A categorical branch on `country`
- Conditional arithmetic for the `gold` tier
- A structured output whose `total` depends on two other recovered values

Run all commands from the repository root. To exercise the production path,
build the packaged sandbox once:

```bash
resurgam sandbox build
```

Then run the walkthrough with the default Docker backend:

```bash
python -m resurgam observe \
  --target examples/shipping_calculator/target.py \
  --stdin '{"country":"SG","total":80,"tier":"gold"}'

python -m resurgam explore \
  examples/shipping_calculator/target.py \
  --schema examples/shipping_calculator/schema.json \
  --runs 24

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

The final command should report eight matching cases, zero known mismatches, and
100% observed agreement. That percentage applies to the eight checked-in cases,
not to every possible input.

For a faster developer loop, this particular target is checked in and
reviewable, so it is also safe to append the explicit local-development flags
to each execution command:

```bash
--backend local --allow-local
```

Never use the local backend for an unknown or untrusted target.
