# Resurgam isolated Ghidra image

This is a narrow, non-interactive runtime for Resurgam's reviewed Ghidra
export adapter. It is not a general Ghidra GUI, server, debugger, BSim, or
arbitrary-script image.

Build the packaged profile with:

```sh
resurgam sandbox ghidra-build
```

From a source checkout, the equivalent command is:

```sh
docker buildx build \
  --platform linux/amd64 \
  --load \
  --pull \
  --tag resurgam-ghidra:12.1.2 \
  --file docker/ghidra/Dockerfile \
  .
```

The Dockerfile pins the base-image manifests and the official Ghidra 12.1.2
release checksum. The full upstream distribution is retained, including its
`LICENSE`, `licenses/`, `GPL/`, and `bom.json` material. Ghidra core
is Apache-2.0, while the distribution contains separately licensed bundled
components; do not describe the entire image as MIT or as solely Apache-2.0.

At runtime, Resurgam overrides the entrypoint with its fixed adapter, supplies
only digest-verified read-only input/request/exporter files, disables network
access, and confines Ghidra's project and result files to bounded tmpfs.
