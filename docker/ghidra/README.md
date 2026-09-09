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
access, and confines Ghidra's project and semantic result files to bounded
tmpfs. A successful run writes Ghidra's size-limited packed `program.gzf` to
an anonymous Docker-managed volume. Resurgam verifies its size and SHA-256
while copying it from the stopped container into the immutable analysis
publication, then removes the container and anonymous volume. No writable host
path is mounted.

This image remains headless. To inspect that packed program in Ghidra's real
Project Manager and CodeBrowser alongside Resurgam's own case results, install
the matching 12.1.2 desktop release on the analyst host, build and install the
native extension once, then run:

```sh
resurgam ghidra extension --ghidra-home /path/to/ghidra_12.1.2_PUBLIC
resurgam ghidra open --case CASE --analysis ANALYSIS_ID \
  --ghidra-home /path/to/ghidra_12.1.2_PUBLIC
```

Install the extension ZIP through **File -> Install Extensions**, restart, and
enable **Resurgam Results Plugin** under CodeBrowser's **File -> Configure**.
Its docked tables are native Java/Swing components, not an HTML frontend.
