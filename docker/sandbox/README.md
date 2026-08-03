# Resurgam sandbox image

The supported build path is packaged with the CLI:

```sh
resurgam sandbox build
```

From a source checkout, the equivalent explicit command is:

```sh
docker buildx build \
  --platform linux/amd64 \
  --load \
  --pull \
  --tag resurgam-sandbox:0.1.0 \
  --file docker/sandbox/Dockerfile \
  .
```

The base image is pinned by digest. Keep
`resurgam/resources/sandbox.Dockerfile` byte-for-byte identical to this file;
the test suite enforces that the wheel ships the same definition.

The host runner resolves the tag to an immutable local image ID, overrides the
entry point, passes an empty environment, mounts only a copied target and a
disposable work directory, supplies a bounded non-executable `/tmp`, and
applies the Docker security/resource flags. The image deliberately contains no
compiler, added credentials, or syscall tracer. Python's standard networking
libraries remain present, but external container networking is disabled at
runtime with `--network none`.
