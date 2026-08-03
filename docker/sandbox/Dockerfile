ARG PYTHON_BASE_IMAGE=python:3.12.13-slim-bookworm@sha256:d50fb7611f86d04a3b0471b46d7557818d88983fc3136726336b2a4c657aa30b
FROM ${PYTHON_BASE_IMAGE}

LABEL org.opencontainers.image.title="Resurgam sandbox" \
      org.opencontainers.image.description="Minimal runtime for isolated Resurgam target execution" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.1.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 65532 resurgam \
    && useradd --uid 65532 --gid 65532 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin resurgam

USER 65532:65532
WORKDIR /work

CMD ["/bin/false"]
