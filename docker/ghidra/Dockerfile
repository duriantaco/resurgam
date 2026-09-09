ARG PYTHON_BASE_IMAGE=python:3.12.13-bookworm@sha256:9bed8554e926c07c6f908841d5ee88c33e8df9236b191526bbce81a9062ab43a
ARG JDK_BASE_IMAGE=eclipse-temurin:21-jdk-jammy@sha256:a5418a1fcf440bb273e1db3bce5b0794eb78bfc9d044ba740de76dcbe6075f50

FROM ${PYTHON_BASE_IMAGE} AS ghidra-release

ADD --checksum=sha256:b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.2_build/ghidra_12.1.2_PUBLIC_20260605.zip \
    /tmp/ghidra.zip
COPY resurgam/resources/extract_ghidra_release.py /tmp/extract_ghidra_release.py
RUN python3 -I /tmp/extract_ghidra_release.py \
      /tmp/ghidra.zip /opt/ghidra \
      --sha256 b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d \
      --root ghidra_12.1.2_PUBLIC \
    && rm -f /tmp/ghidra.zip /tmp/extract_ghidra_release.py

FROM ${JDK_BASE_IMAGE} AS java-runtime

FROM ${PYTHON_BASE_IMAGE}

# Ghidra initializes Java's font stack even in headless mode. Keep the runtime
# explicit instead of depending on transitive contents of the Python base.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
       fontconfig=2.14.1-4 \
       fonts-liberation=1:1.07.4-11 \
    && rm -rf /var/lib/apt/lists/*

LABEL org.opencontainers.image.title="Resurgam isolated Ghidra exporter" \
      org.opencontainers.image.description="Fixed headless Ghidra 12.1.2 runtime for typed Resurgam analysis" \
      org.opencontainers.image.source="https://github.com/NationalSecurityAgency/ghidra" \
      org.opencontainers.image.licenses="Apache-2.0 AND LicenseRef-Ghidra-Third-Party" \
      org.resurgam.ghidra.version="12.1.2" \
      org.resurgam.ghidra.archive.sha256="b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d"

COPY --from=java-runtime /opt/java/openjdk /opt/java/openjdk
COPY --from=ghidra-release /opt/ghidra /opt/ghidra

ENV JAVA_HOME=/opt/java/openjdk \
    PATH=/opt/java/openjdk/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Java derives user.home from the passwd entry, and Ghidra's launcher requires
# that directory to exist. Runtime isolation replaces /tmp with a private tmpfs.
RUN /usr/sbin/groupadd --gid 65532 resurgam \
    && /usr/sbin/useradd --uid 65532 --gid 65532 --no-create-home \
        --home-dir /tmp --shell /usr/sbin/nologin resurgam \
    && /usr/bin/install --directory --owner 0 --group 0 --mode 0755 \
        /opt/resurgam-output \
    && /usr/bin/install --directory --owner 65532 --group 65532 --mode 0700 \
        /opt/resurgam-output/archive

USER 65532:65532
WORKDIR /tmp

CMD ["/bin/false"]
