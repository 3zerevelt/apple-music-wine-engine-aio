# SPDX-License-Identifier: LGPL-2.1-or-later
# Reproducible two-target builder for LGPL wine-engine artifacts:
#
#   1. elf-builder (debian:12-slim, glibc 2.36): compiles native Linux libampulse.so with a low
#      glibc floor for universal AppImage portability (no Wine dependency).
#   2. pe-builder (ubuntu:24.04, WineHQ noble): compiles the 8 Windows x86_64 PE binaries
#      (amd.exe, addroot.exe, ampkg.dll, amshim.dll, amps.dll, amcertreq.dll, webauthn.dll,
#      bcp47mrm.dll) against current Wine 11.2x SDK + clang (zero Linux glibc linkage in PE output).
#
# W1 -> W2 upgrade path:
#   When W2 builds a portable pure-WoW64 Wine runtime from source on Debian 12, replace the WineHQ
#   apt block below (or collapse both targets) by installing that Wine SDK into /opt/wine-sdk.

FROM debian:12-slim AS elf-builder

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        gcc \
        git \
        libc6-dev \
        libpulse-dev \
        make \
        tar \
    && rm -rf /var/lib/apt/lists/*

RUN git config --system --add safe.directory '*'

WORKDIR /workspace

FROM ubuntu:24.04 AS pe-builder

ARG DEBIAN_FRONTEND=noninteractive
ARG WINE_BRANCH=devel
ARG WINE_VERSION=

RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        clang \
        curl \
        git \
        gnupg \
        gzip \
        lld \
        make \
        python3 \
        python3-venv \
        tar \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# W1: WineHQ Noble SDK (winegcc, widl, headers, import libs).
# Isolated here so W2 can swap this block for a pinned pure-WoW64 Wine source build in /opt/wine-sdk.
RUN dpkg --add-architecture i386 \
    && mkdir -pm755 /etc/apt/keyrings \
    && curl -fsSL https://dl.winehq.org/wine-builds/winehq.key \
        | gpg --dearmor --yes -o /etc/apt/keyrings/winehq-archive.key \
    && curl -fsSL -o /etc/apt/sources.list.d/winehq-noble.sources \
        https://dl.winehq.org/wine-builds/ubuntu/dists/noble/winehq-noble.sources \
    && apt-get update \
    && if [ -n "$WINE_VERSION" ]; then \
        apt-get install -y --no-install-recommends \
            "winehq-${WINE_BRANCH}=${WINE_VERSION}" \
            "wine-${WINE_BRANCH}-dev=${WINE_VERSION}"; \
    else \
        apt-get install -y --no-install-recommends \
            "winehq-${WINE_BRANCH}" \
            "wine-${WINE_BRANCH}-dev"; \
    fi \
    && ln -sfn "/opt/wine-${WINE_BRANCH}" /opt/wine-sdk \
    && rm -rf /var/lib/apt/lists/*

# Pre-install pinned Python metadata dependencies (dnfile, pefile) for amshim.dll code generation.
COPY upstream/wine-engine/requirements.txt /tmp/wine-engine-requirements.txt
RUN python3 -m venv /opt/am-venv \
    && /opt/am-venv/bin/pip install --no-cache-dir -r /tmp/wine-engine-requirements.txt \
    && rm -f /tmp/wine-engine-requirements.txt

RUN git config --system --add safe.directory '*'

ENV PATH="/opt/wine-sdk/bin:${PATH}" \
    AM_PYTHON="/opt/am-venv/bin/python"

WORKDIR /workspace
