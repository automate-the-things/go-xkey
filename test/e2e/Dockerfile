# Copyright (c) 2025 Jeremy Hahn
# Copyright (c) 2025 Automate The Things, LLC
#
# This file is part of go-xkey.
#
# go-xkey is dual-licensed:
#
# 1. GNU Affero General Public License v3.0 (AGPL-3.0)
#    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
#
# 2. Commercial License
#    Contact licensing@automatethethings.com for commercial licensing options.

# E2E testing environment for xKey GUI application
# Includes swtpm (software TPM 2.0), Playwright (headless Chromium),
# Xvfb (virtual display), and all Wails v2 build dependencies.
# SoftHSM 2.7.0 from its pinned, checksum-verified release
# (scripts/build-softhsm.sh) instead of Ubuntu's 2.6.1, which answers an
# AES-GCM tag mismatch with the ambiguous CKR_GENERAL_ERROR (go-xkms#1418).
FROM ubuntu:24.04 AS softhsm
RUN timeout 300 apt-get update && timeout 300 apt-get install -y --no-install-recommends \
    build-essential autoconf automake libtool pkg-config libssl-dev \
    curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/build-softhsm.sh /build/build-softhsm.sh
RUN DESTDIR=/build/softhsm-install sh /build/build-softhsm.sh

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV GOTOOLCHAIN=auto
ENV GOFLAGS="-buildvcs=false"

# ---------------------------------------------------------------------------
# Core build tools + Wails v2 GUI dependencies
# ---------------------------------------------------------------------------
RUN timeout 300 apt-get update && timeout 300 apt-get install -y --no-install-recommends \
    # Core build tools
    build-essential \
    pkg-config \
    curl \
    ca-certificates \
    git \
    xz-utils \
    # Wails v2 GUI dependencies (GTK3, WebKit2GTK 4.1, libsoup3)
    libgtk-3-dev \
    libwebkit2gtk-4.1-dev \
    # BLE support (tinygo bluetooth)
    libbluetooth-dev \
    # USB support (google/gousb)
    libusb-1.0-0-dev \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# TPM simulation (swtpm + tpm2-tools)
# ---------------------------------------------------------------------------
RUN timeout 300 apt-get update && timeout 300 apt-get install -y --no-install-recommends \
    swtpm \
    swtpm-tools \
    libtpms-dev \
    tpm2-tools \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# PKCS#11 / PIV simulation (SoftHSM2 + OpenSC tools + openssl)
# Required by test/e2e/setup-softhsm-piv.sh, which provisions a PIV token at
# /usr/lib/softhsm/libsofthsm2.so so the PIV-via-PKCS#11 GUI workflows run.
# ---------------------------------------------------------------------------
RUN timeout 300 apt-get update && timeout 300 apt-get install -y --no-install-recommends \
    opensc \
    openssl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=softhsm /build/softhsm-install/ /

# ---------------------------------------------------------------------------
# Virtual display + image manipulation (headless GUI rendering)
# ---------------------------------------------------------------------------
RUN timeout 300 apt-get update && timeout 300 apt-get install -y --no-install-recommends \
    xvfb \
    xdotool \
    imagemagick \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Go 1.27.5 (GOTOOLCHAIN=auto will fetch exact version if needed)
# ---------------------------------------------------------------------------
RUN curl -fsSL https://go.dev/dl/go1.27.5.linux-amd64.tar.gz | tar -C /usr/local -xzf -
ENV PATH="/usr/local/go/bin:/root/go/bin:${PATH}"

# ---------------------------------------------------------------------------
# Node.js at the repository's tool pin (Svelte/Vite frontend build + Playwright
# runtime), checked against the pinned SHA-256.
# ---------------------------------------------------------------------------
COPY scripts/tool-pins.sh /tmp/tool-pins.sh
RUN . /tmp/tool-pins.sh && \
    curl -fsSL -o /tmp/node.tar.xz \
        "https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-x64.tar.xz" && \
    echo "${NODE_SHA256_LINUX_AMD64}  /tmp/node.tar.xz" | sha256sum -c - && \
    tar -C /usr/local --strip-components=1 --no-same-owner -xJf /tmp/node.tar.xz && \
    rm -f /tmp/node.tar.xz /tmp/tool-pins.sh && node --version && npm --version

# ---------------------------------------------------------------------------
# Playwright system dependencies + Chromium browser, at the Playwright version
# of the frontend's lockfile, so the run does not download a second browser.
# ---------------------------------------------------------------------------
COPY frontend/package-lock.json /tmp/playwright/package-lock.json
RUN version=$(node -p 'require("/tmp/playwright/package-lock.json").packages["node_modules/@playwright/test"].version') && \
    timeout 600 npx --yes "playwright@${version}" install --with-deps chromium && \
    rm -rf /tmp/playwright

# ---------------------------------------------------------------------------
# Wails CLI (needed for `wails dev`) at the version go.mod pins, installed as
# pkg@version so its own dependencies stay out of this module, the way
# `make generate-wailsjs` runs it.
# ---------------------------------------------------------------------------
COPY go.mod /tmp/wails-cli/go.mod
RUN version=$(awk '$1 == "github.com/wailsapp/wails/v2" {print $2}' /tmp/wails-cli/go.mod) && \
    test -n "$version" && \
    GOBIN=/usr/local/bin go install "github.com/wailsapp/wails/v2/cmd/wails@${version}" && \
    rm -rf /tmp/wails-cli && wails version

# ---------------------------------------------------------------------------
# Container setup
# ---------------------------------------------------------------------------
WORKDIR /workspace

COPY test/e2e/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
