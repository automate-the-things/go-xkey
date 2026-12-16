# syntax=docker/dockerfile:1
# Copied from automate-the-things/go-xkms build/docker/devcontainer/Dockerfile;
# go-xkey builds and downloads its one module.
#
# go-xkms devcontainer image (handbook devcontainer.md, ci-standard.md).
#
# One Dockerfile, built from the repository root, serves every place go-xkms
# code is built or tested:
#   toolchain    -- the CI stages: `make build`, `make test`, `make security`,
#                   `make deps-check` and the go-xkms jobs (ci.yml), run through
#                   scripts/in-toolchain-image.sh or `make docker-run`.
#   integration  -- the hardened integration service (compose.yaml).
#   devcontainer -- the interactive harness compose.yaml and devcontainer.json
#                   start, with its swtpm/SoftHSM/softfido sidecars.
#   node-ci      -- CI-only: the toolchain image plus Node.js/npm, built in the job, never pushed.
#
# Every version and download checksum comes from scripts/tool-pins.sh, which
# the Makefile also includes. GO_IMAGE has no default on purpose: build through
# `make docker-build`, which passes the pinned digest.
#
# Includes:
# - PKCS#11: SoftHSM 2.7.0, OpenSC, pkcs11-provider (for both OpenSSLs)
# - OpenSSH (source build, private prefix) for PKCS#11 Ed25519 support
# - TPM2: swtpm simulator, libtpms, tpm2-tools
# - FIDO2: libfido2 from its release tarball
# - gRPC: protoc, grpcurl
# - The gate tools: golangci-lint, actionlint, shellcheck, gosec, govulncheck, trivy
ARG GO_IMAGE
# The GOPROXY of the tools and modules stages' fetches is the Makefile's
# GO_BUILD_PROXY (CI sets Athens first, ci-template v1.29.5), read from the
# BuildKit secret goproxy by each RUN that fetches, never a build argument or
# ENV: BuildKit records a build argument in the history of every RUN in its
# scope, and ENV lands in the image config (handbook devcontainer.md §4).
# Without one, https://proxy.golang.org applies. Checksum verification stays on.
# NODE_CI_BASE is the base of the CI-only node-ci stage: a LOCAL tag the
# Makefile (docker-build-node-ci) gives the toolchain image the job runs;
# never a registry reference.
ARG NODE_CI_BASE=go-xkey-ci-node:local-base

# ---------------------------------------------------------------------------
# tools: the pinned gate tools and release binaries, collected under /out.
# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS tools
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.
# Every apt RUN calls apt-get through aptx: when the proxied call fails (the
# cache is down), aptx drops the proxy, refreshes the lists upstream and runs
# the call again, so a cache outage slows the build instead of failing it.
ARG TARGETARCH
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOBIN=/out
# apt retries transient fetch errors: one "Network is unreachable" reaching
# deb.debian.org reddened CI (run 58741). Repeated per FROM ${GO_IMAGE} stage.
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\n' > /etc/apt/apt.conf.d/80-retries
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx install -y --no-install-recommends xz-utils && \
    rm -rf /var/lib/apt/lists/*
COPY scripts/tool-pins.sh /tmp/tool-pins.sh
# The chain retries 3 times: one proxy.golang.org reset otherwise
# fails an on-runner build.
RUN --mount=type=secret,id=goproxy \
    . /tmp/tool-pins.sh && \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    for attempt in 1 2 3; do \
        go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_VERSION} && \
        go install github.com/rhysd/actionlint/cmd/actionlint@${ACTIONLINT_VERSION} && \
        go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} && \
        go install google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOBUF_GO_VERSION} && \
        go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION} && break; \
        [ "$attempt" -lt 3 ] || exit 1; \
        echo "tools: go install attempt ${attempt} failed; retrying" >&2; sleep 10; \
    done
# gosec is built against XTOOLS_VERSION: the x/tools its own go.mod names
# cannot read the export data Go 1.27 writes, so every import fails to
# type-check. A throwaway module carries the upgraded requirement. The
# command package is named in go get, not the module root, so go.sum gets
# every module cmd/gosec imports.
RUN --mount=type=secret,id=goproxy \
    . /tmp/tool-pins.sh && \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    mkdir /tmp/gosec && cd /tmp/gosec && go mod init gosec-build && \
    go get github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION} golang.org/x/tools@${XTOOLS_VERSION} golang.org/x/net@${XNET_VERSION} && \
    go install github.com/securego/gosec/v2/cmd/gosec && \
    rm -rf /tmp/gosec
# grpcurl is built from source the same way, against a current grpc: its
# release binaries (Go 1.21, grpc v1.57) failed the trivy publish gate
# (DS-11341). go get retries like the tools chain above.
RUN --mount=type=secret,id=goproxy \
    . /tmp/tool-pins.sh && \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    mkdir /tmp/grpcurl && cd /tmp/grpcurl && go mod init grpcurl-build && \
    for attempt in 1 2 3; do \
        go get github.com/fullstorydev/grpcurl/cmd/grpcurl@v${GRPCURL_VERSION} google.golang.org/grpc@${GRPCURL_GRPC_VERSION} github.com/go-jose/go-jose/v4@${GRPCURL_GO_JOSE_VERSION} golang.org/x/net@${XNET_VERSION} && break; \
        [ "$attempt" -lt 3 ] || exit 1; \
        echo "grpcurl: go get attempt ${attempt} failed; retrying" >&2; sleep 10; \
    done && \
    go install -ldflags "-X main.version=v${GRPCURL_VERSION}" github.com/fullstorydev/grpcurl/cmd/grpcurl && \
    rm -rf /tmp/grpcurl
# trivy is built from source the same way, with this image's Go and
# XNET_VERSION: the v0.77.0 release binary (Go 1.27.4, x/net v0.62.0) failed
# the trivy publish gate (#31). The ldflag is the release build's version stamp.
RUN --mount=type=secret,id=goproxy \
    . /tmp/tool-pins.sh && \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    mkdir /tmp/trivy && cd /tmp/trivy && go mod init trivy-build && \
    for attempt in 1 2 3; do \
        go get github.com/aquasecurity/trivy/cmd/trivy@${TRIVY_VERSION} golang.org/x/net@${XNET_VERSION} && break; \
        [ "$attempt" -lt 3 ] || exit 1; \
        echo "trivy: go get attempt ${attempt} failed; retrying" >&2; sleep 10; \
    done && \
    go install -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION#v}" github.com/aquasecurity/trivy/cmd/trivy && \
    rm -rf /tmp/trivy
# Interactive conveniences, kept out of /out so only the devcontainer carries them.
RUN --mount=type=secret,id=goproxy \
    . /tmp/tool-pins.sh && \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    GOBIN=/devout go install github.com/go-delve/delve/cmd/dlv@${DELVE_VERSION} && \
    GOBIN=/devout go install golang.org/x/tools/gopls@${GOPLS_VERSION} && \
    GOBIN=/devout go install github.com/fatih/gomodifytags@${GOMODIFYTAGS_VERSION} && \
    GOBIN=/devout go install github.com/cweill/gotests/gotests@${GOTESTS_VERSION} && \
    GOBIN=/devout go install github.com/josharian/impl@${IMPL_VERSION} && \
    GOBIN=/devout go install honnef.co/go/tools/cmd/staticcheck@${STATICCHECK_VERSION}
# Release archives, each checked against its pinned SHA-256 before unpacking.
RUN . /tmp/tool-pins.sh && \
    case "${TARGETARCH}" in \
        amd64) shellcheck_arch=x86_64; shellcheck_sum=${SHELLCHECK_SHA256_LINUX_AMD64} ;; \
        arm64) shellcheck_arch=aarch64; shellcheck_sum=${SHELLCHECK_SHA256_LINUX_ARM64} ;; \
        *) echo "no tool pins for architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    cd /tmp && \
    shellcheck_txz="shellcheck-${SHELLCHECK_VERSION}.linux.${shellcheck_arch}.tar.xz" && \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "${shellcheck_txz}" "https://github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/${shellcheck_txz}" && \
    echo "${shellcheck_sum}  ${shellcheck_txz}" | sha256sum -c - && \
    tar -xJf "${shellcheck_txz}" -C /out --strip-components=1 "shellcheck-${SHELLCHECK_VERSION}/shellcheck" && \
    rm -f "${shellcheck_txz}"

# ---------------------------------------------------------------------------
# node: Node.js and npm under /opt/node, for the devcontainer and the
# CI-only node-ci stage. The published toolchain image does not reach it.
# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS node
ARG TARGETARCH
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\n' > /etc/apt/apt.conf.d/80-retries
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx install -y --no-install-recommends xz-utils && \
    rm -rf /var/lib/apt/lists/*
COPY scripts/tool-pins.sh /tmp/tool-pins.sh
# The archives are checked against their pinned SHA-256 before unpacking.
RUN . /tmp/tool-pins.sh && \
    case "${TARGETARCH}" in \
        amd64) node_arch=linux-x64; node_sum=${NODE_SHA256_LINUX_AMD64} ;; \
        arm64) node_arch=linux-arm64; node_sum=${NODE_SHA256_LINUX_ARM64} ;; \
        *) echo "no node pin for architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    cd /tmp && \
    node_txz="node-${NODE_VERSION}-${node_arch}.tar.xz" && \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "${node_txz}" "https://nodejs.org/dist/${NODE_VERSION}/${node_txz}" && \
    echo "${node_sum}  ${node_txz}" | sha256sum -c - && \
    mkdir -p /opt/node && tar -xJf "${node_txz}" -C /opt/node --strip-components=1 && \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "npm-${NPM_VERSION}.tgz" "https://registry.npmjs.org/npm/-/npm-${NPM_VERSION}.tgz" && \
    echo "${NPM_SHA256}  npm-${NPM_VERSION}.tgz" | sha256sum -c - && \
    PATH="/opt/node/bin:${PATH}" /opt/node/bin/npm install -g --no-fund --no-audit "./npm-${NPM_VERSION}.tgz" && \
    PATH="/opt/node/bin:${PATH}" /opt/node/bin/npm cache clean --force && \
    rm -f "${node_txz}" "npm-${NPM_VERSION}.tgz"

# ---------------------------------------------------------------------------
# native: the libraries and tools built from source, staged for COPY.
# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS native
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.
ENV GOTOOLCHAIN=local DEBIAN_FRONTEND=noninteractive
# apt retries transient fetch errors (see the tools stage).
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\n' > /etc/apt/apt.conf.d/80-retries
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    # Core build tools
    build-essential \
    gcc \
    g++ \
    make \
    pkg-config \
    git \
    automake \
    autoconf \
    libtool \
    # SSL/TLS development
    libssl-dev \
    libgnutls28-dev \
    libtasn1-6-dev \
    # PKCS#11 and smart card development
    opensc \
    opensc-pkcs11 \
    libpcsclite-dev \
    # TPM2 development
    swtpm \
    swtpm-tools \
    libtss2-dev \
    libtss2-esys-3.0.2-0 \
    libtss2-tcti-device0 \
    libtss2-tcti-swtpm0 \
    libusb-1.0-0-dev \
    flex \
    bison \
    curl \
    xz-utils \
    perl \
    # FIDO2/WebAuthn build dependencies
    libcbor-dev \
    libudev-dev \
    cmake \
    zlib1g-dev \
    # pkcs11-provider builds with meson
    meson \
    ninja-build \
    # OpenSSH's GSSAPI support (see the OpenSSH step)
    libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/tool-pins.sh /tmp/tool-pins.sh
WORKDIR /build

# SoftHSM 2.7.0 from its pinned, checksum-verified release, replacing Debian's
# 2.6.1: that release answers an AES-GCM tag mismatch with the ambiguous
# CKR_GENERAL_ERROR, so PKCS#11 tamper could not be classified as
# types.ErrSealedDataAuthentication (go-xkms#1418). The script is the single
# pin (scripts/build-softhsm.sh); this build's context is the repository root.
COPY scripts/build-softhsm.sh /build/build-softhsm.sh
RUN DESTDIR=/build/softhsm-install sh /build/build-softhsm.sh

# libfido2 from its release tarball: Debian ships 1.12.0, which lacks the UHID
# virtual-device product name (HID_NAME fallback) softfido relies on.
RUN . /tmp/tool-pins.sh && \
    tgz="libfido2-${LIBFIDO2_VERSION}.tar.gz" && \
    curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${tgz}" "https://developers.yubico.com/libfido2/Releases/${tgz}" && \
    echo "${LIBFIDO2_SHA256}  ${tgz}" | sha256sum -c - && \
    tar -xzf "${tgz}" && cd "libfido2-${LIBFIDO2_VERSION}" && \
    mkdir build && cd build && \
    cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr .. && \
    make -j"$(nproc)" && \
    make install DESTDIR=/build/libfido2-install

# libtpms from its release tag, to fix the TPM_RC_RETRY issue
# (https://github.com/stefanberger/libtpms/commit/37779b49).
RUN . /tmp/tool-pins.sh && \
    tgz="libtpms-${LIBTPMS_VERSION}.tar.gz" && \
    curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${tgz}" "https://github.com/stefanberger/libtpms/archive/refs/tags/v${LIBTPMS_VERSION}.tar.gz" && \
    echo "${LIBTPMS_SHA256}  ${tgz}" | sha256sum -c - && \
    tar -xzf "${tgz}" && cd "libtpms-${LIBTPMS_VERSION}" && \
    ./autogen.sh --prefix=/usr --with-openssl --with-tpm2 && \
    make -j"$(nproc)" && \
    make install DESTDIR=/build/libtpms-install

# pkcs11-provider against the system OpenSSL 3.
#
# OpenSSL 3 deprecated ENGINEs in favour of providers, and a modern deployment
# drives a PKCS#11 module through pkcs11-provider rather than libp11's engine.
# Bookworm does not package it, so it is built here to give the OpenSSL interop
# tests coverage of the interface real OpenSSL 3 callers actually use.
RUN . /tmp/tool-pins.sh && \
    v=${PKCS11_PROVIDER_OSSL3_VERSION} && txz="pkcs11-provider-${v}.tar.xz" && \
    curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${txz}" "https://github.com/latchset/pkcs11-provider/releases/download/v${v}/${txz}" && \
    echo "${PKCS11_PROVIDER_OSSL3_SHA256}  ${txz}" | sha256sum -c - && \
    tar -xJf "${txz}" && cd "pkcs11-provider-${v}" && \
    meson setup builddir --prefix=/usr --libdir="/usr/lib/$(gcc -dumpmachine)" && \
    meson compile -C builddir && \
    DESTDIR=/build/pkcs11-provider-install meson install -C builddir

# OpenSSL 4 from source into its own private prefix.
#
# Debian Bookworm only packages OpenSSL 3.0.x, and apt/curl/git/cgo all
# dynamically link against that system libssl3 at /usr/lib. Installing a
# newer OpenSSL system-wide would shadow or conflict with those libraries and
# break the whole image. Instead this build lives entirely under
# /usr/local/openssl-<version> and is never registered with ldconfig; the
# `openssl` binary carries its own RPATH back to its private libdir.
#
# The tarball comes from the GitHub release, then from openssl.org/source
# (same bytes; today it redirects to the same release asset), each with curl's
# exponential backoff bounded at 300 s, so a passing upstream 5xx (#2816) does
# not fail the image. Whichever source answers, the bytes must match the
# pinned OPENSSL_SHA256; there is no unverified fallback.
RUN . /tmp/tool-pins.sh && \
    case "$(dpkg --print-architecture)" in \
        amd64) ossl_target=linux-x86_64 ;; \
        arm64) ossl_target=linux-aarch64 ;; \
        *) echo "unsupported architecture for the OpenSSL build" >&2; exit 1 ;; \
    esac && \
    prefix="/usr/local/openssl-${OPENSSL_VERSION}" && \
    tgz="openssl-${OPENSSL_VERSION}.tar.gz" && \
    fetched="" && \
    for url in \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/${tgz}" \
        "https://www.openssl.org/source/${tgz}"; do \
        rm -f "${tgz}"; \
        if curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${tgz}" "${url}"; then \
            fetched="${url}"; break; \
        fi; \
        echo "OpenSSL source fetch failed: ${url}" >&2; \
    done && \
    if [ -z "${fetched}" ]; then \
        echo "OpenSSL ${OPENSSL_VERSION}: every source failed; refusing to build without a verified tarball" >&2; exit 1; \
    fi && \
    echo "${OPENSSL_SHA256}  ${tgz}" | sha256sum -c - && \
    tar -xzf "${tgz}" && cd "openssl-${OPENSSL_VERSION}" && \
    LDFLAGS="-Wl,-rpath,${prefix}/lib" \
    ./Configure "${ossl_target}" shared no-tests \
        --prefix="${prefix}" \
        --openssldir="${prefix}/ssl" \
        --libdir=lib && \
    make -j"$(nproc)" && \
    make install_sw install_ssldirs

# pkcs11-provider a second time, against OpenSSL 4.
#
# A provider .so is tied to the libcrypto ABI it was compiled against, so the
# OpenSSL 3 provider above cannot be reused. The older release does not compile
# against OpenSSL 4 (ASN1_STRING became opaque); "Use accessors for ASN1_STRING
# values" (https://github.com/latchset/pkcs11-provider/pull/676) fixed that in
# v1.2.0. PKG_CONFIG_LIBDIR is scoped to the new OpenSSL's .pc files so meson
# resolves libcrypto/libssl exclusively against it and installs the module into
# that OpenSSL's own ossl-modules directory.
RUN . /tmp/tool-pins.sh && \
    v=${PKCS11_PROVIDER_OSSL4_VERSION} && txz="pkcs11-provider-${v}.tar.xz" && \
    curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${txz}" "https://github.com/latchset/pkcs11-provider/releases/download/v${v}/${txz}" && \
    echo "${PKCS11_PROVIDER_OSSL4_SHA256}  ${txz}" | sha256sum -c - && \
    mkdir pkcs11-provider-ossl4 && tar -xJf "${txz}" -C pkcs11-provider-ossl4 --strip-components=1 && \
    cd pkcs11-provider-ossl4 && \
    PKG_CONFIG_LIBDIR="/usr/local/openssl-${OPENSSL_VERSION}/lib/pkgconfig" \
    meson setup builddir --prefix="/usr/local/openssl-${OPENSSL_VERSION}" --libdir=lib && \
    meson compile -C builddir && \
    meson install -C builddir

# OpenSSH from source into its own private prefix.
#
# Debian Bookworm ships OpenSSH 9.2p1, whose ssh-pkcs11 layer only handles
# CKK_RSA and CKK_ECDSA; an Ed25519 key on a PKCS#11 token is skipped as an
# "unsupported key type". OpenSSH 10.1p1 added Ed25519 keys hosted on PKCS#11
# tokens. It links the SYSTEM OpenSSL 3, not the isolated OpenSSL 4 build:
# libfido2 (linked for the built-in FIDO support) links the system libcrypto,
# and two libcrypto copies in one process would conflict. Everything lands
# under /usr/local/openssh-<version>; `install-nosysconf` writes nothing to
# /etc, and sysconfdir stays /etc/ssh so it reads Debian's client config.
# --with-kerberos5 matches Debian's GSSAPI build, without which every ssh(1)
# run warns about the "GSSAPIAuthentication" line in /etc/ssh/ssh_config.
RUN . /tmp/tool-pins.sh && \
    prefix="/usr/local/openssh-${OPENSSH_VERSION}" && \
    cp -a /build/libfido2-install/usr/. /usr/ && ldconfig && \
    tgz="openssh-${OPENSSH_VERSION}.tar.gz" && \
    curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 -o "${tgz}" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/${tgz}" && \
    echo "${OPENSSH_SHA256}  ${tgz}" | sha256sum -c - && \
    tar -xzf "${tgz}" && cd "openssh-${OPENSSH_VERSION}" && \
    ./configure \
        --prefix="${prefix}" \
        --sysconfdir=/etc/ssh \
        --with-privsep-path="${prefix}/var/empty" \
        --with-privsep-user=nobody \
        --enable-pkcs11 \
        --with-security-key-builtin \
        --with-kerberos5 \
        --with-zlib \
        --with-ssl-dir=/usr && \
    if ! grep -q '^#define ENABLE_PKCS11' config.h; then \
        echo "FATAL: OpenSSH configured without PKCS#11 support" >&2; exit 1; \
    fi && \
    if ! grep -q '^#define ENABLE_SK' config.h; then \
        echo "FATAL: OpenSSH configured without U2F/FIDO support" >&2; exit 1; \
    fi && \
    if ! grep -q '^#define GSSAPI' config.h; then \
        echo "FATAL: OpenSSH configured without GSSAPI support" >&2; exit 1; \
    fi && \
    make -j"$(nproc)" && \
    make install-nosysconf

# ---------------------------------------------------------------------------
# modules: every module's build list, downloaded once and verified.
# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS modules
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOMODCACHE=/opt/go/mod
WORKDIR /src
# The root module, sdk/go, xkey and web/desktop replace each other locally,
# so all four go.mod/go.sum pairs are needed to resolve any one of them.
COPY go.mod go.sum ./
# In-house modules resolve from forge tags with the read-only fetch token in
# the gomodauth BuildKit secret (dependency-resolution.md §6); without it
# everything resolves through the goproxy secret's GO_BUILD_PROXY. Besides each build list this fetches the
# wails CLI `make check-wailsjs` runs, so the test stage needs no network for it.
RUN --mount=type=secret,id=gomodauth --mount=type=secret,id=goproxy \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)" && \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}" && export GOPROXY && \
    if [ -s /run/secrets/gomodauth ]; then \
        set -a; . /run/secrets/gomodauth; set +a; \
        echo "modules: forge credentials loaded from the gomodauth secret"; \
    else \
        echo "modules: no gomodauth secret; resolving through GO_BUILD_PROXY"; \
    fi && \
    for m in .; do \
        (cd "$m" && { go mod download || { sleep 10; go mod download; } || { sleep 10; go mod download; }; }) || exit 1; \
    done && \
    wails_version=$(go list -m -f '{{.Version}}' github.com/wailsapp/wails/v2) && \
    GOBIN=/tmp/wails go install "github.com/wailsapp/wails/v2/cmd/wails@${wails_version}" && \
    rm -rf /tmp/wails
RUN go mod verify

# ---------------------------------------------------------------------------
# base: the Go toolchain, every native library and the verified module cache.
# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS base
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.
ENV DEBIAN_FRONTEND=noninteractive
# apt retries transient fetch errors (see the tools stage); toolchain and
# devcontainer, built FROM base, inherit the setting.
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\n' > /etc/apt/apt.conf.d/80-retries
# The upgrade takes the Debian security updates the pinned Go image predates
# (linux-libc-dev among them): the integration image built on this stage is
# gated by `trivy image --ignore-unfixed` (ci.yml).
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx upgrade -y && aptx install -y --no-install-recommends \
    # Core build tools (needed for CGO)
    build-essential \
    gcc \
    g++ \
    make \
    pkg-config \
    git \
    # SSL/TLS libraries. Debian's system OpenSSL 3.0.x (`openssl` CLI +
    # libssl3) stays installed: apt, curl, git and cgo link against it, and it
    # is the only OpenSSL that can still load the deprecated libp11 ENGINE.
    # OpenSSL 4 is layered in separately from its private prefix and put ahead
    # on PATH, so the two installs never collide.
    openssl \
    libssl3 \
    libssl-dev \
    libgnutls30 \
    libtasn1-6 \
    # PKCS#11 and smart card (SoftHSM is built in the native stage)
    opensc \
    opensc-pkcs11 \
    pcscd \
    libpcsclite1 \
    libpcsclite-dev \
    libp11-kit-dev \
    # D-Bus and freedesktop Secret Service (xkey secret-service, go-xkms#723):
    # dbus-run-session wraps integration-test-secretservice; libsecret-1-dev
    # and libglib2.0-dev build git-credential-libsecret below.
    dbus \
    libsecret-tools \
    libsecret-1-dev \
    libglib2.0-dev \
    # OpenSSL pkcs11 ENGINE (libp11) for the PKCS#11 module's ENGINE interop
    # tests. OpenSSL 4 removed ENGINE support, so it loads only into the
    # system OpenSSL 3.
    libengine-pkcs11-openssl \
    # Debian's openssh-client owns /etc/ssh/ssh_config and stays the fallback
    # at /usr/bin/ssh*; the PKCS#11 interop tests run the source build.
    openssh-client \
    # TPM2 tools and libraries
    swtpm \
    swtpm-tools \
    libtss2-dev \
    libtss2-esys-3.0.2-0 \
    libtss2-tcti-device0 \
    libtss2-tcti-swtpm0 \
    tpm2-tools \
    libusb-1.0-0-dev \
    # dolthub/go-icu-regex (transitively via go-qrdb) needs this cgo header
    libicu-dev \
    # FIDO2/WebAuthn runtime dependencies (libfido2 is built in the native stage)
    libcbor0.8 \
    # Wails v2 GUI dependencies: WebKit2GTK 4.0 for the xkey build, 4.1 for
    # the acme-client GUI build (webkit2_41)
    libgtk-3-dev \
    libwebkit2gtk-4.0-dev \
    libwebkit2gtk-4.1-dev \
    # xkey BLE support (tinygo bluetooth)
    libbluetooth-dev \
    # udev for device enumeration
    udev \
    libudev-dev \
    # Protobuf
    protobuf-compiler \
    # Fetching, archives, JSON
    curl \
    ca-certificates \
    xz-utils \
    unzip \
    jq \
    && rm -rf /var/lib/apt/lists/*

# git-credential-libsecret from git's own contrib source: Debian does not ship
# a compiled binary for it, and the xkey secret-service tests use it.
RUN make -C /usr/share/doc/git/contrib/credential/libsecret && \
    install -m 0755 /usr/share/doc/git/contrib/credential/libsecret/git-credential-libsecret /usr/local/bin/git-credential-libsecret && \
    make -C /usr/share/doc/git/contrib/credential/libsecret clean

# Remove the old libtpms the swtpm package pulled in; the native build replaces it.
RUN rm -f "/usr/lib/$(gcc -dumpmachine)"/libtpms.so* "/lib/$(gcc -dumpmachine)"/libtpms.so*

COPY --from=native /build/libfido2-install/usr /usr
COPY --from=native /build/libtpms-install/usr /usr
# SoftHSM 2.7.0: /usr/lib/softhsm/libsofthsm2.so, the softhsm2-* utilities and
# /etc/softhsm (Debian's paths).
COPY --from=native /build/softhsm-install/ /
COPY --from=native /build/pkcs11-provider-install/usr /usr
# The private OpenSSL 4 install with the pkcs11-provider rebuilt against it.
COPY --from=native /usr/local/openssl-4.0.1 /usr/local/openssl-4.0.1
# Sample config that activates the pkcs11-provider under OpenSSL 4 via
# OPENSSL_CONF; not the container-wide default.
COPY build/docker/devcontainer/openssl-pkcs11.cnf /usr/local/openssl-4.0.1/ssl/openssl-pkcs11.cnf
# The private OpenSSH install; its helpers resolve by absolute libexec path.
COPY --from=native /usr/local/openssh-10.4p1 /usr/local/openssh-10.4p1

# Put the OpenSSH client tools ahead of Debian's for login shells and sudo's
# secure_path too, and name each OpenSSL explicitly: openssl-4.0.1 is the
# isolated build (also first on PATH), openssl-3 the system one that can load
# the libp11 ENGINE.
RUN for ossh_bin in scp sftp ssh ssh-add ssh-agent ssh-keygen ssh-keyscan; do \
        ln -sf "/usr/local/openssh-10.4p1/bin/${ossh_bin}" "/usr/local/bin/${ossh_bin}"; \
    done && \
    ln -sf /usr/local/openssl-4.0.1/bin/openssl /usr/local/bin/openssl-4.0.1 && \
    ln -sf /usr/bin/openssl /usr/local/bin/openssl-3

# libtpms where swtpm expects it, then refresh the library cache.
RUN libdir="/lib/$(gcc -dumpmachine)" && mkdir -p "${libdir}" && \
    ln -sf /usr/lib/libtpms.so.0.10.1 "${libdir}/libtpms.so.0.10.1" && \
    ln -sf "${libdir}/libtpms.so.0.10.1" "${libdir}/libtpms.so.0" && \
    ln -sf "${libdir}/libtpms.so.0.10.1" "${libdir}/libtpms.so" && \
    ldconfig

# The non-root user every CI stage runs as (uid 10001, as the compose services
# and scripts/in-toolchain-image.sh expect), owning the token and TPM state.
RUN groupadd --gid 10001 dev && \
    useradd --uid 10001 --gid 10001 --no-create-home --home-dir /home/dev --shell /bin/bash dev && \
    install -d -o dev -g dev /home/dev /src /var/lib/softhsm/tokens /var/lib/swtpm/state && \
    printf '%s\n' \
        'directories.tokendir = /var/lib/softhsm/tokens' \
        'objectstore.backend = file' \
        'log.level = INFO' > /etc/softhsm/softhsm2.conf

# /usr/local/openssl-4.0.1/bin and /usr/local/openssh-10.4p1/bin lead PATH so
# `openssl` and `ssh` resolve to the source builds. This changes command
# resolution only: no shared-library search path, so apt/curl/git/cgo keep
# the system libssl3. Login shells reset PATH from /etc/profile, so
# /etc/profile.d pins the same order again.
ENV PATH=/usr/local/openssh-10.4p1/bin:/usr/local/openssl-4.0.1/bin:/usr/local/go/bin:$PATH \
    SSL_CERT_DIR=/etc/ssl/certs \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf \
    PKCS11_LIBRARY=/usr/lib/softhsm/libsofthsm2.so \
    SWTPM_STATE_DIR=/var/lib/swtpm \
    TPM2TOOLS_TCTI=swtpm:path=/var/lib/swtpm/swtpm-sock
RUN printf '%s\n' \
    'PATH=/usr/local/openssh-10.4p1/bin:/usr/local/openssl-4.0.1/bin:/go/bin:/usr/local/go/bin:$PATH' \
    'export PATH' \
    > /etc/profile.d/10-xkms-toolchain.sh

# The verified module cache, readable by every user, and a warm race-enabled
# standard library. After this the image builds and tests offline. The cache
# sits at /opt/go/mod, the path ci.yml's `trivy image --skip-dirs` names
# (handbook devops.md §8): third-party module sources carry example secrets
# and test keys, and the skip must cover exactly this directory.
ENV GOTOOLCHAIN=local CGO_ENABLED=1 GOFLAGS=-mod=readonly GOMODCACHE=/opt/go/mod GOCACHE=/gocache
COPY --from=modules /opt/go/mod /opt/go/mod
RUN chmod -R a+rX /opt/go/mod && \
    go build -race std && \
    chmod -R a+rwX /gocache
ENV GOPROXY=off

# ---------------------------------------------------------------------------
# toolchain: what every CI stage runs in (handbook ci-standard.md §2).
# ---------------------------------------------------------------------------
FROM base AS toolchain
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.
# XKEY_NATIVE_BUILD tells the Makefile every native dependency is in this
# image and no Docker daemon is, so `make build` runs in place instead of in
# the Dockerfile.builder image.
ENV HOME=/tmp XKEY_NATIVE_BUILD=1
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
        bash \
        coreutils \
        diffutils \
        file \
        findutils \
    && rm -rf /var/lib/apt/lists/* && \
    git config --system --add safe.directory '*'
COPY --from=tools /out/ /usr/local/bin/
WORKDIR /src
USER dev:dev

# ---------------------------------------------------------------------------
# integration: the source on the base image, for the hardened integration
# service.
# ---------------------------------------------------------------------------
FROM base AS integration
COPY . /src
WORKDIR /src
ENV HOME=/home/dev
USER dev

# ---------------------------------------------------------------------------
# node-ci: CI-only; built in the job by `make docker-build-node-ci`, never
# pushed or published. The job's toolchain image (a local tag, NODE_CI_BASE)
# plus Node.js/npm, for make build's build-xkey-local and coverage-extras'
# test-web. USER, WORKDIR and ENV come from the toolchain image unchanged.
# ---------------------------------------------------------------------------
FROM ${NODE_CI_BASE} AS node-ci
COPY --from=node /opt/node /opt/node
ENV PATH=/opt/node/bin:$PATH

# ---------------------------------------------------------------------------
# devcontainer: the interactive harness (compose.yaml, devcontainer.json).
# ---------------------------------------------------------------------------
FROM toolchain AS devcontainer
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.
LABEL maintainer="go-xkms"
LABEL description="Development environment for go-xkms with ALL build and test dependencies"
USER root
COPY --from=node /opt/node /opt/node
ENV PATH=/opt/node/bin:$PATH
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { timeout 300 apt-get $p "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || timeout 300 apt-get update || return; timeout 300 apt-get "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    git-lfs \
    # Networking and testing tools
    wget \
    netcat-openbsd \
    iputils-ping \
    dnsutils \
    # Chromium, and with it the browser runtime libraries Playwright needs,
    # for the WebAuthn RP ceremony suite (test/integration/webauthn-browser)
    chromium \
    # Docker client for docker-in-docker
    docker.io \
    docker-compose \
    # Editor and shell utilities
    vim \
    nano \
    less \
    bc \
    tree \
    htop \
    bash-completion \
    # Debugging tools
    gdb \
    strace \
    valgrind \
    # Additional libraries
    libffi-dev \
    libpcap-dev \
    sudo \
    && rm -rf /var/lib/apt/lists/*
COPY --from=tools /devout/ /usr/local/bin/

# Non-root user for VS Code
ARG USERNAME=vscode
ARG USER_UID=1000
ARG USER_GID=$USER_UID
RUN groupadd --gid $USER_GID $USERNAME && \
    useradd --uid $USER_UID --gid $USER_GID -m $USERNAME && \
    echo $USERNAME ALL=\(root\) NOPASSWD:ALL > /etc/sudoers.d/$USERNAME && \
    chmod 0440 /etc/sudoers.d/$USERNAME && \
    usermod -aG docker $USERNAME && \
    mkdir -p /workspace /etc/xkms /data /var/run/xkms /go/pkg/mod /home/$USERNAME/.cache/go-build && \
    chown -R $USERNAME:$USERNAME /workspace /var/lib/softhsm /var/lib/swtpm /etc/softhsm \
        /etc/xkms /data /var/run/xkms /go /home/$USERNAME

# XKMS_DEVCONTAINER is the positive devcontainer identity marker. The
# Makefile's run_in_devcontainer / run_with_server helpers test it instead of
# /.dockerenv, which is true in ANY container -- including a CI job container
# -- and made the act_runner job impersonate the devcontainer so the harness
# never started one (go-xkms #19).
#
# Modules resolve from the image's verified cache first, then the public proxy.
ENV XKMS_DEVCONTAINER=1 \
    HOME=/home/$USERNAME \
    GOPATH=/go \
    GOMODCACHE=/go/pkg/mod \
    GOCACHE=/home/$USERNAME/.cache/go-build \
    GOPROXY=file:///opt/go/mod/cache/download|https://proxy.golang.org|direct \
    GOFLAGS=-buildvcs=false \
    FIDO2_PIN=123456 \
    PATH=/go/bin:$PATH

USER $USERNAME

# SoftHSM token for testing. Token: xkms-test, SO PIN: 1234, User PIN: 1234, Slot: 0
RUN softhsm2-util --init-token --slot 0 --label "xkms-test" --so-pin 1234 --pin 1234

WORKDIR /workspace
CMD ["sleep", "infinity"]
