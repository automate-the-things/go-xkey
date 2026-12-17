#!/bin/sh
# Copyright (c) 2026 Jeremy Hahn
# Copyright (c) 2026 Automate The Things, LLC
#
# Runs the xkey TrustService truststrap integration tests
# (test/integration/truststrap) inside an xkmsd bootstrap stack: the
# xkms-server host, its CA at /etc/xkms/certs/ca.crt, its SPKI pin at
# /etc/xkms/certs/spki.pin, and an admin client certificate in
# BOOTSTRAP_ADMIN_CERT / BOOTSTRAP_ADMIN_KEY.
#
# Ported from go-xkms test/integration/bootstrap/scripts/
# run-xkey-truststrap-tests.sh (go-xkms #2982 removed it with xkey/). There
# it ran from the go-xkms checkout; here it runs from the go-xkey module
# root, and xkmsctl is $XKMSCTL or, when unset, go-xkms's cmd/xkmsctl at the
# go-xkms version go-xkey's go.mod requires. go-xkey's integration setup has
# no xkmsd yet, so no CI job runs it (docs/tests-from-go-xkms-2982.md).
set -eu

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"

echo 'Adding test CA to system trust store...'
cp /etc/xkms/certs/ca.crt /usr/local/share/ca-certificates/xkms-test-ca.crt
update-ca-certificates >/dev/null 2>&1

echo 'Waiting for CoreDNS to initialize...'
sleep 5

if [ -z "${XKMSCTL:-}" ]; then
    XKMS_VERSION="$(cd "${ROOT}" && go list -m -f '{{.Version}}' github.com/jeremyhahn/go-xkms)"
    XKMSCTL="go run github.com/jeremyhahn/go-xkms/cmd/xkmsctl@${XKMS_VERSION}"
fi

# The Noise listener generates or unseals its own key (go-xkms#35); there is
# no file to read it from. Discover the running server's actual key over its
# admin API (go-xkms#632) instead of a pre-shared value generate-test-certs.sh
# can no longer produce.
echo 'Discovering the running server bootstrap keys...'
# shellcheck disable=SC2086 # XKMSCTL is a command line
BOOTSTRAP_KEYS_JSON="$(cd "${ROOT}" && ${XKMSCTL} bootstrap show-keys --output json \
    --transport rest --server https://xkms-server:8443 --tls-ca /etc/xkms/certs/ca.crt \
    --tls-cert "${BOOTSTRAP_ADMIN_CERT}" --tls-key "${BOOTSTRAP_ADMIN_KEY}")"
BOOTSTRAP_NOISE_STATIC_KEY="$(printf '%s' "${BOOTSTRAP_KEYS_JSON}" | sed -n 's/.*"noise_public_key":"\([^"]*\)".*/\1/p')"
BOOTSTRAP_SPKI_PIN="$(cat /etc/xkms/certs/spki.pin)"
export BOOTSTRAP_NOISE_STATIC_KEY BOOTSTRAP_SPKI_PIN
echo "Noise public key: ${BOOTSTRAP_NOISE_STATIC_KEY}"
echo "SPKI pin: ${BOOTSTRAP_SPKI_PIN}"

if [ -z "${BOOTSTRAP_NOISE_STATIC_KEY}" ]; then
    echo "ERROR: failed to discover the server's Noise public key via 'bootstrap show-keys'"
    echo "Response was: ${BOOTSTRAP_KEYS_JSON}"
    exit 1
fi

echo 'Running xkey TrustService truststrap integration tests...'
cd "${ROOT}"
exec go test -v -tags=integration ./test/integration/truststrap/... -timeout 5m
