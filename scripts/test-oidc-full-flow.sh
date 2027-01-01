#!/bin/bash
# test-oidc-full-flow.sh - Full end-to-end OIDC login test with exec script
# Tests the complete flow: login -> callback -> token exchange -> exec script

set -e

TEST_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XKEY_DIR="$(dirname "$TEST_SCRIPT_DIR")"
XKEY_BIN="${XKEY_DIR}/xkey"
TEST_STORE="/tmp/xkey-oidc-test-$$"
TEST_EXEC_SCRIPT="${TEST_SCRIPT_DIR}/test-exec.sh"
OUTPUT_FILE="$TEST_STORE/login-output.txt"

LOGIN_PID=""
LOGIN_EXIT=0

cleanup() {
    # Kill the login, with every process it started
    if [ -n "$LOGIN_PID" ]; then
        kill -KILL -- "-$LOGIN_PID" 2>/dev/null || true
        wait "$LOGIN_PID" 2>/dev/null || true
    fi
    rm -rf -- "${TEST_STORE:?}"
}
trap cleanup EXIT

# Give the login up to 5 seconds to end
await_login() {
    local left=5
    while [ "$left" -gt 0 ] && [ -n "$(jobs -rp)" ]; do
        sleep 1
        left=$((left - 1))
    done
}

# Show the output of the login; return 1 when the log cannot be read
show_login_output() {
    local shown=0
    echo "---"
    if ! cat -- "$OUTPUT_FILE"; then
        echo "ERROR: The login log is not available"
        shown=1
    fi
    echo "---"
    echo ""
    return "$shown"
}

# fail_login MESSAGE: end the test while the login may still run, with the
# exit code of the login and then its output
fail_login() {
    echo "ERROR: $1"
    await_login
    if [ -n "$(jobs -rp)" ]; then
        echo "   The login is still running: stopping it"
        kill -TERM -- "-$LOGIN_PID" 2>/dev/null || true
        await_login
        kill -KILL -- "-$LOGIN_PID" 2>/dev/null || true
    fi
    wait "$LOGIN_PID" || LOGIN_EXIT=$?
    echo "ERROR: Login process exited with code $LOGIN_EXIT"
    echo "Login output:"
    show_login_output || true
    exit 1
}

echo "=== Full OIDC Login Flow Test ==="
echo ""

# Check prerequisites
if [ ! -x "$XKEY_BIN" ]; then
    echo "ERROR: xkey binary not found at $XKEY_BIN"
    echo "Build it with: cd $XKEY_DIR && go build -o xkey ./cmd/xkey/..."
    exit 1
fi

if ! curl -s http://localhost:8080/default/.well-known/openid-configuration > /dev/null 2>&1; then
    echo "ERROR: Mock OAuth2 server not running on http://localhost:8080"
    echo "Start it with: docker run -d --name mock-oauth2 -p 8080:8080 ghcr.io/navikt/mock-oauth2-server:latest"
    exit 1
fi

echo "1. Prerequisites OK"
echo "   - xkey binary: $XKEY_BIN"
echo "   - Mock OAuth2 server: http://localhost:8080/default"
echo "   - Test store: $TEST_STORE"
echo ""

# Prepare test directory
mkdir -p "$TEST_STORE"

# Start the login flow in background, in a process group of its own (set -m)
echo "2. Starting OIDC login flow..."
set -m
"$XKEY_BIN" oidc login \
  --issuer http://localhost:8080/default \
  --client-id test-client \
  --token-store "${TEST_STORE}/tokens" \
  --exec "$TEST_EXEC_SCRIPT" \
  --no-browser < /dev/null > "$OUTPUT_FILE" 2>&1 &
LOGIN_PID=$!
set +m

# Wait for the callback server to start and URL to be printed
sleep 2

# Extract authorization URL from output
AUTH_URL=$(grep -oP 'http://localhost:8080/default/authorize\S+' "$OUTPUT_FILE" || echo "")

if [ -z "$AUTH_URL" ]; then
    fail_login "Could not extract authorization URL from output"
fi

echo "   Authorization URL extracted"

# Extract state from the authorization URL
STATE=$(echo "$AUTH_URL" | grep -oP 'state=\K[^&]+' || echo "")

if [ -z "$STATE" ]; then
    fail_login "Could not extract state from authorization URL"
fi

echo "   - State: ${STATE:0:20}..."
echo ""

# Simulate browser completing the authorization
echo "3. Simulating browser callback..."
CURL_EXIT=0
CALLBACK_RESULT=$(curl -sS "http://localhost:8085/callback?code=mock-auth-code&state=$STATE") || CURL_EXIT=$?

if [ "$CURL_EXIT" -ne 0 ]; then
    fail_login "Callback failed: curl exited with code $CURL_EXIT"
fi

if [[ "$CALLBACK_RESULT" != *"Authentication Successful"* ]]; then
    fail_login "Callback failed: $CALLBACK_RESULT"
fi

echo "   Callback: Authentication Successful"
echo ""

# Wait for the login process to complete
echo "4. Waiting for login flow to complete..."
wait "$LOGIN_PID" || LOGIN_EXIT=$?

if [ "$LOGIN_EXIT" -ne 0 ]; then
    echo "ERROR: Login process exited with code $LOGIN_EXIT"
else
    echo "   Login process exited with code 0"
fi

echo ""
echo "5. Login output:"
LOG_EXIT=0
show_login_output || LOG_EXIT=$?

if [ "$LOGIN_EXIT" -ne 0 ] || [ "$LOG_EXIT" -ne 0 ]; then
    exit 1
fi

# Verify tokens were stored
echo "6. Verifying token storage..."
if [ -f "${TEST_STORE}/tokens" ]; then
    echo "   Token file created successfully"
    echo ""
    echo "   Token contents:"
    jq -r '.tokens[0] | "     - Provider: \(.issuer)\n     - Expires At: \(.expires_at)"' "${TEST_STORE}/tokens"
else
    echo "ERROR: Token file not created!"
    exit 1
fi

echo ""
echo "=== Full OIDC Flow Test PASSED ==="
