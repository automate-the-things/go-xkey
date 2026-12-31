#!/bin/bash
# test-exec.sh - Test script for OIDC exec integration
# This script verifies that environment variables are passed correctly

echo "=== OIDC Exec Test Script ==="
echo ""
echo "Environment Variables Received:"
echo "  OIDC_PROVIDER:      ${OIDC_PROVIDER:-<not set>}"
echo "  OIDC_ISSUER:        ${OIDC_ISSUER:-<not set>}"
echo "  OIDC_CLIENT_ID:     ${OIDC_CLIENT_ID:-<not set>}"
echo "  OIDC_SUBJECT:       ${OIDC_SUBJECT:-<not set>}"
echo "  OIDC_EMAIL:         ${OIDC_EMAIL:-<not set>}"
echo "  OIDC_NAME:          ${OIDC_NAME:-<not set>}"
echo "  OIDC_EXPIRES_AT:    ${OIDC_EXPIRES_AT:-<not set>}"
echo "  OIDC_EXPIRES_IN:    ${OIDC_EXPIRES_IN:-<not set>}"
echo "  OIDC_SCOPES:        ${OIDC_SCOPES:-<not set>}"
echo ""
echo "Token Lengths:"
echo "  OIDC_ACCESS_TOKEN:  ${#OIDC_ACCESS_TOKEN} chars"
echo "  OIDC_ID_TOKEN:      ${#OIDC_ID_TOKEN} chars"
echo "  OIDC_REFRESH_TOKEN: ${#OIDC_REFRESH_TOKEN} chars"
echo ""

FAILED=0
fail() {
    echo "ERROR: $1"
    FAILED=1
}

# The values xkey sets on every login. The refresh token, the email and the
# name depend on the provider.
for NAME in OIDC_PROVIDER OIDC_ISSUER OIDC_CLIENT_ID OIDC_SUBJECT OIDC_ACCESS_TOKEN \
    OIDC_ID_TOKEN OIDC_EXPIRES_AT OIDC_EXPIRES_IN OIDC_SCOPES; do
    [ -n "${!NAME}" ] || fail "$NAME is not set"
done

# Read, display and check the JSON payload from stdin (tokens by length only)
echo "JSON Payload from stdin:"
if [ -t 0 ]; then
    fail "no JSON payload on stdin"
else
    PAYLOAD=$(cat)
    jq -r 'to_entries[] | "  \(.key): \(if .key | endswith("_token") | not then .value
            elif .value | type == "string" or . == null then "\(.value | length) chars"
            else "not a string" end)"' \
        2>/dev/null <<< "$PAYLOAD" || fail "the payload is not a JSON object"
    jq -e '.issuer == env.OIDC_ISSUER and .client_id == env.OIDC_CLIENT_ID
        and (.access_token | length > 0) and (.id_token | length > 0)' \
        > /dev/null 2>&1 <<< "$PAYLOAD" || fail "the payload does not match the environment"
    # A token that is missing from the payload, or null, equals an empty variable
    for NAME in access_token id_token refresh_token; do
        jq -e --arg name "$NAME" \
            '(.[$name] | if . == null then "" else . end) == (env["OIDC_" + ($name | ascii_upcase)] // "")' \
            > /dev/null 2>&1 <<< "$PAYLOAD" || fail "the $NAME of the payload does not match the environment"
    done
fi

echo ""
if [ "$FAILED" -ne 0 ]; then
    echo "=== Test FAILED ==="
    exit 1
fi
echo "=== Test Complete ==="
