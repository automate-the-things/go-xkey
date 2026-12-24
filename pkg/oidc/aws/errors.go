// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Package aws provides AWS-specific OIDC functionality.
package aws

import "errors"

var (
	// ErrMissingRegion is returned when the AWS region is not specified.
	ErrMissingRegion = errors.New("aws: region is required")

	// ErrMissingClientID is returned when the client ID is not specified.
	ErrMissingClientID = errors.New("aws: client ID is required")

	// ErrMissingDPoPKey is returned when DPoP key is required but not provided.
	ErrMissingDPoPKey = errors.New("aws: DPoP key is required for token requests")

	// ErrTokenRequestFailed is returned when the token request fails.
	ErrTokenRequestFailed = errors.New("aws: token request failed")

	// ErrAuthorizationFailed is returned when authorization fails.
	ErrAuthorizationFailed = errors.New("aws: authorization failed")

	// ErrInvalidResponse is returned when the AWS response is invalid.
	ErrInvalidResponse = errors.New("aws: invalid response format")

	// ErrMissingCredentials is returned when credentials are missing from response.
	ErrMissingCredentials = errors.New("aws: credentials missing from response")

	// ErrDPoPNonceRequired is returned when a DPoP nonce is required.
	ErrDPoPNonceRequired = errors.New("aws: DPoP nonce required, retry with nonce")

	// ErrCredentialsExpired is returned when credentials have expired.
	ErrCredentialsExpired = errors.New("aws: credentials have expired")

	// ErrNonceRetryExhausted is returned when nonce retry attempts are exhausted.
	ErrNonceRetryExhausted = errors.New("aws: nonce retry attempts exhausted")

	// ErrLoginFailed is returned when the interactive login flow could not
	// be set up (key generation, client construction, callback listener).
	ErrLoginFailed = errors.New("aws: login failed")

	// ErrCallbackFailed is returned when the local OAuth2 callback reports
	// an error, such as the user denying consent.
	ErrCallbackFailed = errors.New("aws: callback failed")

	// ErrLoginTimeout is returned when the browser callback does not
	// arrive before the login's timeout elapses.
	ErrLoginTimeout = errors.New("aws: authorization timed out")

	// ErrStateMismatch is returned when the callback's state parameter
	// does not match the one sent in the authorization request.
	ErrStateMismatch = errors.New("aws: state mismatch -- possible CSRF attack")

	// ErrNoAuthorizationCode is returned when the callback carries no
	// "code" query parameter and no "error" parameter either.
	ErrNoAuthorizationCode = errors.New("aws: no authorization code received")

	// ErrTokenExchangeFailed is returned when exchanging the authorization
	// code for credentials fails.
	ErrTokenExchangeFailed = errors.New("aws: token exchange failed")

	// ErrRefreshFailed is returned when refreshing AWS credentials fails.
	ErrRefreshFailed = errors.New("aws: credential refresh failed")

	// ErrUnknownDPoPKeyKind is returned for a DPoP key kind that is not one
	// of the KeyKind constants, and for a KeyHolder that claims a hardware
	// kind but was not made by this package.
	ErrUnknownDPoPKeyKind = errors.New("aws: unknown DPoP key kind")

	// ErrDPoPKeyUnavailable is matched by every KeyUnavailableError.
	ErrDPoPKeyUnavailable = errors.New("aws: DPoP key is unavailable")

	// ErrInvalidDPoPPublicKey is returned for a public key that is not a
	// point on P-256, the only curve a DPoP proof is signed on here, and for
	// a proof whose header does not hold exactly such a key: one with private
	// key material or an ambiguous member name is never sent.
	ErrInvalidDPoPPublicKey = errors.New("aws: DPoP public key is not a valid P-256 key")

	// ErrSoftwareDPoPKey is returned when a KeyHolder of a hardware kind
	// gives a software key.
	ErrSoftwareDPoPKey = errors.New("aws: key holder of a hardware kind gave a software DPoP key")

	// ErrMissingDPoPKeyRef is returned when a KeyHolder of a hardware kind
	// gives a key without the reference that finds it again.
	ErrMissingDPoPKeyRef = errors.New("aws: key holder gave no reference to its DPoP key")

	// ErrDPoPKeyMismatch is returned when a DPoP key does not sign for the
	// public key its KeyHolder names.
	ErrDPoPKeyMismatch = errors.New("aws: DPoP key does not match the public key it is known by")
)

// KeyUnavailableError reports that the hardware that holds, or was to hold, a
// DPoP key could not provide it. It matches ErrDPoPKeyUnavailable.
type KeyUnavailableError struct {
	// Kind is the kind of key that was asked for.
	Kind KeyKind

	// Cause is why the key is unavailable. It may be nil.
	Cause error
}

// Error implements the error interface.
func (e *KeyUnavailableError) Error() string {
	msg := ErrDPoPKeyUnavailable.Error() + " (" + string(e.Kind) + ")"
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Is reports whether target is ErrDPoPKeyUnavailable.
func (e *KeyUnavailableError) Is(target error) bool {
	return target == ErrDPoPKeyUnavailable
}

// Unwrap returns the cause.
func (e *KeyUnavailableError) Unwrap() error {
	return e.Cause
}

// DetailError appends detail text directly after a wrapped error while
// preserving errors.Is / errors.As matching of the wrapped error through
// Unwrap. The detail text carries its own leading separator.
type DetailError struct {
	Err    error
	Detail string
}

// Error implements the error interface.
func (e *DetailError) Error() string {
	return e.Err.Error() + e.Detail
}

// Unwrap returns the wrapped cause.
func (e *DetailError) Unwrap() error {
	return e.Err
}

// SentinelCauseError attaches an underlying cause to a package sentinel
// error so errors.Is matches both the sentinel and the cause.
type SentinelCauseError struct {
	Sentinel error
	Cause    error
}

// Error implements the error interface.
func (e *SentinelCauseError) Error() string {
	return e.Sentinel.Error() + ": " + e.Cause.Error()
}

// Unwrap returns the sentinel and the cause for errors.Is / errors.As.
func (e *SentinelCauseError) Unwrap() []error {
	return []error{e.Sentinel, e.Cause}
}
