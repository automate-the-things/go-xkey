// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package refreshkey

import (
	"errors"
	"fmt"
)

var (
	// ErrFieldMissing reports a field that a seal needs and does not have.
	ErrFieldMissing = errors.New("missing")
	// ErrFieldUnexpected reports a field that the suite of a seal has no
	// use for.
	ErrFieldUnexpected = errors.New("not used by the suite")
	// ErrOpenNotSupported reports that this version has no way to ask a
	// phone to open a seal.
	ErrOpenNotSupported = errors.New("this version of xkey cannot ask the phone to open it")
)

// UnknownKindError reports a value that is not a Kind.
type UnknownKindError struct {
	Value string
}

// Error implements error.
func (e *UnknownKindError) Error() string {
	return fmt.Sprintf("refreshkey: unknown refresh key %q: want %q or %q", e.Value, KindStore, KindPhone)
}

// SealError reports a field that makes a Seal unusable. It names the field
// and never holds the content of a key or a ciphertext.
type SealError struct {
	// Field is the stored name of the field.
	Field string
	// Err is the reason.
	Err error
}

// Error implements error.
func (e *SealError) Error() string {
	return fmt.Sprintf("refreshkey: sealed refresh token: %s: %v", e.Field, e.Err)
}

// Unwrap returns the reason.
func (e *SealError) Unwrap() error { return e.Err }

// UnavailableError reports that the phone did not open a sealed refresh
// token. The session and its seal are still stored.
type UnavailableError struct {
	// Device is the fingerprint of the phone that holds the key.
	Device string
	// Err is the reason, the phone's own answer when there is one.
	Err error
}

// Error implements error.
func (e *UnavailableError) Error() string {
	return fmt.Sprintf("refreshkey: the refresh token is sealed to a key on the phone %s: %v", e.Device, e.Err)
}

// Unwrap returns the reason.
func (e *UnavailableError) Unwrap() error { return e.Err }
