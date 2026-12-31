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

package sharecustody

import (
	"errors"
	"strconv"
)

// Errors of the share store.
var (
	// ErrShareBarrierRequired refuses a verb that stores or reads a holding on
	// an xkey that has no barrier.
	ErrShareBarrierRequired = errors.New(`sharecustody: a share is kept only under the barrier; run "xkey barrier init" first`)

	// ErrHoldingExists refuses a second holding of one name.
	ErrHoldingExists = errors.New("sharecustody: holding already exists")

	// ErrHoldingNotFound reports that no holding has the given name.
	ErrHoldingNotFound = errors.New("sharecustody: holding not found")

	// ErrHoldingUnreadable reports a stored record that is not a holding.
	ErrHoldingUnreadable = errors.New("sharecustody: stored holding cannot be read")

	// ErrInvalidHolding refuses a holding with a missing or unusable field.
	ErrInvalidHolding = errors.New("sharecustody: invalid holding")

	// ErrInvalidEnvelope refuses bytes that are not a sealed share envelope,
	// an opened share among them.
	ErrInvalidEnvelope = errors.New("sharecustody: not a sealed share envelope")

	// ErrKeysExist refuses to make keys for a name that already has them.
	ErrKeysExist = errors.New("sharecustody: the holder keys of this name already exist")

	// ErrKeysNotFound reports that no holder keys have the given name.
	ErrKeysNotFound = errors.New("sharecustody: holder keys not found")

	// ErrKeysUnreadable reports a stored record that is not a pair of holder
	// keys.
	ErrKeysUnreadable = errors.New("sharecustody: stored holder keys cannot be read")

	// ErrKeyBackendUnknown refuses a key backend that xkey does not know.
	ErrKeyBackendUnknown = errors.New("sharecustody: unknown key backend; use tpm, piv, pkcs11 or software")

	// ErrKeyBackendUnavailable refuses a key backend that this machine does
	// not have. No other one is taken in its place.
	ErrKeyBackendUnavailable = errors.New("sharecustody: key backend is not available")

	// ErrNoApprovedSuite reports that no envelope suite may be used here.
	ErrNoApprovedSuite = errors.New("sharecustody: no envelope suite is available")

	// ErrSealerRequired reports an envelope key that the TPM sealed, on an
	// xkey that cannot reach the TPM.
	ErrSealerRequired = errors.New("sharecustody: the envelope key is sealed by the TPM, which is not available")

	// ErrTPMNoPlatformSRK reports a TPM without the key that holder keys are
	// made under.
	ErrTPMNoPlatformSRK = errors.New("sharecustody: the TPM has no Platform SRK; run 'xkey tpm install' and then 'xkey tpm srk enroll'")

	// ErrTPMBootStateChanged reports that the machine no longer boots as it did
	// when the Platform SRK was enrolled. The TPM then uses no key under it.
	ErrTPMBootStateChanged = errors.New("sharecustody: the firmware, the Secure Boot state or the kernel changed since the Platform SRK was enrolled, so the TPM refuses its keys")

	// ErrTPMKeyRefused reports a key in the TPM that is not a certificate key.
	ErrTPMKeyRefused = errors.New("sharecustody: the key in the TPM is not an ECDSA P-256 key")

	// ErrNilStorage refuses a store without a storage backend.
	ErrNilStorage = errors.New("sharecustody: storage backend must not be nil")
)

// HoldingError names the holding that an operation of the store failed for.
type HoldingError struct {
	Name string
	Err  error
}

// Error implements the error interface.
func (e *HoldingError) Error() string {
	return e.Err.Error() + ": " + strconv.Quote(e.Name)
}

// Unwrap returns the cause.
func (e *HoldingError) Unwrap() error { return e.Err }

// HoldingFieldError names the field that makes a holding invalid. It never
// repeats the value.
type HoldingFieldError struct {
	Field  string
	Reason string
}

// Error implements the error interface.
func (e *HoldingFieldError) Error() string {
	return ErrInvalidHolding.Error() + ": " + e.Field + " " + e.Reason
}

// Unwrap returns ErrInvalidHolding.
func (e *HoldingFieldError) Unwrap() error { return ErrInvalidHolding }

// UnreadableError is the cause of an ErrHoldingUnreadable.
type UnreadableError struct {
	Cause error
}

// Error implements the error interface.
func (e *UnreadableError) Error() string {
	return ErrHoldingUnreadable.Error() + ": " + e.Cause.Error()
}

// Unwrap returns ErrHoldingUnreadable and the cause.
func (e *UnreadableError) Unwrap() []error { return []error{ErrHoldingUnreadable, e.Cause} }
