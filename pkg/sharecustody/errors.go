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
