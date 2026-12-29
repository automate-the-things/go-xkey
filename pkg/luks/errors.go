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

package luks

import (
	"errors"
	"strings"

	sdkluks "github.com/jeremyhahn/go-xkms/sdk/go/luks"
)

// Package-level sentinel errors.
var (
	// ErrVolumeNotFound reports that no LUKS container exists at the
	// configured path. It is sdkluks.ErrVolumeNotFound to errors.Is.
	ErrVolumeNotFound = sdkluks.ErrVolumeNotFound

	// ErrVolumeLookupFailed reports that whether a LUKS container exists
	// could not be established: the lookup failed for a reason other than
	// the container being absent.
	ErrVolumeLookupFailed = errors.New("luks: volume lookup failed")

	// ErrVolumeAlreadyExists reports that a LUKS container already exists
	// at the configured path, with xkey's own CLI remedy. It is
	// sdkluks.ErrVolumeAlreadyExists to errors.Is.
	ErrVolumeAlreadyExists error = volumeAlreadyExistsError{}

	// ErrVolumeNotMounted reports that an operation requiring a mounted
	// volume found it unmounted. It is sdkluks.ErrNotMounted to errors.Is.
	ErrVolumeNotMounted = sdkluks.ErrNotMounted

	// ErrVolumeAlreadyMounted reports an attempt to mount a volume that is
	// already mounted. It is sdkluks.ErrAlreadyMounted to errors.Is.
	ErrVolumeAlreadyMounted = sdkluks.ErrAlreadyMounted

	// ErrContainerInBackup reports that a new backup would replace the
	// directory that holds the container.
	ErrContainerInBackup = errors.New("luks: the encrypted container lies in the old backup, move it out first")

	ErrPassphraseMismatch = errors.New("luks: passphrase confirmation mismatch")
	ErrPermissionDenied   = errors.New("luks: permission denied (requires root)")
)

// volumeAlreadyExistsError carries xkey's CLI-specific remedy text while
// still answering true to errors.Is(err, sdkluks.ErrVolumeAlreadyExists):
// the production Executor's own ErrVolumeAlreadyExists (reached only on the
// rare TOCTOU race between Volume.Exists and the Executor's own check)
// means the same thing to a caller, just without the xkey-specific hint.
type volumeAlreadyExistsError struct{}

// Error implements the error interface.
func (volumeAlreadyExistsError) Error() string {
	return "luks: encrypted container already exists - use 'xkey luks2 wipe' first to destroy existing data"
}

// Is reports sdkluks.ErrVolumeAlreadyExists as this error's identity.
func (volumeAlreadyExistsError) Is(target error) bool {
	return target == sdkluks.ErrVolumeAlreadyExists
}

// DataLeftError names the plaintext files and directories that could not be
// moved or removed after their data was copied into the volume.
type DataLeftError struct {
	Paths []string
	Err   error
}

// Error implements the error interface.
func (e *DataLeftError) Error() string {
	return "luks: plaintext data is left at " + strings.Join(e.Paths, ", ") + ": " + e.Err.Error()
}

// Unwrap returns the joined causes.
func (e *DataLeftError) Unwrap() error {
	return e.Err
}

// add records that path is left because of err.
func (e *DataLeftError) add(path string, err error) {
	e.Paths = append(e.Paths, path)
	e.Err = errors.Join(e.Err, err)
}

// orNil returns e, or nil when nothing is left.
func (e *DataLeftError) orNil() error {
	if len(e.Paths) == 0 {
		return nil
	}
	return e
}

// MessageError is a typed error that carries a preformatted message. It
// replaces inline formatted-error constructions that do not wrap a cause.
type MessageError struct {
	Msg string
}

// Error implements the error interface.
func (e *MessageError) Error() string {
	return e.Msg
}

// WrappedError wraps an underlying cause with a contextual message while
// preserving errors.Is / errors.As matching through Unwrap. It replaces
// inline formatted-error constructions that wrap another error.
type WrappedError struct {
	Msg string
	Err error
}

// Error implements the error interface.
func (e *WrappedError) Error() string {
	return e.Msg + ": " + e.Err.Error()
}

// Unwrap returns the wrapped cause.
func (e *WrappedError) Unwrap() error {
	return e.Err
}
