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

// Package oathcause names why an OATH account could not be stored, for reports
// and records that must not quote the account.
package oathcause

import (
	"errors"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

// known are the causes Of names.
var known = []error{
	oath.ErrCredentialExists,
	oath.ErrInvalidURI,
	oath.ErrInvalidSecret,
	oath.ErrInvalidType,
	oath.ErrInvalidAlgorithm,
	oath.ErrInvalidDigits,
	oath.ErrInvalidPeriod,
	oath.ErrInvalidCredential,
	oath.ErrAlgorithmNotFIPSApproved,
	oath.ErrSecretTooShortForFIPS,
	oath.ErrProtectedMemory,
	oath.ErrStoreNotInitialized,
	oath.ErrStoreClosed,
	oath.ErrStoreNotFound,
	oath.ErrBackendStoreClosed,
}

// Of returns the known error of pkg/oath that err wraps, or nil.
// The text of that error is fixed, whereas err could quote the URL or the
// secret. An account that exists already is always oath.ErrCredentialExists.
func Of(err error) error {
	if errors.Is(err, oath.ErrDuplicateCredential) {
		return oath.ErrCredentialExists
	}
	for _, cause := range known {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return nil
}
