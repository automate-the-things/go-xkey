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

package cmd

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

// TestOpenAttestationTPM_PartialOpenIsClosed proves a TPM that opens with an
// error is closed and not returned, and that a failing Close of it is only
// logged: the open error is what the caller sees.
func TestOpenAttestationTPM_PartialOpenIsClosed(t *testing.T) {
	for _, closeErr := range []error{nil, errC704dTPMCloseFailed} {
		t.Run("close error "+errString(closeErr), func(t *testing.T) {
			partial := &c704dClosingTPM{closeErr: closeErr}
			c704dStubAttestationTPM(t, partial, errC704dTPMOpenFailed)

			got, err := openAttestationTPM("/dev/tpmrm0", "", t.TempDir(), discardLogger())

			require.ErrorIs(t, err, errC704dTPMOpenFailed)
			assert.NotErrorIs(t, err, errC704dTPMCloseFailed)
			assert.Nil(t, got)
			assert.True(t, partial.closed, "the partially opened TPM is closed")
		})
	}
}

func errString(err error) string {
	if err == nil {
		return "none"
	}
	return err.Error()
}

// r38mOATHStore is an OATH store whose only method the test calls is Close.
type r38mOATHStore struct {
	oath.Store
	closed bool
	err    error
}

func (s *r38mOATHStore) Close() error {
	s.closed = true
	return s.err
}

// TestListenBridgeCollaborators_Close proves a nil set closes nothing and
// the OATH store is closed even when its Close fails (the failure is only
// logged).
func TestListenBridgeCollaborators_Close(t *testing.T) {
	var none *listenBridgeCollaborators
	assert.NotPanics(t, none.Close)

	for _, closeErr := range []error{nil, errors.New("oath store close failed")} {
		store := &r38mOATHStore{err: closeErr}
		(&listenBridgeCollaborators{oathStore: store}).Close()
		assert.True(t, store.closed, "the OATH store is closed (close error %v)", closeErr)
	}
}
