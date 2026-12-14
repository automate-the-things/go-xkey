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

package services

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/nativemsg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ListPairedExtensions is the Pairing view's read of the pairing file: a
// failed read is an error, never the verifier's cached list or an empty one,
// so the view can keep the rows it shows.

func listTestService(t *testing.T, origins ...string) (*PairingService, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pairing.json")
	if len(origins) > 0 {
		states := map[string]*nativemsg.PairingState{}
		for _, o := range origins {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			states[o] = &nativemsg.PairingState{IdentityKey: pub, PairedAt: time.Now().UTC()}
		}
		data, err := json.Marshal(states)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	v, err := nativemsg.NewPairingVerifier(path)
	require.NoError(t, err)
	svc := NewPairingService(slog.Default())
	svc.SetVerifier(v)
	return svc, path
}

func TestPairingService_ListPairedExtensions_ReadsTheFile(t *testing.T) {
	svc, _ := listTestService(t, "chrome-extension://a")
	got, err := svc.ListPairedExtensions()
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "chrome-extension://a", got[0].Origin)
	assert.True(t, got[0].Paired)
}

func TestPairingService_ListPairedExtensions_MissingFileIsEmpty(t *testing.T) {
	svc, path := listTestService(t, "chrome-extension://a")
	require.NoError(t, os.Remove(path))
	got, err := svc.ListPairedExtensions()
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestPairingService_ListPairedExtensions_UnreadableFileIsAnError(t *testing.T) {
	svc, path := listTestService(t, "chrome-extension://a")
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	got, err := svc.ListPairedExtensions()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPairingFailed)
	assert.Nil(t, got, "the cached list must not be reported as the file's content")
}

func TestPairingService_ListPairedExtensions_NoVerifierIsAnError(t *testing.T) {
	svc := NewPairingService(slog.Default())
	got, err := svc.ListPairedExtensions()
	assert.ErrorIs(t, err, ErrPairingNotConfigured)
	assert.Nil(t, got)
}
