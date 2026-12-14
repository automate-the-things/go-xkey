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

package nativemsg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pairing file is shared by the GUI, the CLI and the native host, each
// with its own verifier. A write by one must start from what is on disk, not
// from the map that verifier loaded earlier, or it restores identities
// another process revoked.

func seedPairingFile(t *testing.T, path string, origins ...string) {
	t.Helper()
	states := make(map[string]*PairingState, len(origins))
	for _, o := range origins {
		pub, _ := generateTestIdentity(t)
		states[o] = &PairingState{IdentityKey: pub, PairedAt: time.Now().UTC()}
	}
	data, err := json.Marshal(states)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func originsOnDisk(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var states map[string]*PairingState
	require.NoError(t, json.Unmarshal(data, &states))
	out := make([]string, 0, len(states))
	for o := range states {
		out = append(out, o)
	}
	return out
}

func TestUnpairOrigin_DoesNotRestoreOriginsAnotherVerifierRevoked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing.json")
	seedPairingFile(t, path, "chrome-extension://a", "chrome-extension://b")

	gui, err := NewPairingVerifier(path)
	require.NoError(t, err)
	cli, err := NewPairingVerifier(path)
	require.NoError(t, err)

	// The CLI revokes every extension after the GUI loaded the file.
	require.NoError(t, cli.UnpairAll())

	// The GUI unpairs one stale row.
	require.NoError(t, gui.UnpairOrigin("chrome-extension://a"))

	assert.Empty(t, originsOnDisk(t, path), "the other revoked identity must stay revoked")
	assert.False(t, gui.IsPairedForOrigin("chrome-extension://b"))
}

func TestUnpairOrigin_KeepsOriginsAnotherVerifierPaired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing.json")
	seedPairingFile(t, path, "chrome-extension://a")

	gui, err := NewPairingVerifier(path)
	require.NoError(t, err)

	// Another process pairs a second extension after the GUI loaded.
	seedPairingFile(t, path, "chrome-extension://a", "chrome-extension://c")

	require.NoError(t, gui.UnpairOrigin("chrome-extension://a"))
	assert.Equal(t, []string{"chrome-extension://c"}, originsOnDisk(t, path))
}

func TestCompletePairing_DoesNotRestoreOriginsAnotherVerifierRevoked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing.json")
	seedPairingFile(t, path, "chrome-extension://a")

	host, err := NewPairingVerifier(path)
	require.NoError(t, err)
	cli, err := NewPairingVerifier(path)
	require.NoError(t, err)
	require.NoError(t, cli.UnpairAll())

	pub, _ := generateTestIdentity(t)
	code, err := host.StartPairing(pub, "chrome-extension://new")
	require.NoError(t, err)
	require.NoError(t, host.CompletePairing(pub, "chrome-extension://new", code))

	assert.Equal(t, []string{"chrome-extension://new"}, originsOnDisk(t, path))
}

func TestUnpairOrigin_ConcurrentVerifiersLoseNoRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing.json")
	origins := []string{"chrome-extension://a", "chrome-extension://b", "chrome-extension://c", "chrome-extension://d"}
	seedPairingFile(t, path, origins...)

	verifiers := make([]*PairingVerifier, len(origins))
	for i := range origins {
		v, err := NewPairingVerifier(path)
		require.NoError(t, err)
		verifiers[i] = v
	}

	var wg sync.WaitGroup
	for i, o := range origins {
		wg.Add(1)
		go func(v *PairingVerifier, origin string) {
			defer wg.Done()
			assert.NoError(t, v.UnpairOrigin(origin))
		}(verifiers[i], o)
	}
	wg.Wait()

	assert.Empty(t, originsOnDisk(t, path))
}
