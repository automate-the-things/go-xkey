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

package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// sealedDeviceKey initializes a barrier under password and returns priv
// sealed under it, as pairing stores a LocalNoisePrivateKey.
func sealedDeviceKey(t *testing.T, password string, priv []byte) string {
	t.Helper()
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, password)

	barrier, closeBarrier, err := openDeviceBarrierWithPassword(password)
	require.NoError(t, err)
	defer closeBarrier()

	sealed, err := pairing.SealLocalNoiseKey(barrier, priv)
	require.NoError(t, err)
	return sealed
}

func TestUnsealDeviceLocalKey_SealedKeyUnsealsWithTheBarrierPassword(t *testing.T) {
	priv := bytes.Repeat([]byte{0x42}, 32)
	device := &PairedDevice{LocalNoisePrivateKey: sealedDeviceKey(t, "barrier-pass", priv)}
	t.Setenv("XKEY_BARRIER_PASSWORD", "barrier-pass")

	key, err := unsealDeviceLocalKey(device, nil, discardLogger())
	require.NoError(t, err)
	defer key.Destroy()
	got, err := secure.CopyOut(key)
	require.NoError(t, err)
	defer secure.Wipe(got)
	assert.Equal(t, priv, got)
}

func TestUnsealDeviceLocalKey_SealedKeyWithoutPasswordIsAFormMismatch(t *testing.T) {
	device := &PairedDevice{LocalNoisePrivateKey: sealedDeviceKey(t, "barrier-pass", bytes.Repeat([]byte{0x42}, 32))}

	_, err := unsealDeviceLocalKey(device, nil, discardLogger())
	require.ErrorIs(t, err, ErrSessionKeyDecode)
	assert.ErrorIs(t, err, pairing.ErrNoiseKeyFormMismatch)
}

// An open barrier unseals the key without a password only when it is the
// barrier of the pairing records; every other one is left alone, and the key
// needs the password as before.
func TestUnsealDeviceLocalKey_OpenBarrier(t *testing.T) {
	priv := bytes.Repeat([]byte{0x42}, 32)
	device := &PairedDevice{LocalNoisePrivateKey: sealedDeviceKey(t, "barrier-pass", priv)}
	home, err := resolveInvokingUserHome()
	require.NoError(t, err)
	backend, err := openBarrierBackend("barrier-pass", home.DataDir(), "")
	require.NoError(t, err)
	memory, err := xkms.NewMemoryBackend()
	require.NoError(t, err)

	tests := []struct {
		name string
		open *openedBarrier
		want error
	}{
		{name: "barrier of the records", open: &openedBarrier{backend: backend, dir: home.DataDir()}},
		{
			name: "barrier of another directory",
			open: &openedBarrier{backend: backend, dir: t.TempDir()},
			want: pairing.ErrNoiseKeyFormMismatch,
		},
		{
			name: "store that seals nothing",
			open: &openedBarrier{backend: memory, dir: home.DataDir()},
			want: pairing.ErrNoiseKeyFormMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := unsealDeviceLocalKey(device, tt.open, discardLogger())
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			defer key.Destroy()
			got, err := secure.CopyOut(key)
			require.NoError(t, err)
			defer secure.Wipe(got)
			assert.Equal(t, priv, got)
		})
	}
}

func TestUnsealDeviceLocalKey_SealedKeyWithWrongPasswordFails(t *testing.T) {
	device := &PairedDevice{LocalNoisePrivateKey: sealedDeviceKey(t, "barrier-pass", bytes.Repeat([]byte{0x42}, 32))}
	t.Setenv("XKEY_BARRIER_PASSWORD", "wrong-pass")

	_, err := unsealDeviceLocalKey(device, nil, discardLogger())
	require.ErrorIs(t, err, ErrSessionKeyDecode)
}
