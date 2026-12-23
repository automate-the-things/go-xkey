// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0)
// for non-commercial use. Commercial licenses are available.
// See LICENSE and LICENSE-COMMERCIAL for details.

package attesttest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestLoadPhone_KeepsEveryPieceOfState(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	ca := NewCA(t, "root")
	dak := NewDAK(t, ca, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
	dir := t.TempDir()

	p := NewStoredPhone(t, dir, dak)
	p.UVK = NewUVK(t, ca, UserVerificationKeyClaims())
	p.Name = "stored phone"
	require.NoError(t, p.recordPairing([]byte("desktop-static-key"), dak.Fingerprint()))

	q := LoadPhone(t, dir)
	require.Equal(t, p.StaticPublicKey(), q.StaticPublicKey())
	require.Equal(t, "stored phone", q.Name)
	require.Equal(t, dak.Chain, q.DAK.Chain)
	require.Equal(t, dak.Fingerprint(), q.DAK.Fingerprint())
	require.True(t, dak.Key.Equal(q.DAK.Key))
	require.NotNil(t, q.UVK)
	require.True(t, p.UVK.Key.Equal(q.UVK.Key))
	require.Equal(t, []byte("desktop-static-key"), q.PairedDesktop())
	known, fp := q.recogniseStored([]byte("desktop-static-key"))
	require.True(t, known)
	require.Equal(t, dak.Fingerprint(), fp)
	known, _ = q.recogniseStored([]byte("someone else"))
	require.False(t, known)
	require.Equal(t, dir, q.Dir())
}

func TestLoadPhone_RefusesMissingOrInconsistentState(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	_, err := loadPhone(t.TempDir())
	require.ErrorIs(t, err, os.ErrNotExist)

	dir := t.TempDir()
	NewStoredPhone(t, dir, NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState()))
	path := filepath.Join(dir, phoneStateFile)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)

	// A chain whose leaf certifies some other key is not this phone's DAK.
	var st storedPhone
	require.NoError(t, json.Unmarshal(raw, &st))
	other := NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
	st.DAK.Chain = other.Chain
	swapped, err := json.Marshal(&st)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, swapped, 0o600))
	_, err = loadPhone(dir)
	require.ErrorContains(t, err, "does not certify")

	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	_, err = loadPhone(dir)
	require.Error(t, err)
}
