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
	"crypto/ed25519"
	"crypto/x509"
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

func TestLoadPhone_NamesThePieceOfStateThatIsBroken(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	_, edKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edKey)
	require.NoError(t, err)

	cases := map[string]struct {
		mutate func(st *storedPhone)
		want   string
	}{
		"DAK key not PKCS#8": {func(st *storedPhone) { st.DAK.PKCS8 = []byte("junk") }, "DAK:"},
		"DAK key not EC":     {func(st *storedPhone) { st.DAK.PKCS8 = edPKCS8 }, "not an EC key"},
		"DAK without chain":  {func(st *storedPhone) { st.DAK.Chain = nil }, "DAK: no certificate chain"},
		"DAK leaf not X.509": {func(st *storedPhone) { st.DAK.Chain = [][]byte{{0x01, 0x02}} }, "DAK:"},
		"UVK without chain": {func(st *storedPhone) {
			st.UVK = &storedKey{PKCS8: st.DAK.PKCS8}
		}, "UVK: no certificate chain"},
		"credential key not PKCS#8": {func(st *storedPhone) {
			st.Credentials = map[string]storedCredential{"abcd": {Algorithm: -7, PKCS8: []byte("junk")}}
		}, "credential abcd"},
		"noise key not hex": {func(st *storedPhone) { st.NoiseKey = "zz" }, "noise key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			NewStoredPhone(t, dir, NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState()))
			path := filepath.Join(dir, phoneStateFile)
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			var st storedPhone
			require.NoError(t, json.Unmarshal(raw, &st))
			tc.mutate(&st)
			raw, err = json.Marshal(&st)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, raw, 0o600))

			p, err := loadPhone(dir)
			require.Nil(t, p)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestPersist_RefusesAPhoneWithoutItsKeys(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
	dir := t.TempDir()
	p := NewStoredPhone(t, dir, dak)
	before, err := os.ReadFile(filepath.Join(dir, phoneStateFile))
	require.NoError(t, err)

	p.UVK = &DAK{}
	require.ErrorContains(t, p.persist(), "UVK: no key")
	p.UVK = nil
	p.DAK = nil
	require.ErrorContains(t, p.persist(), "DAK: no key")

	after, err := os.ReadFile(filepath.Join(dir, phoneStateFile))
	require.NoError(t, err)
	require.Equal(t, before, after, "a refused save leaves the last good state")
}

func TestWriteState_KeepsTheLastStateWhenItCannotReplaceIt(t *testing.T) {
	require.Error(t, writeState(unwritableDir(t), []byte("{}")))

	// The state file's place is taken by a non-empty directory: the rename
	// fails, and the temporary file is removed rather than left behind.
	dir := t.TempDir()
	blocker := filepath.Join(dir, phoneStateFile)
	require.NoError(t, os.MkdirAll(filepath.Join(blocker, "inside"), 0o700))
	require.Error(t, writeState(dir, []byte("{}")))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the blocking directory remains")
	require.Equal(t, phoneStateFile, entries[0].Name())
}
