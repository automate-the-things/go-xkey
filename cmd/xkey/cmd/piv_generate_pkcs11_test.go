//go:build pkcs11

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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// deletingToken is a fake token that deletes keys and generates none.
type deletingToken struct{ *fakePIVToken }

func (d deletingToken) KeyProvider() xkms.KeyProvider {
	return deletingTokenProvider{fakeTokenProvider{token: d.fakePIVToken}}
}

type deletingTokenProvider struct{ fakeTokenProvider }

func (deletingTokenProvider) Capabilities() xkms.Capabilities { return xkms.Capabilities{} }

func (d deletingToken) DeleteKey(_ context.Context, attrs *xkms.KeyAttributes) error {
	d.listed = slices.DeleteFunc(d.listed, func(k tokenKey) bool { return k.name == attrs.CN && k.slot == attrs.PIVSlot })
	return nil
}

func (d deletingToken) GenerateECDSA(context.Context, *xkms.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errTokenForTest
}

// Generation deletes the keys that have the slot's key name. When one of them is
// not the key the slot holds, it is refused, and --force does not change that.
func TestRunPivGenerate_NameOfAnotherKey(t *testing.T) {
	for name, stated := range map[string]string{"states slot 9c": "9c", "states no slot": ""} {
		for _, force := range []string{"false", "true"} {
			t.Run(name+"/force="+force, func(t *testing.T) {
				withFilePIVStorage(t)
				loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
				keys := []tokenKey{newTokenKeyForTest(t, "piv-9a", stated), newTokenKeyForTest(t, "login", "9a")}
				token := &fakePIVToken{listed: slices.Clone(keys), hasSlots: true}
				useTokenForTest(t, token)
				require.NoError(t, xkms.RegisterServiceBackend(string(PIVBackendPKCS11), deletingToken{token}))

				stdout, stderr, err := regenerateForTest(t, strings.NewReader("y\n"), "force", force)
				assert.ErrorIs(t, err, errPIVSlotKeyAmbiguous)
				assert.Empty(t, stdout)
				assert.Empty(t, stderr)

				digest := sha256.Sum256([]byte("message"))
				for _, key := range keys {
					signer, err := token.Signer(t.Context(), &xkms.KeyAttributes{CN: key.name, PIVSlot: key.slot})
					require.NoError(t, err, "key %s is still there", key.name)
					signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
					require.NoError(t, err)
					public, ok := key.signer.Public().(*ecdsa.PublicKey)
					require.True(t, ok)
					require.True(t, ecdsa.VerifyASN1(public, digest[:], signature), "key %s is unchanged", key.name)
				}
			})
		}
	}
}

// The slot's own key, which states the slot and has its key name, is deleted
// for the new one.
func TestRunPivGenerate_ReplacesTheStatedKeyOfTheSlot(t *testing.T) {
	withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
	token := &fakePIVToken{listed: []tokenKey{newTokenKeyForTest(t, "piv-9a", "9a")}, hasSlots: true}
	useTokenForTest(t, token)
	require.NoError(t, xkms.RegisterServiceBackend(string(PIVBackendPKCS11), deletingToken{token}))

	_, stderr, err := regenerateForTest(t, strings.NewReader("y\n"))
	require.ErrorIs(t, err, errTokenForTest, "the token generates no key")
	require.Contains(t, stderr, "[y/N]")
	require.Empty(t, token.listed)
}
