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

package refreshkey

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	classicalSuite = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"
	hybridSuite    = "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"
)

func hybridSeal() *Seal {
	return &Seal{
		Suite:        hybridSuite,
		KeyID:        "oidc-refresh-00",
		Device:       "aa:bb",
		PublicKey:    []byte("public"),
		KEMPublicKey: []byte("kem-public"),
		Enc:          []byte("enc"),
		Ciphertext:   []byte("sealed-bytes"),
	}
}

func TestParseKind(t *testing.T) {
	for value, want := range map[string]Kind{"store": KindStore, "phone": KindPhone} {
		got, err := ParseKind(value)
		require.NoError(t, err, value)
		assert.Equal(t, want, got)
	}
	for _, value := range []string{"", " phone", "phone ", "Phone", "STORE", "phone\n", "tpm"} {
		got, err := ParseKind(value)
		var unknown *UnknownKindError
		require.ErrorAs(t, err, &unknown, "%q", value)
		assert.Equal(t, value, unknown.Value)
		assert.Empty(t, got, "%q", value)
	}
}

func TestSeal_Validate(t *testing.T) {
	tests := []struct {
		name   string
		change func(s *Seal)
		field  string // empty when the seal is valid
		reason error  // nil when go-xkms gives the reason
	}{
		{name: "hybrid suite", change: func(*Seal) {}},
		{name: "classical suite", change: func(s *Seal) { s.Suite, s.KEMPublicKey = classicalSuite, nil }},
		{"no suite", func(s *Seal) { s.Suite = "" }, "suite", ErrFieldMissing},
		{"no key id", func(s *Seal) { s.KeyID = "" }, "key_id", ErrFieldMissing},
		{"no device", func(s *Seal) { s.Device = "" }, "device", ErrFieldMissing},
		{"no public key", func(s *Seal) { s.PublicKey = nil }, "public_key", ErrFieldMissing},
		{"hybrid suite without a KEM public key", func(s *Seal) { s.KEMPublicKey = nil }, "kem_public_key", ErrFieldMissing},
		{"no enc", func(s *Seal) { s.Enc = nil }, "enc", ErrFieldMissing},
		{"no ciphertext", func(s *Seal) { s.Ciphertext = []byte{} }, "ciphertext", ErrFieldMissing},
		{"classical suite with a KEM public key", func(s *Seal) { s.Suite = classicalSuite }, "kem_public_key", ErrFieldUnexpected},
		{"unknown suite", func(s *Seal) { s.Suite = "ROT13" }, "suite", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seal := hybridSeal()
			tt.change(seal)
			err := seal.Validate()
			if tt.field == "" {
				require.NoError(t, err)
				return
			}
			var sealErr *SealError
			require.ErrorAs(t, err, &sealErr)
			assert.Equal(t, tt.field, sealErr.Field)
			assert.Contains(t, err.Error(), tt.field)
			assert.NotContains(t, err.Error(), "sealed-bytes")
			if tt.reason != nil {
				require.ErrorIs(t, err, tt.reason)
			}
		})
	}
	t.Run("nil seal", func(t *testing.T) {
		var seal *Seal
		require.ErrorIs(t, seal.Validate(), ErrFieldMissing)
	})
}

// TestSeal_StoredNames pins the names a stored session is read by.
func TestSeal_StoredNames(t *testing.T) {
	names := func(s *Seal) []string {
		data, err := json.Marshal(s)
		require.NoError(t, err)
		var fields map[string]string
		require.NoError(t, json.Unmarshal(data, &fields))
		out := make([]string, 0, len(fields))
		for name := range fields {
			out = append(out, name)
		}
		return out
	}
	classical := []string{"suite", "key_id", "device", "public_key", "enc", "ciphertext"}
	seal := hybridSeal()
	assert.ElementsMatch(t, append([]string{"kem_public_key"}, classical...), names(seal))
	seal.KEMPublicKey = nil
	assert.ElementsMatch(t, classical, names(seal))
}

func TestUnavailableError_NamesThePhoneAndKeepsTheReason(t *testing.T) {
	refused := errors.New("refused by the user")
	err := error(&UnavailableError{Device: "aa:bb", Err: refused})
	require.ErrorIs(t, err, refused)
	assert.Contains(t, err.Error(), "aa:bb")
	assert.Contains(t, err.Error(), refused.Error())
}
