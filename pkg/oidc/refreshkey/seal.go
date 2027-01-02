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

import "github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"

// Seal is a refresh token sealed to a key on a paired phone, as it is
// stored. None of it opens the token without that phone.
type Seal struct {
	// Suite is go-xkms's name of the key-encapsulation suite.
	Suite string `json:"suite"`
	// KeyID names the key on the phone.
	KeyID string `json:"key_id"`
	// Device is the fingerprint of the phone. Only that phone is asked.
	Device string `json:"device"`
	// PublicKey is the public key of the suite's KEM, of its classical half
	// when the KEM is a hybrid.
	PublicKey []byte `json:"public_key"`
	// KEMPublicKey is the post-quantum public key of a hybrid suite, and
	// absent for any other.
	KEMPublicKey []byte `json:"kem_public_key,omitempty"`
	// Enc is the encapsulated key of the HPKE output.
	Enc []byte `json:"enc"`
	// Ciphertext is the sealed token of the HPKE output.
	Ciphertext []byte `json:"ciphertext"`
}

// Validate reports, as a *SealError, the first field that is missing or does
// not fit the suite. It does not prove that the seal opens. A nil seal has no
// field.
func (s *Seal) Validate() error {
	if s == nil {
		s = &Seal{}
	}
	for _, field := range []struct {
		name    string
		missing bool
	}{
		{"suite", s.Suite == ""},
		{"key_id", s.KeyID == ""},
		{"device", s.Device == ""},
		{"public_key", len(s.PublicKey) == 0},
		{"enc", len(s.Enc) == 0},
		{"ciphertext", len(s.Ciphertext) == 0},
	} {
		if field.missing {
			return &SealError{Field: field.name, Err: ErrFieldMissing}
		}
	}
	suite, err := cryptoagility.ParseSuite(s.Suite)
	if err != nil {
		return &SealError{Field: "suite", Err: err}
	}
	hasKEMKey := len(s.KEMPublicKey) > 0
	switch {
	case suite.Hybrid() && !hasKEMKey:
		return &SealError{Field: "kem_public_key", Err: ErrFieldMissing}
	case !suite.Hybrid() && hasKEMKey:
		return &SealError{Field: "kem_public_key", Err: ErrFieldUnexpected}
	}
	return nil
}
