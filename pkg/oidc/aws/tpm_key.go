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

package aws

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"strings"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// tpmKeyNamePrefix starts the name of every DPoP key in the TPM. The rest of
// the name is tpmKeyNameRandom characters of the base32 alphabet.
const (
	tpmKeyNamePrefix = "oidc-aws-dpop-"
	tpmKeyNameRandom = 26
	base32Alphabet   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// ErrNotTPMKeyName is returned for a reference that is not the name of a DPoP
// key in the TPM. Such a name is never looked up, so that a changed session
// cannot make a login sign with another key of the TPM.
var ErrNotTPMKeyName = errors.New("aws: the reference does not name a DPoP key in the TPM")

// TPMKeys makes, opens and deletes the named keys of a TPM. A key is a P-256
// signing key that cannot leave the TPM.
type TPMKeys interface {
	// MakeKey makes a new key under name and returns its signer. When it
	// returns an error, it leaves no key behind.
	MakeKey(ctx context.Context, name string) (crypto.MessageSigner, error)

	// OpenKey returns the signer of the key MakeKey made under name, possibly
	// in another process.
	OpenKey(ctx context.Context, name string) (crypto.MessageSigner, error)

	// DeleteKey deletes the key under name.
	DeleteKey(ctx context.Context, name string) error
}

// NewTPMKeyHolder returns the holder of the DPoP keys in keys. The caller
// answers for keys being those of a TPM. Every failure of keys, also one while
// a proof is signed, is a *KeyUnavailableError of kind KeyKindTPM.
func NewTPMKeyHolder(keys TPMKeys) KeyHolder {
	return newHardwareHolder(KeyKindTPM, &tpmKeyHolder{keys: keys})
}

// IsTPMKeyName reports whether name is one that a TPM key holder gives a key.
func IsTPMKeyName(name string) bool {
	random, ok := strings.CutPrefix(name, tpmKeyNamePrefix)
	return ok && len(random) == tpmKeyNameRandom && strings.Trim(random, base32Alphabet) == ""
}

// tpmKeyHolder names the keys of a TPM.
type tpmKeyHolder struct{ keys TPMKeys }

// LoginKey makes a key with a name of its own.
func (h *tpmKeyHolder) LoginKey(ctx context.Context) (*HeldKey, string, error) {
	name := tpmKeyNamePrefix + rand.Text()
	signer, err := h.keys.MakeKey(ctx, name)
	if err != nil {
		return nil, "", tpmKeyUnavailable(err)
	}
	held, err := holdTPMKey(signer)
	if err != nil {
		return nil, "", errors.Join(err, h.keys.DeleteKey(ctx, name))
	}
	return held, name, nil
}

// RefreshKey opens the key LoginKey named ref.
func (h *tpmKeyHolder) RefreshKey(ctx context.Context, ref string) (*HeldKey, error) {
	if !IsTPMKeyName(ref) {
		return nil, tpmKeyUnavailable(ErrNotTPMKeyName)
	}
	signer, err := h.keys.OpenKey(ctx, ref)
	if err != nil {
		return nil, tpmKeyUnavailable(err)
	}
	return holdTPMKey(signer)
}

// holdTPMKey returns the key that signs proofs with signer.
func holdTPMKey(signer crypto.MessageSigner) (*HeldKey, error) {
	if isNil(signer) {
		return nil, tpmKeyUnavailable(ErrMissingDPoPKey)
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, tpmKeyUnavailable(ErrInvalidDPoPPublicKey)
	}
	key, err := oidc.NewDPoPKeyFromSigner(signer)
	if err != nil {
		return nil, tpmKeyUnavailable(err)
	}
	return &HeldKey{Key: &tpmProofKey{key: key}, PublicKey: public}, nil
}

// tpmProofKey signs proofs in the TPM.
type tpmProofKey struct{ key *oidc.DPoPKey }

// GenerateProof implements ProofKey.
func (k *tpmProofKey) GenerateProof(opts *oidc.DPoPProofOptions) (string, error) {
	proof, err := k.key.GenerateProof(opts)
	if err != nil {
		return "", tpmKeyUnavailable(err)
	}
	return proof, nil
}

// tpmKeyUnavailable returns err as a *KeyUnavailableError of the TPM.
func tpmKeyUnavailable(err error) error {
	return &KeyUnavailableError{Kind: KeyKindTPM, Cause: err}
}
