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

package sharecustody

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// tpmKeyPrefix starts the name of each certificate key in the key store of the
// TPM. A random part follows, so that no other key has the name.
const tpmKeyPrefix = "xkey-share-"

// TPMDevice is an open TPM with its key store.
type TPMDevice interface {
	TPM() xkms.TrustedPlatformModule
	Keys() xkms.TPMKeyBackend
}

// TPMKeys makes certificate keys in a TPM and seals envelope keys with it. It
// is the CertificateKeys and the Sealer of a machine with a TPM, and works for
// as long as the TPM is open.
type TPMKeys struct {
	device TPMDevice
	logger *slog.Logger
}

var (
	_ CertificateKeys = (*TPMKeys)(nil)
	_ Sealer          = (*TPMKeys)(nil)
)

// NewTPMKeys returns the keys of an open TPM.
func NewTPMKeys(device TPMDevice, logger *slog.Logger) *TPMKeys {
	return &TPMKeys{device: device, logger: logger}
}

// Ready returns nil when the TPM can make a key now, else the state that stops
// it. A key can be deleted in every state.
func (k *TPMKeys) Ready() error { return k.explain(nil) }

// explain adds to err the state of the TPM that explains it. Without an err it
// returns the state that stops every key, or nil.
func (k *TPMKeys) explain(err error) error {
	state, stateErr := k.device.TPM().State()
	switch {
	case stateErr != nil:
		return errors.Join(err, stateErr)
	case !state.PlatformSRKPresent:
		return errors.Join(ErrTPMNoPlatformSRK, err)
	case !state.PlatformSRKPolicyCurrent:
		return errors.Join(ErrTPMBootStateChanged, err)
	default:
		return err
	}
}

// tpmKeyAttrs describes the certificate key under name: ECDSA P-256, for
// signatures only.
func tpmKeyAttrs(name string) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:                 name,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		StoreType:          xkms.StoreTPM2,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
}

func (k *TPMKeys) backend() (*xkms.TPM2Backend, error) {
	return xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
		TPM:        k.device.TPM(),
		KeyBackend: k.device.Keys(),
		Logger:     k.logger,
	})
}

// MakeKey implements CertificateKeys. The key store keeps only the form that
// this TPM wrapped.
func (k *TPMKeys) MakeKey(ctx context.Context) (string, crypto.Signer, error) {
	name := tpmKeyPrefix + rand.Text()
	backend, err := k.backend()
	if err != nil {
		return "", nil, k.explain(err)
	}
	if _, err := backend.GenerateKey(ctx, tpmKeyAttrs(name)); err != nil {
		return "", nil, k.explain(err)
	}
	signer, err := k.Signer(ctx, name)
	if err != nil {
		return "", nil, errors.Join(err, k.device.Keys().Delete(tpmKeyAttrs(name)))
	}
	return name, signer, nil
}

// Signer implements CertificateKeys.
func (k *TPMKeys) Signer(ctx context.Context, ref string) (crypto.Signer, error) {
	backend, err := k.backend()
	if err != nil {
		return nil, k.explain(err)
	}
	signer, err := backend.Signer(ctx, tpmKeyAttrs(ref))
	if err != nil {
		return nil, k.explain(err)
	}
	if public, ok := signer.Public().(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
		return nil, ErrTPMKeyRefused
	}
	return signer, nil
}

// DeleteKey implements CertificateKeys. No other key ever has the reference. A
// key that the TPM no longer loads is removed too, because the wrapped form in
// the key store is all there is.
func (k *TPMKeys) DeleteKey(_ context.Context, ref string, _ crypto.PublicKey) error {
	err := k.device.Keys().Delete(tpmKeyAttrs(ref))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// tpmSealName names the sealed envelope keys to the TPM. No object is stored
// under it.
const tpmSealName = "xkey-share-envelope"

// unstored is the key store that a seal is given. The caller keeps the sealed
// form, so that nothing of it is in the key store of the TPM.
type unstored struct{}

func (unstored) Get(*xkms.KeyAttributes, xkms.FSExtension) ([]byte, error) {
	return nil, fs.ErrNotExist
}

func (unstored) Save(*xkms.KeyAttributes, []byte, xkms.FSExtension, bool) error { return nil }

func (unstored) Delete(*xkms.KeyAttributes) error { return nil }

// sealAttrs describes a sealed object under the Platform SRK that has the same
// policy as that key.
func (k *TPMKeys) sealAttrs() (*xkms.KeyAttributes, error) {
	srk, err := k.device.TPM().PlatformSRKAttributes()
	if err != nil {
		return nil, k.explain(err)
	}
	return &xkms.KeyAttributes{CN: tpmSealName, Parent: srk, TPMPolicy: srk.TPMPolicy}, nil
}

// Seal implements Sealer.
func (k *TPMKeys) Seal(ctx context.Context, secret, binding []byte) ([]byte, error) {
	attrs, err := k.sealAttrs()
	if err != nil {
		return nil, err
	}
	sealed, err := k.device.TPM().Seal(ctx, secret, &xkms.SealOptions{KeyAttributes: attrs, AAD: binding, Backend: unstored{}})
	if err != nil {
		return nil, k.explain(err)
	}
	return json.Marshal(sealed)
}

// Unseal implements Sealer.
func (k *TPMKeys) Unseal(ctx context.Context, sealed, binding []byte) ([]byte, error) {
	var data xkms.SealedData
	if err := json.Unmarshal(sealed, &data); err != nil {
		return nil, err
	}
	attrs, err := k.sealAttrs()
	if err != nil {
		return nil, err
	}
	secret, err := k.device.TPM().Unseal(ctx, &data, &xkms.UnsealOptions{KeyAttributes: attrs, AAD: binding})
	if err != nil {
		return nil, k.explain(err)
	}
	return secret, nil
}
