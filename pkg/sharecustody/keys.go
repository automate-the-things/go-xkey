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
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// KeysPrefix is the namespace of the holder keys in the barrier. It is not
// under BarrierPrefix, whose records are holdings only.
const KeysPrefix = "share-keys/"

// KeyBackend names the place that holds a certificate key.
type KeyBackend string

// The places a certificate key can be made in.
const (
	KeyBackendTPM      KeyBackend = "tpm"
	KeyBackendPIV      KeyBackend = "piv"
	KeyBackendPKCS11   KeyBackend = "pkcs11"
	KeyBackendSoftware KeyBackend = "software"
)

// ParseKeyBackend returns the key backend of the given name.
func ParseKeyBackend(name string) (KeyBackend, error) {
	switch b := KeyBackend(name); b {
	case KeyBackendTPM, KeyBackendPIV, KeyBackendPKCS11, KeyBackendSoftware:
		return b, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrKeyBackendUnknown, name)
	}
}

// ErrTokenUnconfirmed reports a key that is not on the token that was opened,
// when nothing but the label says that it is the token of the key.
var ErrTokenUnconfirmed = errors.New("sharecustody: the key is not on this token, and the token cannot be confirmed as the one that holds it")

// CertificateKeys makes and opens certificate keys in a device. The private
// key never leaves the device.
type CertificateKeys interface {
	// MakeKey makes a new key and returns the reference that opens it again.
	// A key that is there already is never replaced, and a failed call leaves
	// no key.
	MakeKey(ctx context.Context) (ref string, signer crypto.Signer, err error)
	// Signer opens the key of the given reference.
	Signer(ctx context.Context, ref string) (crypto.Signer, error)
	// DeleteKey removes the key of the given reference if it is the private
	// half of public, and leaves another one that took its place. It returns
	// nil when that key is there no longer, and ErrTokenUnconfirmed when the
	// key is not found on a token that can be another one of the same label.
	DeleteKey(ctx context.Context, ref string, public crypto.PublicKey) error
}

// Sealer seals a small secret so that only this machine opens it again, and
// only together with the same context.
type Sealer interface {
	Seal(ctx context.Context, secret, context []byte) ([]byte, error)
	Unseal(ctx context.Context, sealed, context []byte) ([]byte, error)
}

// EnvelopeSuites returns the envelope suites of go-qrdb that may be used here.
// In FIPS mode these are the approved ones.
func EnvelopeSuites() []string {
	return slices.DeleteFunc(qrdb.KEMSuiteNames(), func(name string) bool {
		_, err := qrdb.LookupKEMSuite(name)
		return err != nil
	})
}

// IsHybridSuite reports whether an envelope of the suite stays closed when
// one of its two key agreements is broken.
func IsHybridSuite(name string) bool { return name == qrdb.KEMMLKEM768X25519 }

// DefaultEnvelopeSuite returns the hybrid suite, or the P-256 suite where no
// hybrid one may be used.
func DefaultEnvelopeSuite() (string, error) {
	suites := EnvelopeSuites()
	if i := slices.IndexFunc(suites, IsHybridSuite); i >= 0 {
		return suites[i], nil
	}
	if slices.Contains(suites, qrdb.KEMP256) {
		return qrdb.KEMP256, nil
	}
	return "", ErrNoApprovedSuite
}

// HolderKeys are the two keys of one holding, without a private key: no text,
// JSON or log form of it contains one.
type HolderKeys struct {
	// Name is the name of the holding the keys are for.
	Name string `json:"name"`
	// KeyBackend is the place that holds the certificate key.
	KeyBackend KeyBackend `json:"key_backend"`
	// KeyRef names the certificate key in that place. It is empty for a key
	// under the barrier.
	KeyRef string `json:"key_ref,omitempty"`
	// CertificateKey is the public certificate key in its PKIX form.
	CertificateKey []byte `json:"certificate_key"`
	// Suite names the suite of the envelope key.
	Suite string `json:"suite"`
	// EnvelopeKey is the public envelope key in the encoding of its suite.
	EnvelopeKey []byte `json:"envelope_key"`
	// EnvelopeSealed reports that the TPM sealed the private envelope key.
	EnvelopeSealed bool `json:"envelope_sealed"`
}

// keysRecord is the stored form of holder keys, the only one that has private
// parts.
type keysRecord struct {
	HolderKeys
	// CertificatePrivate is the PKCS#8 form of a software certificate key.
	CertificatePrivate []byte `json:"certificate_private,omitempty"`
	// EnvelopePrivate is the private envelope key, sealed by the TPM when
	// EnvelopeSealed is set.
	EnvelopePrivate []byte `json:"envelope_private"`
}

// KeyStoreConfig is what a KeyStore works with.
type KeyStoreConfig struct {
	// Storage is the barrier's backend.
	Storage xkms.StorageBackend
	// Devices are the places other than software that this machine has.
	Devices map[KeyBackend]CertificateKeys
	// Sealer seals envelope keys. It is nil on a machine without a TPM.
	Sealer Sealer
}

// KeyStore makes the keys of a holder and keeps them under the barrier.
type KeyStore struct {
	cfg KeyStoreConfig
}

// NewKeyStore returns the key store of cfg.
func NewKeyStore(cfg KeyStoreConfig) (*KeyStore, error) {
	if cfg.Storage == nil {
		return nil, ErrNilStorage
	}
	return &KeyStore{cfg: cfg}, nil
}

// DefaultKeyBackend returns the TPM where the machine has one, else software.
func (s *KeyStore) DefaultKeyBackend() KeyBackend {
	if s.cfg.Devices[KeyBackendTPM] != nil {
		return KeyBackendTPM
	}
	return KeyBackendSoftware
}

func keysKey(name string) string {
	return KeysPrefix + base64.RawURLEncoding.EncodeToString([]byte(name))
}

// Make makes the two keys of the holding name and stores them. An empty
// backend or suite selects the default. A name that has keys is refused with
// ErrKeysExist. When a step fails, nothing of the new keys stays.
func (s *KeyStore) Make(ctx context.Context, name string, backend KeyBackend, suite string) (_ *HolderKeys, err error) {
	if err := validateText("name", name); err != nil {
		return nil, err
	}
	if len(name) > maxNameLength {
		return nil, &HoldingFieldError{Field: "name", Reason: fmt.Sprintf("is longer than %d bytes", maxNameLength)}
	}
	exists, err := s.cfg.Storage.Exists(ctx, keysKey(name))
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, &HoldingError{Name: name, Err: ErrKeysExist}
	}
	if backend == "" {
		backend = s.DefaultKeyBackend()
	}
	if suite == "" {
		if suite, err = DefaultEnvelopeSuite(); err != nil {
			return nil, err
		}
	}

	record := keysRecord{HolderKeys: HolderKeys{Name: name, KeyBackend: backend, Suite: suite}}
	// The envelope key is first: it leaves nothing behind when it fails.
	if err := s.makeEnvelopeKey(ctx, &record); err != nil {
		return nil, err
	}
	defer clear(record.EnvelopePrivate)
	if err := s.makeCertificateKey(ctx, &record); err != nil {
		return nil, err
	}
	defer clear(record.CertificatePrivate)
	defer func() {
		if err != nil {
			err = errors.Join(err, s.deleteDeviceKey(context.WithoutCancel(ctx), &record.HolderKeys))
		}
	}()

	data, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	stored, err := s.cfg.Storage.PutIfAbsent(ctx, keysKey(name), data)
	if err != nil {
		return nil, err
	}
	if !stored {
		return nil, &HoldingError{Name: name, Err: ErrKeysExist}
	}
	return &record.HolderKeys, nil
}

func (s *KeyStore) makeEnvelopeKey(ctx context.Context, record *keysRecord) error {
	suite, err := qrdb.LookupKEMSuite(record.Suite)
	if err != nil {
		return err
	}
	key, err := suite.GenerateKey()
	if err != nil {
		return err
	}
	raw, err := key.Bytes()
	if err != nil {
		return err
	}
	record.EnvelopeKey = key.PublicKey().Bytes()
	if s.cfg.Sealer == nil {
		record.EnvelopePrivate = raw
		return nil
	}
	defer clear(raw)
	record.EnvelopeSealed = true
	record.EnvelopePrivate, err = s.cfg.Sealer.Seal(ctx, raw, sealContext(&record.HolderKeys))
	return err
}

// sealContext binds a sealed envelope key to its holding and its suite.
func sealContext(k *HolderKeys) []byte {
	return []byte("xkey share envelope key\x00" + k.Suite + "\x00" + k.Name)
}

func (s *KeyStore) makeCertificateKey(ctx context.Context, record *keysRecord) error {
	if record.KeyBackend != KeyBackendSoftware {
		device, err := s.device(record.KeyBackend)
		if err != nil {
			return err
		}
		ref, signer, err := device.MakeKey(ctx)
		if err != nil {
			return err
		}
		record.KeyRef = ref
		if record.CertificateKey, err = x509.MarshalPKIXPublicKey(signer.Public()); err != nil {
			return errors.Join(err, device.DeleteKey(context.WithoutCancel(ctx), ref, signer.Public()))
		}
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	if record.CertificateKey, err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
		return err
	}
	record.CertificatePrivate, err = x509.MarshalPKCS8PrivateKey(key)
	return err
}

func (s *KeyStore) device(backend KeyBackend) (CertificateKeys, error) {
	if device := s.cfg.Devices[backend]; device != nil {
		return device, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrKeyBackendUnavailable, backend)
}

func (s *KeyStore) deleteDeviceKey(ctx context.Context, keys *HolderKeys) error {
	if keys.KeyBackend == KeyBackendSoftware {
		return nil
	}
	device, err := s.device(keys.KeyBackend)
	if err != nil {
		return err
	}
	public, err := x509.ParsePKIXPublicKey(keys.CertificateKey)
	if err != nil {
		return &HoldingError{Name: keys.Name, Err: ErrKeysUnreadable}
	}
	return device.DeleteKey(ctx, keys.KeyRef, public)
}

func (s *KeyStore) load(ctx context.Context, name string) (*keysRecord, error) {
	data, err := s.cfg.Storage.Get(ctx, keysKey(name))
	if errors.Is(err, xkms.ErrStorageNotFound) {
		return nil, &HoldingError{Name: name, Err: ErrKeysNotFound}
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var record keysRecord
	// The cause is left out: it can quote the record, which has private keys.
	if err := json.Unmarshal(data, &record); err != nil || record.Name != name {
		return nil, &HoldingError{Name: name, Err: ErrKeysUnreadable}
	}
	return &record, nil
}

// CertificateSigner opens the certificate key of the holding name.
func (s *KeyStore) CertificateSigner(ctx context.Context, name string) (crypto.Signer, error) {
	record, err := s.load(ctx, name)
	if err != nil {
		return nil, err
	}
	if record.KeyBackend != KeyBackendSoftware {
		device, err := s.device(record.KeyBackend)
		if err != nil {
			return nil, err
		}
		return device.Signer(ctx, record.KeyRef)
	}
	defer clear(record.CertificatePrivate)
	key, err := x509.ParsePKCS8PrivateKey(record.CertificatePrivate)
	if err != nil {
		return nil, &HoldingError{Name: name, Err: ErrKeysUnreadable}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &HoldingError{Name: name, Err: ErrKeysUnreadable}
	}
	return signer, nil
}

// EnvelopeKey opens the private envelope key of the holding name.
func (s *KeyStore) EnvelopeKey(ctx context.Context, name string) (hpke.PrivateKey, error) {
	record, err := s.load(ctx, name)
	if err != nil {
		return nil, err
	}
	raw := record.EnvelopePrivate
	if record.EnvelopeSealed {
		if s.cfg.Sealer == nil {
			return nil, &HoldingError{Name: name, Err: ErrSealerRequired}
		}
		if raw, err = s.cfg.Sealer.Unseal(ctx, raw, sealContext(&record.HolderKeys)); err != nil {
			return nil, err
		}
	}
	defer clear(raw)
	suite, err := qrdb.LookupKEMSuite(record.Suite)
	if err != nil {
		return nil, err
	}
	return suite.PrivateKey(raw)
}

// Keys returns the public form of the keys of the holding name.
func (s *KeyStore) Keys(ctx context.Context, name string) (*HolderKeys, error) {
	record, err := s.load(ctx, name)
	if err != nil {
		return nil, err
	}
	clear(record.CertificatePrivate)
	clear(record.EnvelopePrivate)
	return &record.HolderKeys, nil
}

// Delete removes both keys of the holding name.
func (s *KeyStore) Delete(ctx context.Context, name string) error {
	record, err := s.load(ctx, name)
	if err != nil {
		return err
	}
	if err := s.deleteDeviceKey(ctx, &record.HolderKeys); err != nil {
		return err
	}
	return s.cfg.Storage.Delete(ctx, keysKey(name))
}
