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

package pairing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

// LinkKeyType names the algorithm of the desktop's key for one pairing.
type LinkKeyType string

// The link key types. Each of them can sign a TLS 1.3 handshake.
const (
	LinkKeyECDSAP256 LinkKeyType = "ecdsa-p256"
	LinkKeyEd25519   LinkKeyType = "ed25519"

	// DefaultLinkKeyType is the type an empty LinkKeyType stands for.
	DefaultLinkKeyType = LinkKeyECDSAP256
)

// LinkKeyHolder says what protects the private half of a link key at rest.
type LinkKeyHolder string

const (
	// LinkKeyHeldByTPM is a key made in the TPM. The record has the TPM's
	// wrapped blob, which only that TPM can load.
	LinkKeyHeldByTPM LinkKeyHolder = "tpm"

	// LinkKeyHeldByBarrier is a key sealed under the barrier.
	LinkKeyHeldByBarrier LinkKeyHolder = "barrier"
)

// Link key errors.
var (
	// ErrLinkKeyBarrierRequired is returned when nothing on the host can
	// protect a link key, or when a record's key is sealed under a barrier
	// that is not open. There is no plain form to fall back to.
	ErrLinkKeyBarrierRequired = errors.New("pairing: the link key needs the barrier; run 'xkey barrier init', or unseal the barrier of this host")

	// ErrLinkKeyTPMRequired is returned when a record's key is held by a TPM
	// and none is open.
	ErrLinkKeyTPMRequired = errors.New("pairing: the link key is held by the TPM, which is not available")

	// ErrLinkKeyTPMLoadFailed is returned when the TPM refuses the key of a
	// record: its blobs are damaged, or another TPM made them.
	ErrLinkKeyTPMLoadFailed = errors.New("pairing: the TPM did not load the link key; it is damaged, or another TPM made it")

	// ErrLinkKeyTPMLoadUnavailable is returned when the TPM does not load the
	// key of a record for a reason that says nothing about the key: the TPM is
	// busy, full or locked, or it did not answer.
	ErrLinkKeyTPMLoadUnavailable = errors.New("pairing: the TPM could not load the link key now")

	// ErrLinkKeyTypeUnsupported is returned for an unknown key type.
	ErrLinkKeyTypeUnsupported = errors.New("pairing: unsupported link key type")

	// ErrLinkKeyTypeNotApproved is returned in FIPS mode for a key type that
	// the mode does not approve.
	ErrLinkKeyTypeNotApproved = errors.New("pairing: link key type not approved in FIPS mode")

	// ErrLinkKeyCreateFailed is returned when the key or its certificate
	// could not be made.
	ErrLinkKeyCreateFailed = errors.New("pairing: failed to create the link key")

	// ErrLinkKeySealFailed is returned when the barrier refused to seal.
	ErrLinkKeySealFailed = errors.New("pairing: failed to seal the link key")

	// ErrLinkKeyUnsealFailed is returned when the barrier refused to unseal.
	ErrLinkKeyUnsealFailed = errors.New("pairing: failed to unseal the link key")

	// ErrLinkKeyRecordInvalid is returned for a record that cannot be read,
	// or whose key is not the key of its certificate.
	ErrLinkKeyRecordInvalid = errors.New("pairing: invalid link key record")

	// ErrLinkKeyDestroyed is returned when a destroyed key is asked to sign.
	ErrLinkKeyDestroyed = errors.New("pairing: the link key was destroyed")

	errLinkKeyNotTheCertificates = errors.New("the key is not the key of the certificate")
	errLinkKeyUnknownHolder      = errors.New("unknown holder")
	errLinkKeyNotForTPM          = errors.New("the TPM does not make keys of this type")
	errLinkKeyNoSuchBlob         = errors.New("no such blob")
)

// linkKeySignatureLimit is the longest that a TPM may take for one signature of
// a link key. A TLS 1.3 handshake needs one, and package phone gives up a
// handshake after this time: DefaultHandshakeTimeout for the whole of it over
// TCP, and the same time for each message of it over Bluetooth. A key that
// signs more slowly than this can never complete one.
const linkKeySignatureLimit = 30 * time.Second

// slowLinkKeyTPMError is a TPM that took longer than linkKeySignatureLimit.
type slowLinkKeyTPMError struct{ took time.Duration }

// Error implements error.
func (e *slowLinkKeyTPMError) Error() string {
	return "the TPM took " + e.took.String() + " for one signature, and a handshake leaves it " + linkKeySignatureLimit.String()
}

// LinkKeyTypeError is a refused link key type. It unwraps to the reason,
// ErrLinkKeyTypeUnsupported or ErrLinkKeyTypeNotApproved.
type LinkKeyTypeError struct {
	Type   LinkKeyType
	Reason error
}

// Error implements error.
func (e *LinkKeyTypeError) Error() string { return e.Reason.Error() + ": " + string(e.Type) }

// Unwrap returns the reason.
func (e *LinkKeyTypeError) Unwrap() error { return e.Reason }

// LinkKeyTPM is what a link key needs of a TPM.
// xkms.TrustedPlatformModule satisfies it.
type LinkKeyTPM interface {
	// SSRKAttributes returns the Shared Storage Root Key, the parent of the
	// link keys.
	SSRKAttributes() (*xkms.KeyAttributes, error)

	// CreateECDSA makes a key in the TPM and saves its blobs to backend.
	CreateECDSA(attrs *xkms.KeyAttributes, backend xkms.TPMKeyBackend, overwrite bool) (*ecdsa.PublicKey, error)

	// LoadKeyPair loads the key whose blobs backend has. The caller flushes
	// the handle.
	LoadKeyPair(attrs *xkms.KeyAttributes, session *gotpm2.Session, backend xkms.TPMKeyBackend) (*gotpm2.LoadResponse, error)

	// Flush removes a loaded key from the TPM's memory.
	Flush(handle gotpm2.TPMHandle)

	// Sign signs a digest with the key that opts, a *xkms.TPMSignerOpts, names.
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)

	// ParsePublicKey returns the public key of a public blob.
	ParsePublicKey(publicBlob []byte) (crypto.PublicKey, error)
}

// LinkKeyRecord is a link key at rest: its certificate, and the private half
// in the form that only its holder can open.
type LinkKeyRecord struct {
	// Type is the key's algorithm.
	Type LinkKeyType `yaml:"type" json:"type"`

	// HeldBy says what protects the private half.
	HeldBy LinkKeyHolder `yaml:"held_by" json:"held_by"`

	// Certificate is the self-signed certificate (base64 DER).
	Certificate string `yaml:"certificate" json:"certificate"`

	// SealedKey is the private half under the barrier (base64), for
	// LinkKeyHeldByBarrier.
	SealedKey string `yaml:"sealed_key,omitempty" json:"sealed_key,omitempty"`

	// TPMPrivateBlob and TPMPublicBlob are the TPM's wrapped private area and
	// its public area (base64), for LinkKeyHeldByTPM.
	TPMPrivateBlob string `yaml:"tpm_private_blob,omitempty" json:"tpm_private_blob,omitempty"`
	TPMPublicBlob  string `yaml:"tpm_public_blob,omitempty" json:"tpm_public_blob,omitempty"`
}

// LinkKeyStore makes link keys and reads them back. Each call of Create makes
// a new key, so no two pairings share one.
type LinkKeyStore struct {
	// TPM holds the keys where the host has one; nil where it has none.
	TPM LinkKeyTPM

	// Barrier seals the keys that no TPM holds; nil when none is open.
	Barrier NoiseKeyBarrier

	// Logger is slog.Default when nil.
	Logger *slog.Logger
}

// Create makes the key of one pairing. The TPM makes it where it can and signs
// fast enough for a handshake, and the record's HeldBy says whether it did.
// Without such a TPM and without a barrier the error is
// ErrLinkKeyBarrierRequired.
func (s *LinkKeyStore) Create(keyType LinkKeyType) (*LinkKeyRecord, error) {
	spec, err := linkKeySpecOf(keyType)
	if err != nil {
		return nil, err
	}

	var tpmErr error
	if s.TPM != nil {
		record, err := createLinkKeyInTPM(s.TPM, spec)
		if err == nil {
			return record, nil
		}
		tpmErr = err
	}
	if s.Barrier == nil {
		if tpmErr != nil {
			return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyBarrierRequired, Cause: tpmErr}
		}
		return nil, ErrLinkKeyBarrierRequired
	}
	if tpmErr != nil {
		s.logger().Warn("the TPM did not make the link key; it is sealed under the barrier",
			slog.String("type", string(spec.keyType)), slog.String("error", tpmErr.Error()))
	}
	return createLinkKeyUnderBarrier(s.Barrier, spec)
}

// Open reads the key and the certificate of a record. The caller destroys
// the key after its last use.
func (s *LinkKeyStore) Open(record *LinkKeyRecord) (*LinkKey, error) {
	if record == nil {
		return nil, ErrLinkKeyRecordInvalid
	}
	spec, err := linkKeySpecOf(record.Type)
	if err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(record.Certificate)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}

	var signer crypto.Signer
	switch record.HeldBy {
	case LinkKeyHeldByTPM:
		signer, err = openLinkKeyInTPM(s.TPM, spec, record)
	case LinkKeyHeldByBarrier:
		signer, err = openLinkKeyUnderBarrier(s.Barrier, spec, record)
	default:
		err = invalidLinkKeyRecord(errLinkKeyUnknownHolder)
	}
	if err != nil {
		return nil, err
	}

	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		wipeLinkKeySigner(signer)
		return nil, invalidLinkKeyRecord(errLinkKeyNotTheCertificates)
	}
	return &LinkKey{signer: signer, cert: cert, heldBy: record.HeldBy}, nil
}

func (s *LinkKeyStore) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

// LinkKey is the open key of one pairing. It is a crypto.Signer and is safe
// for use by several goroutines.
type LinkKey struct {
	cert   *x509.Certificate
	heldBy LinkKeyHolder

	mu     sync.RWMutex
	signer crypto.Signer // nil once destroyed
}

// Public implements crypto.Signer.
func (k *LinkKey) Public() crypto.PublicKey { return k.cert.PublicKey }

// Sign implements crypto.Signer.
func (k *LinkKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.signer == nil {
		return nil, ErrLinkKeyDestroyed
	}
	return k.signer.Sign(rand, digest, opts)
}

// Certificate returns the self-signed certificate that carries the key.
func (k *LinkKey) Certificate() *x509.Certificate { return k.cert }

// TLSCertificate returns the certificate with the key as its signer. It stops
// signing when the key is destroyed.
func (k *LinkKey) TLSCertificate() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{k.cert.Raw}, PrivateKey: k, Leaf: k.cert}
}

// Pin returns the SHA-256 of the key's SubjectPublicKeyInfo in lowercase hex,
// by which the phone recognises this desktop.
func (k *LinkKey) Pin() string {
	sum := sha256.Sum256(k.cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// HeldBy says what protects the private half at rest.
func (k *LinkKey) HeldBy() LinkKeyHolder { return k.heldBy }

// Destroy ends the use of the key: it signs nothing afterwards. An Ed25519 key
// in memory is wiped. Of an ECDSA key only the reference is dropped, so its
// private value stays in memory until the garbage collector reuses the space.
// Destroy can be called twice.
func (k *LinkKey) Destroy() {
	k.mu.Lock()
	defer k.mu.Unlock()
	wipeLinkKeySigner(k.signer)
	k.signer = nil
}

// linkKeySpec is what the code needs to know of a link key type.
type linkKeySpec struct {
	keyType LinkKeyType
	curve   elliptic.Curve // nil for Ed25519
	hash    crypto.Hash    // the digest the certificate is signed over
	// approved says that crypto/tls lets a certificate with this key through
	// in FIPS mode.
	approved bool
}

// linkKeySpecOf returns the spec of a type that this process may use.
func linkKeySpecOf(keyType LinkKeyType) (linkKeySpec, error) {
	var spec linkKeySpec
	switch keyType {
	case "", LinkKeyECDSAP256:
		spec = linkKeySpec{keyType: LinkKeyECDSAP256, curve: elliptic.P256(), hash: crypto.SHA256, approved: true}
	case LinkKeyEd25519:
		spec = linkKeySpec{keyType: LinkKeyEd25519, approved: true}
	default:
		return linkKeySpec{}, &LinkKeyTypeError{Type: keyType, Reason: ErrLinkKeyTypeUnsupported}
	}
	if err := spec.permit(fips140.Enabled()); err != nil {
		return linkKeySpec{}, err
	}
	return spec, nil
}

// permit refuses a type that is not approved when fips is set.
func (s linkKeySpec) permit(fips bool) error {
	if fips && !s.approved {
		return &LinkKeyTypeError{Type: s.keyType, Reason: ErrLinkKeyTypeNotApproved}
	}
	return nil
}

// generate makes a key in memory. The caller wipes it.
func (s linkKeySpec) generate() (crypto.Signer, error) {
	if s.curve == nil {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}
	return ecdsa.GenerateKey(s.curve, rand.Reader)
}

// encode returns the private value of a key that generate made. The caller
// wipes it.
func (s linkKeySpec) encode(key crypto.Signer) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return k.Bytes()
	case ed25519.PrivateKey:
		return k.Seed(), nil
	default:
		return nil, &LinkKeyTypeError{Type: s.keyType, Reason: ErrLinkKeyTypeUnsupported}
	}
}

// decode is the inverse of encode.
func (s linkKeySpec) decode(raw []byte) (crypto.Signer, error) {
	if s.curve != nil {
		return ecdsa.ParseRawPrivateKey(s.curve, raw)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, errLinkKeyNotTheCertificates
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// wipeLinkKeySigner wipes an Ed25519 key. It does not clear an ECDSA key, for
// which crypto/ecdsa has no function: the caller only drops its reference. A
// key in the TPM has no private value in memory.
func wipeLinkKeySigner(signer crypto.Signer) {
	if k, ok := signer.(ed25519.PrivateKey); ok {
		secure.Wipe(k)
	}
}

// selfSignedLinkCertificate returns the DER certificate of a link key. Only
// the key in it means anything: it has no name, and since the peer pins the
// key and not the certificate, its dates are fixed and tell nothing.
func selfSignedLinkCertificate(signer crypto.Signer) ([]byte, error) {
	template := &x509.Certificate{
		NotBefore:             time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
}

// createLinkKeyUnderBarrier makes a key in memory and seals it.
func createLinkKeyUnderBarrier(barrier NoiseKeyBarrier, spec linkKeySpec) (*LinkKeyRecord, error) {
	key, err := spec.generate()
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyCreateFailed, Cause: err}
	}
	defer wipeLinkKeySigner(key)

	cert, err := selfSignedLinkCertificate(key)
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyCreateFailed, Cause: err}
	}
	raw, err := spec.encode(key)
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyCreateFailed, Cause: err}
	}
	defer secure.Wipe(raw)

	sealed, err := barrier.Encrypt(raw)
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeySealFailed, Cause: err}
	}
	return &LinkKeyRecord{
		Type:        spec.keyType,
		HeldBy:      LinkKeyHeldByBarrier,
		Certificate: base64.StdEncoding.EncodeToString(cert),
		SealedKey:   base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// openLinkKeyUnderBarrier unseals a record's key.
func openLinkKeyUnderBarrier(barrier NoiseKeyBarrier, spec linkKeySpec, record *LinkKeyRecord) (crypto.Signer, error) {
	if barrier == nil {
		return nil, ErrLinkKeyBarrierRequired
	}
	sealed, err := base64.StdEncoding.DecodeString(record.SealedKey)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	raw, err := barrier.Decrypt(sealed)
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyUnsealFailed, Cause: err}
	}
	defer secure.Wipe(raw)
	key, err := spec.decode(raw)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	return key, nil
}

// createLinkKeyInTPM makes a key in the TPM. Its parent is the Shared Storage
// Root Key and it has no PCR policy, so a firmware or kernel update does not
// end a pairing. A key whose first signature, the one of its certificate, takes
// longer than linkKeySignatureLimit is given up.
func createLinkKeyInTPM(tpm LinkKeyTPM, spec linkKeySpec) (*LinkKeyRecord, error) {
	if spec.curve == nil {
		return nil, errLinkKeyNotForTPM
	}
	parent, err := tpm.SSRKAttributes()
	if err != nil {
		return nil, err
	}
	blobs := linkKeyBlobs{}
	pub, err := tpm.CreateECDSA(spec.tpmAttributes(parent, spec.hash), blobs, false)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	cert, err := selfSignedLinkCertificate(&tpmLinkKey{tpm: tpm, spec: spec, parent: parent, blobs: blobs, pub: pub})
	if err != nil {
		return nil, err
	}
	if took := time.Since(start); took > linkKeySignatureLimit {
		return nil, &slowLinkKeyTPMError{took: took}
	}
	return &LinkKeyRecord{
		Type:           spec.keyType,
		HeldBy:         LinkKeyHeldByTPM,
		Certificate:    base64.StdEncoding.EncodeToString(cert),
		TPMPrivateBlob: base64.StdEncoding.EncodeToString(blobs[linkKeyPrivateBlob]),
		TPMPublicBlob:  base64.StdEncoding.EncodeToString(blobs[linkKeyPublicBlob]),
	}, nil
}

// openLinkKeyInTPM returns a signer over a record's blobs. The TPM loads them
// for each signature, so an open link key takes no slot in the TPM.
func openLinkKeyInTPM(tpm LinkKeyTPM, spec linkKeySpec, record *LinkKeyRecord) (crypto.Signer, error) {
	if tpm == nil {
		return nil, ErrLinkKeyTPMRequired
	}
	if spec.curve == nil {
		return nil, invalidLinkKeyRecord(errLinkKeyNotForTPM)
	}
	private, err := base64.StdEncoding.DecodeString(record.TPMPrivateBlob)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	public, err := base64.StdEncoding.DecodeString(record.TPMPublicBlob)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	if len(private) == 0 || len(public) == 0 {
		return nil, invalidLinkKeyRecord(errLinkKeyNoSuchBlob)
	}
	parent, err := tpm.SSRKAttributes()
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyTPMRequired, Cause: err}
	}
	pub, err := tpm.ParsePublicKey(public)
	if err != nil {
		return nil, invalidLinkKeyRecord(err)
	}
	blobs := linkKeyBlobs{linkKeyPrivateBlob: private, linkKeyPublicBlob: public}

	// The TPM loads the key again for each signature. This load only proves
	// that it can, so that a key it refuses does not fail in a handshake.
	loaded, err := tpm.LoadKeyPair(spec.tpmAttributes(parent, spec.hash), nil, blobs)
	if err != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: linkKeyLoadSentinel(err), Cause: err}
	}
	tpm.Flush(loaded.ObjectHandle)
	return &tpmLinkKey{tpm: tpm, spec: spec, parent: parent, pub: pub, blobs: blobs}, nil
}

// linkKeyLoadSentinel says whether err, from loading a link key, is about the
// key or about the state of the TPM. About the key are an integrity error, blobs
// the TPM cannot read because a length in them is wrong, and a parent that is
// not the parent of the key.
func linkKeyLoadSentinel(err error) error {
	for _, code := range []gotpm2.TPMRC{
		gotpm2.TPMRCIntegrity, gotpm2.TPMRCSize, gotpm2.TPMRCInsufficient,
		gotpm2.TPMRCParent, gotpm2.TPMRCType,
	} {
		if errors.Is(err, code) {
			return ErrLinkKeyTPMLoadFailed
		}
	}
	return ErrLinkKeyTPMLoadUnavailable
}

// tpmAttributes describes the key to the TPM.
func (s linkKeySpec) tpmAttributes(parent *xkms.KeyAttributes, hash crypto.Hash) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:            "pairing-link-key",
		Hash:          hash,
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       xkms.KeyTypeTLS,
		StoreType:     xkms.StoreTPM2,
		ECCAttributes: &xkms.ECCAttributes{Curve: s.curve},
		Parent:        parent,
	}
}

// tpmLinkKey signs with a key that only the TPM can load.
type tpmLinkKey struct {
	tpm    LinkKeyTPM
	spec   linkKeySpec
	parent *xkms.KeyAttributes
	blobs  linkKeyBlobs
	pub    crypto.PublicKey
}

// Public implements crypto.Signer.
func (k *tpmLinkKey) Public() crypto.PublicKey { return k.pub }

// Sign implements crypto.Signer.
func (k *tpmLinkKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.tpm.Sign(rand, digest, &xkms.TPMSignerOpts{
		KeyAttributes: k.spec.tpmAttributes(k.parent, opts.HashFunc()),
		Backend:       k.blobs,
	})
}

// The names under which the TPM saves the two halves of a key to a key
// backend. They are not the SDK's FSExtPrivateBlob and FSExtPublicBlob.
const (
	linkKeyPrivateBlob xkms.FSExtension = ".blob"
	linkKeyPublicBlob  xkms.FSExtension = ".pub"
)

// linkKeyBlobs is the key backend of one key: the TPM saves its blobs here
// instead of in the host's key store, and the record carries them.
type linkKeyBlobs map[xkms.FSExtension][]byte

// Get implements xkms.TPMKeyBackend. The TPM also asks for the key's policy
// record, which a link key does not have, and goes on without one only when
// the error is the one that the SDK's own store gives.
func (b linkKeyBlobs) Get(attrs *xkms.KeyAttributes, ext xkms.FSExtension) ([]byte, error) {
	blob, ok := b[ext]
	if !ok {
		return nil, missingLinkKeyBlob(attrs, ext)
	}
	return blob, nil
}

// emptyBlobStore is an SDK blob store that nothing is ever saved to. The SDK
// does not export its "blob not found" error, so the store is asked for it.
var emptyBlobStore = sync.OnceValues(func() (*xkms.TPMBlobStore, error) {
	return xkms.NewTPMBackendBlobStore(slog.New(slog.DiscardHandler), storage.NewMemory())
})

func missingLinkKeyBlob(attrs *xkms.KeyAttributes, ext xkms.FSExtension) error {
	store, err := emptyBlobStore()
	if err != nil {
		return err
	}
	if _, err = store.Get(attrs, ext); err != nil {
		return err
	}
	return errLinkKeyNoSuchBlob
}

// Save implements xkms.TPMKeyBackend. A blob that the record has no place for
// is refused, since the key could not be loaded without it.
func (b linkKeyBlobs) Save(_ *xkms.KeyAttributes, data []byte, ext xkms.FSExtension, _ bool) error {
	if ext != linkKeyPrivateBlob && ext != linkKeyPublicBlob {
		return errLinkKeyNoSuchBlob
	}
	b[ext] = append([]byte(nil), data...)
	return nil
}

// Delete implements xkms.TPMKeyBackend.
func (b linkKeyBlobs) Delete(*xkms.KeyAttributes) error {
	clear(b)
	return nil
}

func invalidLinkKeyRecord(cause error) error {
	return &pairingproto.SentinelCauseError{Sentinel: ErrLinkKeyRecordInvalid, Cause: cause}
}
