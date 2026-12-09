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

package services

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"golang.org/x/crypto/acme"
)

// ACMEClient is the part of the sdk/go ACME client the xkey acme CLI verbs
// and the GUI ACMEService call. *sdkacme.ACMEClient satisfies it; tests
// swap in a fake.
type ACMEClient interface {
	RegisterAccount() (*acme.Account, error)
	UpdateAccount(ctx context.Context, contacts []string) (*acme.Account, error)
	DeactivateAccount(ctx context.Context) error
	RevokeCertificate(ctx context.Context, cert *x509.Certificate, reason acme.CRLReasonCode) error
	RenewCertificate(ctx context.Context, oldCert *x509.Certificate, req *sdkacme.ACMECertificateRequest) (*x509.Certificate, error)
	EnrollDevice(ctx context.Context, config *sdkacme.ACMEEnrollmentConfig) (*sdkacme.ACMEEnrollmentResult, error)
	RequestEndorsementKeyCertificate(ctx context.Context, config *sdkacme.ACMEEnrollmentConfig) (*x509.Certificate, error)
	DeviceAttest(ctx context.Context, config *sdkacme.ACMEEnrollmentConfig) (*x509.Certificate, error)
	Close() error
}

// ACMEClientOptions carries the connection settings to the client
// constructor.
type ACMEClientOptions struct {
	DirectoryURL string
	Contact      string
	Signer       crypto.Signer
	TrustedRoots []string
	SystemRoots  bool
	Logger       *slog.Logger
	// EABKeyID and EABHMACKey are the external account binding the server
	// issued; registration sends it when both are set.
	EABKeyID   string
	EABHMACKey []byte
}

// acmeClientTimeout bounds each HTTP request to the ACME server.
const acmeClientTimeout = 30 * time.Second

// NewACMEClient builds an sdk/go ACME client. The account DAO is in
// memory: the server finds the account again from the account key
// (RFC 8555 7.3.1), so callers keep no local state.
func NewACMEClient(opts ACMEClientOptions) (ACMEClient, error) {
	factory, err := sdkacme.NewACMEStorageFactoryFromKVStore(qrdbsdk.NewMemoryKVStore())
	if err != nil {
		return nil, fmt.Errorf("acme: account storage: %w", err)
	}
	accounts, err := factory.AccountDAO()
	if err != nil {
		return nil, fmt.Errorf("acme: account storage: %w", err)
	}
	client, err := sdkacme.NewACMEClient(&sdkacme.ACMEClientParams{
		AccountEmail:  opts.Contact,
		AccountSigner: opts.Signer,
		Logger:        opts.Logger,
		Storage:       accounts,
		EABKeyID:      opts.EABKeyID,
		EABHMACKey:    opts.EABHMACKey,
		Config: &sdkacme.ACMEClientConfig{
			DirectoryURL:   opts.DirectoryURL,
			TrustedRoots:   opts.TrustedRoots,
			SystemCertPool: opts.SystemRoots,
			RequireHTTPS:   true,
			Timeout:        acmeClientTimeout,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("acme: client: %w", err)
	}
	return client, nil
}

// LoadACMEAccountKey reads a PEM private key (PKCS#8, SEC 1 EC or PKCS#1).
// Errors name the file, never its content.
func LoadACMEAccountKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("acme: account key %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("acme: account key %s: no PEM block", path)
	}
	var key any
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("acme: account key %s: unsupported or malformed %q block", path, block.Type)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("acme: account key %s: key cannot sign", path)
	}
	return signer, nil
}

// acmeRevocationReasons maps RFC 5280 5.3.1 reason names to codes.
var acmeRevocationReasons = map[string]acme.CRLReasonCode{
	"unspecified":          acme.CRLReasonUnspecified,
	"keyCompromise":        acme.CRLReasonKeyCompromise,
	"caCompromise":         acme.CRLReasonCACompromise,
	"affiliationChanged":   acme.CRLReasonAffiliationChanged,
	"superseded":           acme.CRLReasonSuperseded,
	"cessationOfOperation": acme.CRLReasonCessationOfOperation,
	"certificateHold":      acme.CRLReasonCertificateHold,
	"removeFromCRL":        acme.CRLReasonRemoveFromCRL,
	"privilegeWithdrawn":   acme.CRLReasonPrivilegeWithdrawn,
	"aACompromise":         acme.CRLReasonAACompromise,
}

// ParseACMERevocationReason accepts a reason name or its number (7 is
// unused in RFC 5280).
func ParseACMERevocationReason(s string) (acme.CRLReasonCode, error) {
	if code, ok := acmeRevocationReasons[s]; ok {
		return code, nil
	}
	n, err := strconv.Atoi(s)
	if err == nil && n >= int(acme.CRLReasonUnspecified) && n <= int(acme.CRLReasonAACompromise) && n != 7 {
		return acme.CRLReasonCode(n), nil
	}
	return 0, fmt.Errorf("acme: unknown revocation reason %q", s)
}

// LoadCertificatePEM reads the first certificate of a PEM file.
func LoadCertificatePEM(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("acme: certificate %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("acme: %s holds no PEM certificate", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("acme: certificate %s: %w", path, err)
	}
	return cert, nil
}

// LoadACMECSR reads a certificate signing request from a PEM or DER file
// and returns its DER bytes, for xkey acme renew and the GUI service.
func LoadACMECSR(path string) ([]byte, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("acme: csr %s: %w", path, err)
	}
	der := data
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("acme: %s holds no PEM certificate request", path)
		}
		der = block.Bytes
	}
	// Parse and verify before the bytes can reach a CA, so a key or any
	// other file chosen by mistake is never sent to the finalize endpoint.
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("acme: %s holds no certificate request", path)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("acme: certificate request in %s: bad signature: %w", path, err)
	}
	return der, nil
}

// LoadACMEEABKey reads the HMAC key of an external account binding from
// path: base64url, padded or not, as ACME servers hand it out. An error
// names the file, never its content.
func LoadACMEEABKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("acme: EAB HMAC key %s: %w", path, err)
	}
	// The file bytes and the decode buffer are wiped on every return the
	// key does not leave by; a string could not be wiped, so the text is
	// trimmed and decoded as bytes.
	defer secure.Wipe(data)
	text := bytes.TrimRight(bytes.TrimSpace(data), "=")
	key := make([]byte, base64.RawURLEncoding.DecodedLen(len(text)))
	n, err := base64.RawURLEncoding.Decode(key, text)
	if err != nil || n == 0 {
		secure.Wipe(key)
		return nil, fmt.Errorf("acme: %s holds no base64url EAB HMAC key", path)
	}
	return key[:n], nil
}

// LoadACMEEAB returns the external account binding named by a key ID and
// the file of its HMAC key, or none when both are empty. One without the
// other is an error naming both inputs (kidName, pathName: the flag or
// field names the caller shows).
func LoadACMEEAB(kid, path, kidName, pathName string) (string, []byte, error) {
	if kid == "" && path == "" {
		return "", nil, nil
	}
	if kid == "" || path == "" {
		return "", nil, fmt.Errorf("acme: an external account binding needs both %s and %s", kidName, pathName)
	}
	key, err := LoadACMEEABKey(path)
	if err != nil {
		return "", nil, err
	}
	return kid, key, nil
}

// NewACMETPMSource returns a TPM source for ACMEService.SetTPMSource over the
// shared accessor: each call acquires the TPM and wraps it with the key
// backend from keys. The release func releases the accessor; the adapter is
// never closed, since closing it would close the shared TPM.
func NewACMETPMSource(accessor *TPMAccessor, keys func() xkms.TPMKeyBackend) func() (sdkacme.ACMETPMModule, func(), error) {
	return func() (sdkacme.ACMETPMModule, func(), error) {
		tpm, err := accessor.Acquire()
		if err != nil {
			return nil, nil, err
		}
		k := keys()
		if k == nil {
			accessor.Release()
			return nil, nil, ErrTPMNotAvailable
		}
		return sdkacme.NewACMEXKMSTPMAdapter(tpm, k), accessor.Release, nil
	}
}
