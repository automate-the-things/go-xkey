// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"

	"github.com/automate-the-things/go-xkey/pkg/pivslot"
)

// TestEmbeddedTransport_EveryServiceOperation_NilRequest covers the guard
// callService puts in front of every delegated operation, and the one of
// GeneratePIVCSR: a nil request is refused with ErrNilRequest before the xkms
// service is looked up, so the refusal does not depend on the service being
// initialized.
func TestEmbeddedTransport_EveryServiceOperation_NilRequest(t *testing.T) {
	var tr EmbeddedTransport
	ctx := context.Background()

	ops := map[string]func() error{
		"GenerateKey":         func() error { _, err := tr.GenerateKey(ctx, nil); return err },
		"Sign":                func() error { _, err := tr.Sign(ctx, nil); return err },
		"Verify":              func() error { _, err := tr.Verify(ctx, nil); return err },
		"Encrypt":             func() error { _, err := tr.Encrypt(ctx, nil); return err },
		"EncryptAsym":         func() error { _, err := tr.EncryptAsym(ctx, nil); return err },
		"Decrypt":             func() error { _, err := tr.Decrypt(ctx, nil); return err },
		"DeriveKey":           func() error { _, err := tr.DeriveKey(ctx, nil); return err },
		"DeriveKeyECDH":       func() error { _, err := tr.DeriveKeyECDH(ctx, nil); return err },
		"WrapKeyByID":         func() error { _, err := tr.WrapKeyByID(ctx, nil); return err },
		"UnwrapKeyByID":       func() error { _, err := tr.UnwrapKeyByID(ctx, nil); return err },
		"ExportKeyMaterial":   func() error { _, err := tr.ExportKeyMaterial(ctx, nil); return err },
		"GetImportParameters": func() error { _, err := tr.GetImportParameters(ctx, nil); return err },
		"ImportKey":           func() error { _, err := tr.ImportKey(ctx, nil); return err },
		"GeneratePIVCSR":      func() error { _, err := tr.GeneratePIVCSR(ctx, nil); return err },
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, ErrNilRequest) {
			t.Errorf("%s(nil) = %v, want ErrNilRequest", name, err)
		}
	}
}

const pivTokenBackend = "pkcs11"

// fakePIVToken is a PKCS#11 key backend with two keys: auth states slot 9a,
// and piv-9a only has the slot's key name.
type fakePIVToken struct {
	xkms.ServiceBackend
	inSlot, named crypto.Signer
}

func (*fakePIVToken) Type() xkms.StoreType { return xkms.StorePKCS11 }
func (*fakePIVToken) Close() error         { return nil }

// KeyProvider is nil: this token says nothing about what its slots hold.
func (*fakePIVToken) KeyProvider() xkms.KeyProvider { return nil }

func (*fakePIVToken) ListKeys(context.Context) ([]*xkms.KeyAttributes, error) {
	return []*xkms.KeyAttributes{{CN: "piv-9a"}, {CN: "auth", PIVSlot: "9a"}}, nil
}

func (f *fakePIVToken) Signer(_ context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	if attrs.PIVSlot == "9a" {
		return f.inSlot, nil
	}
	return f.named, nil
}

var errPIVSign = errors.New("sign failed")

// failingPIVSigner has a public key and cannot sign.
type failingPIVSigner struct{ crypto.Signer }

func (failingPIVSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errPIVSign
}

func newPIVTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// newPIVTestTransport returns an embedded transport whose service has the
// software backend and token, each with a PIV certificate store in memory.
func newPIVTestTransport(t *testing.T, token *fakePIVToken) *EmbeddedTransport {
	t.Helper()
	tr := newDeriveTestTransport(t)
	require.NoError(t, xkms.RegisterServiceBackend(pivTokenBackend, token))

	xkms.XKMSResetPIV()
	t.Cleanup(xkms.XKMSResetPIV)
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{}))
	service, err := xkms.Get()
	require.NoError(t, err)
	require.NoError(t, service.InitPIVBackendResolver())
	for _, backend := range []string{deriveBackend, pivTokenBackend} {
		daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
		require.NoError(t, err)
		certs, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
		require.NoError(t, err)
		require.NoError(t, xkms.RegisterPIVStore(backend, certs))
	}
	return tr
}

func parsePIVTestCSR(t *testing.T, csrPEM []byte) *x509.CertificateRequest {
	t.Helper()
	block, rest := pem.Decode(csrPEM)
	require.NotNil(t, block)
	require.Empty(t, rest)
	require.Equal(t, "CERTIFICATE REQUEST", block.Type)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	return csr
}

// The key that states the slot signs, not the one that only has its name.
func TestEmbeddedTransport_GeneratePIVCSR_KeyOfTheSlotSigns(t *testing.T) {
	inSlot := newPIVTestKey(t)
	tr := newPIVTestTransport(t, &fakePIVToken{inSlot: inSlot, named: newPIVTestKey(t)})

	resp, err := tr.GeneratePIVCSR(t.Context(), &transport.GeneratePIVCSRRequest{
		Backend: pivTokenBackend, Slot: "9a", Subject: "user", Organization: "ACME",
		OrganizationalUnit: "IT", Country: "US", State: "Ohio", Locality: "Dayton",
	})
	require.NoError(t, err)
	require.Equal(t, "9a", resp.Slot)
	csr := parsePIVTestCSR(t, resp.CSR)
	require.True(t, inSlot.PublicKey.Equal(csr.PublicKey), "the request must carry the key of the slot")
	require.Equal(t, "CN=user,OU=IT,O=ACME,L=Dayton,ST=Ohio,C=US", csr.Subject.String())
}

func TestEmbeddedTransport_GeneratePIVCSR_SoftwareKeyAndDefaultSubject(t *testing.T) {
	tr := newPIVTestTransport(t, &fakePIVToken{})
	key, err := tr.GeneratePIVKey(t.Context(), &transport.GeneratePIVKeyRequest{
		Backend: deriveBackend, Slot: "9c", Algorithm: "ecdsap256", OutputFormat: "public-key",
	})
	require.NoError(t, err)
	block, _ := pem.Decode(key.PublicKey)
	require.NotNil(t, block)
	want, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)

	resp, err := tr.GeneratePIVCSR(t.Context(), &transport.GeneratePIVCSRRequest{Backend: deriveBackend, Slot: "9c"})
	require.NoError(t, err)
	csr := parsePIVTestCSR(t, resp.CSR)
	require.Equal(t, want, csr.PublicKey)
	require.Equal(t, "CN=PIV Slot 9c", csr.Subject.String())
}

func TestEmbeddedTransport_GeneratePIVCSR_Refusals(t *testing.T) {
	key := newPIVTestKey(t)
	tr := newPIVTestTransport(t, &fakePIVToken{inSlot: failingPIVSigner{key}, named: key})
	for name, tc := range map[string]struct {
		backend, slot string
		want          error
	}{
		"wrong slot":        {deriveBackend, "zz", xkms.ServiceErrPIVInvalidSlot},
		"no slot":           {deriveBackend, "", xkms.ServiceErrPIVInvalidSlot},
		"slot without key":  {deriveBackend, "9d", pivslot.ErrKeyNotFound},
		"key does not sign": {pivTokenBackend, "9a", errPIVSign},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := tr.GeneratePIVCSR(t.Context(), &transport.GeneratePIVCSRRequest{Backend: tc.backend, Slot: tc.slot, Subject: "user"})
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, resp)
		})
	}
}
