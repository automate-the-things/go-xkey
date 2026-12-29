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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

func TestRunPivCSR_WritesCSRToCommandOutput(t *testing.T) {
	withFilePIVStorage(t)
	gen := newPIVGenerateCmd(t)
	gen.SetOut(&bytes.Buffer{})
	require.NoError(t, runPivGenerate(gen, []string{string(xkms.PIVSlotDigitalSignature)}))

	csrCmd, out := newPIVCSRTestCmd(t, "signer@example.com")
	require.NoError(t, runPivCSR(csrCmd, []string{string(xkms.PIVSlotDigitalSignature)}))

	block, _ := pem.Decode(out.Bytes())
	require.NotNil(t, block, "without --output the PEM CSR goes to the command output")
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, "signer@example.com", csr.Subject.CommonName)
	require.NoError(t, csr.CheckSignature())
}

func TestRunPivCSR_EmptySlotIsRefused(t *testing.T) {
	withFilePIVStorage(t)

	csrCmd, out := newPIVCSRTestCmd(t, "nobody@example.com")
	err := runPivCSR(csrCmd, []string{string(xkms.PIVSlotKeyManagement)})
	require.Error(t, err, "a slot without a key cannot sign a CSR")
	require.Empty(t, out.String())
}

func TestRunPivCSR_PutsEverySANInTheRequest(t *testing.T) {
	withFilePIVStorage(t)
	gen := newPIVGenerateCmd(t)
	gen.SetOut(&bytes.Buffer{})
	require.NoError(t, runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)}))

	type sans struct{ email, dns, ip, uri []string }
	all := map[string]string{
		"san":     "a@example.com,b@example.com",
		"san-dns": "a.example.com,*.b.example.com",
		"san-ip":  "192.0.2.1,2001:db8::1",
		"san-uri": "https://example.com/id,urn:example:1",
	}
	want := map[string]sans{
		"san":     {email: []string{"a@example.com", "b@example.com"}},
		"san-dns": {dns: []string{"a.example.com", "*.b.example.com"}},
		"san-ip":  {ip: []string{"192.0.2.1", "2001:db8::1"}},
		"san-uri": {uri: []string{"https://example.com/id", "urn:example:1"}},
		"all": {
			email: []string{"a@example.com", "b@example.com"},
			dns:   []string{"a.example.com", "*.b.example.com"},
			ip:    []string{"192.0.2.1", "2001:db8::1"},
			uri:   []string{"https://example.com/id", "urn:example:1"},
		},
	}
	for name, expected := range want {
		t.Run(name, func(t *testing.T) {
			newPIVProcess()
			csrCmd, out := newPIVCSRTestCmd(t, "user@example.com")
			require.NoError(t, setFlagForTest(t, csrCmd.Flags(), "organization", "ACME"))
			require.NoError(t, setFlagForTest(t, csrCmd.Flags(), "province", "Ohio"))
			for flag, value := range all {
				if name == flag || name == "all" {
					require.NoError(t, setFlagForTest(t, csrCmd.Flags(), flag, value))
				}
			}
			require.NoError(t, runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)}))

			block, _ := pem.Decode(out.Bytes())
			require.NotNil(t, block)
			require.Equal(t, "CERTIFICATE REQUEST", block.Type)
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			got := sans{email: csr.EmailAddresses, dns: csr.DNSNames}
			for _, ip := range csr.IPAddresses {
				got.ip = append(got.ip, ip.String())
			}
			for _, u := range csr.URIs {
				got.uri = append(got.uri, u.String())
			}
			require.Equal(t, expected, got)
			require.Equal(t, "user@example.com", csr.Subject.CommonName)
			require.Equal(t, []string{"ACME"}, csr.Subject.Organization)
			require.Equal(t, []string{"Ohio"}, csr.Subject.Province)

			storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
			require.NoError(t, err)
			defer func() { _ = storage.Close() }()
			cert, err := storage.Retrieve(xkms.PIVSlotAuthentication)
			require.NoError(t, err)
			require.True(t, publicKeysEqual(cert.PublicKey, csr.PublicKey), "the slot's key signs the request")
		})
	}
}

func TestRunPivCSR_InvalidSANIsRefusedByFlagName(t *testing.T) {
	for flag, values := range map[string][]string{
		"san": {"", "not-an-address", "User <user@example.com>", "us\u00e9r@example.com"},
		"san-dns": {
			"", "two words", "h\u00f6st.example.com", "a..example", "host/path", "-a.example", "a-.example",
			".example.com", "example.com.", "a_b.example", "a.*.example", "*", "*.", "*.*.example.com", "*a.example.com",
			strings.Repeat("a", 64) + ".example", dnsNameOfLength(254),
			"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1",
		},
		"san-ip":  {"", "300.0.0.1", "host.example.com"},
		"san-uri": {"", "no-scheme", "https://example.com/\u00e9"},
	} {
		for _, value := range values {
			t.Run(flag+"="+value, func(t *testing.T) {
				withFilePIVStorage(t)
				csrCmd, out := newPIVCSRTestCmd(t, "user@example.com")
				path := filepath.Join(t.TempDir(), "req.csr")
				require.NoError(t, setFlagForTest(t, csrCmd.Flags(), "output", path))
				require.NoError(t, setFlagForTest(t, csrCmd.Flags(), flag, value))

				err := runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)})
				require.ErrorIs(t, err, ErrPIVCSRInvalidSAN)
				require.ErrorContains(t, err, "--"+flag+" ")
				require.Empty(t, out.String())
				_, statErr := os.Stat(path)
				require.ErrorIs(t, statErr, os.ErrNotExist)
				_, svcErr := xkms.Get()
				require.Error(t, svcErr, "no key store is opened")
			})
		}
	}
}

// dnsNameOfLength returns a DNS name of n characters with labels of at most 63.
func dnsNameOfLength(n int) string {
	name := []byte(strings.Repeat("a", n))
	for i := 63; i < n; i += 64 {
		name[i] = '.'
	}
	return string(name)
}

func TestIsDNSSAN_Accepted(t *testing.T) {
	for _, name := range []string{
		"example.com", "localhost", "*.example.com", "a-b.Example.COM", "9.example",
		strings.Repeat("a", 63) + ".example", dnsNameOfLength(253),
	} {
		require.True(t, isDNSSAN(name), name)
	}
}

func TestRunPivCSR_UnwritableOutputPath(t *testing.T) {
	withFilePIVStorage(t)
	gen := newPIVGenerateCmd(t)
	gen.SetOut(&bytes.Buffer{})
	require.NoError(t, runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)}))

	csrCmd, _ := newPIVCSRTestCmd(t, "user@example.com")
	missingDir := filepath.Join(t.TempDir(), "missing", "req.csr")
	require.NoError(t, setFlagForTest(t, csrCmd.Flags(), "output", missingDir))

	err := runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVCSROutputFailed)
}

func TestRunPivCSR_EmptyPKCS11PINFromStdinIsRefused(t *testing.T) {
	withFilePIVStorage(t)
	stubStdin(t, []byte("\n"), nil)

	csrCmd, _ := newPIVCSRTestCmd(t, "user@example.com")
	csrCmd.Flags().Bool("pkcs11-pin-stdin", false, "")
	require.NoError(t, setFlagForTest(t, csrCmd.Flags(), "pkcs11-pin-stdin", "true"))

	err := runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVPKCS11PINStdinEmpty)
}

// errTokenForTest is the failure of a fake token.
var errTokenForTest = errors.New("token failure")

// errTokenNoKeyForTest is a fake token's answer for a key it does not find. It
// matches errTokenForTest too: the SDK reports other failures the same way.
var errTokenNoKeyForTest = errors.Join(errTokenForTest, xkms.ErrBackendKeyNotFound)

// tokenKey is a key on a fake PKCS#11 token.
type tokenKey struct {
	name, slot string
	signer     crypto.Signer
	tenant     string // the platform's own key when empty
}

func newTokenKeyForTest(t *testing.T, name, slot string) tokenKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return tokenKey{name: name, slot: slot, signer: key}
}

func (k tokenKey) certificate(t *testing.T) *x509.Certificate {
	t.Helper()
	return certForPublicKey(t, k.name, k.signer.Public())
}

// fakePIVToken is a PKCS#11 key backend. With hasSlots it finds a key by its
// PIV slot, as a smart card does, and otherwise by its name alone.
type fakePIVToken struct {
	xkms.ServiceBackend
	listed, unlisted []tokenKey
	hasSlots         bool
	listErr          error
	slotErr          error // answers the lookup of a slot the token does not list
}

func (f *fakePIVToken) Type() xkms.StoreType { return xkms.StoreType(PIVBackendPKCS11) }
func (f *fakePIVToken) Close() error         { return nil }

func (f *fakePIVToken) KeyProvider() xkms.KeyProvider { return fakeTokenProvider{token: f} }

// fakeTokenProvider states which slots of a fake token hold a key; a token
// without slots has no slot model.
type fakeTokenProvider struct {
	xkms.KeyProvider
	token *fakePIVToken
}

func (p fakeTokenProvider) SlotModel() xkms.PIVSlotModel {
	if !p.token.hasSlots {
		return nil
	}
	return fakeTokenSlots{token: p.token}
}

type fakeTokenSlots struct {
	xkms.PIVSlotModel
	token *fakePIVToken
}

func (fakeTokenSlots) Refresh() error { return nil }

func (m fakeTokenSlots) SlotOccupancy(slot xkms.PIVSlot) (*xkms.PIVSlotOccupancyInfo, error) {
	info := &xkms.PIVSlotOccupancyInfo{Slot: slot}
	for _, k := range append(append([]tokenKey{}, m.token.listed...), m.token.unlisted...) {
		info.Occupied = info.Occupied || k.slot == string(slot)
	}
	return info, nil
}

func (f *fakePIVToken) ListKeys(context.Context) ([]*xkms.KeyAttributes, error) {
	var keys []*xkms.KeyAttributes
	for _, k := range f.listed {
		keys = append(keys, &xkms.KeyAttributes{CN: k.name, PIVSlot: k.slot, TenantID: k.tenant})
	}
	return keys, f.listErr
}

func (f *fakePIVToken) Signer(_ context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	if f.slotErr != nil && attrs.PIVSlot != "" {
		return nil, f.slotErr
	}
	for _, k := range append(append([]tokenKey{}, f.listed...), f.unlisted...) {
		if f.hasSlots && attrs.PIVSlot != "" {
			if k.slot == attrs.PIVSlot {
				return k.signer, nil
			}
		} else if k.name == attrs.CN {
			return k.signer, nil
		}
	}
	return nil, errTokenNoKeyForTest
}

// useTokenForTest registers token as the open PKCS#11 key backend.
func useTokenForTest(t *testing.T, token *fakePIVToken) {
	t.Helper()
	t.Cleanup(newPIVProcess)
	require.NoError(t, startLocalKeyStore(nil, nil, logKeyUse(discardLogger())))
	require.NoError(t, xkms.RegisterServiceBackend(string(PIVBackendPKCS11), token))
}

func TestGeneratePIVSlotCSR_PKCS11KeyOfTheSlot(t *testing.T) {
	misnamed := newTokenKeyForTest(t, "piv-9a", "9c")
	inSlot := newTokenKeyForTest(t, "auth", "9a")
	noSlot := newTokenKeyForTest(t, "piv-9a", "")
	named := newTokenKeyForTest(t, "piv-9a", "9a")
	sameLabel := newTokenKeyForTest(t, "auth", "9c")
	secondInSlot := newTokenKeyForTest(t, "other", "9a")
	foreign := newTokenKeyForTest(t, "theirs", "9a")
	foreign.tenant = "tenant-b"

	for name, tc := range map[string]struct {
		token   *fakePIVToken
		want    tokenKey
		wantErr error
	}{
		"slot before name": {
			token: &fakePIVToken{listed: []tokenKey{misnamed, noSlot, inSlot}, hasSlots: true}, want: inSlot},
		"name of a key without a slot": {
			token: &fakePIVToken{listed: []tokenKey{noSlot}, hasSlots: true}, want: noSlot},
		"name of a key on a token without slots": {
			token: &fakePIVToken{listed: []tokenKey{noSlot}}, want: noSlot},
		"unlisted key in the slot before the name": {
			token: &fakePIVToken{listed: []tokenKey{noSlot}, unlisted: []tokenKey{inSlot}, hasSlots: true}, want: inSlot},
		"failed slot lookup does not fall back to the name": {
			token: &fakePIVToken{listed: []tokenKey{noSlot}, slotErr: errTokenForTest}, wantErr: errTokenForTest},
		"key not found in a slot that holds a key": {
			token:   &fakePIVToken{listed: []tokenKey{noSlot}, unlisted: []tokenKey{inSlot}, hasSlots: true, slotErr: errTokenNoKeyForTest},
			wantErr: errTokenForTest},
		"another tenant's key is in the slot": {
			token: &fakePIVToken{listed: []tokenKey{foreign}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"another tenant's key is in the slot, beside the name": {
			token: &fakePIVToken{listed: []tokenKey{foreign, noSlot}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"only the misnamed key is listed": {
			token: &fakePIVToken{listed: []tokenKey{misnamed}, unlisted: []tokenKey{inSlot}, hasSlots: true}, want: inSlot},
		"only the misnamed key exists": {
			token: &fakePIVToken{listed: []tokenKey{misnamed}, hasSlots: true}, wantErr: errTokenForTest},
		"token finds keys by name alone": {
			token: &fakePIVToken{listed: []tokenKey{misnamed}}, wantErr: errPIVSlotKeyAmbiguous},
		"slot key shares its label": {
			token: &fakePIVToken{listed: []tokenKey{sameLabel, inSlot}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"slot key shares the slot's key name": {
			token: &fakePIVToken{listed: []tokenKey{named, noSlot}}, wantErr: errPIVSlotKeyAmbiguous},
		"two keys with the slot's key name": {
			token: &fakePIVToken{listed: []tokenKey{noSlot, noSlot}}, wantErr: errPIVSlotKeyAmbiguous},
		"two keys state the slot": {
			token: &fakePIVToken{listed: []tokenKey{inSlot, secondInSlot}, hasSlots: true}, wantErr: errPIVSlotKeyAmbiguous},
		"keys cannot be listed": {
			token: &fakePIVToken{listErr: errTokenForTest, unlisted: []tokenKey{inSlot}, hasSlots: true}, wantErr: errTokenForTest},
	} {
		for form, sans := range map[string]*xkms.TrustedCASubjectAlternativeNames{
			"with SANs":    {DNS: []string{"example.com"}},
			"without SANs": nil,
		} {
			t.Run(name+"/"+form, func(t *testing.T) {
				useTokenForTest(t, tc.token)
				csrPEM, err := generatePIVSlotCSR(t.Context(), PIVBackendPKCS11, xkms.PIVSlotAuthentication,
					xkms.TrustedCASubject{CommonName: "user"}, sans)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
					require.Empty(t, csrPEM)
					return
				}
				require.NoError(t, err)
				block, _ := pem.Decode(csrPEM)
				require.NotNil(t, block)
				csr, err := x509.ParseCertificateRequest(block.Bytes)
				require.NoError(t, err)
				require.True(t, publicKeysEqual(tc.want.signer.Public(), csr.PublicKey))
			})
		}
	}
}

// The token's "key not found" may hide another failure, so it does not say
// that the slot has no key.
func TestPIVSlotSigner_PKCS11KeyNotFoundIsNotAnEmptySlot(t *testing.T) {
	useTokenForTest(t, &fakePIVToken{hasSlots: true})
	_, err := pivSlotSigner(t.Context(), PIVBackendPKCS11, xkms.PIVSlotAuthentication)
	require.ErrorIs(t, err, xkms.ErrBackendKeyNotFound)
	require.NotErrorIs(t, err, ErrPIVSlotKeyNotFound)
}

// A CSR without SAN flags has the content the SDK's slot request gives it.
func TestGeneratePIVSlotCSR_DefaultContentIsTheSDKs(t *testing.T) {
	withFilePIVStorage(t)
	generatePIVSlotForTest(t, "csr")
	subject := xkms.TrustedCASubject{
		CommonName: "user", Organization: "ACME", OrganizationalUnit: "IT",
		Country: "US", Province: "Ohio", Locality: "Dayton",
	}
	for name, s := range map[string]xkms.TrustedCASubject{"full": subject, "common name only": {CommonName: "user"}} {
		t.Run(name, func(t *testing.T) {
			got, err := generatePIVSlotCSR(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication, s, nil)
			require.NoError(t, err)
			want, err := xkms.GeneratePIVCSR(t.Context(), &transport.GeneratePIVCSRRequest{
				Backend: string(PIVBackendSoftware), Slot: string(xkms.PIVSlotAuthentication),
				Subject: s.CommonName, Organization: s.Organization, OrganizationalUnit: s.OrganizationalUnit,
				Country: s.Country, State: s.Province, Locality: s.Locality,
			})
			require.NoError(t, err)
			tbs := func(csrPEM []byte) []byte {
				block, rest := pem.Decode(csrPEM)
				require.NotNil(t, block)
				require.Empty(t, rest)
				require.Equal(t, "CERTIFICATE REQUEST", block.Type)
				csr, err := x509.ParseCertificateRequest(block.Bytes)
				require.NoError(t, err)
				return csr.RawTBSCertificateRequest
			}
			require.Equal(t, tbs(want.CSR), tbs(got), "all but the signature")
		})
	}
}
