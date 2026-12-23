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
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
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
		"san":     {"", "not-an-address", "User <user@example.com>", "us\u00e9r@example.com"},
		"san-dns": {"", "two words", "h\u00f6st.example.com"},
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
			})
		}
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
