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

//go:build pkcs11

package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// setPKCS11PIVFlags selects cfg's token on cmd, as
// `xkey piv --backend pkcs11 --pkcs11-library ... --pkcs11-token ...` does.
func setPKCS11PIVFlags(t *testing.T, cmd *cobra.Command, cfg *PIVConfig) {
	t.Helper()
	for flag, value := range map[string]string{
		"backend":        string(PIVBackendPKCS11),
		"pkcs11-library": cfg.PKCS11Library,
		"pkcs11-token":   cfg.PKCS11Token,
	} {
		cmd.Flags().String(flag, "", "")
		require.NoError(t, cmd.Flags().Set(flag, value))
	}
}

// tokenP256KeyPairs reads the P-256 public keys of the key pairs stored on
// cfg's token, through a PKCS#11 session of its own: xKey's process state
// must be closed first (newPIVProcess). A public key counts only when the
// token holds the private key with the same CKA_ID.
func tokenP256KeyPairs(t *testing.T, cfg *PIVConfig) []*ecdsa.PublicKey {
	t.Helper()

	p := pkcs11.New(cfg.PKCS11Library)
	require.NotNil(t, p, "the PKCS#11 library does not load")
	defer p.Destroy()
	require.NoError(t, p.Initialize(), "the library is still open in this process")
	defer func() { require.NoError(t, p.Finalize()) }()

	slots, err := p.GetSlotList(true)
	require.NoError(t, err)
	for _, slot := range slots {
		info, err := p.GetTokenInfo(slot)
		require.NoError(t, err)
		if info.Label != cfg.PKCS11Token {
			continue
		}
		session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
		require.NoError(t, err)
		require.NoError(t, p.Login(session, pkcs11.CKU_USER, cfg.PKCS11PIN))

		var keys []*ecdsa.PublicKey
		for _, public := range findTokenObjects(t, p, session,
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY)) {
			attrs, err := p.GetAttributeValue(session, public, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
				pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
			})
			require.NoError(t, err)
			private := findTokenObjects(t, p, session,
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_ID, attrs[0].Value))
			require.Len(t, private, 1, "the token holds the private half of the pair")

			var point []byte
			rest, err := asn1.Unmarshal(attrs[1].Value, &point)
			require.NoError(t, err)
			require.Empty(t, rest)
			key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
			require.NoError(t, err)
			keys = append(keys, key)
		}
		return keys
	}
	require.FailNow(t, "token not found", cfg.PKCS11Token)
	return nil
}

// findTokenObjects returns the persistent objects that match template.
func findTokenObjects(t *testing.T, p *pkcs11.Ctx, session pkcs11.SessionHandle, template ...*pkcs11.Attribute) []pkcs11.ObjectHandle {
	t.Helper()
	template = append(template, pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true))
	require.NoError(t, p.FindObjectsInit(session, template))
	objects, _, err := p.FindObjects(session, 16)
	require.NoError(t, err)
	require.NoError(t, p.FindObjectsFinal(session))
	return objects
}

// TestPKCS11PIV_KeyOutlivesTheProcess generates a PIV key on a PKCS#11
// token, then, in what is to xkey a new process, signs a CSR with it: the
// key lives on the token, not in the generating process's memory.
func TestPKCS11PIV_KeyOutlivesTheProcess(t *testing.T) {
	isolatedBackupHome(t)
	cfg := pkcs11PIVConfig(t, "xkey-piv-commands")
	t.Setenv(pivPKCS11PINSource.envVar, cfg.PKCS11PIN)
	t.Setenv(pivPKCS11SOPINSource.envVar, cfg.PKCS11SOPIN)

	previous := loadedConfig
	t.Cleanup(func() { loadedConfig = previous })
	loadedConfig = xkeyconfig.DefaultConfig()
	loadedConfig.TPM.Device = "" // no test reaches the host's TPM

	require.Empty(t, tokenP256KeyPairs(t, cfg), "a fresh token holds no key")

	gen := newPIVGenerateCmd(t)
	gen.SetOut(&bytes.Buffer{})
	setPKCS11PIVFlags(t, gen, cfg)
	require.NoError(t, runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)}))

	// Close the token and forget everything the first command knew.
	newPIVProcess()
	generated := tokenP256KeyPairs(t, cfg)
	require.Len(t, generated, 1, "piv generate made one key pair on the token")

	csrCmd, _ := newPIVCSRTestCmd(t, "piv-user")
	setPKCS11PIVFlags(t, csrCmd, cfg)
	out := filepath.Join(t.TempDir(), "piv.csr")
	require.NoError(t, csrCmd.Flags().Set("output", out))
	require.NoError(t, runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)}))

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature(), "the CSR is signed by the slot's key")
	require.Equal(t, "piv-user", csr.Subject.CommonName)
	require.True(t, publicKeysEqual(generated[0], csr.PublicKey), "the key on the token signed the CSR")

	newPIVProcess()
	after := tokenP256KeyPairs(t, cfg)
	require.Len(t, after, 1, "piv csr made no key of its own")
	require.True(t, after[0].Equal(generated[0]))
}
