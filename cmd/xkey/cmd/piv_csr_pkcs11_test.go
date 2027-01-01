//go:build pkcs11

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
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// useSlotAndNamedKeyForTest makes the PIV backend a token with two keys: one
// in slot 9a under another label, which it returns, and one that only has the
// slot's key name.
func useSlotAndNamedKeyForTest(t *testing.T) tokenKey {
	t.Helper()
	withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
	inSlot := newTokenKeyForTest(t, "auth", "9a")
	named := newTokenKeyForTest(t, "piv-9a", "")
	useTokenForTest(t, &fakePIVToken{listed: []tokenKey{named, inSlot}, hasSlots: true})
	return inSlot
}

func TestRunPivCSR_SlotKeySignsNotTheNamedKey(t *testing.T) {
	want := useSlotAndNamedKeyForTest(t)

	csrCmd, out := newPIVCSRTestCmd(t, "user@example.com")
	require.NoError(t, runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)}))
	block, _ := pem.Decode(out.Bytes())
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.True(t, publicKeysEqual(want.signer.Public(), csr.PublicKey))
}

func TestRunCertRequest_SlotKeySignsNotTheNamedKey(t *testing.T) {
	baseURL, pin := startTestXKMSdREST(t)
	want := useSlotAndNamedKeyForTest(t)

	cmd := newCertRequestCmd(t)
	cmd.SetContext(t.Context())
	for flag, value := range map[string]string{
		"server": baseURL, "cn": "requester@example.com", "spki-pin": pin, "profile": "client",
	} {
		require.NoError(t, setFlagForTest(t, cmd.Flags(), flag, value))
	}
	cmd.SetOut(&bytes.Buffer{})
	require.NoError(t, runCertRequest(cmd, nil))

	cert, err := slotCertForTest(t)
	require.NoError(t, err)
	require.True(t, publicKeysEqual(want.signer.Public(), cert.PublicKey))
}
