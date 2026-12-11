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
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

func TestRunPivGenerate_EmptyPKCS11SOPINFromStdinIsRefused(t *testing.T) {
	withFilePIVStorage(t)
	stubStdin(t, []byte("\r\n"), nil)

	gen := newPIVGenerateCmd(t)
	gen.Flags().Bool("pkcs11-so-pin-stdin", false, "")
	require.NoError(t, setFlagForTest(t, gen.Flags(), "pkcs11-so-pin-stdin", "true"))

	err := runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVPKCS11SOPINStdinEmpty)
}

func TestRunPivGenerate_UnknownBackendIsRejected(t *testing.T) {
	withFilePIVStorage(t)

	gen := newPIVGenerateCmd(t)
	gen.Flags().String("backend", "", "")
	require.NoError(t, setFlagForTest(t, gen.Flags(), "backend", "floppy"))
	var out bytes.Buffer
	gen.SetOut(&out)

	err := runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)})
	require.ErrorIs(t, err, ErrPIVStorageCreationFailed)
	require.ErrorIs(t, err, ErrPIVInvalidBackend)
	require.Empty(t, out.String())
}

// TestRunPivGenerate_RunsUnderTheCommandContext runs the command the way
// cobra's Execute does, with a context on the command: runPivGenerate hands
// that context to xkms, which reads the caller tenant from it, and has no
// fallback of its own.
func TestRunPivGenerate_RunsUnderTheCommandContext(t *testing.T) {
	withFilePIVStorage(t)

	// callerTenant maps a context without identity, context.Background()
	// included, to the system tenant. Only a non-system tenant on the
	// command's context tells the command context from a background one.
	const tenant = "acme"
	gen := newPIVGenerateCmd(t)
	gen.SetContext(auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: tenant}))
	var out bytes.Buffer
	gen.SetOut(&out)

	slot := string(xkms.PIVSlotAuthentication)
	require.NoError(t, runPivGenerate(gen, []string{slot}))
	require.NotEmpty(t, out.String())

	resp, err := xkms.GetPIVCertificate(gen.Context(), &transport.GetPIVCertificateRequest{
		Backend: string(PIVBackendSoftware),
		Slot:    slot,
		Format:  "pem",
	})
	require.NoError(t, err)
	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block, "the stored slot certificate is PEM")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.NotEmpty(t, cert.Subject.OrganizationalUnit)
	require.Equal(t, tenant, cert.Subject.OrganizationalUnit[0],
		"the certificate carries the tenant from the command's context")
}
