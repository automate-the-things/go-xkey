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

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// requireServiceSigns creates a key in the named backend of the running xkms
// service and signs with it through the service.
func requireServiceSigns(t *testing.T, backend string) {
	t.Helper()
	service, err := xkms.Get()
	require.NoError(t, err)
	_, err = service.GenerateKey(t.Context(), &transport.GenerateKeyRequest{
		Backend: backend, KeyID: "audited", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = service.Sign(t.Context(), &transport.SignRequest{
		Backend: backend, KeyID: "audited", Data: []byte("data"),
	})
	require.NoError(t, err)
}

// Every xkms service a command starts lets its keys be used: go-xkms refuses
// each key use of a service that has no key-use audit sink.
func TestLocalServices_LetTheirKeysBeUsed(t *testing.T) {
	for name, start := range map[string]func(t *testing.T) error{
		"password vault key factor": func(*testing.T) error {
			return startLocalKeyStore(xkms.NewStorageMemory(), nil, logKeyUse(discardLogger()))
		},
		"ssh key backends": func(t *testing.T) error {
			return (&sshKeyBackends{cmd: sshKeysListCmd, barrier: xkms.NewStorageMemory(), dataDir: t.TempDir()}).open()
		},
		"piv software backend": func(*testing.T) error {
			return initSoftwareKeyBackend(xkms.NewStorageMemory(), logKeyUse(discardLogger()))
		},
		"fido2 software backend": func(t *testing.T) error {
			initFIDO2TestBarrier(t)
			password := filepath.Join(t.TempDir(), "barrier.pw")
			require.NoError(t, os.WriteFile(password, []byte(fido2TestBarrierPassword+"\n"), 0o600))
			_, err := createFIDO2XKMSSoftwareKeyBackend(&FIDO2Config{BarrierPasswordFile: password}, discardLogger())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XKMS_DENY_HARDWARE_TPM", "1")
			newPIVProcess()
			t.Cleanup(newPIVProcess)

			require.NoError(t, start(t))

			requireServiceSigns(t, "software")
		})
	}
}
