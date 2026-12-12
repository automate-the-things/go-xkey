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
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wizardLogBuffer is a bytes.Buffer safe to share with the default logger.
type wizardLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *wizardLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *wizardLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestApplySetup_DowngradeLogOmitsPasswordStoreMode covers CodeQL
// go/clear-text-logging in the setup wizard: the hardware-to-passphrase
// downgrade is still logged, but the requested password store mode is not;
// it stays in the warning returned to the user.
func TestApplySetup_DowngradeLogOmitsPasswordStoreMode(t *testing.T) {
	tmpDir := t.TempDir()

	var out wizardLogBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	barrierSvc := NewBarrierService(tmpDir, slog.Default())
	barrierSvc.SetContext(context.Background())

	tw := newTestSetupWizard(&GUIConfigData{})
	tw.svc.SetBarrierService(barrierSvc)

	result, err := tw.svc.ApplySetup(&SetupChoices{
		Mode:               "standalone",
		SOPin:              testSOPin,
		UserPin:            testUserPin,
		PasswordStoreMode:  "tpm_sealed",
		SealerBackend:      "",
		StorageType:        "barrier",
		BarrierPassword:    "testbarrier123",
		UseUserPinAsMaster: false,
	})
	require.NoError(t, err)
	require.NotNil(t, result)
	require.True(t, containsSubstring(result.Warnings, "tpm_sealed"),
		"the user-facing warning still names the requested mode; got: %v", result.Warnings)

	logged := out.String()
	assert.Contains(t, logged, "sealing strategy downgraded from hardware to passphrase",
		"the downgrade itself is still logged")
	assert.NotContains(t, logged, "tpm_sealed", "the password store mode must not reach the log")
	assert.NotContains(t, logged, "requested=", "no requested-mode field on the log line")
}
