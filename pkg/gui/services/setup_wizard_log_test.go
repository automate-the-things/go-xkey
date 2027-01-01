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
	"log"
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

// captureWizardLog routes slog.Default into a buffer for the rest of the test.
//
// slog.SetDefault also points package log at the new handler and clears its
// flags, and setting the earlier logger again does not undo that: without the
// repair below, what later tests write through package log would be lost.
func captureWizardLog(t *testing.T) *wizardLogBuffer {
	t.Helper()
	out := &wizardLogBuffer{}
	previous := slog.Default()
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		// The logger first: slog.SetDefault may change package log again.
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	slog.SetDefault(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return out
}

// TestCaptureWizardLog_RestoresPackageLog verifies that package log and the
// default slog logger write to their earlier writer again, with the earlier
// flags and prefix, once the test that captured the log has ended.
func TestCaptureWizardLog_RestoresPackageLog(t *testing.T) {
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	earlier := &wizardLogBuffer{}
	log.SetOutput(earlier)
	log.SetFlags(log.Lmsgprefix)
	log.SetPrefix("earlier: ")

	var captured *wizardLogBuffer
	t.Run("capture", func(t *testing.T) {
		captured = captureWizardLog(t)
		log.Print("during the capture")
	})
	log.Print("after the capture")
	slog.Info("slog after the capture")

	assert.Contains(t, captured.String(), "during the capture")
	assert.NotContains(t, earlier.String(), "during the capture")
	assert.NotContains(t, captured.String(), "after the capture", "the buffer of an ended test must get nothing more")
	assert.Contains(t, earlier.String(), "earlier: after the capture", "package log must write to its earlier writer")
	assert.Contains(t, earlier.String(), "slog after the capture", "slog must write to its earlier writer")
	assert.Equal(t, log.Lmsgprefix, log.Flags())
	assert.Equal(t, "earlier: ", log.Prefix())
}

// TestApplySetup_DowngradeLogOmitsPasswordStoreMode covers CodeQL
// go/clear-text-logging in the setup wizard: the hardware-to-passphrase
// downgrade is still logged, but the requested password store mode is not;
// it stays in the warning returned to the user.
func TestApplySetup_DowngradeLogOmitsPasswordStoreMode(t *testing.T) {
	tmpDir := t.TempDir()

	out := captureWizardLog(t)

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
