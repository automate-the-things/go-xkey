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

package config

import (
	"bytes"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureWarnings routes the default slog logger into a buffer for the test.
//
// slog.SetDefault also points package log at the new handler and clears its
// flags, and setting the earlier logger again does not undo that. Without the
// repair below, the message of a log.Fatal in any later test would go to the
// buffer of this one, and the test program would end without a word.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	logs := &bytes.Buffer{}
	previous := slog.Default()
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		// The logger first: slog.SetDefault may change package log again.
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	return logs
}

// TestCaptureWarnings_RestoresPackageLog verifies that package log and the default slog
// logger write to their earlier writer again, with the earlier flags and
// prefix, once the test that captured the log has ended.
func TestCaptureWarnings_RestoresPackageLog(t *testing.T) {
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	earlier := &bytes.Buffer{}
	log.SetOutput(earlier)
	log.SetFlags(log.Lmsgprefix)
	log.SetPrefix("earlier: ")

	var captured *bytes.Buffer
	t.Run("capture", func(t *testing.T) {
		captured = captureWarnings(t)
		log.SetPrefix("capture: ")
		slog.Warn("during the capture")
	})
	log.Print("after the capture")
	slog.Warn("slog after the capture")

	assert.Contains(t, captured.String(), "during the capture")
	assert.NotContains(t, earlier.String(), "during the capture")
	assert.NotContains(t, captured.String(), "after the capture", "the buffer of an ended test must get nothing more")
	assert.Contains(t, earlier.String(), "earlier: after the capture", "package log must write to its earlier writer")
	assert.Contains(t, earlier.String(), "slog after the capture", "slog must write to its earlier writer")
	assert.Same(t, earlier, log.Writer())
	assert.Equal(t, log.Lmsgprefix, log.Flags())
	assert.Equal(t, "earlier: ", log.Prefix())
}

// TestLoad_SimulatorKeysAreIgnored verifies a config file that still carries
// the old TPM simulator keys loads as before, the keys select nothing, and
// each is named in one warning (SPEC tpm-simulator-tests-only).
func TestLoad_SimulatorKeysAreIgnored(t *testing.T) {
	logs := captureWarnings(t)
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`backend:
  default: tpm2
  tpm2:
    device: /dev/tpmrm0
    simulator: true
backends:
  local:
    - id: tpm2-sim
      category: tpm2
      name: Simulated TPM
      tpm2:
        device: /dev/tpm1
        simulator: true
`), 0o600))

	cfg, err := LoadFromPath(path)
	require.NoError(t, err)

	assert.Equal(t, "/dev/tpmrm0", cfg.Backend.TPM2.Device, "the rest of the section still loads")
	require.Len(t, cfg.Backends.Local, 1)
	backends := cfg.KeyBackendConfigs()
	assert.Equal(t, map[string]interface{}{"device": "/dev/tpm1"}, backends["tpm2"])
	assert.NotContains(t, backends["tpm2"], "use_simulator")

	out := logs.String()
	for _, key := range []string{"backend.tpm2.simulator", "backends.local[0].tpm2.simulator"} {
		assert.Equal(t, 1, strings.Count(out, "config key "+key+" is ignored"), "one warning names %s: %s", key, out)
	}
	assert.Contains(t, out, "level=WARN")
}

// TestLoad_SimulatorEnvIsIgnored verifies the environment variable that used
// to reach backend.tpm2.simulator is warned about and selects nothing.
func TestLoad_SimulatorEnvIsIgnored(t *testing.T) {
	logs := captureWarnings(t)
	t.Setenv(ignoredSimulatorEnv, "true")
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte("backend:\n  default: tpm2\n"), 0o600))

	cfg, err := LoadFromPath(path)
	require.NoError(t, err)
	assert.NotContains(t, cfg.KeyBackendConfigs()["tpm2"], "use_simulator")
	assert.Contains(t, logs.String(), "config key "+ignoredSimulatorEnv+" is ignored")
}

// TestLoad_NoSimulatorKeyNoWarning verifies a file without the old keys logs
// no simulator warning.
func TestLoad_NoSimulatorKeyNoWarning(t *testing.T) {
	logs := captureWarnings(t)
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte("backend:\n  tpm2:\n    device: /dev/tpmrm0\n"), 0o600))

	_, err := LoadFromPath(path)
	require.NoError(t, err)
	assert.NotContains(t, logs.String(), "simulator")
}
