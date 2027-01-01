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
	"bytes"
	"context"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSecretServiceUnlockFunc_FlagPassword exercises the closure without
// ever reaching its interactive-terminal fallback: a non-empty
// XKEY_BARRIER_PASSWORD resolves before readBarrierPassword is consulted, so
// this never touches os.Stdin.
func TestSecretServiceUnlockFunc_FlagPassword(t *testing.T) {
	cmd := newSecretServicePasswordTestCmd()
	t.Setenv("XKEY_BARRIER_PASSWORD", "unlock-me")
	var buf bytes.Buffer
	cmd.SetOut(&buf)

	unlock := secretServiceUnlockFunc(cmd)
	creds, err := unlock(context.Background())
	require.NoError(t, err)
	require.NotNil(t, creds)
	require.Empty(t, buf.String(), "a pre-resolved password must never print an interactive prompt")
}

func TestSecretServiceUnlockFunc_FileReadFailurePropagates(t *testing.T) {
	cmd := newSecretServicePasswordTestCmd()
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "barrier-password-file", filepath.Join(t.TempDir(), "missing.txt")))

	unlock := secretServiceUnlockFunc(cmd)
	_, err := unlock(context.Background())
	require.ErrorIs(t, err, ErrSecretServiceUnlockFailed)
}

// serveWithPasswordFile runs the command on an initialized barrier until
// SIGTERM, with --barrier-password-file set to path unless that is empty. It
// returns the output and the warnings the command logged itself.
func serveWithPasswordFile(t *testing.T, path string) (string, []string) {
	t.Helper()
	bus, _ := c704cSecretService(t, "")
	cmd := newSecretServicePasswordTestCmd()
	if path != "" {
		require.NoError(t, setFlagForTest(t, cmd.Flags(), "barrier-password-file", path))
	}
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetContext(t.Context())

	// slog.SetDefault also redirects the standard logger, and setting the old
	// default again does not undo that. This cleanup runs after the one of
	// captureDefaultLog.
	writer, flags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	logs := captureDefaultLog(t)

	out, err := c704cServeUntilSIGTERM(t, func() (string, error) {
		err := runSecretService(cmd, nil)
		return buf.String(), err
	})
	require.NoError(t, err)
	require.True(t, bus.started)

	var warnings []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "secret-service: ") {
			warnings = append(warnings, line)
		}
	}
	return out, warnings
}

func TestRunSecretService_UnreadablePasswordFileIsLogged(t *testing.T) {
	out, warnings := serveWithPasswordFile(t, filepath.Join(t.TempDir(), "missing.txt"))

	assert.Contains(t, out, "Sealed: true")
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "starting sealed")
	assert.Contains(t, warnings[0], "missing.txt")
	assert.Contains(t, warnings[0], "no such file or directory")
}

func TestRunSecretService_NoPasswordLogsNoWarning(t *testing.T) {
	out, warnings := serveWithPasswordFile(t, "")

	assert.Contains(t, out, "Sealed: true")
	assert.Empty(t, warnings)
}
