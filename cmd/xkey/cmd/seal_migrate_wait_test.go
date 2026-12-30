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

//go:build unix

package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/datadir"
)

// waitingLine is the start of the line that reports the wait for a write.
const waitingLine = "Waiting up to "

// waitWriter keeps the output of a migration and calls onWait when the
// migration says that it waits.
type waitWriter struct {
	bytes.Buffer
	onWait func()
}

func (w *waitWriter) Write(p []byte) (int, error) {
	if w.onWait != nil && bytes.Contains(p, []byte(waitingLine)) {
		w.onWait()
	}
	return w.Buffer.Write(p)
}

// waitingMigration is a migration of a directory with one secret while a write
// to that directory runs.
type waitingMigration struct {
	dataDir   string
	staging   string // the folder that holds the temporary folders
	container string
	writing   *os.File // holds the shared lock
	volume    *fakeMigrateVolume
}

func newWaitingMigration(t *testing.T, limit time.Duration) *waitingMigration {
	t.Helper()
	m := &waitingMigration{dataDir: t.TempDir(), staging: t.TempDir(), container: outsideContainer(t)}
	writeTestFile(t, filepath.Join(m.dataDir, "secret.txt"), "top secret")
	t.Setenv("TMPDIR", m.staging)

	writing, err := datadir.Shared(m.dataDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writing.Close() })
	m.writing = writing
	m.volume = &fakeMigrateVolume{mountPoint: m.dataDir}

	before := sealWaitLimit
	sealWaitLimit = limit
	t.Cleanup(func() { sealWaitLimit = before })
	return m
}

// requireUntouched checks that the migration changed nothing and left nothing.
func (m *waitingMigration) requireUntouched(t *testing.T) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(m.dataDir, "secret.txt"))
	require.NoError(t, err)
	assert.Equal(t, "top secret", string(content))
	assert.FileExists(t, m.container)
	assert.Zero(t, m.volume.unlockCalls)
	assert.Zero(t, m.volume.copyCalls)
	assert.Zero(t, m.volume.lockCalls)
	left, err := os.ReadDir(m.staging)
	require.NoError(t, err)
	assert.Empty(t, left, "the temporary folder must be removed")
}

func TestMigrateExistingData_StopsAtTheWaitLimit(t *testing.T) {
	m := newWaitingMigration(t, 250*time.Millisecond)

	var out bytes.Buffer
	err := migrateExistingData(t.Context(), &out, m.volume, m.container, "correct-horse")

	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "copy_to_temp", sealErr.Operation)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.ErrorContains(t, err, "close the xkey app or let its import end")
	assert.ErrorContains(t, err, m.container)
	assert.ErrorContains(t, err, "run the command again")
	assert.Equal(t, 1, strings.Count(out.String(), waitingLine), "output: %q", out.String())
	m.requireUntouched(t)
}

func TestMigrateExistingData_GoesOnAfterTheWrite(t *testing.T) {
	m := newWaitingMigration(t, time.Minute)
	out := &waitWriter{onWait: func() {
		writeTestFile(t, filepath.Join(m.dataDir, "late"), "late secret")
		assert.NoError(t, m.writing.Close())
	}}
	m.volume.copyFn = func(staged string) error {
		assert.FileExists(t, filepath.Join(staged, "late"))
		return nil
	}

	require.NoError(t, migrateExistingData(t.Context(), out, m.volume, m.container, "correct-horse"))

	assert.Equal(t, 1, strings.Count(out.String(), waitingLine), "output: %q", out.String())
	assert.Contains(t, out.String(), "Data migration complete.")
	assert.Equal(t, 1, m.volume.copyCalls)
	assert.NoDirExists(t, m.dataDir)
}

func TestMigrateExistingData_StopsWithItsContext(t *testing.T) {
	m := newWaitingMigration(t, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err := migrateExistingData(ctx, &waitWriter{onWait: cancel}, m.volume, m.container, "correct-horse")

	require.ErrorIs(t, err, context.Canceled)
	assert.NotContains(t, err.Error(), "run the command again")
	m.requireUntouched(t)
}
