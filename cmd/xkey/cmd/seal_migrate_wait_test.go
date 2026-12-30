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
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
)

// waitingLine is the start of the line that reports the wait for a write.
const waitingLine = "Waiting up to "

// waitWriter keeps the output of a command and calls onWait when the command
// says that it waits.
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

// waitingSeal is a `luks2 seal` of a home with plaintext files while a write to
// that home runs. The container is in the home, as it is by default.
type waitingSeal struct {
	dataDir   string
	staging   string // the folder that holds the temporary folders
	container string
	files     string   // where the files of the locked volume are
	writing   *os.File // holds the shared lock
	host      *c704cLUKSHost
}

func newWaitingSeal(t *testing.T, limit time.Duration) *waitingSeal {
	t.Helper()
	root, host, files := mountingHome(t)
	m := &waitingSeal{
		dataDir: root, staging: t.TempDir(), container: filepath.Join(root, "xkey.luks"), files: files, host: host,
	}
	t.Setenv("TMPDIR", m.staging)
	pipeStdin(t, "pw\npw\n")

	writing, err := datadir.Shared(m.dataDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writing.Close() })
	m.writing = writing

	setVar(t, &sealWaitLimit, limit)
	return m
}

// run runs the command with ctx and calls onWait when it says that it waits.
func (m *waitingSeal) run(ctx context.Context, onWait func()) (string, error) {
	out := &waitWriter{onWait: onWait}
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetOut(out)
	err := runSeal(cmd, nil)
	return out.String(), err
}

// requireNothingDone checks that the command created, moved and left nothing.
func (m *waitingSeal) requireNothingDone(t *testing.T) {
	t.Helper()
	assert.Empty(t, m.host.calls, "the volume must be neither created nor unlocked")
	assert.Equal(t, plaintextFiles, filesBelow(t, m.dataDir), "the source must be as before, with no container")
	m.requireNoStaging(t)
	require.NoError(t, m.writing.Close())
	after, err := datadir.ExclusiveContext(t.Context(), m.dataDir, func() { t.Error("the command left its lock") })
	require.NoError(t, err)
	require.NoError(t, after.Close())
}

func (m *waitingSeal) requireNoStaging(t *testing.T) {
	t.Helper()
	left, err := os.ReadDir(m.staging)
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary folder may be left")
}

func TestSeal_StopsAtTheWaitLimit(t *testing.T) {
	m := newWaitingSeal(t, 250*time.Millisecond)

	out, err := m.run(t.Context(), nil)

	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "lock_source", sealErr.Operation)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.ErrorContains(t, err, "no volume was created and no data was moved")
	assert.ErrorContains(t, err, "close the xkey app or let its import end")
	assert.ErrorContains(t, err, "run the command again")
	assert.NotContains(t, err.Error(), "delete")
	assert.NotContains(t, err.Error(), m.container)
	assert.Equal(t, 1, strings.Count(out, waitingLine), "output: %q", out)
	m.requireNothingDone(t)
}

func TestSeal_GoesOnAfterTheWrite(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)

	out, err := m.run(t.Context(), func() {
		writeTestFile(t, filepath.Join(m.dataDir, "late"), "late secret")
		assert.NoError(t, m.writing.Close())
	})
	require.NoError(t, err)

	assert.Equal(t, 1, strings.Count(out, waitingLine), "output: %q", out)
	assert.Contains(t, out, "Data migration complete.")
	sealed := filesBelow(t, m.files)
	assert.Equal(t, "late secret", sealed["late"])
	delete(sealed, "late")
	assert.Equal(t, plaintextFiles, sealed)
	assert.Equal(t, map[string]string{"xkey.luks": "c704c new container"}, filesBelow(t, m.dataDir))
	m.requireNoStaging(t)
}

// TestSeal_LocksTheSourceFromBeforeTheCreation checks at each step of the
// volume, the creation first, that nothing can be saved to the source.
func TestSeal_LocksTheSourceFromBeforeTheCreation(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)
	// This host mounts nothing over the source, so the path stays the source.
	host := c704cLUKS(t)
	host.before = func(name string) {
		saving, err := datadir.Shared(m.dataDir)
		if !assert.ErrorIs(t, err, datadir.ErrLocked, name) && err == nil {
			assert.NoError(t, saving.Close())
		}
	}

	_, err := m.run(t.Context(), func() { assert.NoError(t, m.writing.Close()) })
	require.NoError(t, err)

	assert.Equal(t, []string{"create xkey.luks", "unlock xkey.luks", "copy xkey.luks", "lock xkey.luks"}, host.calls)
	after, err := datadir.Shared(m.dataDir)
	require.NoError(t, err, "the lock ends with the command")
	require.NoError(t, after.Close())
}

func TestSeal_WaitStopsWithTheCommandContext(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	_, err := m.run(ctx, cancel)

	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, "no volume was created and no data was moved")
	assert.NotContains(t, err.Error(), "run the command again")
	m.requireNothingDone(t)
}

func TestSeal_SignalEndsTheWait(t *testing.T) {
	for _, sig := range []unix.Signal{unix.SIGINT, unix.SIGTERM} {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			m := newWaitingSeal(t, 10*time.Second)
			// The test process survives the signal even if the command does
			// not handle it.
			guard := make(chan os.Signal, 1)
			signal.Notify(guard, sig)
			defer signal.Stop(guard)

			_, err := m.run(t.Context(), func() { assert.NoError(t, unix.Kill(os.Getpid(), sig)) })

			require.ErrorIs(t, err, context.Canceled)
			assert.ErrorContains(t, err, sig.String())
			assert.ErrorContains(t, err, "no volume was created and no data was moved")
			m.requireNothingDone(t)
		})
	}
}

// signalledSealEnv makes TestSeal_SignalKillsFromTheCreationOn the process that
// is killed.
const signalledSealEnv = "XKEY_TEST_SIGNALLED_SEAL"

// TestSeal_SignalKillsFromTheCreationOn runs itself as another process, which
// waits for the lock, takes it, and gets a signal when it creates the volume. The
// signal is SIGTERM: a process that a shell started in the background ignores
// SIGINT.
func TestSeal_SignalKillsFromTheCreationOn(t *testing.T) {
	if os.Getenv(signalledSealEnv) != "" {
		m := newWaitingSeal(t, time.Minute)
		m.host.before = func(string) {
			assert.NoError(t, unix.Kill(os.Getpid(), unix.SIGTERM))
			time.Sleep(time.Minute) // the signal ends the process here
		}
		_, err := m.run(t.Context(), func() { assert.NoError(t, m.writing.Close()) })
		t.Fatalf("the signal did not end the process: %v", err)
	}

	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), signalledSealEnv+"=1", "TMPDIR="+t.TempDir())
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "output: %s", out)
	status, ok := exit.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, status.Signaled(), "status %v, output: %s", exit, out)
	assert.Equal(t, syscall.SIGTERM, status.Signal())
}

// TestSeal_ContainerCreatedDuringTheWait has another command create the
// container while this one waits.
func TestSeal_ContainerCreatedDuringTheWait(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)

	_, err := m.run(t.Context(), func() {
		writeTestFile(t, m.container, "the other container")
		assert.NoError(t, m.writing.Close())
	})

	require.ErrorIs(t, err, luks.ErrVolumeAlreadyExists)
	assert.Empty(t, m.host.calls)
	found := filesBelow(t, m.dataDir)
	assert.Equal(t, "the other container", found["xkey.luks"])
	delete(found, "xkey.luks")
	assert.Equal(t, plaintextFiles, found)
	m.requireNoStaging(t)
}

// TestSeal_DataGoneAfterTheWait has another command take the data away while
// this one waits: the volume is created as for a home that never had data.
func TestSeal_DataGoneAfterTheWait(t *testing.T) {
	for name, replace := range map[string]func(dir string) error{
		"empty":   func(dir string) error { return os.Mkdir(dir, 0o700) },
		"removed": func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := newWaitingSeal(t, time.Minute)
			sealPath = filepath.Join(t.TempDir(), "xkey.luks")
			moved := filepath.Join(t.TempDir(), "moved")

			out, err := m.run(t.Context(), func() {
				assert.NoError(t, errors.Join(os.Rename(m.dataDir, moved), replace(m.dataDir), m.writing.Close()))
			})
			require.NoError(t, err)

			assert.Equal(t, []string{"create xkey.luks"}, m.host.calls)
			assert.FileExists(t, sealPath)
			assert.Contains(t, out, "No data is left in "+m.dataDir)
			assert.NotContains(t, out, "Data migration complete.")
			assert.Equal(t, plaintextFiles, filesBelow(t, moved))
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_SourceUnreadableAfterTheWait has a file at the path of the source
// after the wait: that is not a home without data, so nothing is created.
func TestSeal_SourceUnreadableAfterTheWait(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)
	sealPath = filepath.Join(t.TempDir(), "xkey.luks")
	moved := filepath.Join(t.TempDir(), "moved")

	_, err := m.run(t.Context(), func() {
		assert.NoError(t, os.Rename(m.dataDir, moved))
		writeTestFile(t, m.dataDir, "a file")
		assert.NoError(t, m.writing.Close())
	})

	require.ErrorIs(t, err, unix.ENOTDIR)
	assert.Empty(t, m.host.calls)
	assert.NoFileExists(t, sealPath)
	assert.Equal(t, plaintextFiles, filesBelow(t, moved))
	m.requireNoStaging(t)
}

// TestSeal_SkipMigrateTakesNoLock creates the volume while a write runs.
func TestSeal_SkipMigrateTakesNoLock(t *testing.T) {
	m := newWaitingSeal(t, time.Minute)
	sealSkipMigrate = true

	out, err := m.run(t.Context(), func() { t.Error("the command waits") })
	require.NoError(t, err)

	assert.Equal(t, []string{"create xkey.luks"}, m.host.calls)
	assert.NotContains(t, out, waitingLine)
	found := filesBelow(t, m.dataDir)
	delete(found, "xkey.luks")
	assert.Equal(t, plaintextFiles, found)
}
