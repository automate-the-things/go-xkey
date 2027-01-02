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
	"fmt"
	"io"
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

// migrateExistingData is migrateLockedData for a data directory that nothing
// replaces: the locked directory is the one that is at the path now. Without one,
// the migration itself reports that.
func migrateExistingData(out io.Writer, vol migrateVolume, container, passphrase string) error {
	locked, err := os.Open(vol.GetMountPoint())
	if errors.Is(err, os.ErrNotExist) {
		return migrateLockedData(out, vol, nil, container, passphrase)
	}
	if err != nil {
		return err
	}
	return errors.Join(migrateLockedData(out, vol, locked, container, passphrase), locked.Close())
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

// newFreeSeal is a waitingSeal without a running write, for a data directory that
// does not exist yet. The directory is given with --mount-point: the command
// creates the default one when it resolves the home.
func newFreeSeal(t *testing.T, limit time.Duration) *waitingSeal {
	t.Helper()
	m := newWaitingSeal(t, limit)
	require.NoError(t, m.writing.Close())
	m.dataDir = filepath.Join(t.TempDir(), "data")
	m.container = filepath.Join(t.TempDir(), "xkey.luks")
	sealMountPoint, sealPath = m.dataDir, m.container
	return m
}

// typePassphrase gives the command a passphrase and its confirmation, and calls
// between after the first of the two. That line is larger than a pipe holds, so
// its write ends only when the command reads the passphrase: what the command
// does before that is done when between runs.
func typePassphrase(t *testing.T, between func()) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	setVar(t, &os.Stdin, r)

	line := strings.Repeat("p", 1<<20) + "\n"
	typed := make(chan struct{})
	go func() {
		defer close(typed)
		defer func() { assert.NoError(t, w.Close()) }()
		if _, err := w.WriteString(line); !assert.NoError(t, err, "the command did not read the passphrase") {
			return
		}
		between()
		_, err := w.WriteString(line)
		assert.NoError(t, err)
	}()
	t.Cleanup(func() {
		assert.NoError(t, r.Close())
		<-typed
	})
}

// TestSeal_DataSavedDuringThePassphrase has a home without data that gets a file
// while the passphrase is typed.
func TestSeal_DataSavedDuringThePassphrase(t *testing.T) {
	for name, prepare := range map[string]func(dir string) error{
		"empty":   func(dir string) error { return os.Mkdir(dir, 0o700) },
		"missing": func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			require.NoError(t, prepare(m.dataDir))
			late := filepath.Join(m.dataDir, "late")
			typePassphrase(t, func() {
				assert.NoError(t, os.MkdirAll(m.dataDir, 0o700))
				assert.NoError(t, os.WriteFile(late, []byte("late secret"), 0o600))
			})

			out, err := m.run(t.Context(), nil)
			require.NoError(t, err)

			assert.Contains(t, out, "Data migration complete.")
			assert.Equal(t, map[string]string{"late": "late secret"}, filesBelow(t, m.files))
			assert.NoFileExists(t, late, "the volume would hide the file")
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_SourceIsNoReadableDirectory has something at the path of the home
// that no user can read as a directory.
func TestSeal_SourceIsNoReadableDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		put    func(path string) error
		want   error
		suffix string // of the path that the command gets
	}{
		"file":       {func(path string) error { return os.WriteFile(path, []byte("a file"), 0o600) }, unix.ENOTDIR, ""},
		"named pipe": {func(path string) error { return unix.Mkfifo(path, 0o600) }, unix.ENOTDIR, ""},
		"link without target": {
			func(path string) error { return os.Symlink(path+".missing", path) }, unix.ENOTDIR, "",
		},
		"link without target, slash at the end": {
			func(path string) error { return os.Symlink(path+".missing", path) }, unix.ENOTDIR, "/",
		},
		"link without target, slashes at the end": {
			func(path string) error { return os.Symlink(path+".missing", path) }, unix.ENOTDIR, "//",
		},
		"link to itself": {func(path string) error { return os.Symlink(path, path) }, unix.ELOOP, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			require.NoError(t, tc.put(m.dataDir))
			sealMountPoint += tc.suffix

			_, err := m.run(t.Context(), func() { t.Error("the command waits") })

			var sealErr *SealError
			require.ErrorAs(t, err, &sealErr)
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, m.host.calls)
			assert.NoFileExists(t, m.container)
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_HomeWithoutData checks the whole output for a home that never had
// data: it says nothing about data or a migration.
func TestSeal_HomeWithoutData(t *testing.T) {
	for name, prepare := range map[string]func(dir string) error{
		"empty":   func(dir string) error { return os.Mkdir(dir, 0o700) },
		"missing": func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			require.NoError(t, prepare(m.dataDir))

			out, err := m.run(t.Context(), nil)
			require.NoError(t, err)

			assert.Equal(t, "Creating encrypted volume at "+m.container+"...\n"+
				"\nEncrypted storage created successfully!\n"+
				"  LUKS file: "+m.container+"\n"+
				"  Mount point: "+m.dataDir+"\n"+
				"\nUse 'xkey luks2 unseal' to unlock the encrypted storage.\n", out)
			assert.Equal(t, []string{"create xkey.luks"}, m.host.calls)
			assert.FileExists(t, m.container)
			m.requireNoStaging(t)
		})
	}
}

// requireLocked checks that nothing can be saved to dir under its shared lock.
func requireLocked(t *testing.T, dir, when string) {
	t.Helper()
	saving, err := datadir.Shared(dir)
	if !assert.ErrorIs(t, err, datadir.ErrLocked, when) && err == nil {
		assert.NoError(t, saving.Close())
	}
}

// requireFree checks that dir is there and that no command holds its lock.
func requireFree(t *testing.T, dir string) {
	t.Helper()
	after, err := datadir.ExclusiveContext(t.Context(), dir, func() { t.Error("the command left its lock") })
	require.NoError(t, err)
	require.NoError(t, after.Close())
}

// TestSeal_MissingDirectoryIsLockedForTheCreation has no data directory: the
// command creates it as an unlock does, and holds its lock for the creation.
func TestSeal_MissingDirectoryIsLockedForTheCreation(t *testing.T) {
	for name, below := range map[string]string{
		"missing":                 "",
		"slash at the end":        "/",
		"missing with its parent": "/deep/er",
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			m.dataDir += below
			sealMountPoint = m.dataDir
			m.host.before = func(call string) { requireLocked(t, m.dataDir, call) }

			_, err := m.run(t.Context(), func() { t.Error("the command waits") })
			require.NoError(t, err)

			assert.Equal(t, []string{"create xkey.luks"}, m.host.calls)
			info, err := os.Stat(m.dataDir)
			require.NoError(t, err)
			assert.Equal(t, os.ModeDir|0o700, info.Mode())
			requireFree(t, m.dataDir)
		})
	}
}

// atEachWait is a context that calls hook when a wait for the lock starts: each
// one derives its own context, and that asks for Done.
type atEachWait struct {
	context.Context
	hook func()
}

func (c atEachWait) Done() <-chan struct{} {
	c.hook()
	return c.Context.Done()
}

// TestSeal_DataSavedBeforeTheNewDirectoryIsLocked saves a file to the directory
// that the command created, before the command has its lock.
func TestSeal_DataSavedBeforeTheNewDirectoryIsLocked(t *testing.T) {
	m := newFreeSeal(t, time.Minute)
	late := filepath.Join(m.dataDir, "late")
	saved := false
	ctx := atEachWait{t.Context(), func() {
		if _, err := os.Stat(m.dataDir); err == nil && !saved {
			saved = true
			writeTestFile(t, late, "late secret")
		}
	}}

	out, err := m.run(ctx, nil)
	require.NoError(t, err)

	require.True(t, saved, "the command did not create the directory before the lock")
	assert.Contains(t, out, "Data migration complete.")
	assert.Equal(t, map[string]string{"late": "late secret"}, filesBelow(t, m.files))
	assert.NoFileExists(t, late, "the volume would hide the file")
	m.requireNoStaging(t)
}

// TestSeal_FailedCreationLeavesNoNewDirectory fails the creation of the volume:
// only what the command created goes, and only when it is empty.
func TestSeal_FailedCreationLeavesNoNewDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		existing string // what is there before, below the parent of the home
		saved    bool   // a file is saved without a lock during the creation
		want     string // the deepest directory that stays
	}{
		"missing":            {"", false, ""},
		"parent is there":    {"new", false, "new"},
		"directory is there": {"new/data", false, "new/data"},
		"file saved":         {"", true, "new/data"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			parent := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(parent, tc.existing), 0o700))
			m.dataDir = filepath.Join(parent, "new", "data")
			sealMountPoint = m.dataDir
			m.host.fail["create xkey.luks"] = errC704cHost
			wantFiles := map[string]string{}
			m.host.before = func(string) {
				if tc.saved {
					writeTestFile(t, filepath.Join(m.dataDir, "late"), "late secret")
					wantFiles["new/data/late"] = "late secret"
				}
			}

			_, err := m.run(t.Context(), nil)

			c704cRequireOp(t, err, "create_volume")
			assert.Equal(t, wantFiles, filesBelow(t, parent))
			deepest := ""
			for _, dir := range []string{"new", "new/data"} {
				if _, err := os.Stat(filepath.Join(parent, dir)); err == nil {
					deepest = dir
				}
			}
			assert.Equal(t, tc.want, deepest)
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_FailedCreationLeavesAReplacement has another process change what the
// command created before the creation of the volume fails: an empty directory
// that it put there stays, and what the command created goes.
func TestSeal_FailedCreationLeavesAReplacement(t *testing.T) {
	// The file system may give the identity of the removed directory to the new one.
	replace := func(dir string) error {
		return errors.Join(os.RemoveAll(dir), os.Mkdir(dir, 0o700))
	}
	for name, tc := range map[string]struct {
		change  func(dir string) error
		changed string   // below the parent of the home
		want    []string // what stays there
	}{
		"nothing replaced":  {func(string) error { return nil }, "new/data", nil},
		"replaced":          {replace, "new/data", []string{"new", "new/data"}},
		"parent replaced":   {replace, "new", []string{"new"}},
		"directory removed": {os.Remove, "new/data", nil},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			parent := t.TempDir()
			m.dataDir = filepath.Join(parent, "new", "data")
			sealMountPoint = m.dataDir
			m.host.fail["create xkey.luks"] = errC704cHost
			m.host.before = func(string) { assert.NoError(t, tc.change(filepath.Join(parent, tc.changed))) }

			_, err := m.run(t.Context(), nil)

			c704cRequireOp(t, err, "create_volume")
			var left []string
			for _, dir := range []string{"new", "new/data"} {
				if _, err := os.Stat(filepath.Join(parent, dir)); err == nil {
					left = append(left, dir)
				}
			}
			assert.Equal(t, tc.want, left)
		})
	}
}

// TestSeal_UnsealHoldsTheLockUntilTheMount checks at each step of the volume, the
// last unlock too, that nothing can be saved to the directory that it hides.
func TestSeal_UnsealHoldsTheLockUntilTheMount(t *testing.T) {
	withoutData := []string{"create xkey.luks", "unlock xkey.luks"}
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, m *waitingSeal)
		calls   []string
	}{
		"missing": {func(*testing.T, *waitingSeal) {}, withoutData},
		"empty": {func(t *testing.T, m *waitingSeal) {
			require.NoError(t, os.Mkdir(m.dataDir, 0o700))
		}, withoutData},
		"data and the container": {func(t *testing.T, m *waitingSeal) {
			require.NoError(t, os.Mkdir(m.dataDir, 0o700))
			writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
			sealPath = filepath.Join(m.dataDir, "xkey.luks")
		}, []string{"create xkey.luks", "unlock xkey.luks", "copy xkey.luks", "lock xkey.luks", "unlock xkey.luks"}},
	} {
		for _, fails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, unlock fails %t", name, fails), func(t *testing.T) {
				m := newFreeSeal(t, time.Minute)
				tc.prepare(t, m)
				sealUnseal = true
				// This host mounts nothing over the directory, so the path stays
				// the directory.
				host := c704cLUKS(t)
				host.before = func(call string) { requireLocked(t, m.dataDir, call) }
				if fails {
					last := strings.Count(strings.Join(tc.calls, "\n"), "unlock")
					host.fail[fmt.Sprintf("unlock xkey.luks#%d", last)] = errC704cHost
				}

				out, err := m.run(t.Context(), func() { t.Error("the command waits") })

				if fails {
					c704cRequireOp(t, err, "unseal_after_create")
				} else {
					require.NoError(t, err)
					assert.Contains(t, out, "Volume is unlocked and mounted.")
				}
				assert.Equal(t, tc.calls, host.calls)
				requireFree(t, m.dataDir)
				m.requireNoStaging(t)
			})
		}
	}
}

// TestSeal_MigrationKeepsTheLockedDirectory migrates data with the container
// outside the data directory. The directory at the path stays the locked one, so
// nothing is saved to it before the volume is mounted over it.
func TestSeal_MigrationKeepsTheLockedDirectory(t *testing.T) {
	calls := []string{"create xkey.luks", "unlock xkey.luks", "copy xkey.luks", "lock xkey.luks"}
	for _, unseal := range []bool{false, true} {
		t.Run(fmt.Sprintf("unseal %t", unseal), func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			require.NoError(t, os.Mkdir(m.dataDir, 0o700))
			writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
			before, err := os.Stat(m.dataDir)
			require.NoError(t, err)
			requireSameAndEmpty := func(when string) {
				now, err := os.Stat(m.dataDir)
				if assert.NoError(t, err, when) {
					assert.True(t, os.SameFile(before, now), "%s: another directory is at the path", when)
					assert.Empty(t, filesBelow(t, m.dataDir), when)
				}
			}
			sealUnseal = unseal
			// This host mounts nothing over the directory, so the path stays
			// the directory.
			host := c704cLUKS(t)
			host.before = func(call string) {
				requireLocked(t, m.dataDir, call)
				if len(host.calls) > len(calls) {
					requireSameAndEmpty("before the mount")
				}
			}

			out, err := m.run(t.Context(), func() { t.Error("the command waits") })
			require.NoError(t, err)

			want := calls
			if unseal {
				want = append(want[:len(want):len(want)], "unlock xkey.luks")
			}
			assert.Equal(t, want, host.calls)
			assert.Contains(t, out, "Data migration complete.")
			requireSameAndEmpty("after the command")
			requireFree(t, m.dataDir)
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_DirectoryGoneBeforeTheRemoval has another process remove the data
// directory after the copy: the lock is then not on the path, so the command
// fails and keeps its staging copy.
func TestSeal_DirectoryGoneBeforeTheRemoval(t *testing.T) {
	m := newFreeSeal(t, time.Minute)
	require.NoError(t, os.Mkdir(m.dataDir, 0o700))
	writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
	sealUnseal = true
	host := c704cLUKS(t)
	host.before = func(call string) {
		if call == "lock xkey.luks" {
			assert.NoError(t, os.RemoveAll(m.dataDir))
		}
	}

	out, err := m.run(t.Context(), nil)

	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "remove_original", sealErr.Operation)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, []string{"create xkey.luks", "unlock xkey.luks", "copy xkey.luks", "lock xkey.luks"}, host.calls)
	staged := extractStagingPath(t, out)
	assert.Equal(t, m.staging, filepath.Dir(staged))
	assert.Equal(t, map[string]string{"data.db": "data"}, filesBelow(t, staged))
}

// replaceDir moves dir away and puts a new directory with the file "other" at the
// path, as another process can do.
func replaceDir(t *testing.T, dir string) {
	t.Helper()
	assert.NoError(t, os.Rename(dir, dir+".old"))
	assert.NoError(t, os.Mkdir(dir, 0o700))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("other data"), 0o600))
}

// requireMigrationKeptTheStaging checks that the command failed at the removal of
// the data, did not mount the volume again, and named its staging copy.
func requireMigrationKeptTheStaging(t *testing.T, m *waitingSeal, host *c704cLUKSHost, out string, err error) {
	t.Helper()
	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "remove_original", sealErr.Operation)
	assert.Equal(t, []string{"create xkey.luks", "unlock xkey.luks", "copy xkey.luks", "lock xkey.luks"}, host.calls)
	assert.NotContains(t, out, "Data migration complete.")
	staged := extractStagingPath(t, out)
	assert.Equal(t, m.staging, filepath.Dir(staged))
	assert.Equal(t, map[string]string{"data.db": "data"}, filesBelow(t, staged))
}

// TestSeal_DirectoryReplacedBeforeTheRemoval has another process replace the data
// directory after the copy: the new one keeps its files.
func TestSeal_DirectoryReplacedBeforeTheRemoval(t *testing.T) {
	m := newFreeSeal(t, time.Minute)
	require.NoError(t, os.Mkdir(m.dataDir, 0o700))
	writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
	sealUnseal = true
	host := c704cLUKS(t)
	host.before = func(call string) {
		if call == "lock xkey.luks" {
			replaceDir(t, m.dataDir)
		}
	}

	out, err := m.run(t.Context(), nil)

	require.ErrorIs(t, err, datadir.ErrReplaced)
	requireMigrationKeptTheStaging(t, m, host, out, err)
	assert.Equal(t, map[string]string{"other": "other data"}, filesBelow(t, m.dataDir))
	assert.Equal(t, map[string]string{"data.db": "data"}, filesBelow(t, m.dataDir+".old"))
}

// TestSeal_DirectoryLostDuringTheRemoval has another process remove or replace
// the locked directory before the removal of the data has ended.
func TestSeal_DirectoryLostDuringTheRemoval(t *testing.T) {
	for name, tc := range map[string]struct {
		lose func(t *testing.T, dir string)
		want error
	}{
		"removed":  {func(t *testing.T, dir string) { assert.NoError(t, os.RemoveAll(dir)) }, os.ErrNotExist},
		"replaced": {replaceDir, datadir.ErrReplaced},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			require.NoError(t, os.Mkdir(m.dataDir, 0o700))
			writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
			sealUnseal = true
			host := c704cLUKS(t)
			setVar(t, &emptyDirFn, func(dir, container string, locked *os.File) error {
				err := luks.EmptyDirExcept(dir, container, locked)
				tc.lose(t, dir)
				return err
			})

			out, err := m.run(t.Context(), nil)

			require.ErrorIs(t, err, tc.want)
			requireMigrationKeptTheStaging(t, m, host, out, err)
		})
	}
}

// TestSeal_DirectoryReplacedBeforeTheMount has another process replace a data
// directory without data: the volume would hide the files of the new one.
func TestSeal_DirectoryReplacedBeforeTheMount(t *testing.T) {
	m := newFreeSeal(t, time.Minute)
	sealUnseal = true
	host := c704cLUKS(t)
	host.before = func(string) { replaceDir(t, m.dataDir) }

	out, err := m.run(t.Context(), nil)

	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "unseal_after_create", sealErr.Operation)
	require.ErrorIs(t, err, datadir.ErrReplaced)
	assert.Equal(t, []string{"create xkey.luks"}, host.calls)
	assert.NotContains(t, out, "created successfully")
	assert.Equal(t, map[string]string{"other": "other data"}, filesBelow(t, m.dataDir))
}

// TestSeal_ContextEndedWithoutDirectory ends the command, or its wait, when there
// is no data directory: that is not a home without data that gets a volume.
func TestSeal_ContextEndedWithoutDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		limit    time.Duration
		canceled bool
		want     error
	}{
		"canceled":         {time.Minute, true, context.Canceled},
		"wait limit ended": {-time.Second, false, context.DeadlineExceeded},
	} {
		for _, hadData := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, had data %t", name, hadData), func(t *testing.T) {
				m := newFreeSeal(t, tc.limit)
				if hadData {
					require.NoError(t, os.Mkdir(m.dataDir, 0o700))
					writeTestFile(t, filepath.Join(m.dataDir, "data.db"), "data")
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				typePassphrase(t, func() {
					assert.NoError(t, os.RemoveAll(m.dataDir))
					if tc.canceled {
						cancel()
					}
				})

				_, err := m.run(ctx, func() { t.Error("the command waits") })

				var sealErr *SealError
				require.ErrorAs(t, err, &sealErr)
				assert.Equal(t, "lock_source", sealErr.Operation)
				require.ErrorIs(t, err, tc.want)
				assert.ErrorContains(t, err, "no volume was created and no data was moved")
				assert.Empty(t, m.host.calls)
				assert.NoFileExists(t, m.container)
				m.requireNoStaging(t)
			})
		}
	}
}

// TestSeal_DirectoryRemovedAtEachTry has another process remove the data
// directory each time before the command has its lock: the command ends, and
// leaves nothing that it created.
func TestSeal_DirectoryRemovedAtEachTry(t *testing.T) {
	const never = 100 // a removal that a command with a limit does not reach
	for name, tc := range map[string]struct {
		removed  string // below the parent of the home
		cancelAt int    // the removal at which the context ends
		stays    bool   // the last directory is not removed
		want     error
	}{
		"directory":                             {"new/data", never, false, os.ErrNotExist},
		"directory and its parent":              {"new", never, false, os.ErrNotExist},
		"context ends":                          {"new/data", 2, false, context.Canceled},
		"context ends, parent removed":          {"new", 2, false, context.Canceled},
		"context ends with the directory there": {"new/data", 2, true, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, time.Minute)
			parent := t.TempDir()
			m.dataDir = filepath.Join(parent, "new", "data")
			sealMountPoint = m.dataDir
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			removals := 0
			hook := func() {
				if _, err := os.Stat(m.dataDir); err != nil || ctx.Err() != nil {
					return
				}
				removals++
				if removals == tc.cancelAt {
					cancel()
					if tc.stays {
						return
					}
				}
				assert.NoError(t, os.RemoveAll(filepath.Join(parent, tc.removed)))
			}

			_, err := m.run(atEachWait{ctx, hook}, func() { t.Error("the command waits") })

			var sealErr *SealError
			require.ErrorAs(t, err, &sealErr)
			assert.Equal(t, "lock_source", sealErr.Operation)
			require.ErrorIs(t, err, tc.want)
			assert.ErrorContains(t, err, m.dataDir)
			assert.ErrorContains(t, err, "no volume was created and no data was moved")
			assert.Greater(t, removals, 1, "the command must try again")
			assert.Less(t, removals, never, "the command must end by itself")
			assert.Empty(t, m.host.calls)
			assert.NoFileExists(t, m.container)
			left, err := os.ReadDir(parent)
			require.NoError(t, err)
			assert.Empty(t, left, "a directory that the command created is left")
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_DirectoryReplacedAtEachTry has a write in a new directory at the path
// at each try: the lock that the command waited for is then on the old one.
func TestSeal_DirectoryReplacedAtEachTry(t *testing.T) {
	for name, tc := range map[string]struct {
		replacements int // the directory is removed at the tries after them
		want         error
		message      string
	}{
		"replaced":            {sealLockTries, datadir.ErrReplaced, "was replaced by another directory at each of 5 tries"},
		"replaced, then gone": {2, os.ErrNotExist, "was gone or replaced by another directory at each of 5 tries"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newFreeSeal(t, 5*time.Second)
			require.NoError(t, os.Mkdir(m.dataDir, 0o700))
			writing, err := datadir.Shared(m.dataDir)
			require.NoError(t, err)
			defer func() { assert.NoError(t, writing.Close()) }()

			replaced := 0
			onWait := func() {
				replaced++
				old := writing
				assert.NoError(t, os.Rename(m.dataDir, fmt.Sprintf("%s.old%d", m.dataDir, replaced)))
				assert.NoError(t, os.Mkdir(m.dataDir, 0o700))
				var err error
				writing, err = datadir.Shared(m.dataDir)
				assert.NoError(t, err)
				assert.NoError(t, old.Close())
			}
			ctx := atEachWait{t.Context(), func() {
				if replaced == tc.replacements {
					assert.NoError(t, os.RemoveAll(m.dataDir))
				}
			}}

			out, err := m.run(ctx, onWait)

			var sealErr *SealError
			require.ErrorAs(t, err, &sealErr)
			assert.Equal(t, "lock_source", sealErr.Operation)
			require.ErrorIs(t, err, tc.want)
			assert.ErrorContains(t, err, m.dataDir+" "+tc.message)
			assert.ErrorContains(t, err, "no volume was created and no data was moved")
			assert.NotContains(t, err.Error(), "a write to")
			assert.Equal(t, tc.replacements, replaced)
			assert.Equal(t, tc.replacements, strings.Count(out, waitingLine), "output: %q", out)
			assert.Empty(t, m.host.calls)
			assert.NoFileExists(t, m.container)
			m.requireNoStaging(t)
		})
	}
}

// TestSeal_LinkToAnotherDirectoryDuringTheWait has the path be a link that leads
// to another directory after the wait: the command goes on with that one.
func TestSeal_LinkToAnotherDirectoryDuringTheWait(t *testing.T) {
	m := newFreeSeal(t, time.Minute)
	first, second := t.TempDir(), t.TempDir()
	require.NoError(t, os.Symlink(first, m.dataDir))
	writing, err := datadir.Shared(m.dataDir)
	require.NoError(t, err)
	m.host.before = func(call string) { requireLocked(t, second, call) }

	_, err = m.run(t.Context(), func() {
		assert.NoError(t, errors.Join(os.Remove(m.dataDir), os.Symlink(second, m.dataDir), writing.Close()))
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"create xkey.luks"}, m.host.calls)
}
