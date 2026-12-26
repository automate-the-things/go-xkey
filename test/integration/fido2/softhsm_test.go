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

//go:build integration && linux && pkcs11

package fido2

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// softHSMConfEnv names the variable from which SoftHSM reads its config path.
const softHSMConfEnv = "SOFTHSM2_CONF"

// needTokenEnv makes TestMain fail when the tests wrote no token to the private
// store. Only TestSoftHSM_ProcessLeavesNothing sets it, for its child process.
const needTokenEnv = "XKEY_FIDO2_TEST_NEEDS_TOKEN"

// checkFIFOEnv selects the part of TestSoftHSM_ConfigCheckReportsFIFO that runs
// in its child process. Its value is not used.
const checkFIFOEnv = "XKEY_FIDO2_TEST_FIFO"

// softHSMLibraryEnv names the variable with which a caller selects a SoftHSM
// library that is not at one of softHSMLibraries.
const softHSMLibraryEnv = "SOFTHSM2_LIB"

// swapConfigEnv selects the part of TestSoftHSM_LoadsCheckedConfig that runs in
// its child process. Its value is not used, and never as a path: a variable that
// is left over in the environment must not lead to a change of any file.
const swapConfigEnv = "XKEY_FIDO2_TEST_SWAP_CONFIG"

// The lines with which the child process of TestSoftHSM_LoadsCheckedConfig says
// that its set-up is done, and the parent that it replaced the config.
const (
	setUpDoneLine  = "SoftHSM set-up done"
	configSwapLine = "SoftHSM config replaced"
)

// softHSMConfName is the name of the config in the private directory.
const softHSMConfName = "softhsm2.conf"

// tokenDirName is the name of the token directory in the private store.
const tokenDirName = "tokens"

// TestMain gives the whole package one SoftHSM store. The PKCS#11 module stays
// initialised until the process ends, so a directory that lasts for only one
// test would disappear while the module still uses it.
func TestMain(m *testing.M) {
	run := m.Run
	if os.Getenv(needTokenEnv) != "" {
		run = func() int { return runNeedingToken(m.Run) }
	}
	os.Exit(runWithSoftHSM(run, os.RemoveAll))
}

// runNeedingToken calls run and then checks that the private store holds a
// token, before the caller removes the store. It returns the exit code of run,
// or 1 if the tests passed but wrote no token.
func runNeedingToken(run func() int) int {
	if code := run(); code != 0 {
		return code
	}
	if err := checkTokenData(filepath.Dir(os.Getenv(softHSMConfEnv))); err != nil {
		fmt.Fprintln(os.Stderr, "SoftHSM store:", err)
		return 1
	}
	return 0
}

// errNoTokenData reports a store in which SoftHSM wrote no token.
var errNoTokenData = errors.New("the private store holds no token data")

// checkTokenData returns nil if the store in root holds a token that is not
// empty. SoftHSM keeps each token in a directory with a token.object file. The
// path of root is never read as a pattern, because the caller chooses it.
func checkTokenData(root string) error {
	tokenDir := filepath.Join(root, tokenDirName)
	entries, err := os.ReadDir(tokenDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		info, err := os.Stat(filepath.Join(tokenDir, entry.Name(), "token.object"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
	}
	return errNoTokenData
}

// runWithSoftHSM prepares the SoftHSM store, calls run and removes the store
// with remove. It returns the exit code of the process, which is not zero when
// the store could not be removed.
func runWithSoftHSM(run func() int, remove func(path string) error) (code int) {
	root, err := setUpSoftHSM()
	defer func() {
		if err := remove(root); err != nil {
			fmt.Fprintf(os.Stderr, "SoftHSM clean-up: failed to remove %s: %v\n", root, err)
			if code == 0 {
				code = 1
			}
		}
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "SoftHSM set-up:", err)
		return 1
	}
	return run()
}

// setUpSoftHSM points SOFTHSM2_CONF to a config in a new directory and returns
// that directory, which the caller must remove, also after an error. If
// SOFTHSM2_CONF already names a usable config, the new config is a copy of it,
// so SoftHSM opens what was checked and not what the path names later.
// Otherwise the new directory also holds an empty token directory.
func setUpSoftHSM() (string, error) {
	contents, unusable := readSoftHSMConfig(os.Getenv(softHSMConfEnv))

	root, err := os.MkdirTemp("", "xkey-fido2-softhsm-")
	if err != nil {
		return "", &WrappedError{Msg: "failed to create the SoftHSM directory", Err: err}
	}
	conf := filepath.Join(root, softHSMConfName)
	if unusable == nil {
		err = os.WriteFile(conf, contents, 0o600)
	} else {
		conf, err = writeSoftHSMConfig(root)
	}
	if err == nil {
		err = os.Setenv(softHSMConfEnv, conf)
	}
	if err != nil {
		return root, &WrappedError{Msg: "failed to configure SoftHSM", Err: err}
	}
	return root, nil
}

// errNotRegularFile reports a config path that names something else than a file.
var errNotRegularFile = errors.New("not a regular file")

// checkSoftHSMConfig returns nil if readSoftHSMConfig can read path.
func checkSoftHSMConfig(path string) error {
	_, err := readSoftHSMConfig(path)
	return err
}

// readSoftHSMConfig returns the contents of path, which must be a regular file.
// It opens the path once, without blocking, and looks at the type of what it
// opened, so a FIFO never blocks it, also not one that replaces a file during
// the check. The error does not name the path, which can be a value of the
// caller's environment.
func readSoftHSMConfig(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, withoutPath(err)
	}
	var contents []byte
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errNotRegularFile
	}
	if err == nil {
		contents, err = io.ReadAll(file)
	}
	return contents, withoutPath(errors.Join(err, file.Close()))
}

// withoutPath returns the cause of a file error, without the path. It returns
// every other error as it is.
func withoutPath(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// writeSoftHSMConfig creates a token directory and a SoftHSM config in root,
// and returns the path of the config.
func writeSoftHSMConfig(root string) (string, error) {
	tokenDir := filepath.Join(root, tokenDirName)
	if err := os.Mkdir(tokenDir, 0o700); err != nil {
		return "", err
	}
	conf := filepath.Join(root, softHSMConfName)
	contents := fmt.Sprintf(
		"directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n",
		tokenDir)
	return conf, os.WriteFile(conf, []byte(contents), 0o600)
}

// TestSoftHSM_PackageHasConfig checks that the tests of this package run with a
// readable SoftHSM config, whatever the set-up of the machine. The contents of
// a config that the caller owns are not checked.
func TestSoftHSM_PackageHasConfig(t *testing.T) {
	require.NoError(t, checkSoftHSMConfig(os.Getenv(softHSMConfEnv)))
}

// TestSoftHSM_CreatesPrivateStore covers a caller with no usable config.
func TestSoftHSM_CreatesPrivateStore(t *testing.T) {
	for name, value := range map[string]string{
		"unset":     "",
		"missing":   filepath.Join(t.TempDir(), "missing.conf"),
		"directory": t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			t.Setenv(softHSMConfEnv, value)

			code := runWithSoftHSM(func() int {
				conf := os.Getenv(softHSMConfEnv)
				root := filepath.Dir(conf)
				assert.Equal(t, tmp, filepath.Dir(root))

				contents, err := os.ReadFile(conf)
				assert.NoError(t, err)
				tokenDir := filepath.Join(root, "tokens")
				assert.Contains(t, string(contents), "directories.tokendir = "+tokenDir+"\n")
				tokens, err := os.ReadDir(tokenDir)
				assert.NoError(t, err)
				assert.Empty(t, tokens)
				return 7
			}, os.RemoveAll)

			assert.Equal(t, 7, code, "the exit code of the tests must be kept")
			assertEmptyDir(t, tmp)
		})
	}
}

// assertConfigCopy checks that SOFTHSM2_CONF names a private copy of conf below
// tmp, and that no token directory was made for it.
func assertConfigCopy(t *testing.T, tmp, conf string) {
	t.Helper()
	used := os.Getenv(softHSMConfEnv)
	assert.Equal(t, tmp, filepath.Dir(filepath.Dir(used)))
	want, err := os.ReadFile(conf)
	assert.NoError(t, err)
	got, err := os.ReadFile(used)
	assert.NoError(t, err)
	assert.Equal(t, string(want), string(got))
	info, err := os.Stat(used)
	if assert.NoError(t, err) {
		assert.Equal(t, os.FileMode(0o600), info.Mode())
	}
	assert.NoDirExists(t, filepath.Join(filepath.Dir(used), tokenDirName))
}

// TestSoftHSM_KeepsCallerConfig checks that a readable config of the caller is
// used through a copy, and is neither changed nor removed.
func TestSoftHSM_KeepsCallerConfig(t *testing.T) {
	conf, err := writeSoftHSMConfig(t.TempDir())
	require.NoError(t, err)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv(softHSMConfEnv, conf)

	code := runWithSoftHSM(func() int {
		assertConfigCopy(t, tmp, conf)
		return 0
	}, os.RemoveAll)
	assertEmptyDir(t, tmp)

	assert.Zero(t, code)
	assert.FileExists(t, conf)
	assert.DirExists(t, filepath.Join(filepath.Dir(conf), "tokens"))
}

// TestSoftHSM_SetUpFailureStopsRun checks that no test runs without a store.
func TestSoftHSM_SetUpFailureStopsRun(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)
	t.Setenv(softHSMConfEnv, "")

	code := runWithSoftHSM(func() int {
		t.Error("the tests must not run")
		return 0
	}, os.RemoveAll)
	assert.Equal(t, 1, code)

	_, err := writeSoftHSMConfig(missing)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// TestSoftHSM_UnreadableConfigIsNotUsable covers a config that exists but that
// this process may not open.
func TestSoftHSM_UnreadableConfigIsNotUsable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a file of any mode")
	}
	conf := filepath.Join(t.TempDir(), "softhsm2.conf")
	require.NoError(t, os.WriteFile(conf, nil, 0o600))
	assert.NoError(t, checkSoftHSMConfig(conf))
	require.NoError(t, os.Chmod(conf, 0))
	assert.ErrorIs(t, checkSoftHSMConfig(conf), os.ErrPermission)
}

// TestSoftHSM_ConfigCheckReportsCause is a guard: the check refused these paths
// before it opened them only once.
func TestSoftHSM_ConfigCheckReportsCause(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")

	assert.ErrorIs(t, checkSoftHSMConfig(dir), errNotRegularFile)
	err := checkSoftHSMConfig(missing)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.NotContains(t, err.Error(), missing)
}

// TestSoftHSM_ConfigCheckReportsFIFO checks the error for a FIFO without a
// writer. A broken check blocks for ever when it opens the FIFO, so the check
// runs in a child process, which is killed at its time limit.
func TestSoftHSM_ConfigCheckReportsFIFO(t *testing.T) {
	if os.Getenv(checkFIFOEnv) != "" {
		fifo := filepath.Join(t.TempDir(), "fifo")
		require.NoError(t, syscall.Mkfifo(fifo, 0o600))
		assert.ErrorIs(t, checkSoftHSMConfig(fifo), errNotRegularFile)
		return
	}

	out := runTestProcess(t, t.TempDir(), "", "^TestSoftHSM_ConfigCheckReportsFIFO$", checkFIFOEnv+"=1")

	assert.Contains(t, out, "--- PASS: TestSoftHSM_ConfigCheckReportsFIFO")
}

// TestSoftHSM_ConfigCheckSurvivesSwap replaces the config by a FIFO without a
// writer, and back, while the check runs. A check that looks at the type before
// it opens the path blocks here.
func TestSoftHSM_ConfigCheckSurvivesSwap(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	fifo := filepath.Join(dir, "fifo")
	conf := filepath.Join(dir, "softhsm2.conf")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	require.NoError(t, os.Symlink(file, conf))

	checked := make(chan struct{})
	go func() {
		defer close(checked)
		for range 20000 {
			// Each result is right, because the path changes all the time.
			_ = checkSoftHSMConfig(conf)
		}
	}()

	timeout := time.After(30 * time.Second)
	next := filepath.Join(dir, "next")
	for i := 0; ; i++ {
		select {
		case <-checked:
			return
		case <-timeout:
			t.Fatal("the config check blocked")
		default:
		}
		require.NoError(t, os.Symlink([]string{fifo, file}[i%2], next))
		require.NoError(t, os.Rename(next, conf))
	}
}

// TestSoftHSM_KeepsCallerConfigWithoutTokenDir checks that the contents of the
// config of the caller do not matter: SoftHSM has a default token directory.
func TestSoftHSM_KeepsCallerConfigWithoutTokenDir(t *testing.T) {
	const contents = "log.level = ERROR\n"
	conf := filepath.Join(t.TempDir(), "softhsm2.conf")
	require.NoError(t, os.WriteFile(conf, []byte(contents), 0o600))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv(softHSMConfEnv, conf)

	code := runWithSoftHSM(func() int {
		assertConfigCopy(t, tmp, conf)
		return 0
	}, os.RemoveAll)
	assertEmptyDir(t, tmp)
	assert.Zero(t, code)

	out := runTestProcess(t, tmp, conf, "^TestSoftHSM_PackageHasConfig$")
	assert.Contains(t, out, "--- PASS: TestSoftHSM_PackageHasConfig")
	assertEmptyDir(t, tmp)
	kept, err := os.ReadFile(conf)
	assert.NoError(t, err)
	assert.Equal(t, contents, string(kept))
}

// TestSoftHSM_FIFOConfigDoesNotBlock gives the process a FIFO without a writer
// as its config. Opening it would block for ever, so the process must replace
// it with a private store, which TestSoftHSM_PackageHasConfig then sees.
func TestSoftHSM_FIFOConfigDoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "softhsm2.conf")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	tmp := t.TempDir()

	out := runTestProcess(t, tmp, fifo, "^TestSoftHSM_PackageHasConfig$")

	assert.Contains(t, out, "--- PASS: TestSoftHSM_PackageHasConfig")
	assertEmptyDir(t, tmp)
}

// TestSoftHSM_ReportsFailedCleanUp makes the removal of the store fail. The
// removal is replaced, because root can remove a directory of any mode.
func TestSoftHSM_ReportsFailedCleanUp(t *testing.T) {
	for name, tc := range map[string]struct{ code, want int }{
		"tests passed": {code: 0, want: 1},
		"tests failed": {code: 7, want: 7},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			t.Setenv(softHSMConfEnv, "")
			stderr, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
			require.NoError(t, err)
			defer func() { _ = stderr.Close() }()
			original := os.Stderr
			defer func() { os.Stderr = original }()
			os.Stderr = stderr

			var root string
			code := runWithSoftHSM(func() int {
				root = filepath.Dir(os.Getenv(softHSMConfEnv))
				return tc.code
			}, func(path string) error {
				assert.Equal(t, root, path)
				return errors.New("removal refused")
			})

			assert.Equal(t, tc.want, code)
			message, err := os.ReadFile(stderr.Name())
			require.NoError(t, err)
			assert.Contains(t, string(message), root+": removal refused\n")
		})
	}
}

// softHSMLibraries are the paths at which systems install SoftHSM.
var softHSMLibraries = []string{
	defaultSoftHSMLibrary,
	"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
	"/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
	"/usr/lib64/softhsm/libsofthsm2.so",
	"/usr/lib64/pkcs11/libsofthsm2.so",
	"/usr/local/lib/softhsm/libsofthsm2.so",
}

// findSoftHSM returns the first of paths that exists, or os.ErrNotExist if none
// does. Every other lookup error ends the search and is returned.
func findSoftHSM(paths []string) (string, error) {
	for _, path := range paths {
		_, err := os.Stat(path)
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", &WrappedError{Msg: "failed to look up the SoftHSM library", Err: err}
		}
	}
	return "", os.ErrNotExist
}

// errSoftHSMNotInstalled reports that no known path holds a SoftHSM library and
// that the caller selected none.
var errSoftHSMNotInstalled = errors.New("the SoftHSM library is not installed")

// resolveSoftHSM returns the library that SOFTHSM2_LIB names, or else the first
// of paths that exists. A SOFTHSM2_LIB that names no file is an error with its
// path, and never errSoftHSMNotInstalled. A relative SOFTHSM2_LIB starts at the
// working directory. The result is absolute, because the loader looks for a bare
// file name in its library path and could load another file than the one checked.
// The path is not cleaned, as filepath.Abs and filepath.Join do: without its ".."
// elements it can name another file than the one the system resolves it to.
func resolveSoftHSM(paths []string) (string, error) {
	selected := os.Getenv(softHSMLibraryEnv)
	if selected == "" {
		found, err := findSoftHSM(paths)
		if errors.Is(err, os.ErrNotExist) {
			err = errSoftHSMNotInstalled
		}
		return found, err
	}
	library := selected
	if !filepath.IsAbs(library) {
		dir, err := os.Getwd()
		if err != nil {
			return "", &WrappedError{Msg: "failed to make " + softHSMLibraryEnv + "=" + selected + " absolute", Err: err}
		}
		library = dir + string(filepath.Separator) + selected
	}
	info, err := os.Stat(library)
	if err == nil && !info.Mode().IsRegular() {
		err = errNotRegularFile
	}
	if err != nil {
		return "", &WrappedError{Msg: softHSMLibraryEnv + "=" + library + " names no library", Err: withoutPath(err)}
	}
	return library, nil
}

// TestSoftHSM_FindLibrary checks that only a missing library counts as "not
// installed", which is what makes TestSoftHSM_ProcessLeavesNothing skip.
func TestSoftHSM_FindLibrary(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.so")
	library := filepath.Join(dir, "libsofthsm2.so")
	loop := filepath.Join(dir, "loop.so")
	require.NoError(t, os.WriteFile(library, nil, 0o600))
	require.NoError(t, os.Symlink(loop, loop))

	found, err := findSoftHSM([]string{missing, library, loop})
	assert.NoError(t, err)
	assert.Equal(t, library, found)

	_, err = findSoftHSM([]string{missing})
	assert.ErrorIs(t, err, os.ErrNotExist)

	_, err = findSoftHSM([]string{missing, loop, library})
	assert.ErrorIs(t, err, syscall.ELOOP)
	assert.NotErrorIs(t, err, os.ErrNotExist)
}

// TestSoftHSM_ResolveLibrary checks that SOFTHSM2_LIB comes before the known
// paths, and that only an unset SOFTHSM2_LIB can mean "not installed".
func TestSoftHSM_ResolveLibrary(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.so")
	selected := filepath.Join(dir, "selected.so")
	known := filepath.Join(dir, "known.so")
	require.NoError(t, os.WriteFile(selected, nil, 0o600))
	require.NoError(t, os.WriteFile(known, nil, 0o600))

	t.Setenv(softHSMLibraryEnv, selected)
	library, err := resolveSoftHSM([]string{known})
	assert.NoError(t, err)
	assert.Equal(t, selected, library)

	for path, cause := range map[string]error{missing: os.ErrNotExist, dir: errNotRegularFile} {
		t.Setenv(softHSMLibraryEnv, path)
		_, err = resolveSoftHSM([]string{known})
		assert.ErrorIs(t, err, cause)
		assert.ErrorContains(t, err, path)
		assert.NotErrorIs(t, err, errSoftHSMNotInstalled)
	}

	t.Run("bare name", func(t *testing.T) {
		t.Chdir(dir)
		t.Setenv(softHSMLibraryEnv, filepath.Base(selected))
		library, err := resolveSoftHSM([]string{known})
		assert.NoError(t, err)
		assert.Equal(t, selected, library)

		t.Setenv(softHSMLibraryEnv, filepath.Base(missing))
		_, err = resolveSoftHSM([]string{known})
		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.ErrorContains(t, err, missing)
		assert.NotErrorIs(t, err, errSoftHSMNotInstalled)
	})

	t.Run("missing directory before dot-dot", func(t *testing.T) {
		t.Chdir(dir)
		relative := "missing/../" + filepath.Base(selected)
		for _, path := range []string{relative, dir + "/" + relative} {
			t.Setenv(softHSMLibraryEnv, path)
			_, err := resolveSoftHSM([]string{known})
			assert.ErrorIs(t, err, os.ErrNotExist, path)
			assert.ErrorContains(t, err, dir+"/"+relative)
			assert.NotErrorIs(t, err, errSoftHSMNotInstalled)
		}
	})

	t.Run("dot-dot after a symbolic link", func(t *testing.T) {
		t.Chdir(dir)
		other := t.TempDir()
		target := filepath.Join(other, filepath.Base(selected))
		require.NoError(t, os.WriteFile(target, nil, 0o600))
		require.NoError(t, os.Mkdir(filepath.Join(other, "sub"), 0o700))
		require.NoError(t, os.Symlink(filepath.Join(other, "sub"), filepath.Join(dir, "link")))
		want, err := os.Stat(target)
		require.NoError(t, err)

		relative := "link/../" + filepath.Base(selected)
		for _, path := range []string{relative, dir + "/" + relative} {
			t.Setenv(softHSMLibraryEnv, path)
			library, err := resolveSoftHSM([]string{known})
			require.NoError(t, err, path)
			assert.Equal(t, dir+"/"+relative, library)
			got, err := os.Stat(library)
			require.NoError(t, err)
			assert.True(t, os.SameFile(want, got), "%s names another file", library)
		}
	})

	t.Run("bare name without a working directory", func(t *testing.T) {
		removed := filepath.Join(t.TempDir(), "removed")
		require.NoError(t, os.Mkdir(removed, 0o700))
		t.Chdir(removed)
		require.NoError(t, os.Remove(removed))
		t.Setenv(softHSMLibraryEnv, filepath.Base(selected))
		_, err := resolveSoftHSM([]string{known})
		assert.ErrorContains(t, err, "failed to make "+softHSMLibraryEnv)
		assert.NotErrorIs(t, err, errSoftHSMNotInstalled)
	})

	t.Setenv(softHSMLibraryEnv, "")
	library, err = resolveSoftHSM([]string{known})
	assert.NoError(t, err)
	assert.Equal(t, known, library)
	_, err = resolveSoftHSM([]string{missing})
	assert.ErrorIs(t, err, errSoftHSMNotInstalled)
}

// TestSoftHSM_ModuleVariableSelectsLibrary checks that PKCS11_MODULE alone
// selects the library. XKEY_FIDO2_TEST_SOFTHSM once came before it.
func TestSoftHSM_ModuleVariableSelectsLibrary(t *testing.T) {
	t.Setenv("XKEY_FIDO2_TEST_SOFTHSM", "/process.so")
	t.Setenv(pkcs11ModuleEnv, "/caller.so")
	assert.Equal(t, "/caller.so", pkcs11Library())
	t.Setenv(pkcs11ModuleEnv, "")
	assert.Equal(t, defaultSoftHSMLibrary, pkcs11Library())
}

// TestSoftHSM_MissingSelectedLibraryFails runs the clean-up test with a
// SOFTHSM2_LIB that names no file. It must fail with that path, not skip.
func TestSoftHSM_MissingSelectedLibraryFails(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.so")

	out, err := startTestProcess(t, t.TempDir(), "", "^TestSoftHSM_ProcessLeavesNothing$",
		softHSMLibraryEnv+"="+missing)

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Contains(t, out, "--- FAIL: TestSoftHSM_ProcessLeavesNothing")
	assert.Contains(t, out, missing)
}

// TestSoftHSM_TokenDataRequired checks that a run that must write a token fails
// without one, and that the exit code of failed tests is kept.
func TestSoftHSM_TokenDataRequired(t *testing.T) {
	root := t.TempDir()
	conf, err := writeSoftHSMConfig(root)
	require.NoError(t, err)
	t.Setenv(softHSMConfEnv, conf)
	exit := func(code int) func() int { return func() int { return code } }

	assert.ErrorIs(t, checkTokenData(root), errNoTokenData)
	assert.Equal(t, 1, runNeedingToken(exit(0)))
	assert.Equal(t, 7, runNeedingToken(exit(7)))

	token := filepath.Join(root, tokenDirName, "token")
	object := filepath.Join(token, "token.object")
	require.NoError(t, os.Mkdir(token, 0o700))
	require.NoError(t, os.WriteFile(object, nil, 0o600))
	assert.ErrorIs(t, checkTokenData(root), errNoTokenData, "an empty object is no data")

	require.NoError(t, os.WriteFile(object, []byte{1}, 0o600))
	assert.NoError(t, checkTokenData(root))
	assert.Zero(t, runNeedingToken(exit(0)))
}

// TestSoftHSM_TokenDataBelowBracketPath checks that a token is found below a
// directory whose name would be a pattern for filepath.Glob.
func TestSoftHSM_TokenDataBelowBracketPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store[1]")
	token := filepath.Join(root, tokenDirName, "token")
	require.NoError(t, os.MkdirAll(token, 0o700))
	assert.ErrorIs(t, checkTokenData(root), errNoTokenData)

	require.NoError(t, os.WriteFile(filepath.Join(token, "token.object"), []byte{1}, 0o600))
	assert.NoError(t, checkTokenData(root))
}

// TestSoftHSM_TokenDataErrors checks what is no token and which errors the
// check reports.
func TestSoftHSM_TokenDataErrors(t *testing.T) {
	root := t.TempDir()
	assert.ErrorIs(t, checkTokenData(root), os.ErrNotExist, "there is no token directory")

	tokenDir := filepath.Join(root, tokenDirName)
	require.NoError(t, os.Mkdir(tokenDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tokenDir, "file"), []byte{1}, 0o600))
	assert.ErrorIs(t, checkTokenData(root), errNoTokenData, "a file is no token")

	object := filepath.Join(tokenDir, "token", "token.object")
	require.NoError(t, os.Mkdir(filepath.Dir(object), 0o700))
	require.NoError(t, os.Symlink(object, object))
	assert.ErrorIs(t, checkTokenData(root), syscall.ELOOP)
}

// TestSoftHSM_ProcessWithoutTokenFails runs a process that must write a token
// but runs no PKCS#11 test. It must fail, and still remove its store.
func TestSoftHSM_ProcessWithoutTokenFails(t *testing.T) {
	tmp := t.TempDir()

	out, err := startTestProcess(t, tmp, "", "^TestSoftHSM_PackageHasConfig$", needTokenEnv+"=1")

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Contains(t, out, "--- PASS: TestSoftHSM_PackageHasConfig")
	assert.Contains(t, out, errNoTokenData.Error())
	assertEmptyDir(t, tmp)
}

// TestSoftHSM_ProcessLeavesNothing runs this test binary again without a
// config of the caller. The process loads SoftHSM with a token and PINs of this
// test, and fails if it wrote no token to the store that TestMain made. This
// test then checks that TestMain removed the store. The PKCS#11 variables that
// it sets first stand for those of a caller, and must not reach the process.
func TestSoftHSM_ProcessLeavesNothing(t *testing.T) {
	library, err := resolveSoftHSM(softHSMLibraries)
	if errors.Is(err, errSoftHSMNotInstalled) {
		t.Skip(err)
	}
	require.NoError(t, err)
	t.Setenv(pkcs11ModuleEnv, filepath.Join(t.TempDir(), "other-module.so"))
	t.Setenv(pkcs11LabelEnv, "caller-token")
	t.Setenv(pkcs11PINEnv, "0")
	t.Setenv(pkcs11SOPINEnv, "0")
	tmp := t.TempDir()

	out := runTestProcess(t, tmp, "",
		"^(TestSoftHSM_PackageHasConfig|TestWebAuthnFlow_AllBackends_ES256)$/^PKCS11$",
		needTokenEnv+"=1",
		pkcs11ModuleEnv+"="+library,
		pkcs11LabelEnv+"=clean-up-test",
		pkcs11PINEnv+"=246813",
		pkcs11SOPINEnv+"=13572468")

	require.Contains(t, out, "--- PASS: TestSoftHSM_PackageHasConfig")
	require.Contains(t, out, "--- PASS: TestWebAuthnFlow_AllBackends_ES256/PKCS11")
	assertEmptyDir(t, tmp)
}

// TestSoftHSM_LoadsCheckedConfig replaces the config of the caller by a FIFO
// without a writer after TestMain checked it, and then loads SoftHSM. A load
// that opens the path of the caller again blocks for ever, so it runs in a child
// process, which is killed at its time limit. This test made the config, so it
// replaces the config itself, between the set-up and the load of the child. The
// token must be in the token directory that the checked config names.
func TestSoftHSM_LoadsCheckedConfig(t *testing.T) {
	if os.Getenv(swapConfigEnv) != "" {
		fmt.Println(setUpDoneLine)
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		require.NoError(t, err, "no parent test replaced the config")
		require.Equal(t, configSwapLine+"\n", answer)
		_, err = newPKCS11BackendAdapter()
		require.NoError(t, err)
		return
	}
	library, err := resolveSoftHSM(softHSMLibraries)
	if errors.Is(err, errSoftHSMNotInstalled) {
		t.Skip(err)
	}
	require.NoError(t, err)
	root := t.TempDir()
	conf, err := writeSoftHSMConfig(root)
	require.NoError(t, err)
	tmp := t.TempDir()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := newTestProcess(ctx, tmp, conf, "^TestSoftHSM_LoadsCheckedConfig$",
		swapConfigEnv+"=1",
		pkcs11ModuleEnv+"="+library,
		pkcs11LabelEnv+"=swap-test",
		pkcs11PINEnv+"=246813",
		pkcs11SOPINEnv+"=13572468")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = cmd.Stdout
	require.NoError(t, cmd.Start())

	var out strings.Builder
	swapped := false
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		out.WriteString(lines.Text() + "\n")
		if lines.Text() != setUpDoneLine {
			continue
		}
		swapped = assert.NoError(t, os.Remove(conf)) && assert.NoError(t, syscall.Mkfifo(conf, 0o600))
		if swapped {
			_, err = io.WriteString(stdin, configSwapLine+"\n")
			assert.NoError(t, err)
		}
		// Without an answer the child reads the end of its input and fails.
		assert.NoError(t, stdin.Close())
	}
	assert.NoError(t, lines.Err())
	err = cmd.Wait()

	require.NoError(t, ctx.Err(), "the process did not end in time")
	require.NoError(t, err, out.String())
	assert.True(t, swapped, "the config was not replaced")
	assert.Contains(t, out.String(), "--- PASS: TestSoftHSM_LoadsCheckedConfig")
	assert.NoError(t, checkTokenData(root))
	assertEmptyDir(t, tmp)
}

// TestSoftHSM_LeftOverVariableChangesNoFile runs the child parts of the tests
// without a parent test, as an ordinary run with a left-over variable does. The
// file that the variables name must stay as it is.
func TestSoftHSM_LeftOverVariableChangesNoFile(t *testing.T) {
	const contents = "log.level = ERROR\n"
	file := filepath.Join(t.TempDir(), "softhsm2.conf")
	require.NoError(t, os.WriteFile(file, []byte(contents), 0o600))
	tmp := t.TempDir()

	out, err := startTestProcess(t, tmp, "", "^TestSoftHSM_(LoadsCheckedConfig|ConfigCheckReportsFIFO)$",
		swapConfigEnv+"="+file,
		checkFIFOEnv+"="+file)

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Contains(t, out, "no parent test replaced the config")
	assert.Contains(t, out, "--- PASS: TestSoftHSM_ConfigCheckReportsFIFO")
	info, err := os.Lstat(file)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular(), "the file was replaced")
	kept, err := os.ReadFile(file)
	assert.NoError(t, err)
	assert.Equal(t, contents, string(kept))
	assertEmptyDir(t, tmp)
}

// withoutPKCS11 returns env without the variables that select or configure a
// PKCS#11 module.
func withoutPKCS11(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return strings.Contains(name, "PKCS11") || strings.HasPrefix(name, "SOFTHSM2_")
	})
}

// TestSoftHSM_ProcessEnvironment checks which variables of the caller a new
// test process does not get.
func TestSoftHSM_ProcessEnvironment(t *testing.T) {
	env := []string{
		"HOME=/home/PKCS11",
		pkcs11ModuleEnv + "=a", pkcs11LabelEnv + "=b", pkcs11PINEnv + "=c", pkcs11SOPINEnv + "=d",
		"PKCS11_MODULE_PATH=e", "XKEY_PIV_PKCS11_PIN=f", softHSMConfEnv + "=g",
		softHSMLibraryEnv + "=h",
		"PATH=/usr/bin",
	}
	assert.Equal(t, []string{"HOME=/home/PKCS11", "PATH=/usr/bin"}, withoutPKCS11(env))
}

// runTestProcess calls startTestProcess for a process that must pass, and
// returns its output.
func runTestProcess(t *testing.T, tmp, conf, pattern string, vars ...string) string {
	t.Helper()
	out, err := startTestProcess(t, tmp, conf, pattern, vars...)
	require.NoError(t, err, out)
	return out
}

// newTestProcess returns a process of this test binary, not started, that runs
// the tests that match pattern, with tmp as its temporary directory and conf as
// its SoftHSM config. It gets vars, but no PKCS#11 variable of the caller, and is
// killed when ctx ends.
func newTestProcess(ctx context.Context, tmp, conf, pattern string, vars ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run="+pattern)
	cmd.Env = append(withoutPKCS11(os.Environ()), "TMPDIR="+tmp, softHSMConfEnv+"="+conf)
	cmd.Env = append(cmd.Env, vars...)
	return cmd
}

// startTestProcess runs the process of newTestProcess, which must end within the
// time limit, and returns its output and result.
func startTestProcess(t *testing.T, tmp, conf, pattern string, vars ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	out, err := newTestProcess(ctx, tmp, conf, pattern, vars...).CombinedOutput()

	require.NoError(t, ctx.Err(), "the process did not end in time")
	return string(out), err
}

// assertEmptyDir checks that dir exists and holds nothing.
func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	assert.NoError(t, err)
	assert.Empty(t, entries)
}
