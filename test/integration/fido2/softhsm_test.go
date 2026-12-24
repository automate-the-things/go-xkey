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
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// softHSMConfEnv names the variable from which SoftHSM reads its config path.
const softHSMConfEnv = "SOFTHSM2_CONF"

// TestMain gives the whole package one SoftHSM store. The PKCS#11 module stays
// initialised until the process ends, so a directory that lasts for only one
// test would disappear while the module still uses it.
func TestMain(m *testing.M) {
	os.Exit(runWithSoftHSM(m.Run, os.RemoveAll))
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

// setUpSoftHSM points SOFTHSM2_CONF to a new config with an empty token
// directory and returns the directory that holds both, which the caller must
// remove, also after an error. If SOFTHSM2_CONF already names a usable config,
// it changes nothing and returns "", for which os.RemoveAll does nothing.
func setUpSoftHSM() (string, error) {
	if isReadableFile(os.Getenv(softHSMConfEnv)) {
		return "", nil
	}

	root, err := os.MkdirTemp("", "xkey-fido2-softhsm-")
	if err != nil {
		return "", &WrappedError{Msg: "failed to create the SoftHSM directory", Err: err}
	}
	conf, err := writeSoftHSMConfig(root)
	if err == nil {
		err = os.Setenv(softHSMConfEnv, conf)
	}
	if err != nil {
		return root, &WrappedError{Msg: "failed to configure SoftHSM", Err: err}
	}
	return root, nil
}

// isReadableFile reports whether path is a regular file that this process can
// open. It looks at the type first, because opening a FIFO would block, and it
// does not read the file.
func isReadableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

// writeSoftHSMConfig creates a token directory and a SoftHSM config in root,
// and returns the path of the config.
func writeSoftHSMConfig(root string) (string, error) {
	tokenDir := filepath.Join(root, "tokens")
	if err := os.Mkdir(tokenDir, 0o700); err != nil {
		return "", err
	}
	conf := filepath.Join(root, "softhsm2.conf")
	contents := fmt.Sprintf(
		"directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n",
		tokenDir)
	return conf, os.WriteFile(conf, []byte(contents), 0o600)
}

// TestSoftHSM_PackageHasConfig checks that the tests of this package run with a
// readable SoftHSM config, whatever the set-up of the machine. The contents of
// a config that the caller owns are not checked.
func TestSoftHSM_PackageHasConfig(t *testing.T) {
	conf := os.Getenv(softHSMConfEnv)
	info, err := os.Stat(conf)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular(), "%s must be a regular file", conf)
	file, err := os.Open(conf)
	require.NoError(t, err)
	assert.NoError(t, file.Close())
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

// TestSoftHSM_KeepsCallerConfig checks that a readable config of the caller is
// neither replaced nor removed.
func TestSoftHSM_KeepsCallerConfig(t *testing.T) {
	conf, err := writeSoftHSMConfig(t.TempDir())
	require.NoError(t, err)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv(softHSMConfEnv, conf)

	code := runWithSoftHSM(func() int {
		assert.Equal(t, conf, os.Getenv(softHSMConfEnv))
		assertEmptyDir(t, tmp)
		return 0
	}, os.RemoveAll)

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
	assert.True(t, isReadableFile(conf))
	require.NoError(t, os.Chmod(conf, 0))
	assert.False(t, isReadableFile(conf))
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
		assert.Equal(t, conf, os.Getenv(softHSMConfEnv))
		assertEmptyDir(t, tmp)
		return 0
	}, os.RemoveAll)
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

// TestSoftHSM_ProcessLeavesNothing runs this test binary again without a
// config of the caller. It checks that a PKCS#11 test used the store that
// TestMain made, and then that TestMain removed it.
func TestSoftHSM_ProcessLeavesNothing(t *testing.T) {
	if _, err := os.Stat(pkcs11Library()); err != nil {
		t.Skipf("the SoftHSM library is not installed: %v", err)
	}
	tmp := t.TempDir()

	out := runTestProcess(t, tmp, "",
		"^(TestSoftHSM_PackageHasConfig|TestWebAuthnFlow_AllBackends_ES256)$/^PKCS11$")

	require.Contains(t, out, "--- PASS: TestSoftHSM_PackageHasConfig")
	require.Contains(t, out, "--- PASS: TestWebAuthnFlow_AllBackends_ES256/PKCS11")
	assertEmptyDir(t, tmp)
}

// runTestProcess runs the tests that match pattern in a new process of this
// test binary, with tmp as its temporary directory and conf as its SoftHSM
// config. The process must pass within the time limit. It returns the output.
func runTestProcess(t *testing.T, tmp, conf, pattern string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run="+pattern)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, softHSMConfEnv+"="+conf)

	out, err := cmd.CombinedOutput()

	require.NoError(t, ctx.Err(), "the process did not end in time")
	require.NoError(t, err, string(out))
	return string(out)
}

// assertEmptyDir checks that dir exists and holds nothing.
func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	assert.NoError(t, err)
	assert.Empty(t, entries)
}
