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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// softHSMConfEnv names the variable from which SoftHSM reads its config path.
const softHSMConfEnv = "SOFTHSM2_CONF"

// TestMain gives the whole package one SoftHSM store. The PKCS#11 module stays
// initialised until the process ends, so a directory that lasts for only one
// test would disappear while the module still uses it.
func TestMain(m *testing.M) {
	os.Exit(runWithSoftHSM(m.Run))
}

// runWithSoftHSM prepares the SoftHSM store, calls run and removes the store.
// It returns the exit code of the process.
func runWithSoftHSM(run func() int) int {
	root, err := setUpSoftHSM()
	if err != nil {
		fmt.Fprintln(os.Stderr, "SoftHSM set-up:", err)
		return 1
	}
	// RemoveAll does nothing for the empty path of a store the caller owns.
	defer func() { _ = os.RemoveAll(root) }()
	return run()
}

// setUpSoftHSM points SOFTHSM2_CONF to a new config with an empty token
// directory and returns the directory that holds both. If the caller already
// set SOFTHSM2_CONF to a readable config, it changes nothing and returns "".
func setUpSoftHSM() (string, error) {
	if _, err := os.ReadFile(os.Getenv(softHSMConfEnv)); err == nil {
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
		_ = os.RemoveAll(root)
		return "", &WrappedError{Msg: "failed to configure SoftHSM", Err: err}
	}
	return root, nil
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
// readable SoftHSM config, whatever the set-up of the machine.
func TestSoftHSM_PackageHasConfig(t *testing.T) {
	contents, err := os.ReadFile(os.Getenv(softHSMConfEnv))
	require.NoError(t, err)
	assert.Contains(t, string(contents), "directories.tokendir")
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
			})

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
	})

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
	})
	assert.Equal(t, 1, code)

	_, err := writeSoftHSMConfig(missing)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// TestSoftHSM_ProcessLeavesNothing runs this test binary again and checks that
// its TestMain made a store and removed it.
func TestSoftHSM_ProcessLeavesNothing(t *testing.T) {
	tmp := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestSoftHSM_PackageHasConfig$")
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, softHSMConfEnv+"=")

	out, err := cmd.CombinedOutput()

	require.NoError(t, err, string(out))
	assert.Contains(t, string(out), "--- PASS: TestSoftHSM_PackageHasConfig")
	assertEmptyDir(t, tmp)
}

// assertEmptyDir checks that dir exists and holds nothing.
func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	assert.NoError(t, err)
	assert.Empty(t, entries)
}
