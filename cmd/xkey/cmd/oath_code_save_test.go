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

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

// readOnlyOATHStore returns the path of a store with the HOTP account
// "bank-id" (Bank) and the TOTP account "github" (GitHub). The store can be
// read, but no save works, for root too: the file name is as long as a name
// can be, so the longer name of the temporary file is refused.
func readOnlyOATHStore(t *testing.T) string {
	t.Helper()
	path := oathStorePath(t)
	hotp := totpCredential("Bank")
	hotp.ID = "bank-id"
	hotp.Type = oath.TypeHOTP
	hotp.Period = 0
	addTestCredential(t, path, hotp)
	addTestCredential(t, path, totpCredential("GitHub"))

	long := filepath.Join(filepath.Dir(path), strings.Repeat("c", 250))
	require.NoError(t, os.Rename(path, long))
	return long
}

// runOATHGenerateCaptured runs the generate command and returns what it wrote
// to standard output and standard error.
func runOATHGenerateCaptured(t *testing.T, storePath string, all bool, args ...string) (stdout, stderr string) {
	t.Helper()
	cmd, buf := newOATHCmd(t, oathGenerateCmd, storePath)
	if all {
		require.NoError(t, setFlagForTest(t, cmd.Flags(), "all", "true"))
	}

	errFile, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	old := os.Stderr
	os.Stderr = errFile
	defer func() { os.Stderr = old }()
	runErr := runOATHGenerate(cmd, args)
	require.NoError(t, errFile.Close())
	require.NoError(t, runErr, "a failed save does not change the exit status")

	written, err := os.ReadFile(errFile.Name())
	require.NoError(t, err)
	return buf.String(), string(written)
}

func TestRunOATHGenerate_SaveFails_NoCode(t *testing.T) {
	stdout, stderr := runOATHGenerateCaptured(t, readOnlyOATHStore(t), false, "Bank")

	assert.Empty(t, stdout, "no code may be printed when the counter is not saved")
	assert.Contains(t, stderr, "Bank: "+errOATHCounterNotSaved.Error())
}

// Two commands that read the same counter show one code between them.
func TestNextOATHCode_CounterUsedByAnotherStore(t *testing.T) {
	path := oathStorePath(t)
	hotp := totpCredential("Bank")
	hotp.ID = "bank-id"
	hotp.Type = oath.TypeHOTP
	hotp.Period = 0
	addTestCredential(t, path, hotp)

	var stores [2]oath.Store
	var creds [2]*oath.Credential
	for i := range stores {
		store, err := oath.NewFileStore(path)
		require.NoError(t, err)
		defer func() { require.NoError(t, store.Close()) }()
		cred, err := store.Get("Bank")
		require.NoError(t, err)
		defer cred.Destroy()
		stores[i], creds[i] = store, cred
	}
	next := func(i int) (string, error) {
		gen, err := oath.NewGenerator(creds[i])
		require.NoError(t, err)
		return nextOATHCode(stores[i], creds[i], gen)
	}

	code, err := next(0)
	require.NoError(t, err)
	assert.Regexp(t, sixDigits, code)

	code, err = next(1)
	require.ErrorIs(t, err, errOATHCounterNotSaved)
	require.ErrorIs(t, err, oath.ErrCounterChanged)
	assert.Empty(t, code, "the code of a used counter may not be returned")
}

func TestRunOATHGenerate_SaveFails_ByIDAndName(t *testing.T) {
	stdout, stderr := runOATHGenerateCaptured(t, readOnlyOATHStore(t), false, "bank-id", "Bank", "GitHub")

	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	require.Len(t, lines, 1, "only the TOTP account may print a code")
	assert.Regexp(t, sixDigits, lines[0])
	assert.Contains(t, lines[0], "expires in")
	assert.Equal(t, 2, strings.Count(stderr, errOATHCounterNotSaved.Error()))
}

func TestRunOATHGenerate_SaveFails_All(t *testing.T) {
	stdout, stderr := runOATHGenerateCaptured(t, readOnlyOATHStore(t), true)

	assert.NotContains(t, stdout, "Bank", "no code may be printed when the counter is not saved")
	assert.Contains(t, stdout, "GitHub", "the other accounts still get a code")
	assert.Contains(t, stderr, "Bank")
	assert.Contains(t, stderr, errOATHCounterNotSaved.Error())
}
