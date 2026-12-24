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
// to standard output and standard error, and the error it returned.
func runOATHGenerateCaptured(t *testing.T, storePath string, all bool, args ...string) (stdout, stderr string, runErr error) {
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
	runErr = runOATHGenerate(cmd, args)
	require.NoError(t, errFile.Close())

	written, err := os.ReadFile(errFile.Name())
	require.NoError(t, err)
	return buf.String(), string(written), runErr
}

func TestRunOATHGenerate_SaveFails_NoCode(t *testing.T) {
	stdout, stderr, err := runOATHGenerateCaptured(t, readOnlyOATHStore(t), false, "Bank")

	assert.ErrorIs(t, err, ErrOATHGenerateFailed)
	assert.ErrorIs(t, err, ErrOATHCounterNotSaved)
	assert.ErrorContains(t, err, "Bank: ")

	assert.Empty(t, stdout, "no code may be printed when the counter is not saved")
	assert.Contains(t, stderr, "Bank: "+ErrOATHCounterNotSaved.Error())
}

func TestRunOATHGenerate_SaveFails_ByIDAndName(t *testing.T) {
	stdout, stderr, err := runOATHGenerateCaptured(t, readOnlyOATHStore(t), false, "bank-id", "Bank", "GitHub")

	require.ErrorIs(t, err, ErrOATHCounterNotSaved)
	assert.ErrorContains(t, err, "bank-id: ")
	assert.ErrorContains(t, err, "Bank: ")
	assert.NotContains(t, err.Error(), "GitHub")

	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	require.Len(t, lines, 1, "only the TOTP account may print a code")
	assert.Regexp(t, sixDigits, lines[0])
	assert.Contains(t, lines[0], "expires in")
	assert.Equal(t, 2, strings.Count(stderr, ErrOATHCounterNotSaved.Error()))
}

func TestRunOATHGenerate_SaveFails_All(t *testing.T) {
	stdout, stderr, err := runOATHGenerateCaptured(t, readOnlyOATHStore(t), true)

	require.ErrorIs(t, err, ErrOATHGenerateFailed)
	assert.ErrorIs(t, err, ErrOATHCounterNotSaved)
	assert.ErrorContains(t, err, "Bank: ")
	assert.NotContains(t, err.Error(), "GitHub", "only the account without a code is named")

	assert.NotContains(t, stdout, "Bank", "no code may be printed when the counter is not saved")
	assert.Contains(t, stdout, "GitHub", "the other accounts still get a code")
	assert.Contains(t, stderr, "Bank")
	assert.Contains(t, stderr, ErrOATHCounterNotSaved.Error())
}

func TestRunOATHGenerate_UnknownNameBetweenGoodOnes(t *testing.T) {
	path := oathStorePath(t)
	addTestCredential(t, path, totpCredential("GitHub"))
	addTestCredential(t, path, totpCredential("GitLab"))

	stdout, stderr, err := runOATHGenerateCaptured(t, path, false, "GitHub", "nope", "GitLab")

	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	require.Len(t, lines, 2, "both known accounts get a code")
	for _, line := range lines {
		assert.Regexp(t, sixDigits, line)
	}
	assert.Equal(t, "  nope: "+oath.ErrCredentialNotFound.Error()+"\n", stderr)
	assert.ErrorIs(t, err, ErrOATHGenerateFailed)
	assert.ErrorIs(t, err, oath.ErrCredentialNotFound)
	assert.EqualError(t, err, ErrOATHGenerateFailed.Error()+": nope: "+oath.ErrCredentialNotFound.Error())
}

// unusableOATHStore returns the path of a store with the TOTP accounts
// "Broken", whose saved number of digits is not valid, and "GitHub".
func unusableOATHStore(t *testing.T) string {
	t.Helper()
	path := oathStorePath(t)
	broken := totpCredential("Broken")
	broken.Digits = 8
	addTestCredential(t, path, broken)
	addTestCredential(t, path, totpCredential("GitHub"))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	changed := strings.Replace(string(data), `"digits": 8`, `"digits": 9`, 1)
	require.NotEqual(t, string(data), changed)
	require.NoError(t, os.WriteFile(path, []byte(changed), 0o600))
	return path
}

func TestRunOATHGenerate_UnusableRecord(t *testing.T) {
	tests := []struct {
		name string
		all  bool
		args []string
	}{
		{name: "by name", args: []string{"Broken", "GitHub"}},
		{name: "all", all: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := runOATHGenerateCaptured(t, unusableOATHStore(t), tt.all, tt.args...)

			lines := strings.Split(strings.TrimSpace(stdout), "\n")
			require.Len(t, lines, 1, "the other account still gets a code")
			assert.Regexp(t, sixDigits, lines[0])
			assert.Contains(t, stderr, "Broken")
			assert.ErrorIs(t, err, oath.ErrInvalidDigits)
			assert.EqualError(t, err, ErrOATHGenerateFailed.Error()+": Broken: "+oath.ErrInvalidDigits.Error())
		})
	}
}

func TestRunOATHGenerate_EveryAccountGivesACode(t *testing.T) {
	tests := []struct {
		name string
		all  bool
		args []string
	}{
		{name: "by name", args: []string{"Bank", "GitHub"}},
		{name: "all", all: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := oathStorePath(t)
			hotp := totpCredential("Bank")
			hotp.Type = oath.TypeHOTP
			hotp.Period = 0
			addTestCredential(t, path, hotp)
			addTestCredential(t, path, totpCredential("GitHub"))

			stdout, stderr, err := runOATHGenerateCaptured(t, path, tt.all, tt.args...)

			require.NoError(t, err)
			assert.Empty(t, stderr)
			assert.Len(t, strings.Split(strings.TrimSpace(stdout), "\n"), 2, "one code per account")
		})
	}
}
