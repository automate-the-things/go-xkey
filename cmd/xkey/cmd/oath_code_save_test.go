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
	"bytes"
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
// to standard output and standard error. The command must return an error when
// it reported a failure, and no error when it did not.
func runOATHGenerateCaptured(t *testing.T, storePath string, all bool, args ...string) (stdout, stderr string) {
	t.Helper()
	stdout, stderr, err := runOATHGenerateWithError(t, storePath, all, args...)
	if stderr == "" {
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, ErrOATHGenerateFailed, "a reported failure changes the exit status")
	}
	return stdout, stderr
}

// runOATHGenerateWithError runs the generate command and returns what it wrote
// to standard output and standard error, and the error it returned.
func runOATHGenerateWithError(t *testing.T, storePath string, all bool, args ...string) (stdout, stderr string, runErr error) {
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

func TestRunOATHGenerate_SaveFails_ErrorNamesTheAccount(t *testing.T) {
	stdout, stderr, err := runOATHGenerateWithError(t, readOnlyOATHStore(t), true)

	require.ErrorIs(t, err, ErrOATHGenerateFailed)
	assert.ErrorIs(t, err, errOATHCounterNotSaved)
	assert.EqualError(t, err, "oath: failed to generate code: no code for: Bank")
	assert.Len(t, sixDigits.FindAllString(stdout, -1), 1, "the other account still gets a code")
	assert.Equal(t, 1, strings.Count(stderr, errOATHCounterNotSaved.Error()))
}

func TestRunOATHGenerate_UnknownNameBetweenGoodOnes(t *testing.T) {
	path := oathStorePath(t)
	addTestCredential(t, path, totpCredential("GitHub"))
	addTestCredential(t, path, totpCredential("GitLab"))

	stdout, stderr, err := runOATHGenerateWithError(t, path, false, "GitHub", "nope", "GitLab")

	assert.Len(t, sixDigits.FindAllString(stdout, -1), 2, "both known accounts get a code")
	assert.Equal(t, "  nope: "+oath.ErrCredentialNotFound.Error()+"\n", stderr)
	require.ErrorIs(t, err, ErrOATHGenerateFailed)
	assert.ErrorIs(t, err, oath.ErrCredentialNotFound)
	assert.EqualError(t, err, "oath: failed to generate code: no code for: nope")
}

func TestRunOATHGenerate_UnusableRecord(t *testing.T) {
	tests := []struct {
		name string
		all  bool
		args []string
	}{
		{name: "by name", args: []string{"Broken", "Bank", "GitHub"}},
		{name: "all", all: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := runOATHGenerateWithError(t, mixedOATHStore(t), tt.all, tt.args...)

			assert.Len(t, sixDigits.FindAllString(stdout, -1), 2, "the other accounts still get a code")
			assert.Contains(t, stderr, "Broken")
			require.ErrorIs(t, err, oath.ErrInvalidDigits)
			assert.EqualError(t, err, "oath: failed to generate code: no code for: Broken")
		})
	}
}

// main prints the returned error after the lines of the command, so the two
// together may hold each cause only once.
func TestRunOATHGenerate_EachFailureIsPrintedOnce(t *testing.T) {
	_, stderr, err := runOATHGenerateWithError(t, readOnlyOATHStore(t), false, "Bank", "nope\nway", "GitHub")

	require.ErrorIs(t, err, errOATHCounterNotSaved)
	require.ErrorIs(t, err, oath.ErrCredentialNotFound)
	assert.EqualError(t, err, `oath: failed to generate code: no code for: Bank, nope\nway`)
	shown := stderr + "Error: " + err.Error() + "\n"
	assert.Equal(t, 1, strings.Count(shown, errOATHCounterNotSaved.Error()))
	assert.Equal(t, 1, strings.Count(shown, oath.ErrCredentialNotFound.Error()))
}

// The whole command, through the root command as main runs it.
func TestOATHGenerateCmd_FailureChangesTheExitStatus(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	path := oathStorePath(t)
	addTestCredential(t, path, totpCredential("GitHub"))
	var out bytes.Buffer
	RootCmd.SetOut(&out)
	RootCmd.SetErr(&out)
	RootCmd.SetArgs([]string{"oath", "generate", "--store", path, "nope", "GitHub"})
	errFile, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	old := os.Stderr
	os.Stderr = errFile
	defer func() { os.Stderr = old }()

	runErr := Execute()
	require.NoError(t, errFile.Close())
	written, err := os.ReadFile(errFile.Name())
	require.NoError(t, err)

	assert.Equal(t, 1, ExitCode(runErr))
	assert.ErrorIs(t, runErr, ErrOATHGenerateFailed)
	assert.Len(t, sixDigits.FindAllString(out.String(), -1), 1, "one code")
	assert.Equal(t, 1, strings.Count(string(written), oath.ErrCredentialNotFound.Error()), "one message")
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
			addTestCredential(t, path, hotp)
			addTestCredential(t, path, totpCredential("GitHub"))

			stdout, stderr, err := runOATHGenerateWithError(t, path, tt.all, tt.args...)

			require.NoError(t, err)
			assert.Empty(t, stderr)
			assert.Len(t, sixDigits.FindAllString(stdout, -1), 2, "one code per account")
		})
	}
}

func TestRunOATHGenerate_FailuresReleaseTheirCredentials(t *testing.T) {
	path := readOnlyOATHStore(t)
	for _, all := range []bool{false, true} {
		requireReleasesMemory(t, func() {
			_, _, err := runOATHGenerateWithError(t, path, all, "Bank", "nope", "GitHub")
			require.ErrorIs(t, err, errOATHCounterNotSaved)
		})
	}
}
