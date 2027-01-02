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
	"bufio"
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// ---------------------------------------------------------------
// password
// ---------------------------------------------------------------

// passwordTestCmd builds a detached command wired to a temp password store.
func passwordTestCmd(t *testing.T) (*cobra.Command, *bytes.Buffer, string) {
	t.Helper()

	store := t.TempDir()

	cmd := &cobra.Command{Use: "password-test"}
	fs := cmd.Flags()
	fs.String("store", store, "")
	fs.Bool("show-passwords", false, "")
	fs.Bool("force", false, "")
	// These cases exercise the on-disk store, so they name it explicitly
	// rather than depending on whether a daemon happens to be running.
	fs.String("socket", "", "")
	fs.String("source", sourceDisk, "")

	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetContext(t.Context())
	return cmd, &buf, store
}

// addTestPassword writes a password directly into the store.
func addTestPassword(t *testing.T, storePath string, pw *xkms.StaticPassword) {
	t.Helper()

	store, err := openPasswordStore(storePath)
	require.NoError(t, err)
	require.NoError(t, store.Add(pw))
	require.NoError(t, store.Close())
}

func samplePassword(name string) *xkms.StaticPassword {
	return &xkms.StaticPassword{
		Name:     name,
		Title:    name + " title",
		Username: "alice",
		Password: "s3cr3t-value",
		URL:      "https://example.com",
		Notes:    "rotate quarterly",
	}
}

// storedPasswordNames returns the names of the entries left in the store.
func storedPasswordNames(t *testing.T, storePath string) []string {
	t.Helper()

	store, err := openPasswordStore(storePath)
	require.NoError(t, err)
	entries, err := store.List()
	require.NoError(t, err)
	require.NoError(t, store.Close())

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// captureStderr gives cmd an error writer of its own and returns a function
// that reads what was written to it.
func captureStderr(cmd *cobra.Command) func() string {
	var buf bytes.Buffer
	cmd.SetErr(&buf)
	return buf.String
}

func TestRunPasswordList_EmptyStore(t *testing.T) {
	cmd, buf, _ := passwordTestCmd(t)

	require.NoError(t, runPasswordList(cmd, nil))
	assert.Contains(t, buf.String(), "No passwords found.")
}

func TestRunPasswordList_MasksSecretsByDefault(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))

	require.NoError(t, runPasswordList(cmd, nil))
	out := buf.String()

	assert.Contains(t, out, "Static Passwords (1):")
	assert.Contains(t, out, "Name:       DatabaseProd")
	assert.Contains(t, out, "Username:   alice")
	assert.Contains(t, out, "URL:        https://example.com")
	assert.Contains(t, out, "Notes:      rotate quarterly")
	assert.Contains(t, out, "Password:   ********")
	assert.NotContains(t, out, "s3cr3t-value",
		"a listing must never print stored passwords without --show-passwords")
}

func TestRunPasswordList_ShowPasswordsRevealsSecret(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "show-passwords", "true"))

	require.NoError(t, runPasswordList(cmd, nil))
	assert.Contains(t, buf.String(), "Password:   s3cr3t-value")
}

func TestRunPasswordGet_RequiresName(t *testing.T) {
	cmd, _, _ := passwordTestCmd(t)
	assert.ErrorIs(t, runPasswordGet(cmd, nil), ErrPasswordMissingGetArg)
}

func TestRunPasswordGet_PrintsBareSecretForPiping(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))

	require.NoError(t, runPasswordGet(cmd, []string{"DatabaseProd"}))
	assert.Equal(t, "s3cr3t-value", buf.String(),
		"get must emit only the secret so it can be piped without post-processing")
}

func TestRunPasswordGet_UnknownName(t *testing.T) {
	cmd, _, _ := passwordTestCmd(t)

	err := runPasswordGet(cmd, []string{"absent"})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPasswordGetFailed)
}

func TestRunPasswordRemove_RequiresName(t *testing.T) {
	cmd, _, _ := passwordTestCmd(t)
	assert.ErrorIs(t, runPasswordRemove(cmd, nil), ErrPasswordMissingRemoveArg)
}

func TestRunPasswordRemove_ForceDeletes(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))

	require.NoError(t, runPasswordRemove(cmd, []string{"DatabaseProd"}))
	assert.Contains(t, buf.String(), "Removed: DatabaseProd")

	listCmd, listBuf, _ := passwordTestCmd(t)
	require.NoError(t, setFlagForTest(t, listCmd.Flags(), "store", store))
	require.NoError(t, runPasswordList(listCmd, nil))
	assert.Contains(t, listBuf.String(), "No passwords found.")
}

func TestRunPasswordRemove_DeclinedConfirmationKeepsPassword(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	pipeStdin(t, "n\n")

	require.NoError(t, runPasswordRemove(cmd, []string{"DatabaseProd"}))
	out := buf.String()
	assert.Contains(t, out, "Remove password 'DatabaseProd'? [y/N]: ")
	assert.Contains(t, out, "Skipped DatabaseProd")

	listCmd, listBuf, _ := passwordTestCmd(t)
	require.NoError(t, setFlagForTest(t, listCmd.Flags(), "store", store))
	require.NoError(t, runPasswordList(listCmd, nil))
	assert.Contains(t, listBuf.String(), "DatabaseProd")
}

func TestRunPasswordRemove_ConfirmedDeletion(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	pipeStdin(t, "yes\n")

	require.NoError(t, runPasswordRemove(cmd, []string{"DatabaseProd"}))
	assert.Contains(t, buf.String(), "Removed: DatabaseProd")

	listCmd, listBuf, _ := passwordTestCmd(t)
	require.NoError(t, setFlagForTest(t, listCmd.Flags(), "store", store))
	require.NoError(t, runPasswordList(listCmd, nil))
	assert.Contains(t, listBuf.String(), "No passwords found.")
}

func TestRunPasswordRemove_UnknownNameFailsAfterRemovingTheOthers(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
	stderr := captureStderr(cmd)

	err := runPasswordRemove(cmd, []string{"absent", "DatabaseProd"})
	require.ErrorIs(t, err, ErrPasswordDeleteFailed)
	assert.ErrorIs(t, err, xkms.ErrStaticPasswordNotFound)
	assert.Equal(t, "password: failed to delete password: entries not removed: 1", err.Error(),
		"a removed entry is not a failure")
	assert.Contains(t, stderr(), "  absent: ")
	assert.NotContains(t, stderr(), "DatabaseProd", "a removed entry is not a failure")
	assert.Contains(t, buf.String(), "Removed: DatabaseProd")
	assert.Empty(t, storedPasswordNames(t, store))
}

// TestRunPasswordRemove_EachFailureIsPrintedOnce checks that a failure is named
// on the error writer of the command only, on one line: main prints the
// returned error after it.
func TestRunPasswordRemove_EachFailureIsPrintedOnce(t *testing.T) {
	cmd, _, _ := passwordTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
	stderr := captureStderr(cmd)

	names := []string{"absent-one", "absent-two", "absent\nthree"}
	err := runPasswordRemove(cmd, names)
	require.ErrorIs(t, err, ErrPasswordDeleteFailed)
	assert.Equal(t, "password: failed to delete password: entries not removed: 3", err.Error())

	var removeErr *passwordRemoveError
	require.ErrorAs(t, err, &removeErr)
	require.Len(t, removeErr.failures, len(names))
	for i, name := range names {
		assert.ErrorIs(t, err, removeErr.failures[i])
		assert.ErrorIs(t, removeErr.failures[i], xkms.ErrStaticPasswordNotFound)
		var storeErr *PasswordStoreError
		require.ErrorAs(t, removeErr.failures[i], &storeErr)
		assert.Equal(t, name, storeErr.Message)
	}

	lines := strings.Split(strings.TrimSpace(stderr()), "\n")
	require.Len(t, lines, len(names), "one line on standard error for each failed name")
	assert.Contains(t, lines[0], "absent-one")
	assert.Contains(t, lines[1], "absent-two")
	assert.Contains(t, lines[2], `absent\nthree: `)
}

// TestRunPasswordRemove_KeptEntryWithLineBreakIsOneLine checks the two
// failures of an entry that exists: no answer, and a refused deletion.
func TestRunPasswordRemove_KeptEntryWithLineBreakIsOneLine(t *testing.T) {
	const name = "Database\nProd"
	tests := []struct {
		force string
		want  string
		cause error
	}{
		{force: "false", want: `  Database\nProd: failed to read input: EOF`, cause: io.EOF},
		{force: "true", want: `  Database\nProd: ` + xkms.ErrStaticPasswordReadOnly.Error(), cause: xkms.ErrStaticPasswordReadOnly},
	}
	for _, tt := range tests {
		t.Run("force="+tt.force, func(t *testing.T) {
			cmd, _, store := passwordTestCmd(t)
			pinned := samplePassword(name)
			pinned.ReadOnly = true
			addTestPassword(t, store, pinned)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", tt.force))
			pipeStdin(t, "")
			stderr := captureStderr(cmd)

			err := runPasswordRemove(cmd, []string{name})
			require.ErrorIs(t, err, tt.cause)
			var storeErr *PasswordStoreError
			require.ErrorAs(t, err, &storeErr)
			assert.Contains(t, storeErr.Message, name, "the error keeps the name as it was given")
			assert.Equal(t, tt.want+"\n", stderr())
		})
	}
}

func TestPrintRemoveFailure_EscapesNameAndCause(t *testing.T) {
	var buf bytes.Buffer
	printRemoveFailure(&buf, "a\r\n\x1b[31m\u0085\u2028b", "one\ntwo\tthree")
	assert.Equal(t, `  a\r\n\x1b[31m\u0085\u2028b: one\ntwo\tthree`+"\n", buf.String())

	// Text without control characters is printed as it is, as before.
	buf.Reset()
	printRemoveFailure(&buf, `Büro "A"\n 日本`, "not found")
	assert.Equal(t, `  Büro "A"\n 日本: not found`+"\n", buf.String())
}

func TestRunPasswordRemove_UnreadableAnswerFails(t *testing.T) {
	cmd, _, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	pipeStdin(t, "")
	stderr := captureStderr(cmd)

	err := runPasswordRemove(cmd, []string{"DatabaseProd"})
	require.ErrorIs(t, err, ErrPasswordDeleteFailed)
	assert.ErrorIs(t, err, io.EOF)
	assert.NotContains(t, err.Error(), "DatabaseProd")
	assert.Equal(t, "  DatabaseProd: failed to read input: EOF\n", stderr())
	assert.Equal(t, []string{"DatabaseProd"}, storedPasswordNames(t, store))
}

// TestRunPasswordRemove_FinalAnswerWithoutNewline checks that a refusal needs
// no newline. The cases y and yes guard older behaviour: input that ends
// before the newline does not confirm a removal.
func TestRunPasswordRemove_FinalAnswerWithoutNewline(t *testing.T) {
	tests := []struct {
		answer     string
		unfinished bool
	}{
		{answer: "no"},
		{answer: "n"},
		{answer: "maybe"},
		{answer: "y", unfinished: true},
		{answer: "yes", unfinished: true},
	}
	for _, tt := range tests {
		t.Run(tt.answer, func(t *testing.T) {
			cmd, buf, store := passwordTestCmd(t)
			addTestPassword(t, store, samplePassword("DatabaseProd"))
			pipeStdin(t, tt.answer)
			stderr := captureStderr(cmd)

			err := runPasswordRemove(cmd, []string{"DatabaseProd"})
			assert.Equal(t, []string{"DatabaseProd"}, storedPasswordNames(t, store))
			assert.NotContains(t, buf.String(), "Removed")
			if tt.unfinished {
				require.ErrorIs(t, err, ErrPasswordDeleteFailed)
				assert.ErrorIs(t, err, io.EOF)
				assert.Equal(t, "  DatabaseProd: failed to read input: EOF\n", stderr())
				assert.NotContains(t, buf.String(), "Skipped")
				return
			}
			require.NoError(t, err)
			assert.Empty(t, stderr())
			assert.Contains(t, buf.String(), "Skipped DatabaseProd")
		})
	}
}

// TestReadRemoveAnswer_ReadErrorAfterTextFails guards behaviour that is older
// than readRemoveAnswer: text that comes with a read error other than io.EOF
// is not an answer. Only the refusal shows that the kind of the error counts:
// a yes without a newline fails with every error.
func TestReadRemoveAnswer_ReadErrorAfterTextFails(t *testing.T) {
	for _, answer := range []string{"yes", "no"} {
		t.Run(answer, func(t *testing.T) {
			input := io.MultiReader(strings.NewReader(answer), iotest.ErrReader(io.ErrUnexpectedEOF))

			confirmed, err := readRemoveAnswer(bufio.NewReader(input))
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			assert.False(t, confirmed)
		})
	}
}

func TestRunPasswordRemove_RefusedDeletionFails(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	pinned := samplePassword("Pinned")
	pinned.ReadOnly = true
	addTestPassword(t, store, pinned)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
	stderr := captureStderr(cmd)

	err := runPasswordRemove(cmd, []string{"Pinned", "DatabaseProd"})
	require.ErrorIs(t, err, ErrPasswordDeleteFailed)
	assert.ErrorIs(t, err, xkms.ErrStaticPasswordReadOnly)
	assert.NotContains(t, err.Error(), "Pinned")
	assert.Contains(t, stderr(), "  Pinned: ")
	assert.Contains(t, buf.String(), "Removed: DatabaseProd")
	assert.Equal(t, []string{"Pinned"}, storedPasswordNames(t, store))
}

func TestRunPasswordRemove_AllNamesRemovedSucceeds(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	addTestPassword(t, store, samplePassword("DatabaseProd"))
	addTestPassword(t, store, samplePassword("WiFi"))
	pipeStdin(t, "y\nyes\n")

	require.NoError(t, runPasswordRemove(cmd, []string{"DatabaseProd", "WiFi"}))
	assert.Contains(t, buf.String(), "Removed: DatabaseProd")
	assert.Contains(t, buf.String(), "Removed: WiFi")
	assert.Empty(t, storedPasswordNames(t, store))
}

func TestRunPasswordType_RequiresName(t *testing.T) {
	cmd, _, _ := passwordTestCmd(t)
	assert.ErrorIs(t, runPasswordType(cmd, nil), ErrPasswordMissingTypeArg)
}

func TestPasswordStoreError_Message(t *testing.T) {
	assert.Equal(t, "password: add", (&PasswordStoreError{Operation: "add"}).Error())
	assert.Equal(t, "password: add: duplicate",
		(&PasswordStoreError{Operation: "add", Message: "duplicate"}).Error())
	assert.Equal(t, "password: add: permission denied",
		(&PasswordStoreError{Operation: "add", Err: os.ErrPermission}).Error())
	assert.Equal(t, "password: add: duplicate: permission denied",
		(&PasswordStoreError{Operation: "add", Message: "duplicate", Err: os.ErrPermission}).Error())
	assert.ErrorIs(t, &PasswordStoreError{Operation: "add", Err: os.ErrPermission}, os.ErrPermission)
}

// ---------------------------------------------------------------
// ssh profiles
// ---------------------------------------------------------------

// sshProfileCmd builds a detached command carrying the profile flags.
func newSSHProfileTestCmd(t *testing.T) (*cobra.Command, *bytes.Buffer) {
	t.Helper()

	cmd := &cobra.Command{Use: "ssh-profile-test"}
	fs := cmd.Flags()
	for _, name := range []string{
		"name", "host", "folder", "user", "key", "key-scope", "key-owner",
		"notes", "key-source", "ssh-config-alias", "identity",
	} {
		fs.String(name, "", "")
	}
	fs.Int("port", 0, "")
	fs.Bool("persist-session", false, "")

	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	return cmd, &buf
}

func TestRunSSHProfileAdd_RequiresNameAndTarget(t *testing.T) {
	withCLIHome(t)

	cmd, _ := newSSHProfileTestCmd(t)
	err := runSSHProfileAdd(cmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--name and (--host or --ssh-config-alias) are required")
	assert.True(t, errors.Is(err, ErrSSHProfileAddRequired))

	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "bastion"))
	err = runSSHProfileAdd(cmd, nil)
	require.Error(t, err, "a profile with no host and no ssh-config alias points nowhere")
}

func TestSSHProfiles_AddListGetMoveRemove(t *testing.T) {
	withCLIHome(t)

	add, addBuf := newSSHProfileTestCmd(t)
	require.NoError(t, setFlagForTest(t, add.Flags(), "name", "bastion"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "host", "bastion.example.com"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "user", "alice"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "port", "2222"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "key", "laptop"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "notes", "jump host"))
	require.NoError(t, runSSHProfileAdd(add, nil))
	assert.Contains(t, addBuf.String(), `Added SSH profile "bastion" (bastion.example.com)`)

	list, listBuf := newSSHProfileTestCmd(t)
	require.NoError(t, runSSHProfileList(list, nil))
	listOut := listBuf.String()
	assert.Contains(t, listOut, "bastion")
	assert.Contains(t, listOut, "alice@bastion.example.com:2222")
	assert.Contains(t, listOut, "key=laptop")

	get, getBuf := newSSHProfileTestCmd(t)
	require.NoError(t, runSSHProfileGet(get, []string{"bastion"}))
	getOut := getBuf.String()
	assert.Contains(t, getOut, "Name: bastion")
	assert.Contains(t, getOut, "Host: bastion.example.com")
	assert.Contains(t, getOut, "Port: 2222")
	assert.Contains(t, getOut, "Notes: jump host")

	move, moveBuf := newSSHProfileTestCmd(t)
	require.NoError(t, setFlagForTest(t, move.Flags(), "folder", "prod"))
	require.NoError(t, runSSHProfileMove(move, []string{"bastion"}))
	assert.Contains(t, moveBuf.String(), `Moved "bastion" to "prod"`)

	byFolder, byFolderBuf := newSSHProfileTestCmd(t)
	require.NoError(t, setFlagForTest(t, byFolder.Flags(), "folder", "prod"))
	require.NoError(t, runSSHProfileList(byFolder, nil))
	assert.Contains(t, byFolderBuf.String(), "bastion")

	remove, removeBuf := newSSHProfileTestCmd(t)
	require.NoError(t, runSSHProfileRemove(remove, []string{"bastion"}))
	assert.Contains(t, removeBuf.String(), `Deleted SSH profile "bastion"`)

	after, afterBuf := newSSHProfileTestCmd(t)
	require.NoError(t, runSSHProfileList(after, nil))
	assert.Contains(t, afterBuf.String(), "No SSH profiles found")
}

func TestRunSSHProfileAdd_LocalIdentityImpliesLocalKeySource(t *testing.T) {
	withCLIHome(t)

	add, _ := newSSHProfileTestCmd(t)
	require.NoError(t, setFlagForTest(t, add.Flags(), "name", "legacy"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "host", "legacy.example.com"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "identity", "~/.ssh/id_ed25519"))
	require.NoError(t, runSSHProfileAdd(add, nil))

	store, closeStore, err := xkeyProfileStore(nil)
	require.NoError(t, err)
	defer closeStore()
	p, err := store.Get("legacy")
	require.NoError(t, err)
	assert.Equal(t, "local", p.KeySource,
		"a local identity file must default the key source to the local agent")
	assert.Equal(t, "local", p.KeyOwner,
		"an unset --key-owner must default to local rather than an empty owner")
	assert.Equal(t, "~/.ssh/id_ed25519", p.LocalIdentity)
}

// TestSSHProfileAdd_AliasOnlyStoresTheAliasAsHost adds a profile with only an
// ssh_config alias. The profile store needs a host, so the alias is stored as
// the host too, and the printed line names it.
func TestSSHProfileAdd_AliasOnlyStoresTheAliasAsHost(t *testing.T) {
	withCLIHome(t)

	add, out := newSSHProfileTestCmd(t)
	require.NoError(t, setFlagForTest(t, add.Flags(), "name", "legacy"))
	require.NoError(t, setFlagForTest(t, add.Flags(), "ssh-config-alias", "legacy-host"))
	require.NoError(t, runSSHProfileAdd(add, nil))
	assert.Equal(t, "Added SSH profile \"legacy\" (legacy-host)\n", out.String())

	store, closeStore, err := xkeyProfileStore(nil)
	require.NoError(t, err)
	defer closeStore()
	p, err := store.Get("legacy")
	require.NoError(t, err)
	assert.Equal(t, "legacy-host", p.Host)
	assert.Equal(t, "legacy-host", p.SSHConfigAlias)
	assert.Equal(t, "local", p.KeySource)
}

// TestSSHProfileAdd_HostAndAlias adds a profile with each combination of host
// and ssh_config alias. Only the same value in both is refused.
func TestSSHProfileAdd_HostAndAlias(t *testing.T) {
	for _, tc := range []struct {
		name, host, alias string
		wantHost          string
		wantErr           error
	}{
		{name: "same value", host: "bastion", alias: "bastion", wantErr: ErrSSHProfileHostIsAlias},
		{name: "host only", host: "bastion", wantHost: "bastion"},
		{name: "alias only", alias: "bastion", wantHost: "bastion"},
		{name: "different values", host: "bastion.example.com", alias: "bastion", wantHost: "bastion.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withCLIHome(t)

			add, out := newSSHProfileTestCmd(t)
			require.NoError(t, setFlagForTest(t, add.Flags(), "name", "p"))
			if tc.host != "" {
				require.NoError(t, setFlagForTest(t, add.Flags(), "host", tc.host))
			}
			if tc.alias != "" {
				require.NoError(t, setFlagForTest(t, add.Flags(), "ssh-config-alias", tc.alias))
			}
			err := runSSHProfileAdd(add, nil)

			store, closeStore, serr := xkeyProfileStore(nil)
			require.NoError(t, serr)
			defer closeStore()
			profiles, serr := store.List()
			require.NoError(t, serr)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Contains(t, err.Error(), "leave --host out")
				assert.Empty(t, out.String())
				assert.Empty(t, profiles)
				return
			}
			require.NoError(t, err)
			require.Len(t, profiles, 1)
			assert.Equal(t, tc.wantHost, profiles[0].Host)
			assert.Equal(t, tc.alias, profiles[0].SSHConfigAlias)
		})
	}
}

func TestRunSSHProfileGet_UnknownProfile(t *testing.T) {
	withCLIHome(t)

	cmd, _ := newSSHProfileTestCmd(t)
	assert.Error(t, runSSHProfileGet(cmd, []string{"absent"}))
}

func TestRunSSHProfileMove_RequiresFolder(t *testing.T) {
	withCLIHome(t)

	cmd, _ := newSSHProfileTestCmd(t)
	err := runSSHProfileMove(cmd, []string{"bastion"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--folder is required")
	assert.True(t, errors.Is(err, ErrSSHProfileMoveFolder))
}

func TestXKeyHostKeyStore_OpensUnderResolvedHome(t *testing.T) {
	withCLIHome(t)

	store, closeStore, err := xkeyHostKeyStore(nil)
	require.NoError(t, err)
	defer closeStore()
	require.NotNil(t, store)
}

// ---------------------------------------------------------------
// cert (file-backed PIV storage)
// ---------------------------------------------------------------

// certTestCmd builds a detached command carrying the cert flags.
func certTestCmd(t *testing.T) (*cobra.Command, *bytes.Buffer) {
	t.Helper()

	cmd := &cobra.Command{Use: "cert-test"}
	fs := cmd.Flags()
	for _, name := range []string{"server", "cn", "slot", "spki-pin", "profile", "file"} {
		fs.String(name, "", "")
	}
	fs.Int("validity-days", 0, "")

	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	return cmd, &buf
}

func TestRunCertShow_MissingCertificate(t *testing.T) {
	withFilePIVStorage(t)

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))

	err := runCertShow(cmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertNotFound)
}

func TestRunCertShow_RendersStoredCertificate(t *testing.T) {
	withFilePIVStorage(t)

	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "client-cert")))
	require.NoError(t, storage.Close())

	cmd, buf := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))
	require.NoError(t, runCertShow(cmd, nil))

	out := buf.String()
	assert.Contains(t, out, "Client Certificate - Slot")
	assert.Contains(t, out, "client-cert")
	assert.Contains(t, out, "Serial Number: 42")
	assert.Contains(t, out, "Key Algorithm: ECDSA")
	assert.Contains(t, out, "DNS Names:     piv.example.com")
	assert.Contains(t, out, "Key Usage:")
	assert.Contains(t, out, "Is CA:         false")
	assert.Contains(t, out, "Status:        VALID")
}

func TestRunCertShow_RejectsInvalidSlot(t *testing.T) {
	withFilePIVStorage(t)

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", "zz"))
	assert.Error(t, runCertShow(cmd, nil))
}

func TestRunCertExport_RequiresFile(t *testing.T) {
	withFilePIVStorage(t)

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))
	assert.ErrorIs(t, runCertExport(cmd, nil), ErrCertFileRequired)
}

func TestRunCertExport_WritesPrivatePEM(t *testing.T) {
	withFilePIVStorage(t)

	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "exported-cert")))
	require.NoError(t, storage.Close())

	target := filepath.Join(t.TempDir(), "client.pem")
	cmd, buf := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "file", target))

	require.NoError(t, runCertExport(cmd, nil))
	assert.Contains(t, buf.String(), "Certificate exported from slot")
	assert.Contains(t, buf.String(), "exported-cert")

	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)

	parsed, err := parsePEMCertificate(data)
	require.NoError(t, err)
	assert.Equal(t, "exported-cert", parsed.Subject.CommonName)
}

func TestRunCertExport_MissingCertificate(t *testing.T) {
	withFilePIVStorage(t)

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "file", filepath.Join(t.TempDir(), "out.pem")))

	err := runCertExport(cmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertNotFound)
}

func TestRunCertExport_ReportsUnwritableTarget(t *testing.T) {
	withFilePIVStorage(t)

	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "cert")))
	require.NoError(t, storage.Close())

	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "file", filepath.Join(blocker, "out.pem")))

	err = runCertExport(cmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertExportFailed)
}

func TestRunCertRequest_RejectsMissingSPKIPin(t *testing.T) {
	withFilePIVStorage(t)

	cmd, _ := certTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "server", "https://ca.example.com"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "cn", "alice"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "slot", string(xkms.PIVSlotAuthentication)))

	err := runCertRequest(cmd, nil)
	require.Error(t, err)
	// Without a pin the client cannot establish trust; whichever step fails
	// first, the command must never reach the network unpinned.
	assert.NotContains(t, strings.ToLower(err.Error()), "certificate issued")
}
