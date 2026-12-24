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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// storedPasswords opens the store at storePath again and returns its entries.
func storedPasswords(t *testing.T, storePath string) []*xkms.StaticPassword {
	t.Helper()

	store, err := openPasswordStore(storePath)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	entries, err := store.List()
	require.NoError(t, err)
	return entries
}

// capturedErrors returns what run writes to standard error, whether it writes
// to os.Stderr or to the error writer of cmd. What cmd writes to its standard
// output is not part of it.
func capturedErrors(t *testing.T, cmd *cobra.Command, run func()) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "stderr")
	file, err := os.Create(path)
	require.NoError(t, err)
	func() {
		original, originalOfCmd := os.Stderr, cmd.ErrOrStderr()
		os.Stderr = file
		cmd.SetErr(file)
		defer func() {
			os.Stderr = original
			cmd.SetErr(originalOfCmd)
		}()
		run()
	}()
	require.NoError(t, file.Close())
	written, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(written)
}

// removalErrors runs the password remove command on DatabaseProd and returns
// what it wrote to standard error. The value the command returns has its own
// tests and is not checked here.
func removalErrors(t *testing.T, cmd *cobra.Command) string {
	t.Helper()
	return capturedErrors(t, cmd, func() {
		_ = runPasswordRemove(cmd, []string{"DatabaseProd"})
	})
}

func TestCapturedErrors_BothErrorWritersAndNoOutput(t *testing.T) {
	cmd, buf, _ := passwordTestCmd(t)

	stderr := capturedErrors(t, cmd, func() {
		_, err := fmt.Fprintln(os.Stderr, "direct")
		assert.NoError(t, err)
		_, err = fmt.Fprintln(cmd.ErrOrStderr(), "through the command")
		assert.NoError(t, err)
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "output")
		assert.NoError(t, err)
	})
	assert.Equal(t, "direct\nthrough the command\n", stderr)
	assert.Equal(t, "output\n", buf.String())
}

// onDiskPasswordCommands are the password commands that open the store on
// disk, each with the arguments it needs to get that far.
func onDiskPasswordCommands() map[string][]string {
	return map[string][]string{
		"add":    {"add", "--name", "DatabaseProd", "--generate"},
		"list":   {"list", "--source", sourceDisk},
		"get":    {"get", "DatabaseProd"},
		"remove": {"remove", "DatabaseProd", "--force"},
		"status": {"status", "--source", sourceDisk},
	}
}

func TestPasswordAdd_RefusedEntryIsNotStored(t *testing.T) {
	tests := []struct {
		name  string
		stdin string
		args  []string
		want  error
	}{
		{"empty standard input", "", []string{"--name", "New", "--password-stdin"}, ErrPasswordStdinEmpty},
		{"only a newline on standard input", "\n", []string{"--name", "New", "--password-stdin"}, ErrPasswordStdinEmpty},
		{"generated length too short", "", []string{"--name", "New", "--generate", "--length", "1"}, ErrPasswordGenerateFailed},
		{"generated length negative", "", []string{"--name", "New", "--generate", "--length", "-1"}, ErrPasswordGenerateFailed},
		{"name of only spaces", "new-value\n", []string{"--name", "   ", "--password-stdin"}, ErrPasswordAddFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withTempXKEYHome(t)
			t.Setenv(passwordValueSource.envVar, "")
			store := t.TempDir()
			stubStdin(t, []byte(tt.stdin), nil)

			out, _, err := runPasswordCmd(t, append([]string{"add", "--store", store}, tt.args...)...)
			require.ErrorIs(t, err, tt.want)
			assert.NotContains(t, out, "Added password")
			assert.NotContains(t, out, "Generated:")
			assert.Empty(t, storedPasswords(t, store))
		})
	}
}

func TestPasswordAdd_DuplicateKeepsFirstEntry(t *testing.T) {
	// Names are case-insensitive, so both spellings name the first entry.
	for _, name := range []string{"DatabaseProd", "databaseprod"} {
		t.Run(name, func(t *testing.T) {
			withTempXKEYHome(t)
			t.Setenv(passwordValueSource.envVar, "")
			store := t.TempDir()
			addTestPassword(t, store, samplePassword("DatabaseProd"))
			stubStdin(t, []byte("other-value\n"), nil)

			out, _, err := runPasswordCmd(t, "add", "--store", store, "--name", name, "--password-stdin")
			require.ErrorIs(t, err, ErrPasswordAddFailed)
			require.ErrorIs(t, err, xkms.ErrStaticPasswordExists)
			assert.NotContains(t, out, "Added password")

			entries := storedPasswords(t, store)
			require.Len(t, entries, 1)
			assert.Equal(t, "DatabaseProd", entries[0].Name)
			assert.Equal(t, "s3cr3t-value", entries[0].Password)
			assert.Equal(t, "alice", entries[0].Username)
		})
	}
}

// This checks what the command leaves in the store and what it tells the user.
// The value it returns is checked by the tests of the change to that value.
func TestRunPasswordRemove_UnansweredQuestionKeepsEntry(t *testing.T) {
	// "y" without a newline is input that ended before the answer did.
	for name, stdin := range map[string]string{"no input": "", "unfinished answer": "y"} {
		t.Run(name, func(t *testing.T) {
			cmd, buf, store := passwordTestCmd(t)
			addTestPassword(t, store, samplePassword("DatabaseProd"))
			pipeStdin(t, stdin)

			stderr := removalErrors(t, cmd)
			assert.Contains(t, stderr, "DatabaseProd: failed to read input")
			assert.Contains(t, buf.String(), "Remove password 'DatabaseProd'? [y/N]: ")
			assert.NotContains(t, buf.String(), "Removed")

			entries := storedPasswords(t, store)
			require.Len(t, entries, 1)
			assert.Equal(t, "s3cr3t-value", entries[0].Password)
		})
	}
}

// As above, the value the command returns is checked by the tests of the
// change to that value.
func TestRunPasswordRemove_ReadOnlyEntryIsKept(t *testing.T) {
	cmd, buf, store := passwordTestCmd(t)
	readOnly := samplePassword("DatabaseProd")
	readOnly.ReadOnly = true
	addTestPassword(t, store, readOnly)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))

	stderr := removalErrors(t, cmd)
	assert.Contains(t, stderr, "DatabaseProd: ")
	assert.Contains(t, stderr, xkms.ErrStaticPasswordReadOnly.Error())
	assert.NotContains(t, buf.String(), "Removed")

	entries := storedPasswords(t, store)
	require.Len(t, entries, 1)
	assert.Equal(t, "s3cr3t-value", entries[0].Password)
	assert.True(t, entries[0].ReadOnly)
}

func TestPasswordCommands_StorePathIsARegularFile(t *testing.T) {
	for name, args := range onDiskPasswordCommands() {
		t.Run(name, func(t *testing.T) {
			withTempXKEYHome(t)
			t.Setenv(passwordValueSource.envVar, "")
			notADir := filepath.Join(t.TempDir(), "store")
			require.NoError(t, os.WriteFile(notADir, []byte("keep me"), 0o600))

			out, _, err := runPasswordCmd(t, append(args, "--store", notADir)...)
			require.ErrorIs(t, err, ErrPasswordStoreOpenFailed)
			assert.NotContains(t, out, "No passwords found")
			assert.NotContains(t, out, "Available:")

			content, err := os.ReadFile(notADir)
			require.NoError(t, err)
			assert.Equal(t, "keep me", string(content))
		})
	}
}

func TestPasswordCommands_HomeCannotBeResolved(t *testing.T) {
	for name, args := range onDiskPasswordCommands() {
		t.Run(name, func(t *testing.T) {
			resetCommandFlagsForTest(t, RootCmd)
			resetPasswordFlags()
			isolateDataDirSources(t)
			// A regular file can be neither used nor created as a home.
			blocker := filepath.Join(t.TempDir(), "not-a-dir")
			require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
			t.Setenv(xhome.EnvHome, blocker)
			_, want := passwordStorePath(passwordGetCmd)
			require.Error(t, want)

			// RootCmd refuses this home itself before any command runs, so the
			// password command is run directly to see its own answer.
			cmd, _, err := RootCmd.Find(append([]string{"password"}, args...))
			require.NoError(t, err)
			require.NoError(t, cmd.ParseFlags(args[1:]))
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			t.Cleanup(func() { cmd.SetOut(nil) })
			err = cmd.RunE(cmd, cmd.Flags().Args())
			require.EqualError(t, err, want.Error(), "the command reports why it has no store path")
			assert.Empty(t, buf.String())
		})
	}
}

// withMalformedBody returns the stored entry with the body of its envelope
// replaced by one that is not a password, and everything else as it was.
func withMalformedBody(t *testing.T, entry []byte) []byte {
	t.Helper()

	// The file holds the length of the key, the key, then the envelope.
	const lengthSize = 4
	require.Greater(t, len(entry), lengthSize)
	start := lengthSize + int(binary.BigEndian.Uint32(entry))
	require.Greater(t, len(entry), start)
	header := entry[:start:start]

	var envelope map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(entry[start:], &envelope))
	var body []byte
	require.NoError(t, json.Unmarshal(envelope["body"], &body))
	require.True(t, json.Valid(body), "the envelope holds the entry in its body")

	malformed, err := json.Marshal([]byte("not a password"))
	require.NoError(t, err)
	envelope["body"] = malformed
	value, err := json.Marshal(envelope)
	require.NoError(t, err)
	return append(header, value...)
}

func TestPasswordList_DamagedEntryIsAnError(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, []byte) []byte{
		"overwritten":   func(*testing.T, []byte) []byte { return []byte("damaged") },
		"value damaged": withMalformedBody,
		"emptied":       func(*testing.T, []byte) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			withTempXKEYHome(t)
			store := t.TempDir()
			addTestPassword(t, store, samplePassword("DatabaseProd"))
			damaged := 0
			require.NoError(t, filepath.WalkDir(store, func(path string, d fs.DirEntry, err error) error {
				// The dot files describe the store, not an entry.
				if err != nil || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
					return err
				}
				entry, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				damaged++
				if err := os.WriteFile(path, damage(t, entry), 0o600); err != nil {
					return err
				}
				onDisk, err := os.ReadFile(path)
				assert.NotEqual(t, entry, onDisk, "the entry on disk is damaged")
				return err
			}))
			require.Equal(t, 1, damaged, "the store keeps its one entry in one file")

			out, _, err := runPasswordCmd(t, "list", "--source", sourceDisk, "--store", store)
			require.ErrorIs(t, err, ErrPasswordListFailed)
			assert.NotContains(t, out, "No passwords found")
			assert.NotContains(t, out, "Static Passwords")
		})
	}
}

func TestPasswordCommands_SourceDaemonWithoutDaemon(t *testing.T) {
	for _, name := range []string{"list", "status"} {
		t.Run(name, func(t *testing.T) {
			withTempXKEYHome(t)
			store := t.TempDir()
			addTestPassword(t, store, samplePassword("DatabaseProd"))

			out, _, err := runPasswordCmd(t, name, "--source", sourceDaemon,
				"--socket", noDaemonSocket(t), "--store", store)
			require.ErrorIs(t, err, ErrStateDaemonRequired)
			assert.NotContains(t, out, "DatabaseProd")
			assert.NotContains(t, out, "Password Count:")
			assert.NotContains(t, out, "Source:", "nothing is reported from the store on disk")
		})
	}
}

func TestPasswordCommands_ServerCannotBeReached(t *testing.T) {
	for name, args := range map[string][]string{
		"unlock":       {"unlock"},
		"lock":         {"lock"},
		"access-mode":  {"access-mode", "--mode", AccessModeSessionBased},
		"status":       {"status", "--source", sourceXKMSd},
		"vault status": {"vault", "status"},
		"vault enroll": {"vault", "enroll"},
	} {
		t.Run(name, func(t *testing.T) {
			mock := newVaultTestClient(t)
			mock.connectErr = errVaultServer
			withMockPasswordClient(t, mock)
			t.Setenv("XKEY_VAULT_PASSPHRASE", "correct horse")

			_, _, err := runPasswordCmd(t, args...)
			require.ErrorIs(t, err, ErrPasswordConnectFailed)
			require.ErrorIs(t, err, errVaultServer)
			assert.Zero(t, mock.unlockCalls+mock.lockCalls+mock.statusCalls+mock.setModeCalls)
			assert.Zero(t, mock.vaultStatusCalls)
			assert.Nil(t, mock.lastEnrollReq)
		})
	}
}
