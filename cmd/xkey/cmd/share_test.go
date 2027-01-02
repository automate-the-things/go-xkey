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
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/sharecustody"
	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	shareTestPassword   = "share-test-barrier-password"
	shareTestCiphertext = "the-sealed-share-of-the-test"
)

// initShareTestBarrier gives the test a home with a barrier, whose password is
// in the environment. It returns the data directory.
func initShareTestBarrier(t *testing.T) string {
	t.Helper()
	dataDir := initTestOATHBarrier(t, isolatedBackupHome(t), shareTestPassword)
	t.Setenv("XKEY_DATA_DIR", "")
	t.Setenv(barrierPasswordSource.envVar, shareTestPassword)
	return dataDir
}

// newShareTestCmd returns a private copy of a share command that reads input,
// and the buffer of its output.
func newShareTestCmd(t *testing.T, template *cobra.Command, input string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd, out := newDetachedOATHCmd(t, template)
	cmd.SetIn(strings.NewReader(input))
	return cmd, out
}

// saveTestHolding stores a holding in the barrier, as a claim will do.
func saveTestHolding(t *testing.T, name, server, holder string, index int) {
	t.Helper()
	envelope, err := json.Marshal(qrdb.ShareEnvelope{
		Version:    1,
		KEM:        qrdb.KEMMLKEM768X25519,
		Scope:      "system",
		Domain:     "unseal",
		Holder:     holder,
		ShareIndex: index,
		Threshold:  2,
		Total:      3,
		Ciphertext: []byte(shareTestCiphertext),
	})
	require.NoError(t, err)
	holding, err := sharecustody.NewHolding(name, server, envelope, time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	store := openShareTestStore(t)
	require.NoError(t, store.Save(context.Background(), holding))
	require.NoError(t, store.Close())
}

// openShareTestStore opens the store the way the commands do.
func openShareTestStore(t *testing.T) sharecustody.ShareStore {
	t.Helper()
	cmd, _ := newShareTestCmd(t, shareListCmd, "")
	store, err := openLocalShareStore(cmd)
	require.NoError(t, err)
	return store
}

// requireHolding checks whether the store has a holding of the given name.
func requireHolding(t *testing.T, name string, want bool) {
	t.Helper()
	store := openShareTestStore(t)
	_, err := store.Load(context.Background(), name)
	require.NoError(t, store.Close())
	if want {
		require.NoError(t, err)
		return
	}
	require.ErrorIs(t, err, sharecustody.ErrHoldingNotFound)
}

// --- Command structure tests ---

func TestShareCmd_Properties(t *testing.T) {
	assert.Equal(t, "share", shareCmd.Use)
	assert.Contains(t, shareCmd.Short, "Shamir")

	names := make([]string, 0, 2)
	for _, cmd := range shareCmd.Commands() {
		names = append(names, cmd.Name())
	}
	assert.ElementsMatch(t, []string{"request", "list", "delete"}, names, "a verb is registered with the slice that brings it")
}

func TestShareCmd_RegisteredOnRoot(t *testing.T) {
	found := false
	for _, cmd := range RootCmd.Commands() {
		if cmd.Name() == "share" {
			found = true
			break
		}
	}
	assert.True(t, found, "share command should be registered on root")
}

func TestShareListCmd_Properties(t *testing.T) {
	assert.Equal(t, "list", shareListCmd.Use)
	assert.NotEmpty(t, shareListCmd.Short)
	assert.NotNil(t, shareListCmd.RunE)
	assert.Contains(t, shareListCmd.Aliases, "ls")
}

func TestShareDeleteCmd_Properties(t *testing.T) {
	assert.Equal(t, "delete <name>", shareDeleteCmd.Use)
	assert.NotEmpty(t, shareDeleteCmd.Short)
	assert.NotNil(t, shareDeleteCmd.RunE)
	assert.Contains(t, shareDeleteCmd.Aliases, "rm")
	assert.Error(t, shareDeleteCmd.Args(shareDeleteCmd, nil), "delete needs a name")

	for _, name := range []string{"force", "barrier-password-file", barrierPasswordSource.stdinFlag} {
		assert.NotNil(t, shareDeleteCmd.Flags().Lookup(name), "delete should have --%s flag", name)
	}
}

// --- runShareList tests ---

func TestRunShareList_Empty(t *testing.T) {
	initShareTestBarrier(t)

	cmd, out := newShareTestCmd(t, shareListCmd, "")
	require.NoError(t, runShareList(cmd, nil))
	assert.Contains(t, out.String(), "No shares stored locally.")
}

func TestRunShareList_WithEntries(t *testing.T) {
	initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	saveTestHolding(t, "backup", "grpcs://server2:9090", "bob", 2)

	cmd, out := newShareTestCmd(t, shareListCmd, "")
	require.NoError(t, runShareList(cmd, nil))

	output := out.String()
	for _, want := range []string{
		"Locally Stored Shares (2)",
		"NAME", "SERVER", "SCOPE", "DOMAIN", "HOLDER", "INDEX", "SUITE", "STORED AT",
		"ops", "grpcs://server1:9090", "alice",
		"backup", "grpcs://server2:9090", "bob",
		"system", "unseal", "mlkem768-x25519", "2026-06-15T12:00:00Z",
	} {
		assert.Contains(t, output, want)
	}
	assert.NotContains(t, output, shareTestCiphertext)
}

// --- barrier tests ---

// TestShare_WithoutABarrierIsRefused runs both verbs on an xkey that has no
// barrier, and checks that no store is made.
func TestShare_WithoutABarrierIsRefused(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Setenv("XKEY_DATA_DIR", "")

	list, _ := newShareTestCmd(t, shareListCmd, "")
	errList := runShareList(list, nil)
	require.ErrorIs(t, errList, sharecustody.ErrShareBarrierRequired)
	assert.Contains(t, errList.Error(), "xkey barrier init")

	del, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(del, []string{"ops"}), sharecustody.ErrShareBarrierRequired)
	assert.Empty(t, out.String(), "nothing is asked")

	_, err := os.Stat(filepath.Join(backupTestDataDir(home), "shares"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestShare_WrongBarrierPasswordIsRefused(t *testing.T) {
	initShareTestBarrier(t)
	t.Setenv(barrierPasswordSource.envVar, "another-password")

	cmd, _ := newShareTestCmd(t, shareListCmd, "")
	err := runShareList(cmd, nil)
	require.ErrorIs(t, err, ErrShareStoreOpen)
	require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
}

// TestShare_NoPlainEnvelopeOnDisk reads every file below the data directory
// after a holding was stored.
func TestShare_NoPlainEnvelopeOnDisk(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	encoded := base64.StdEncoding.EncodeToString([]byte(shareTestCiphertext))

	files := 0
	require.NoError(t, filepath.WalkDir(dataDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, plain := range []string{shareTestCiphertext, encoded, "server1", "alice"} {
			assert.NotContains(t, string(content), plain, "%s holds the record in plain", path)
		}
		return nil
	}))
	assert.NotZero(t, files)
}

// --- runShareDelete tests ---

func TestRunShareDelete_Success(t *testing.T) {
	initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://delete-server:9090", "alice", 1)
	saveTestHolding(t, "backup", "grpcs://server2:9090", "bob", 2)
	logs := captureDefaultLog(t)

	cmd, out := newShareTestCmd(t, shareDeleteCmd, "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))

	assert.Contains(t, out.String(), `Deleted share "ops"`)
	assert.Contains(t, out.String(), "grpcs://delete-server:9090")
	assert.NotContains(t, out.String(), "[y/N]")
	assert.Contains(t, logs.String(), "operation="+string(audit.OpKeyDeleted))
	assert.Contains(t, logs.String(), "keyId=ops")

	requireHolding(t, "ops", false)
	requireHolding(t, "backup", true)
}

func TestRunShareDelete_NotFound(t *testing.T) {
	initShareTestBarrier(t)

	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	err := runShareDelete(cmd, []string{"ghost"})
	require.ErrorIs(t, err, ErrShareDeleteFailed)
	require.ErrorIs(t, err, sharecustody.ErrHoldingNotFound)
	assert.Contains(t, err.Error(), `"ghost"`)
	assert.Empty(t, out.String(), "nothing is asked")
}

// TestShareDelete_AsksAndNamesTheHolder verifies the question, and that only a
// yes deletes.
func TestShareDelete_AsksAndNamesTheHolder(t *testing.T) {
	initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)

	for _, tc := range []struct {
		name, answer string
		wantErr      error
		kept         bool
	}{
		{name: "no", answer: "n\n", kept: true},
		{name: "empty line", answer: "\n", kept: true},
		{name: "no input", answer: "", wantErr: ErrShareDeleteFailed, kept: true},
		{name: "yes", answer: "y\n", kept: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, out := newShareTestCmd(t, shareDeleteCmd, tc.answer)
			require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), tc.wantErr)

			for _, want := range []string{`holder "alice"`, "grpcs://server1:9090", "cannot be claimed again", "[y/N]"} {
				assert.Contains(t, out.String(), want)
			}
			requireHolding(t, "ops", tc.kept)
		})
	}
}

// putUnreadableRecord stores a record of the given name that is no holding.
func putUnreadableRecord(t *testing.T, dataDir, name string) {
	t.Helper()
	putBarrierRecord(t, dataDir, sharecustody.BarrierPrefix, name)
}

// putBarrierRecord stores a record that cannot be read for name under prefix.
func putBarrierRecord(t *testing.T, dataDir, prefix, name string) {
	t.Helper()
	cmd, _ := newShareTestCmd(t, shareListCmd, "")
	backend, err := openBarrier(barrierPasswordOf(cmd, resolveBarrierPassword), dataDir, "")
	require.NoError(t, err)
	key := prefix + base64.RawURLEncoding.EncodeToString([]byte(name))
	require.NoError(t, backend.Put(context.Background(), key, []byte("not-json")))
	require.NoError(t, backend.Close())
}

func TestShare_UnreadableRecordIsListedAndDeleted(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	putUnreadableRecord(t, dataDir, "broken")

	list, out := newShareTestCmd(t, shareListCmd, "")
	err := runShareList(list, nil)
	require.ErrorIs(t, err, ErrShareStoreList)
	require.ErrorIs(t, err, sharecustody.ErrHoldingUnreadable)
	assert.ErrorContains(t, err, `"broken"`)
	assert.Contains(t, out.String(), "grpcs://server1:9090")

	refuse, out := newShareTestCmd(t, shareDeleteCmd, "n\n")
	require.NoError(t, runShareDelete(refuse, []string{"broken"}))
	assert.Contains(t, out.String(), `Share "broken" cannot be read`)
	assert.Contains(t, out.String(), "[y/N]")
	list, _ = newShareTestCmd(t, shareListCmd, "")
	require.ErrorIs(t, runShareList(list, nil), sharecustody.ErrHoldingUnreadable)

	agree, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(agree, []string{"broken"}))
	assert.Contains(t, out.String(), `Deleted share "broken"`)
	list, _ = newShareTestCmd(t, shareListCmd, "")
	require.NoError(t, runShareList(list, nil))
	requireHolding(t, "ops", true)
}

func TestShareList_OnlyAnUnreadableRecordIsNotAnEmptyList(t *testing.T) {
	putUnreadableRecord(t, initShareTestBarrier(t), "broken")
	list, out := newShareTestCmd(t, shareListCmd, "")
	require.ErrorIs(t, runShareList(list, nil), sharecustody.ErrHoldingUnreadable)
	assert.NotContains(t, out.String(), "No shares stored")
}

// TestShareDelete_PasswordOnStdinNeedsForce verifies that the answer is not
// read from the input that has the barrier password.
func TestShareDelete_PasswordOnStdinNeedsForce(t *testing.T) {
	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), barrierPasswordSource.stdinFlag, "true"))
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), ErrShareStdinConflict)
	assert.Empty(t, out.String())
}

func TestShareDelete_AuditFailureIsReported(t *testing.T) {
	initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	errAudit := errors.New("audit log is full")
	previous := newShareAuditLogger
	newShareAuditLogger = func(xkms.StorageBackend, string) shareAuditLogger { return &failingAuditLogger{err: errAudit} }
	t.Cleanup(func() { newShareAuditLogger = previous })

	cmd, _ := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), errAudit)
}

// TestShareDelete_HoldingWithKeys verifies that the question names the keys,
// that a no keeps them, and that the name can be used again after a yes.
func TestShareDelete_HoldingWithKeys(t *testing.T) {
	for _, backend := range []sharecustody.KeyBackend{
		sharecustody.KeyBackendTPM, sharecustody.KeyBackendPIV, sharecustody.KeyBackendPKCS11, sharecustody.KeyBackendSoftware,
	} {
		t.Run(string(backend), func(t *testing.T) {
			initShareTestBarrier(t)
			tpm, token := &shareTestKeys{}, &shareTestToken{}
			useShareTPM(t, tpm, nil)
			if backend == sharecustody.KeyBackendPKCS11 {
				useShareToken(t, token)
			}
			require.NoError(t, requestShare(t, "ops", "key-backend", string(backend)).err)
			saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)

			refuse, out := newShareTestCmd(t, shareDeleteCmd, "n\n")
			require.NoError(t, runShareDelete(refuse, []string{"ops"}))
			assert.Contains(t, out.String(), "Its keys are deleted too")
			requireHolding(t, "ops", true)
			require.NotNil(t, storedShareKeys(t, "ops"))

			agree, _ := newShareTestCmd(t, shareDeleteCmd, "y\n")
			require.NoError(t, runShareDelete(agree, []string{"ops"}))
			requireHolding(t, "ops", false)
			assert.Nil(t, storedShareKeys(t, "ops"))
			assert.Empty(t, tpm.keys)
			assert.Empty(t, token.store.keys)
			require.NoError(t, requestShare(t, "ops", "key-backend", string(backend)).err)
		})
	}
}

func TestShareDelete_KeysWithoutAHolding(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	require.NoError(t, requestShare(t, "ops").err)

	log := captureShareAudit(t)
	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	assert.Contains(t, out.String(), `There is no share "ops" yet`)
	assert.Contains(t, out.String(), "Delete the keys? [y/N]")
	assert.Contains(t, out.String(), `Deleted the keys of share "ops"`)
	assert.Contains(t, log.String(), "operation=key_deleted success=true")
	assert.Contains(t, log.String(), "keyId=share-keys/ops")
	assert.Nil(t, storedShareKeys(t, "ops"))

	cmd, _ = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), sharecustody.ErrHoldingNotFound)
}

// TestShareDelete_KeysThatCannotBeRemoved verifies that the command fails and
// keeps the record of the keys, and that it can be repeated for them.
func TestShareDelete_KeysThatCannotBeRemoved(t *testing.T) {
	initShareTestBarrier(t)
	tpm := &shareTestKeys{}
	useShareTPM(t, tpm, nil)
	require.NoError(t, requestShare(t, "ops").err)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)

	tpm.deleteErr = errors.New("the TPM does not answer")
	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	err := runShareDelete(cmd, []string{"ops"})
	require.ErrorIs(t, err, ErrShareKeysRemain)
	require.ErrorIs(t, err, tpm.deleteErr)
	assert.Contains(t, out.String(), `Deleted share "ops"`)
	assert.NotContains(t, out.String(), "Deleted the keys")
	requireHolding(t, "ops", false)
	require.NotNil(t, storedShareKeys(t, "ops"))

	useShareTPM(t, nil, errShareNoTPM)
	cmd, _ = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), sharecustody.ErrKeyBackendUnavailable)
	require.NotNil(t, storedShareKeys(t, "ops"))

	tpm.deleteErr = nil
	useShareTPM(t, tpm, nil)
	cmd, _ = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	assert.Nil(t, storedShareKeys(t, "ops"))
}

// TestShareDelete_UnreadableKeysAreAnError verifies that the holding goes and
// that the command says that the keys stay.
func TestShareDelete_UnreadableKeysAreAnError(t *testing.T) {
	dataDir := initShareTestBarrier(t)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	putBarrierRecord(t, dataDir, sharecustody.KeysPrefix, "ops")

	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), ErrShareKeysRemain)
	assert.Contains(t, out.String(), "Its keys cannot be read")
	requireHolding(t, "ops", false)
	cmd, out = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), ErrShareKeysRemain)
	assert.Empty(t, out.String())
}

// TestShareDelete_StorageErrorOnTheKeysKeepsNoHolding verifies that a storage
// that cannot read the keys does not keep the holding.
func TestShareDelete_StorageErrorOnTheKeysKeepsNoHolding(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	require.NoError(t, requestShare(t, "ops").err)
	saveTestHolding(t, "ops", "grpcs://server1:9090", "alice", 1)
	errRead := errors.New("the storage cannot be read")
	restore := useShareStorage(t, shareTestStorage{getPrefix: sharecustody.KeysPrefix, getErr: errRead})

	cmd, out := newShareTestCmd(t, shareDeleteCmd, "n\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	assert.Contains(t, out.String(), `holder "alice"`)
	requireHolding(t, "ops", true)

	cmd, out = newShareTestCmd(t, shareDeleteCmd, "y\n")
	err := runShareDelete(cmd, []string{"ops"})
	require.ErrorIs(t, err, ErrShareKeysRemain)
	require.ErrorIs(t, err, errRead)
	assert.Contains(t, out.String(), "Its keys cannot be read and are not deleted.")
	assert.Contains(t, out.String(), "[y/N]")
	assert.Contains(t, out.String(), `Deleted share "ops"`)
	assert.NotContains(t, out.String(), "Deleted the keys")
	requireHolding(t, "ops", false)

	// Without a holding there is nothing to delete while the keys cannot be read.
	cmd, out = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.ErrorIs(t, runShareDelete(cmd, []string{"ops"}), errRead)
	assert.Empty(t, out.String())
	restore()
	assert.NotNil(t, storedShareKeys(t, "ops"))
}

// TestShareDelete_KeepsAPIVKeyThatIsNotOfTheShare verifies that a slot whose key
// was replaced since the request keeps the new key.
func TestShareDelete_KeepsAPIVKeyThatIsNotOfTheShare(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	r := requestShare(t, "ops", "key-backend", "piv")
	require.NoError(t, r.err)
	var other crypto.Signer
	withSharePIVSlots(t, func(keys sharecustody.CertificateKeys) {
		require.NoError(t, keys.DeleteKey(t.Context(), "/9a", r.request(t).PublicKey))
		var err error
		_, other, err = keys.MakeKey(t.Context())
		require.NoError(t, err)
	})

	cmd, _ := newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	assert.Nil(t, storedShareKeys(t, "ops"))
	withSharePIVSlots(t, func(keys sharecustody.CertificateKeys) {
		signer, err := keys.Signer(t.Context(), "/9a")
		require.NoError(t, err)
		assert.True(t, publicKeysEqual(other.Public(), signer.Public()))
	})
}

// TestShareDelete_KeyOnAnotherTokenIsNotGone verifies that a token which is not
// the one of the key does not count as a removed key.
func TestShareDelete_KeyOnAnotherTokenIsNotGone(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	useShareToken(t, &shareTestToken{})
	require.NoError(t, requestShare(t, "ops", "key-backend", "pkcs11").err)

	loadedConfig.PIV.PKCS11Token = "another"
	cmd, _ := newShareTestCmd(t, shareDeleteCmd, "y\n")
	err := runShareDelete(cmd, []string{"ops"})
	require.ErrorIs(t, err, ErrShareKeysRemain)
	assert.ErrorContains(t, err, `on the token "test/token"`)
	require.NotNil(t, storedShareKeys(t, "ops"))
}

// TestShareDelete_TokenOfTheSameLabelIsNotConfirmed verifies that a key which is
// not on the token does not count as removed, as another token can have the same
// label, and that the key is deleted on the token that holds it.
func TestShareDelete_TokenOfTheSameLabelIsNotConfirmed(t *testing.T) {
	initShareTestBarrier(t)
	noShareTPM(t)
	token := &shareTestToken{}
	useShareToken(t, token)
	require.NoError(t, requestShare(t, "ops", "key-backend", "pkcs11").err)

	useShareToken(t, &shareTestToken{})
	cmd, out := newShareTestCmd(t, shareDeleteCmd, "y\n")
	err := runShareDelete(cmd, []string{"ops"})
	require.ErrorIs(t, err, ErrShareKeysRemain)
	require.ErrorIs(t, err, sharecustody.ErrTokenUnconfirmed)
	assert.ErrorContains(t, err, `on the token "test/token"`)
	assert.NotContains(t, out.String(), "Deleted the keys")
	require.NotNil(t, storedShareKeys(t, "ops"))
	assert.Len(t, token.store.keys, 1)

	useShareToken(t, token)
	cmd, _ = newShareTestCmd(t, shareDeleteCmd, "y\n")
	require.NoError(t, runShareDelete(cmd, []string{"ops"}))
	assert.Nil(t, storedShareKeys(t, "ops"))
	assert.Empty(t, token.store.keys)
}

// --- resolveShareDataDir tests ---

func TestResolveShareDataDir_Default(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	// Clear any env overrides.
	t.Setenv("XKEY_DATA_DIR", "")

	// Ensure the barrier data dir flag is empty.
	saved := barrierDataDir
	barrierDataDir = ""
	defer func() { barrierDataDir = saved }()

	dir, err := resolveShareDataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(tempDir, ".xkey", "data"), dir)
}

func TestResolveShareDataDir_EnvOverride(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	customDir := filepath.Join(tempDir, "custom-data")
	t.Setenv("XKEY_DATA_DIR", customDir)

	saved := barrierDataDir
	barrierDataDir = ""
	defer func() { barrierDataDir = saved }()

	dir, err := resolveShareDataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Clean(customDir), dir)
}

func TestResolveShareDataDir_FlagOverride(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	flagDir := filepath.Join(tempDir, "flag-data")

	saved := barrierDataDir
	barrierDataDir = flagDir
	defer func() { barrierDataDir = saved }()

	dir, err := resolveShareDataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Clean(flagDir), dir)
}
