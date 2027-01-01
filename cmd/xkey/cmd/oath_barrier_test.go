// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Tests for the barrier-aware "xkey oath" store resolution (go-xkms#134,
// go-xkms#148): a barrier-backed store when a barrier is initialized, the
// historical plain file with one warning otherwise, and a typed refusal
// when an initialized barrier cannot be opened.

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// initTestOATHBarrier initializes a real passphrase barrier at the data
// directory beneath home, using the exact same storage layout
// openBarrierBackend (barrier_store.go) expects to unseal: the barrier's
// base backend rooted at dataDir, with its root key at
// dataDir/barrier/root_key. The barrier is left sealed on disk; each CLI
// command run creates its own BarrierService and unseals independently, the
// same way separate process invocations would.
func initTestOATHBarrier(t *testing.T, home, password string) string {
	t.Helper()

	dataDir := backupTestDataDir(home)
	require.NoError(t, os.MkdirAll(dataDir, 0700))

	svc := services.NewBarrierService(home, slog.Default())
	svc.SetDataDir(dataDir)
	require.NoError(t, svc.Initialize(password, string(xkms.StrategyPassphrase)))
	require.NoError(t, svc.Seal())

	return dataDir
}

// newDetachedOATHCmd builds a private copy of an oath subcommand's flags, the
// same way newOATHCmd (oath_run_test.go) does, but WITHOUT forcing --store.
// newOATHCmd cannot be reused here: it always sets --store, which is exactly
// the escape hatch that bypasses barrier auto-detection, and these tests
// need Flags().Changed("store") to stay false so openOATHStore's barrier
// decision actually runs. Operating on a detached copy (rather than the
// package-level oathAddCmd/oathListCmd) also keeps a --store or
// --barrier-password set in one test from leaking into another.
func newDetachedOATHCmd(t *testing.T, template *cobra.Command) (*cobra.Command, *bytes.Buffer) {
	t.Helper()

	cmd := &cobra.Command{Use: template.Use, RunE: template.RunE}
	template.Flags().VisitAll(func(f *pflag.Flag) {
		cmd.Flags().AddFlag(&pflag.Flag{
			Name:     f.Name,
			Usage:    f.Usage,
			Value:    newFlagValue(f),
			DefValue: f.DefValue,
		})
	})

	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	return cmd, &buf
}

func TestRunOATHAdd_NoBarrier_WarnsAndUsesFileStore(t *testing.T) {
	home := isolatedBackupHome(t)
	// Changing the working directory must have no effect on where the store
	// lands: resolution goes through resolveDataDir (HOME-based), never the
	// process's cwd (go-xkms#929).
	t.Chdir(t.TempDir())
	logBuf := captureDefaultLog(t)

	cmd, out := newDetachedOATHCmd(t, oathAddCmd)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "Slack"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "algorithm", "SHA256"))
	t.Setenv("XKEY_OATH_SECRET", rfc4226Secret())
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "issuer", "Slack"))

	require.NoError(t, runOATHAdd(cmd, nil))
	assert.Contains(t, out.String(), "Added OATH credential: Slack")

	logged := logBuf.String()
	assert.Contains(t, logged, "unencrypted at rest", "the CLI must warn when no barrier protects the store")
	assert.Contains(t, logged, "store=OATH")
	assert.Contains(t, logged, "xkey barrier init")

	// The credential lands in the historical plain file under the resolved
	// xkey data directory, readable without a barrier -- the no-barrier
	// default is unchanged, but it is no longer cwd-relative (go-xkms#929).
	storePath := filepath.Join(backupTestDataDir(home), oathStoreFilename)
	fs, err := oath.NewFileStore(storePath)
	require.NoError(t, err)
	defer func() { _ = fs.Close() }()
	cred, err := fs.Get("slack")
	require.NoError(t, err)
	assert.Equal(t, rfc4226Secret(), secretText(cred))
}

func TestRunOATHAdd_BarrierInitialized_WritesCiphertextNotPlaintext(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)

	addCmd, addOut := newDetachedOATHCmd(t, oathAddCmd)
	require.NoError(t, setFlagForTest(t, addCmd.Flags(), "name", "GitHub"))
	require.NoError(t, setFlagForTest(t, addCmd.Flags(), "algorithm", "SHA256"))
	t.Setenv("XKEY_OATH_SECRET", rfc4226Secret())
	require.NoError(t, setFlagForTest(t, addCmd.Flags(), "issuer", "GitHub"))
	t.Setenv("XKEY_BARRIER_PASSWORD", password)

	require.NoError(t, runOATHAdd(addCmd, nil))
	assert.Contains(t, addOut.String(), "Added OATH credential: GitHub")

	// The raw bytes barrier storage wrote to disk must never contain the
	// plaintext secret or the plaintext name.
	raw := readStorageEntry(t, dataDir, "oath/github.json")
	assert.NotContains(t, string(raw), rfc4226Secret(),
		"the on-disk file must never hold the plaintext secret")
	assert.NotContains(t, string(raw), "GitHub",
		"the on-disk file must not leak the plaintext name either")

	// A second, independent CLI invocation (its own BarrierService, exactly
	// like a separate process) must unseal and read the credential back.
	listCmd, listOut := newDetachedOATHCmd(t, oathListCmd)
	require.NoError(t, setFlagForTest(t, listCmd.Flags(), "secrets", "true"))
	t.Setenv("XKEY_BARRIER_PASSWORD", password)

	require.NoError(t, runOATHList(listCmd, nil))
	assert.Contains(t, listOut.String(), "Name:      GitHub")
	assert.Contains(t, listOut.String(), "Secret:    "+rfc4226Secret())
}

func TestRunOATHAdd_BarrierWrongPassword_TypedRefusal(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")

	cmd, _ := newDetachedOATHCmd(t, oathAddCmd)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "GitHub"))
	t.Setenv("XKEY_OATH_SECRET", rfc4226Secret())
	t.Setenv("XKEY_BARRIER_PASSWORD", "wrong-password")

	err := runOATHAdd(cmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOATHStoreOpenFailed)
	assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed,
		"a barrier that exists but cannot be opened must be a typed refusal")

	// Nothing may have been written in the clear as a fallback.
	assert.False(t, storageEntryExists(t, backupTestDataDir(home), "oath/github.json"),
		"a failed unseal must never fall back to writing plaintext")
}

func TestRunOATHAdd_BarrierNoPasswordSupplied_TypedRefusal(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")

	// No --barrier-password, no --barrier-password-file, no
	// XKEY_BARRIER_PASSWORD, and no terminal to prompt on: resolveBarrierPassword
	// has nothing left to try.
	cmd, _ := newDetachedOATHCmd(t, oathAddCmd)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "GitHub"))
	t.Setenv("XKEY_OATH_SECRET", rfc4226Secret())

	err := runOATHAdd(cmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOATHStoreOpenFailed)
	assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
}

func TestRunOATHAdd_ExplicitStoreFlagBypassesBarrier(t *testing.T) {
	home := isolatedBackupHome(t)
	initTestOATHBarrier(t, home, "correct-password")

	store := oathStorePath(t)
	cmd, out := newOATHCmd(t, oathAddCmd, store)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "Explicit"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "algorithm", "SHA256"))
	t.Setenv("XKEY_OATH_SECRET", rfc4226Secret())

	// No --barrier-password is supplied; this must still succeed because an
	// explicit --store bypasses barrier auto-detection entirely.
	require.NoError(t, runOATHAdd(cmd, nil))
	assert.Contains(t, out.String(), "Added OATH credential: Explicit")

	fs, err := oath.NewFileStore(store)
	require.NoError(t, err)
	defer func() { _ = fs.Close() }()
	cred, err := fs.Get("explicit")
	require.NoError(t, err)
	assert.Equal(t, rfc4226Secret(), secretText(cred))
}

// --- openOATHStore default resolution (go-xkms#929) ---

// TestOpenOATHStore_DefaultsUnderXKEYHome verifies that, with no --store
// override and no barrier, openOATHStore's plain-file fallback resolves to
// an absolute path under the resolved xkey data directory
// (<home>/.xkey/data/oath.json), never a path relative to the process's
// working directory.
func TestOpenOATHStore_DefaultsUnderXKEYHome(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())

	cmd, _ := newDetachedOATHCmd(t, oathAddCmd)

	store, err := openOATHStore(cmd, "")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	want := filepath.Join(backupTestDataDir(home), oathStoreFilename)
	if !filepath.IsAbs(want) {
		t.Fatalf("want %q to be absolute", want)
	}

	// The store file itself is created lazily on first write (oath.FileStore);
	// prove the resolved path really is where writes land.
	cred := &oath.Credential{ID: "github", Name: "GitHub", Type: oath.TypeTOTP, Algorithm: "SHA256", Digits: 6, Period: 30}
	require.NoError(t, cred.SetSecret([]byte(rfc4226Secret())))
	require.NoError(t, store.Add(cred))

	_, statErr := os.Stat(want)
	assert.NoError(t, statErr, "expected the OATH store file under the resolved xkey data directory")
}

// TestOpenOATHStore_ErrorWhenHomeUnresolvable verifies that openOATHStore
// fails with a typed error, instead of falling back to a cwd-relative
// path, when the xkey home cannot be resolved or created.
func TestOpenOATHStore_ErrorWhenHomeUnresolvable(t *testing.T) {
	isolatedBackupHome(t)

	// A regular file, not a directory: XKEY_HOME can neither be used nor
	// created as a directory, and it takes precedence over $HOME.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))
	t.Setenv(xhome.EnvHome, blocker)

	cmd, _ := newDetachedOATHCmd(t, oathAddCmd)

	_, err := openOATHStore(cmd, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrOATHStoreOpenFailed)
}

// openTestOATHBarrier unseals the barrier once more, as another command run
// does, and opens the OATH store the way the oath and backup commands do.
func openTestOATHBarrier(t *testing.T, dataDir, password string) oath.Store {
	t.Helper()
	backend, err := openBarrierBackend(password, dataDir, "")
	require.NoError(t, err)
	store, err := openOATHStores(backend, filepath.Join(dataDir, oathStoreFilename))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// addTestHOTPAccount stores a HOTP account at counter 0 and returns its ID.
func addTestHOTPAccount(t *testing.T, store oath.Store) string {
	t.Helper()
	cred, err := oath.NewCredentialFromManualEntry("alice@example.com", "GitHub", rfc4226Secret())
	require.NoError(t, err)
	defer cred.Destroy()
	cred.Type = oath.TypeHOTP
	cred.Algorithm = oath.AlgorithmSHA256
	require.NoError(t, store.Add(cred))
	return cred.ID
}

// TestOATHBarrier_TwoClients_CounterUsedOnce opens one barrier twice. A code
// that one client made is refused to the other.
func TestOATHBarrier_TwoClients_CounterUsedOnce(t *testing.T) {
	home := isolatedBackupHome(t)
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)
	one := openTestOATHBarrier(t, dataDir, password)
	id := addTestHOTPAccount(t, one)
	two := openTestOATHBarrier(t, dataDir, password)
	get := func(store oath.Store) *oath.Credential {
		cred, err := store.Get(id)
		require.NoError(t, err)
		t.Cleanup(cred.Destroy)
		return cred
	}
	first, second := get(one), get(two)

	require.NoError(t, one.UseCounter(first))
	require.ErrorIs(t, two.UseCounter(second), oath.ErrCounterChanged)

	assert.Zero(t, second.Counter)
	require.NoError(t, two.UseCounter(get(two)))
	assert.Equal(t, uint64(2), get(two).Counter)
}

// TestOATHBarrier_TwoClients_AtTheSameTime lets several clients of one barrier
// make a code from the same counter at the same moment. One of them gets it.
//
// The first client adds a new account for each round, because each opened
// barrier writes with its own key and a client cannot read what a client that
// was opened later wrote. That error releases no code either.
func TestOATHBarrier_TwoClients_AtTheSameTime(t *testing.T) {
	const clients, rounds = 3, 15
	home := isolatedBackupHome(t)
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)
	stores := make([]oath.Store, clients)
	for i := range stores {
		stores[i] = openTestOATHBarrier(t, dataDir, password)
	}

	for round := range rounds {
		id := addTestHOTPAccount(t, stores[0])
		errs := make([]error, clients)
		start := make(chan struct{})
		var ready, done sync.WaitGroup
		for i, store := range stores {
			cred, err := store.Get(id)
			require.NoError(t, err)
			ready.Add(1)
			done.Go(func() {
				defer cred.Destroy()
				ready.Done()
				<-start
				errs[i] = store.UseCounter(cred)
			})
		}
		ready.Wait()
		close(start)
		done.Wait()

		released := 0
		for _, err := range errs {
			if err == nil {
				released++
			}
		}
		require.Equal(t, 1, released, "round %d: codes of one counter, errors %v", round, errs)
		cred, err := stores[clients-1].Get(id)
		require.NoError(t, err)
		assert.Equal(t, uint64(1), cred.Counter)
		cred.Destroy()
		require.NoError(t, stores[0].Delete(id))
	}
}

// TestResolveOATHBackupStore_TakesTheLock checks that a restore into a barrier
// waits for the same lock file as the oath commands, and that it does not set
// a used counter back.
func TestResolveOATHBackupStore_TakesTheLock(t *testing.T) {
	home := isolatedBackupHome(t)
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)
	store := openTestOATHBarrier(t, dataDir, password)
	id := addTestHOTPAccount(t, store)
	cmd := &cobra.Command{}
	addBarrierPasswordFlags(cmd)
	t.Setenv("XKEY_BARRIER_PASSWORD", password)

	opened, _, missing, err := resolveOATHBackupStore(cmd, dataDir, "", false)
	require.NoError(t, err)
	require.False(t, missing)
	restore := &oathStoreAdapter{store: opened}
	t.Cleanup(func() { _ = restore.Close() })
	saved, err := restore.Get(id)
	require.NoError(t, err)
	t.Cleanup(saved.Destroy)
	cred, err := store.Get(id)
	require.NoError(t, err)
	t.Cleanup(cred.Destroy)
	require.NoError(t, store.UseCounter(cred))

	require.NoError(t, restore.Update(saved))

	after, err := restore.Get(id)
	require.NoError(t, err)
	t.Cleanup(after.Destroy)
	assert.EqualValues(t, 1, after.Counter)

	lock := filepath.Join(dataDir, oathStoreFilename) + ".lock"
	require.NoError(t, os.Remove(lock))
	require.NoError(t, os.Mkdir(lock, 0o700))
	var pathErr *os.PathError
	require.ErrorAs(t, restore.Update(saved), &pathErr)
	assert.Equal(t, lock, pathErr.Path)
}
