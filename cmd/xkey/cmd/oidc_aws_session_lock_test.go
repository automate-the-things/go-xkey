package cmd

// Tests that a refresh saves its session safely beside logins, removals and a
// barrier initialized later, and that a save that failed is reported.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// hookedStorage is a storage backend that calls its hooks around the access.
type hookedStorage struct {
	xkms.StorageBackend

	// afterGet runs after each successful read, before the reader gets the data.
	afterGet func()
	// beforePut runs before write number n, from 1; its error fails the write.
	beforePut func(n int) error
	// failAfterPut makes a write report an error although it was done.
	failAfterPut func(n int) error

	puts atomic.Int32
}

func (h *hookedStorage) Get(ctx context.Context, key string) ([]byte, error) {
	data, err := h.StorageBackend.Get(ctx, key)
	if err == nil && h.afterGet != nil {
		h.afterGet()
	}
	return data, err
}

func (h *hookedStorage) Put(ctx context.Context, key string, value []byte) error {
	n := int(h.puts.Add(1))
	if h.beforePut != nil {
		if err := h.beforePut(n); err != nil {
			return err
		}
	}
	if err := h.StorageBackend.Put(ctx, key, value); err != nil {
		return err
	}
	if h.failAfterPut != nil {
		return h.failAfterPut(n)
	}
	return nil
}

// newAWSTestSessionStore returns a store in a new directory that holds a
// session with refreshToken, and the directory.
func newAWSTestSessionStore(t *testing.T, refreshToken string) (*awsCLISessionStore, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "session")
	store, err := openAWSSessionStore(&cobra.Command{}, dir)
	require.NoError(t, err)
	require.NoError(t, store.Save(AWSStoredSession{Region: "us-east-1", RefreshToken: refreshToken}))
	return store, dir
}

// TestAWSRefreshTokenSaver_ALoginDuringTheSaveStays starts a login after the
// refresh has read the session and before it writes it. The login waits for
// the refresh, so its session is the one that stays.
func TestAWSRefreshTokenSaver_ALoginDuringTheSaveStays(t *testing.T) {
	store, dir := newAWSTestSessionStore(t, "first")
	login := AWSStoredSession{Region: "eu-west-1", RefreshToken: "new-login"}

	loginDone := make(chan error, 1)
	waited := false
	store.backend = &hookedStorage{StorageBackend: store.backend, afterGet: func() {
		go func() { loginDone <- storeAWSSession(&cobra.Command{}, dir, login) }()
		// A login that does not wait for the lock is done well within this.
		select {
		case err := <-loginDone:
			loginDone <- err
		case <-time.After(500 * time.Millisecond):
			waited = true
		}
	}}

	require.NoError(t, awsRefreshTokenSaver(store, "first")("second"))
	select {
	case err := <-loginDone:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the login never got the lock")
	}

	assert.True(t, waited, "the login must wait until the refresh has written")
	stored, err := loadAWSSession(&cobra.Command{}, dir)
	require.NoError(t, err)
	assert.Equal(t, login, *stored)
}

func TestAWSSessionStore_LockFile(t *testing.T) {
	t.Run("only the owner can use it", func(t *testing.T) {
		_, dir := newAWSTestSessionStore(t, "first")
		info, err := os.Stat(filepath.Join(dir, awsSessionLockName))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	// refused checks that neither a login nor a refresh writes without the lock.
	refused := func(t *testing.T, store *awsCLISessionStore, cause error) {
		t.Helper()
		for _, err := range []error{
			store.Save(AWSStoredSession{RefreshToken: "login"}),
			awsRefreshTokenSaver(store, "first")("second"),
		} {
			require.ErrorIs(t, err, ErrAWSSessionStoreFailed)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
		}
		stored, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, "first", stored.RefreshToken)
	}

	t.Run("cannot be opened", func(t *testing.T) {
		store, dir := newAWSTestSessionStore(t, "first")
		lockFile := filepath.Join(dir, awsSessionLockName)
		require.NoError(t, os.Remove(lockFile))
		require.NoError(t, os.Mkdir(lockFile, 0o700))
		refused(t, store, nil)
	})

	t.Run("cannot be locked", func(t *testing.T) {
		store, _ := newAWSTestSessionStore(t, "first")
		errNoLock := errors.New("no locks available")
		previous := awsSessionFileLock
		awsSessionFileLock = func(*os.File) error { return errNoLock }
		t.Cleanup(func() { awsSessionFileLock = previous })
		if platformLocksFiles(runtime.GOOS) {
			refused(t, store, errNoLock)
			return
		}

		// Without a file lock on the platform, the save goes on.
		require.NoError(t, awsRefreshTokenSaver(store, "first")("second"))
		stored, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, "second", stored.RefreshToken)
	})
}

// TestAWSSessionStore_OpensAgainBesideItsLockFile opens the store a second time,
// as a new worker does, once a save has put the lock file into its directory.
func TestAWSSessionStore_OpensAgainBesideItsLockFile(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	session := AWSStoredSession{Region: "us-east-1", RefreshToken: "first"}

	for name, location := range map[string]struct{ explicitPath, dir string }{
		"a named store":     {explicitPath: filepath.Join(home, "named"), dir: filepath.Join(home, "named")},
		"the default store": {dir: backupTestDataDir(home)},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, storeAWSSession(&cobra.Command{}, location.explicitPath, session))
			require.FileExists(t, filepath.Join(location.dir, awsSessionLockName))

			again, err := openAWSSessionStore(&cobra.Command{}, location.explicitPath)
			require.NoError(t, err)
			stored, err := again.Load()
			require.NoError(t, err)
			assert.Equal(t, session, *stored)
		})
	}
}

func TestPlatformLocksFiles(t *testing.T) {
	for goos, want := range map[string]bool{
		"linux": true, "darwin": true, "freebsd": true,
		"windows": false, "plan9": false, "js": false, "wasip1": false,
	} {
		assert.Equal(t, want, platformLocksFiles(goos), goos)
	}
}

// TestAWSSessionStore_BarrierInitializedLater initializes a barrier in the
// data directory after the store was opened as a plain file.
func TestAWSSessionStore_BarrierInitializedLater(t *testing.T) {
	first := AWSStoredSession{Region: "us-east-1", RefreshToken: "first"}

	t.Run("the default store refuses", func(t *testing.T) {
		home := isolatedBackupHome(t)
		t.Chdir(t.TempDir())
		store, err := openAWSSessionStore(&cobra.Command{}, "")
		require.NoError(t, err)
		require.NoError(t, store.Save(first))
		save := awsRefreshTokenSaver(store, "first")

		dataDir := initTestOATHBarrier(t, home, "barrier-password")
		before := readStorageEntry(t, dataDir, awsSessionStoreKey)

		for range 2 {
			err = save("second")
			require.ErrorIs(t, err, ErrAWSSessionBarrierInitialized)
			assert.Contains(t, err.Error(), "start it again")
		}
		require.ErrorIs(t, store.Save(AWSStoredSession{RefreshToken: "login"}), ErrAWSSessionBarrierInitialized)
		assert.Equal(t, before, readStorageEntry(t, dataDir, awsSessionStoreKey), "the plain file is unchanged")
	})

	t.Run("a named store saves", func(t *testing.T) {
		home := isolatedBackupHome(t)
		t.Chdir(t.TempDir())
		// The very directory of the barrier, so that only its being named counts.
		dataDir := backupTestDataDir(home)
		store, err := openAWSSessionStore(&cobra.Command{}, dataDir)
		require.NoError(t, err)
		require.NoError(t, store.Save(first))

		initTestOATHBarrier(t, home, "barrier-password")

		require.NoError(t, awsRefreshTokenSaver(store, "first")("second"))
		stored, err := loadAWSSession(&cobra.Command{}, dataDir)
		require.NoError(t, err)
		assert.Equal(t, "second", stored.RefreshToken)
	})
}

// TestAWSRefreshTokenSaver_RetriesAfterAFailedSave covers a write that failed
// and one that reported an error after it had reached the store. The next save
// succeeds after both.
func TestAWSRefreshTokenSaver_RetriesAfterAFailedSave(t *testing.T) {
	failFirst := func(n int) error {
		if n == 1 {
			return errUnwritable
		}
		return nil
	}
	for name, storage := range map[string]*hookedStorage{
		"not written": {beforePut: failFirst},
		"written":     {failAfterPut: failFirst},
	} {
		for _, next := range []string{"second", "third"} {
			t.Run(name+", then "+next, func(t *testing.T) {
				store, dir := newAWSTestSessionStore(t, "first")
				store.backend = &hookedStorage{StorageBackend: store.backend,
					beforePut: storage.beforePut, failAfterPut: storage.failAfterPut}
				save := awsRefreshTokenSaver(store, "first")

				require.ErrorIs(t, save("second"), errUnwritable)
				require.NoError(t, save(next))
				stored, err := loadAWSSession(&cobra.Command{}, dir)
				require.NoError(t, err)
				assert.Equal(t, next, stored.RefreshToken)
			})
		}
	}
}

// TestAWSRefreshTokenSaver_ReportsAnUnreadableSession proves a session that
// cannot be read is an error, not a session of somebody else.
func TestAWSRefreshTokenSaver_ReportsAnUnreadableSession(t *testing.T) {
	store, _ := newAWSTestSessionStore(t, "first")
	require.NoError(t, store.backend.Put(t.Context(), store.key, []byte("{not json")))
	assert.Error(t, awsRefreshTokenSaver(store, "first")("second"))
}

// oidcStatusOutput returns what the status command prints for the refresh of
// the session store, which must have a PID file.
func oidcStatusOutput(t *testing.T, sessionStore string) string {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.Flags().String("token-store", sessionStore, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	assert.NoError(t, runOIDCStatus(cmd, nil))
	return out.String()
}

// TestRunAWSAutoRefresh_FailedSaveIsTheStatusUntilASaveSucceeds fails the save
// of the first round. The second round looks at what the first one left, and
// then saves, both when its refresh succeeds and when it fails.
func TestRunAWSAutoRefresh_FailedSaveIsTheStatusUntilASaveSucceeds(t *testing.T) {
	for _, tt := range []struct {
		name string
		// refreshes is how many refreshes the server answers.
		refreshes int32
		status    string
		lastError string
	}{
		{name: "next refresh succeeds", refreshes: 1 << 30, status: "success"},
		{name: "next refresh fails", refreshes: 1, status: "error", lastError: "refresh failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rotating := newAWSRefreshServer(t)
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) > tt.refreshes {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				rotating.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)

			store, sessionStore := newAWSTestSessionStore(t, "seed-refresh")
			credentialsFile := filepath.Join(t.TempDir(), "credentials")
			pidFile := getAWSPIDFile(sessionStore, "us-east-1", "")
			require.NoError(t, os.MkdirAll(filepath.Dir(pidFile), 0o700))
			require.NoError(t, os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600))

			var failed *OIDCRefreshStatus
			var shown, credentials string
			store.backend = &hookedStorage{StorageBackend: store.backend, beforePut: func(n int) error {
				switch n {
				case 1:
					return errUnwritable
				case 2:
					var err error
					failed, err = loadRefreshStatus(sessionStore, "aws-us-east-1")
					assert.NoError(t, err)
					shown = oidcStatusOutput(t, sessionStore)
					data, err := os.ReadFile(credentialsFile)
					assert.NoError(t, err)
					credentials = string(data)
				}
				return nil
			}}

			// The third round starts only after the second one's status is saved.
			log := newEventLog(func(log string) bool { return strings.Contains(log, "(#3)") })
			stop := make(chan struct{})
			done := make(chan error, 1)
			client := awsRefreshClient(t, server.URL)
			go func() {
				done <- runAWSAutoRefreshSaving(client, "seed-refresh", "us-east-1", "default", credentialsFile,
					"aws-credentials", "", sessionStore, "", 10*time.Millisecond, log, stop,
					awsRefreshTokenSaver(store, "seed-refresh"))
			}()
			select {
			case <-log.reached:
			case err := <-done:
				t.Fatalf("the refresh loop returned (%v); log:\n%s", err, log.String())
			case <-time.After(20 * time.Second):
				t.Fatalf("no third round; log:\n%s", log.String())
			}
			close(stop)
			require.NoError(t, <-done)

			const saveFailed = "failed to save the refreshed session: storage is read-only"
			require.NotNil(t, failed, "the second round must save again")
			assert.Equal(t, "error", failed.LastStatus)
			assert.Equal(t, saveFailed, failed.LastError)
			assert.Contains(t, shown, "(last error: "+saveFailed+")")
			assert.Contains(t, credentials, "AKIAROTATED", "the credentials are delivered")

			last, err := loadRefreshStatus(sessionStore, "aws-us-east-1")
			require.NoError(t, err)
			assert.Equal(t, tt.status, last.LastStatus)
			assert.Contains(t, last.LastError, tt.lastError)
			assert.NotContains(t, last.LastError, "failed to save")
			stored, err := store.Load()
			require.NoError(t, err)
			if tt.refreshes == 1 {
				assert.Equal(t, "rotated-1", stored.RefreshToken)
			} else {
				assert.Equal(t, awsRotatedToken(len(rotating.refreshTokens())), stored.RefreshToken)
			}
		})
	}
}

// TestRunAWSAutoRefresh_StatusNamesBothFailures has a round whose refresh and
// whose save of the earlier token both fail.
func TestRunAWSAutoRefresh_StatusNamesBothFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	sessionStore := filepath.Join(t.TempDir(), "session")
	credentialsFile := filepath.Join(t.TempDir(), "credentials")

	log := newEventLog(func(log string) bool { return strings.Contains(log, "(#2)") })
	stop := make(chan struct{})
	done := make(chan error, 1)
	client := awsRefreshClient(t, server.URL)
	go func() {
		done <- runAWSAutoRefreshSaving(client, "seed-refresh", "us-east-1", "default",
			credentialsFile, "aws-credentials", "", sessionStore, "",
			10*time.Millisecond, log, stop, func(string) error { return errUnwritable })
	}()
	select {
	case <-log.reached:
	case <-time.After(20 * time.Second):
		t.Fatalf("no second round; log:\n%s", log.String())
	}
	close(stop)
	require.NoError(t, <-done)

	status, err := loadRefreshStatus(sessionStore, "aws-us-east-1")
	require.NoError(t, err)
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, "refresh failed: ")
	assert.Contains(t, status.LastError, "; failed to save the refreshed session: storage is read-only")
}
