package gui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/pwimport"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// oneAccountImport writes a file with one entry that has an otpauth URL and
// returns the parameters that import it.
func oneAccountImport(t *testing.T) services.ImportParams {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.csv")
	content := `"Title","Username","Password","TOTP"
"Mail","alice","pass-1","otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Example"
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return services.ImportParams{FilePath: path, ImportTOTP: true}
}

// TestApp_PasswordImportUsesTheAppsOATHStore proves that an import saves its
// OATH accounts in the store the app opened, and that an import after the
// shutdown is refused.
func TestApp_PasswordImportUsesTheAppsOATHStore(t *testing.T) {
	app := newWiredApp(t)
	app.dataDir = t.TempDir()
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)

	result, err := app.staticPWService.ImportPasswords(oneAccountImport(t))
	require.NoError(t, err)
	assert.Equal(t, 1, result.Imported)
	assert.Equal(t, 1, result.TOTPImported)
	assert.Empty(t, result.Errors)
	accounts, err := app.oathService.ListAccounts()
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	assert.Equal(t, "alice@example.com", accounts[0].AccountName)

	app.shutdown(context.Background())

	// The shutdown closed the password store too; with a new one, only the
	// shutdown itself can refuse the import.
	passwords := newStatePWStore(t)
	app.staticPWService.SetStore(passwords)
	_, err = app.staticPWService.ImportPasswords(oneAccountImport(t))
	require.ErrorIs(t, err, services.ErrStaticPWImportsShutDown)
	entries, err := passwords.List()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestApp_ImportsStayInTheirDataDirectory puts another directory in the place of
// the one the app opened its stores in, as an unmount by another process does.
func TestApp_ImportsStayInTheirDataDirectory(t *testing.T) {
	app := newWiredApp(t)
	dir := filepath.Join(t.TempDir(), "data")
	app.dataDir = dir
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)
	app.staticPWService.SetStore(newStatePWStore(t))
	require.NoError(t, errors.Join(os.Rename(dir, dir+"-volume"), os.Mkdir(dir, 0o700)))

	_, err := app.staticPWService.ImportPasswords(oneAccountImport(t))

	require.ErrorIs(t, err, services.ErrStaticPWImportsLocked)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, files, "the import wrote outside the volume")
}

// TestApp_NoDataDirectoryTurnsImportsOff opens the stores of the app at a path
// that cannot be a directory.
func TestApp_NoDataDirectoryTurnsImportsOff(t *testing.T) {
	app := newWiredApp(t)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	app.dataDir = filepath.Join(file, "data")
	_ = app.initializeDataDir() // whether it reports the path is not the point here
	t.Cleanup(xkmssdk.Reset)
	app.staticPWService.SetStore(newStatePWStore(t))

	_, err := app.staticPWService.ImportPasswords(oneAccountImport(t))

	require.ErrorIs(t, err, services.ErrStaticPWImportsLocked)
}

// holdingPWStore saves an entry, reports it on saved and returns only when
// release is closed.
type holdingPWStore struct {
	staticpw.Store
	saved   chan struct{}
	release chan struct{}
}

func (s *holdingPWStore) Add(pw *xkmssdk.StaticPassword) error {
	err := s.Store.Add(pw)
	close(s.saved)
	<-s.release
	return err
}

// heldLookupPWStore looks an entry up, reports it on held, and answers when
// release is closed. An import looks an entry up before it writes it.
type heldLookupPWStore struct {
	staticpw.Store
	held    chan struct{}
	release chan struct{}
}

func (s *heldLookupPWStore) Get(idOrName string) (*xkmssdk.StaticPassword, error) {
	entry, err := s.Store.Get(idOrName)
	close(s.held)
	<-s.release
	return entry, err
}

// unmountElevator stands in for the elevated lock command.
type unmountElevator struct{ unmount func() error }

func (e unmountElevator) IsAvailable() bool { return true }

func (e unmountElevator) Run([]string, []byte) ([]byte, error) { return nil, e.unmount() }

// TestApp_LockByHandEndsARunningImport locks the volume from Settings while an
// import is about to write. The import goes on after the unmount, and nothing
// may appear in the data directory.
func TestApp_LockByHandEndsARunningImport(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root locks the volume without the elevator this test replaces")
	}
	app := newWiredApp(t)
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0o700))
	app.dataDir = dir
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)
	held := &heldLookupPWStore{Store: newStatePWStore(t), held: make(chan struct{}), release: make(chan struct{})}
	app.staticPWService.SetStore(held)
	app.storageService.SetElevator(unmountElevator{func() error {
		return errors.Join(os.Rename(dir, dir+"-volume"), os.Mkdir(dir, 0o700))
	}})

	params := oneAccountImport(t)
	var result *services.ImportResult
	var importErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, importErr = app.staticPWService.ImportPasswords(params)
	}()
	<-held.held
	lockErr := app.storageService.LockVolume()
	close(held.release)
	<-done

	require.NoError(t, lockErr)
	require.NoError(t, importErr)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, files, "the import wrote outside the volume")
	assert.Equal(t, []services.ImportError{{EntryName: "Mail", Error: pwimport.ErrImportStopped.Error()}}, result.Errors)
}

// TestApp_ShutdownStopsImportsBeforeItWaits holds the shutdown at its first wait
// without a limit, the one for the requests of local apps.
func TestApp_ShutdownStopsImportsBeforeItWaits(t *testing.T) {
	app := newWiredApp(t)
	app.staticPWService.SetStore(newStatePWStore(t))
	app.ipcDrains.Add(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.shutdown(context.Background())
	}()
	params := oneAccountImport(t)
	params.SkipDuplicates = true

	stopped := assert.Eventually(t, func() bool {
		_, err := app.staticPWService.ImportPasswords(params)
		return errors.Is(err, services.ErrStaticPWImportsShutDown)
	}, 10*time.Second, 10*time.Millisecond)
	select {
	case <-done:
		t.Error("the shutdown did not wait for the request")
	default:
	}
	app.ipcDrains.Done()
	<-done
	assert.True(t, stopped, "an import can start while the shutdown waits")
}

// closeHookStore runs beforeClose when the shutdown closes the store, which is
// after it locked the volume.
type closeHookStore struct {
	oath.Store
	beforeClose func()
}

func (s *closeHookStore) Close() error {
	s.beforeClose()
	return s.Store.Close()
}

// TestApp_ShutdownRefusesTheAccountOfARunningImport holds an import between
// saving its password and adding its account while the app shuts down. The
// import goes on when the volume is locked: the data directory is then an empty
// directory, and no account file may appear in it.
func TestApp_ShutdownRefusesTheAccountOfARunningImport(t *testing.T) {
	app := newWiredApp(t)
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0o700))
	app.dataDir = dir
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)
	held := &holdingPWStore{Store: newStatePWStore(t), saved: make(chan struct{}), release: make(chan struct{})}
	app.staticPWService.SetStore(held)

	params := oneAccountImport(t)
	var result *services.ImportResult
	var importErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, importErr = app.staticPWService.ImportPasswords(params)
	}()
	<-held.saved

	var unmountErr error
	app.oathStore = &closeHookStore{Store: app.oathStore, beforeClose: func() {
		unmountErr = errors.Join(os.Rename(dir, dir+"-volume"), os.Mkdir(dir, 0o700))
		close(held.release)
		<-done
	}}
	app.shutdown(context.Background())
	<-done

	require.NoError(t, unmountErr)
	files, err := filepath.Glob(filepath.Join(dir, "oath*"))
	require.NoError(t, err)
	assert.Empty(t, files, "the import wrote outside the volume")
	require.NoError(t, importErr)
	assert.Equal(t, 1, result.Imported)
	assert.Zero(t, result.TOTPImported)
	require.Len(t, result.Errors, 1)
	assert.Equal(t, "Mail", result.Errors[0].EntryName)
	assert.Equal(t, pwimport.ErrAccountNotCreated.Error()+": "+oath.ErrStoreClosed.Error(), result.Errors[0].Error)
}
