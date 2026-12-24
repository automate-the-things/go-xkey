package gui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
