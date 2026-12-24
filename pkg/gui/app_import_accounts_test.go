package gui

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/pwimport"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// importOneAccount imports, through app's password service, a file with one
// entry that has an otpauth URL.
func importOneAccount(t *testing.T, app *App) *services.ImportResult {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.csv")
	content := `"Title","Username","Password","TOTP"
"Mail","alice","pass-1","otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Example"
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	result, err := app.staticPWService.ImportPasswords(services.ImportParams{FilePath: path, ImportTOTP: true})
	require.NoError(t, err)
	require.Equal(t, 1, result.Imported)
	return result
}

// TestApp_PasswordImportUsesTheAppsOATHStore proves that an import saves its
// OATH accounts in the store the app opened, and that a shutdown, which closes
// that store, takes it away from the importer.
func TestApp_PasswordImportUsesTheAppsOATHStore(t *testing.T) {
	app := newWiredApp(t)
	app.dataDir = t.TempDir()
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)

	result := importOneAccount(t, app)

	assert.Equal(t, 1, result.TOTPImported)
	assert.Empty(t, result.Errors)
	accounts, err := app.oathService.ListAccounts()
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	assert.Equal(t, "alice@example.com", accounts[0].AccountName)

	app.shutdown(context.Background())

	// The shutdown closed the password store too; a new one lets the import
	// get as far as the account.
	app.staticPWService.SetStore(newStatePWStore(t))
	result = importOneAccount(t, app)
	assert.Zero(t, result.TOTPImported)
	require.Len(t, result.Errors, 1)
	assert.Equal(t, pwimport.ErrNoAccountStore.Error(), result.Errors[0].Error)
}
