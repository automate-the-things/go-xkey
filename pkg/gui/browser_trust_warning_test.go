package gui

import (
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

// newBrowserTrustApp builds an App with an empty trust store and an open
// window. It returns the directory of the browser certificate stores, which
// does not exist yet.
func newBrowserTrustApp(t *testing.T) (*App, *recordingWindow, string) {
	t.Helper()
	app := newWiredApp(t)
	window := &recordingWindow{}
	app.ui = window
	app.ctx = context.Background()
	// Writers of the store lock this directory of the xKey home.
	trustDir := filepath.Join(os.Getenv("XKEY_HOME"), "data", "trust")
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: trustDir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	app.trustService.SetStore(store)
	dir, err := resolveBrowsersDir()
	require.NoError(t, err)
	require.NoDirExists(t, dir)
	return app, window, dir
}

// blockBrowsersDir puts a file where the browser certificate stores belong,
// so that no user, root included, can write them.
func blockBrowsersDir(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(dir), 0o700))
	require.NoError(t, os.WriteFile(dir, nil, 0o600))
}

// browserTrustWarnings returns the texts of the browser trust warnings that
// the window got.
func browserTrustWarnings(t *testing.T, window *recordingWindow) []string {
	t.Helper()
	var texts []string
	for _, e := range window.Emissions() {
		if e.name != "browser:trust_not_updated" {
			continue
		}
		require.Len(t, e.data, 1)
		evt, ok := e.data[0].(events.Event)
		require.True(t, ok)
		payload, ok := evt.Payload.(events.BrowserTrustNotUpdatedPayload)
		require.True(t, ok)
		texts = append(texts, payload.Message)
	}
	return texts
}

// addTestCertificate adds one certificate to the trust store of app and
// checks that the store holds it.
func addTestCertificate(t *testing.T, app *App) {
	t.Helper()
	added, err := app.trustService.AddCertificatesPEM(string(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: newPIVTestCert(t).Raw})))
	require.NoError(t, err)
	assert.Equal(t, 1, added)
	count, err := app.trustService.CertificateCount()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestNewApp_TrustChangeWarnsWhenBrowsersAreNotUpdated(t *testing.T) {
	app, window, dir := newBrowserTrustApp(t)
	blockBrowsersDir(t, dir)

	addTestCertificate(t, app)

	assert.Equal(t, []string{"Your change to the trust store was saved, but the browsers could not be updated. " +
		"They may not trust a new certificate yet, or may still trust a removed one."},
		browserTrustWarnings(t, window))
}

func TestNewApp_TrustChangeWithUpdatedBrowsersGivesNoWarning(t *testing.T) {
	app, window, dir := newBrowserTrustApp(t)

	addTestCertificate(t, app)

	assert.DirExists(t, dir)
	assert.Empty(t, browserTrustWarnings(t, window))
}

func TestNewApp_BrowserLaunchWarnsWhenBrowserIsNotUpdated(t *testing.T) {
	app, window, dir := newBrowserTrustApp(t)
	blockBrowsersDir(t, dir)
	require.NoError(t, app.browserService.SetConfig(services.BrowserConfig{
		DefaultBrowser:     services.BrowserSystem,
		CustomCommand:      "true",
		IncludeTrustBundle: true,
	}))

	require.NoError(t, app.browserService.OpenURL("https://example.com"))

	assert.Equal(t, []string{"The browser was opened, but its certificates could not be updated. " +
		"This browser may not trust the certificates in your trust store."},
		browserTrustWarnings(t, window))
}
