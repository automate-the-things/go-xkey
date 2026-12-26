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

package services

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/nativemsg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockPath creates a regular file at path so that any directory the service
// tries to create beneath it fails.
func blockPath(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, nil, 0o600))
}

func TestTargetNSSDBDirResolvesPerFamilyAndMode(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)

	dir, ok := svc.targetNSSDBDir(nativemsg.BrowserFirefox)
	assert.True(t, ok)
	assert.Equal(t, filepath.Join(baseDir, "firefox", "profile"), dir)

	config := svc.browserService.GetConfig()
	config.FirefoxProfileMode = ProfileModeShared
	require.NoError(t, svc.browserService.SetConfig(config))
	_, ok = svc.targetNSSDBDir(nativemsg.BrowserFirefox)
	assert.False(t, ok, "the user's own Firefox profile is never a sync target")

	_, ok = svc.targetNSSDBDir(nativemsg.Browser("lynx"))
	assert.False(t, ok)
}

func TestSyncChromeSharedModeWithoutHome(t *testing.T) {
	svc, _ := newTestSecureBrowserService(t, nil)
	setChromeMode(t, svc, ProfileModeShared)
	t.Setenv("HOME", "")

	err := svc.syncChrome([]*x509.Certificate{testSecureBrowserCA(t, "Chrome CA")})
	assert.ErrorIs(t, err, ErrSecureBrowserNSSDB)
	assert.ErrorIs(t, err, ErrSecureBrowserHomeDir)
}

func TestSyncChromeUncreatableNSSDB(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)
	blockPath(t, filepath.Join(baseDir, "chrome"))

	err := svc.syncChrome([]*x509.Certificate{testSecureBrowserCA(t, "Chrome CA")})
	assert.ErrorIs(t, err, ErrSecureBrowserNSSDB)
}

func TestSyncFirefoxSharedModeExportsWithoutTouchingProfile(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)
	config := svc.browserService.GetConfig()
	config.FirefoxProfileMode = ProfileModeShared
	require.NoError(t, svc.browserService.SetConfig(config))

	cert := testSecureBrowserCA(t, "Firefox CA")
	require.NoError(t, svc.syncFirefox([]*x509.Certificate{cert}))

	assert.FileExists(t, filepath.Join(baseDir, "firefox", "certs", certFingerprint(cert)+".pem"))
	assert.NoDirExists(t, filepath.Join(baseDir, "firefox", "profile"),
		"shared mode must not create or seed an isolated profile NSS DB")
}

func TestSyncFirefoxUncreatableCertsDir(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)
	blockPath(t, filepath.Join(baseDir, "firefox"))

	err := svc.syncFirefox([]*x509.Certificate{testSecureBrowserCA(t, "Firefox CA")})
	assert.ErrorIs(t, err, ErrSecureBrowserCertExport)
}

func TestRebuildDoesNotRecordHashForFailedSyncs(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, []*x509.Certificate{testSecureBrowserCA(t, "Rebuild CA")})
	blockPath(t, filepath.Join(baseDir, "chrome"))
	blockPath(t, filepath.Join(baseDir, "firefox"))

	require.NoError(t, svc.Rebuild(), "per-family sync failures are logged, not returned")

	for _, family := range []nativemsg.Browser{nativemsg.BrowserChrome, nativemsg.BrowserFirefox} {
		_, err := svc.readTrustHash(family)
		assert.ErrorIs(t, err, ErrSecureBrowserHashRead, "a failed %s sync must not mark its store up to date", family)
	}
}

func TestRebuildReportsUnreadableTrustStore(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)
	svc.trustService = NewTrustService(nil)

	err := svc.Rebuild()

	assert.ErrorIs(t, err, ErrSecureBrowserCertSync)
	assert.ErrorIs(t, err, ErrNilTrustStore)
	assert.NoDirExists(t, filepath.Join(baseDir, "chrome"), "nothing is synced without the certificates")
}

func TestRebuildReportsUnwritableTrustHash(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}

	svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{testSecureBrowserCA(t, "Rebuild CA")})
	// A non-empty directory where Chrome's hash file goes: the sync
	// succeeds, but recording it does not.
	hashPath := svc.trustHashPath(nativemsg.BrowserChrome)
	require.NoError(t, os.MkdirAll(hashPath, 0o700))
	blockPath(t, filepath.Join(hashPath, "occupied"))

	err := svc.Rebuild()

	assert.ErrorIs(t, err, ErrSecureBrowserHashWrite)
	_, readErr := svc.readTrustHash(nativemsg.BrowserFirefox)
	assert.ErrorIs(t, readErr, ErrSecureBrowserHashRead, "the rebuild stops at the first unrecorded hash")
}

func TestBuildLaunchArgsIsolatedProfileUncreatable(t *testing.T) {
	for _, family := range []nativemsg.Browser{nativemsg.BrowserChrome, nativemsg.BrowserFirefox} {
		t.Run(string(family), func(t *testing.T) {
			svc, baseDir := newTestSecureBrowserService(t, nil)
			blockPath(t, filepath.Join(baseDir, string(family)))

			args, _, err := svc.buildLaunchArgs(family, ProfileModeIsolated, "/usr/bin/browser", "https://kms.example.com")
			assert.ErrorIs(t, err, ErrSecureBrowserLaunchFailed)
			assert.NotContains(t, args, "https://kms.example.com", "no URL is passed when the profile cannot be prepared")
		})
	}
}

// flakyNSSDB is a real NSS database writer that refuses the certificates
// whose label is in refuse.
type flakyNSSDB struct {
	nssdbWriter
	refuse map[string]bool
}

func (w *flakyNSSDB) AddTrustedCA(cert *x509.Certificate, label string) error {
	if w.refuse[label] {
		return os.ErrPermission
	}
	return w.nssdbWriter.AddTrustedCA(cert, label)
}

// refuseCerts makes the service's database writes fail for the given
// certificates until allow is called. opens counts the opened writers.
func refuseCerts(svc *SecureBrowserService, certs ...*x509.Certificate) (opens *int, allow func()) {
	refuse := make(map[string]bool)
	for _, cert := range certs {
		refuse[expectedCertLabel(cert)] = true
	}
	opens = new(int)
	open := svc.openNSSDB
	svc.openNSSDB = func(dir string) (nssdbWriter, error) {
		*opens++
		writer, err := open(dir)
		if err != nil {
			return nil, err
		}
		return &flakyNSSDB{nssdbWriter: writer, refuse: refuse}, nil
	}
	return opens, func() { clear(refuse) }
}

func TestLaunchBrowserBlankPage(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for _, browser := range []string{"/usr/bin/google-chrome", "/usr/bin/firefox"} {
		t.Run(filepath.Base(browser), func(t *testing.T) {
			svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{testSecureBrowserCA(t, "Blank CA")})
			var recorded [][]string
			svc.execCommand = fakeExecCommand(&recorded, &sync.Mutex{})

			_, err := svc.LaunchBrowserWithOptions(browser, "about:blank", LaunchOptions{})
			require.NoError(t, err)
			require.Len(t, recorded, 1)
			assert.Equal(t, "about:blank", recorded[0][len(recorded[0])-1])
		})
	}
}

func TestLaunchBrowserRefusesOtherLocalPages(t *testing.T) {
	for _, url := range []string{"file:///etc/hosts", "about:config", "about:blank#x", "ABOUT:BLANK", " about:blank"} {
		t.Run(url, func(t *testing.T) {
			svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{testSecureBrowserCA(t, "Refused CA")})
			var recorded [][]string
			svc.execCommand = fakeExecCommand(&recorded, &sync.Mutex{})

			_, err := svc.LaunchBrowserWithOptions("/usr/bin/firefox", url, LaunchOptions{})
			require.ErrorIs(t, err, ErrSecureBrowserInvalidURL)
			assert.Empty(t, recorded, "a refused URL starts nothing")
		})
	}
}

func TestLaunchBrowserCountsWrittenCertificates(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for family, browser := range map[nativemsg.Browser]string{
		nativemsg.BrowserChrome:  "/usr/bin/google-chrome",
		nativemsg.BrowserFirefox: "/usr/bin/firefox",
	} {
		t.Run(string(family), func(t *testing.T) {
			refused := testSecureBrowserCA(t, "Refused CA")
			certs := []*x509.Certificate{refused, testSecureBrowserCA(t, "CA 2"), testSecureBrowserCA(t, "CA 3")}
			svc, _ := newTestSecureBrowserService(t, certs)
			opens, allow := refuseCerts(svc, refused)
			dir, ok := svc.targetNSSDBDir(family)
			require.True(t, ok)

			result, err := svc.LaunchBrowser(browser, "https://example.com")
			require.NoError(t, err, "the browser starts after a partial write")
			assert.Equal(t, 2, result.CertCount)
			assert.Len(t, nssdbCertLabels(t, dir), 2)
			_, err = svc.readTrustHash(family)
			require.ErrorIs(t, err, os.ErrNotExist, "a partial write stores no hash")

			allow()
			result, err = svc.LaunchBrowser(browser, "https://example.com")
			require.NoError(t, err)
			assert.Equal(t, 3, result.CertCount)
			assert.Equal(t, 2, *opens, "the second launch writes again")
			assert.Len(t, nssdbCertLabels(t, dir), 3)
			hash, err := svc.readTrustHash(family)
			require.NoError(t, err)
			assert.Equal(t, computeTrustHash(certs), hash)

			result, err = svc.LaunchBrowser(browser, "https://example.com")
			require.NoError(t, err)
			assert.Equal(t, 3, result.CertCount, "unchanged certificates are all in the database")
			assert.Equal(t, 2, *opens, "nothing changed, so the writer is not opened")
		})
	}
}

func TestLaunchFirefoxSharedModeCountsNoCertificates(t *testing.T) {
	svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{testSecureBrowserCA(t, "Shared CA")})
	config := svc.browserService.GetConfig()
	config.FirefoxProfileMode = ProfileModeShared
	require.NoError(t, svc.browserService.SetConfig(config))
	opens, _ := refuseCerts(svc)

	// The second launch takes the path for unchanged certificates.
	for range 2 {
		result, err := svc.LaunchBrowser("/usr/bin/firefox", "https://example.com")
		require.NoError(t, err)
		assert.Equal(t, ProfileModeShared, result.Mode)
		assert.Zero(t, result.CertCount)
	}
	assert.Zero(t, *opens)
}

func TestRebuildPartialWriteRemovesStoredHash(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	refused := testSecureBrowserCA(t, "Refused CA")
	svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{refused, testSecureBrowserCA(t, "CA 2")})
	families := []nativemsg.Browser{nativemsg.BrowserChrome, nativemsg.BrowserFirefox}

	// The hash of a complete sync of the same certificates is on disk.
	require.NoError(t, svc.Rebuild())
	for _, family := range families {
		_, err := svc.readTrustHash(family)
		require.NoError(t, err)
	}

	_, allow := refuseCerts(svc, refused)
	require.NoError(t, svc.Rebuild(), "a partial write is logged, not returned")
	for _, family := range families {
		_, err := svc.readTrustHash(family)
		assert.ErrorIs(t, err, os.ErrNotExist, "%s must be written again", family)
	}

	allow()
	require.NoError(t, svc.Rebuild())
	for _, family := range families {
		_, err := svc.readTrustHash(family)
		assert.NoError(t, err)
	}
}

func TestPartialWriteReportsUnremovableHash(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	refused := testSecureBrowserCA(t, "Refused CA")
	svc, _ := newTestSecureBrowserService(t, []*x509.Certificate{refused})
	refuseCerts(svc, refused)
	blocked := svc.trustHashPath(nativemsg.BrowserChrome)
	require.NoError(t, os.MkdirAll(filepath.Join(blocked, "occupied"), 0o700))

	_, err := svc.LaunchBrowser("/usr/bin/google-chrome", "https://example.com")
	assert.ErrorIs(t, err, ErrSecureBrowserHashWrite)
}
