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
	"context"
	"crypto/x509"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/nativemsg"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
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

// openCert9 opens the certificate database of the target store of family.
func openCert9(t *testing.T, svc *SecureBrowserService, family nativemsg.Browser) *sql.DB {
	t.Helper()
	dir, ok := svc.targetNSSDBDir(family)
	require.True(t, ok)
	db, err := sql.Open("sqlite", filepath.Join(dir, "cert9.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// targetLabels returns the xkey labels in the target store of family.
func targetLabels(t *testing.T, svc *SecureBrowserService, family nativemsg.Browser) map[string]struct{} {
	t.Helper()
	dir, ok := svc.targetNSSDBDir(family)
	require.True(t, ok)
	return nssdbCertLabels(t, dir)
}

// While another process writes to the NSS database the certificate cannot be
// removed: the sync fails, records no hash, and the next one removes it.
func TestSyncReportsBusyNSSDBAndRepairsItLater(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for _, family := range []nativemsg.Browser{nativemsg.BrowserChrome, nativemsg.BrowserFirefox} {
		t.Run(string(family), func(t *testing.T) {
			cert := testSecureBrowserCA(t, "Busy CA")
			label := expectedCertLabel(cert)
			svc, _ := newTestSecureBrowserService(t, nil)
			require.NoError(t, svc.syncIfChanged(family, []*x509.Certificate{cert}))
			require.Contains(t, targetLabels(t, svc, family), label)

			busy, err := openCert9(t, svc, family).Conn(context.Background())
			require.NoError(t, err)
			_, err = busy.ExecContext(context.Background(), "BEGIN IMMEDIATE")
			require.NoError(t, err)

			require.ErrorIs(t, svc.syncIfChanged(family, nil), ErrSecureBrowserNSSDB)
			require.Contains(t, targetLabels(t, svc, family), label)
			_, err = svc.readTrustHash(family)
			require.ErrorIs(t, err, os.ErrNotExist, "a failed sync leaves no hash to compare with")

			_, err = busy.ExecContext(context.Background(), "ROLLBACK")
			require.NoError(t, err)
			require.NoError(t, busy.Close())
			require.NoError(t, svc.syncIfChanged(family, nil))
			assert.Empty(t, targetLabels(t, svc, family))
		})
	}
}

// A certificate that the database refuses fails the sync, and going back to
// the set synced before it repairs the database instead of trusting its hash.
func TestSyncReportsRefusedCertificateAndRepairsTheOldSet(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for _, family := range []nativemsg.Browser{nativemsg.BrowserChrome, nativemsg.BrowserFirefox} {
		t.Run(string(family), func(t *testing.T) {
			first := testSecureBrowserCA(t, "First CA")
			svc, _ := newTestSecureBrowserService(t, nil)
			require.NoError(t, svc.syncIfChanged(family, []*x509.Certificate{first}))

			db := openCert9(t, svc, family)
			_, err := db.Exec("CREATE TRIGGER refuse BEFORE INSERT ON nssPublic BEGIN SELECT RAISE(ABORT, 'refused'); END")
			require.NoError(t, err)
			err = svc.syncIfChanged(family, []*x509.Certificate{first, testSecureBrowserCA2(t)})
			var partial *partialSyncError
			require.ErrorAs(t, err, &partial)
			require.Zero(t, partial.written)
			require.Empty(t, targetLabels(t, svc, family))
			_, err = svc.readTrustHash(family)
			require.ErrorIs(t, err, os.ErrNotExist, "a partial write leaves no hash")

			_, err = db.Exec("DROP TRIGGER refuse")
			require.NoError(t, err)
			require.NoError(t, svc.syncIfChanged(family, []*x509.Certificate{first}))
			assert.Equal(t, map[string]struct{}{expectedCertLabel(first): {}}, targetLabels(t, svc, family))
		})
	}
}

func TestSyncTargetUnknownFamily(t *testing.T) {
	svc, _ := newTestSecureBrowserService(t, nil)
	assert.ErrorIs(t, svc.syncIfChanged("safari", nil), ErrSecureBrowserUnknownFamily)
}

// A launch without any TLS anchor is refused, but it first takes the
// certificates of an earlier sync out of the store it would have used.
func TestLaunchWithoutAnchorsEmptiesAnExistingTarget(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for _, tc := range []struct {
		binary, mode string
		family       nativemsg.Browser
	}{
		{"/usr/bin/google-chrome", ProfileModeIsolated, nativemsg.BrowserChrome},
		{"/usr/bin/google-chrome", ProfileModeShared, nativemsg.BrowserChrome},
		{"/usr/bin/firefox", ProfileModeIsolated, nativemsg.BrowserFirefox},
	} {
		t.Run(string(tc.family)+" "+tc.mode, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			store := &mockSecureBrowserTrustStore{certs: []*x509.Certificate{testSecureBrowserCA(t, "Last CA")}}
			svc, _ := newTestSecureBrowserService(t, nil)
			svc.trustService = NewTrustService(store)
			if tc.family == nativemsg.BrowserChrome {
				setChromeMode(t, svc, tc.mode)
			}
			_, err := svc.LaunchBrowser(tc.binary, "https://example.com")
			require.NoError(t, err)
			require.Len(t, targetLabels(t, svc, tc.family), 1)
			dir, _ := svc.targetNSSDBDir(tc.family)
			modules := filepath.Join(dir, "pkcs11.txt")
			require.NoError(t, os.WriteFile(modules, []byte("library=mine\n"), 0o600))

			store.certs = nil
			_, err = svc.LaunchBrowser(tc.binary, "https://example.com")

			require.ErrorIs(t, err, ErrSecureBrowserNoCerts)
			assert.Empty(t, targetLabels(t, svc, tc.family))
			kept, err := os.ReadFile(modules)
			require.NoError(t, err)
			assert.Equal(t, "library=mine\n", string(kept))
		})
	}
}

// When the store cannot be emptied, the launch says so.
func TestLaunchWithoutAnchorsReportsFailedCleanup(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)
	require.NoError(t, svc.writeTrustHash(nativemsg.BrowserChrome, "older"))
	blockPath(t, filepath.Join(baseDir, "chrome"))

	_, err := svc.LaunchBrowser("/usr/bin/google-chrome", "https://example.com")

	assert.ErrorIs(t, err, ErrSecureBrowserNSSDB)
}

// A target that never existed is not created for an empty set.
func TestLaunchWithoutAnchorsCreatesNoTarget(t *testing.T) {
	svc, baseDir := newTestSecureBrowserService(t, nil)

	_, err := svc.LaunchBrowser("/usr/bin/google-chrome", "https://example.com")

	require.ErrorIs(t, err, ErrSecureBrowserNoCerts)
	assert.NoDirExists(t, filepath.Join(baseDir, "chrome"))
}

// A launch or a rebuild that waits for another process reads the anchors after
// the wait, so it does not bring back a certificate demoted meanwhile.
func TestWaitingSyncUsesTheAnchorsAfterTheWait(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for name, sync := range map[string]func(svc *SecureBrowserService) error{
		"launch": func(svc *SecureBrowserService) error {
			_, err := svc.LaunchBrowser("/usr/bin/google-chrome", "https://example.com")
			return err
		},
		"rebuild": (*SecureBrowserService).Rebuild,
	} {
		t.Run(name, func(t *testing.T) {
			demoted, kept := testSecureBrowserCA(t, "Demoted CA"), testSecureBrowserCA2(t)
			dir := t.TempDir()
			store, err := xkeytrust.Open(dir)
			require.NoError(t, err)
			defer func() { _ = store.Close() }()
			for _, cert := range []*x509.Certificate{demoted, kept} {
				require.NoError(t, store.AddCertificateWithOptions(cert, &truststore.AddCertificateOptions{Purpose: truststore.PurposeUserCA}))
			}
			svc, baseDir := newTestSecureBrowserService(t, nil)
			svc.trustService.SetStore(store)

			unlock, err := xkeytrust.LockDir(baseDir)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() { done <- sync(svc) }()
			select {
			case <-done:
				t.Fatal("the sync did not wait for the lock")
			case <-time.After(200 * time.Millisecond):
			}

			// The CLI has a store of its own over the same files.
			other, err := xkeytrust.Open(dir)
			require.NoError(t, err)
			require.NoError(t, other.SetPurpose(truststore.Fingerprint(demoted), truststore.PurposeSynced))
			require.NoError(t, other.Close())
			require.NoError(t, unlock())

			require.NoError(t, <-done)
			assert.Equal(t, map[string]struct{}{expectedCertLabel(kept): {}}, targetLabels(t, svc, nativemsg.BrowserChrome))
		})
	}
}

func TestSyncWithoutLockIsRefused(t *testing.T) {
	cert := testSecureBrowserCA(t, "Unlocked CA")
	t.Run("base directory cannot be created", func(t *testing.T) {
		svc, baseDir := newTestSecureBrowserService(t, []*x509.Certificate{cert})
		require.NoError(t, os.Remove(baseDir))
		blockPath(t, baseDir)
		assert.ErrorIs(t, svc.Rebuild(), ErrSecureBrowserCertSync)
	})
	t.Run("lock cannot be opened", func(t *testing.T) {
		svc, baseDir := newTestSecureBrowserService(t, []*x509.Certificate{cert})
		require.NoError(t, os.Mkdir(filepath.Join(baseDir, ".lock"), 0o700))
		_, err := svc.LaunchBrowser("/usr/bin/google-chrome", "https://example.com")
		assert.ErrorIs(t, err, ErrSecureBrowserCertSync)
		assert.ErrorIs(t, err, xkeytrust.ErrLock)
		assert.NoDirExists(t, filepath.Join(baseDir, "chrome"))
	})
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

// A partial write leaves no hash, neither its own nor that of the full write
// before it, so a launch with either set of certificates writes again.
func TestLaunchPartialWriteDropsTheHashOfAnEarlierFullWrite(t *testing.T) {
	if !nssdbOutsideFIPS(t) {
		return
	}
	for family, browser := range map[nativemsg.Browser]string{
		nativemsg.BrowserChrome:  "/usr/bin/google-chrome",
		nativemsg.BrowserFirefox: "/usr/bin/firefox",
	} {
		t.Run(string(family), func(t *testing.T) {
			kept, added := testSecureBrowserCA(t, "Kept CA"), testSecureBrowserCA(t, "Added CA")
			store := &mockSecureBrowserTrustStore{certs: []*x509.Certificate{kept}}
			svc, _ := newTestSecureBrowserService(t, nil)
			svc.trustService = NewTrustService(store)
			opens, allow := refuseCerts(svc, kept)
			allow()
			launch := func(wantCount, wantOpens int) {
				t.Helper()
				result, err := svc.LaunchBrowser(browser, "https://example.com")
				require.NoError(t, err)
				assert.Equal(t, wantCount, result.CertCount)
				assert.Len(t, targetLabels(t, svc, family), wantCount)
				assert.Equal(t, wantOpens, *opens)
			}

			launch(1, 1)
			_, err := svc.readTrustHash(family)
			require.NoError(t, err, "a full write stores its hash")

			_, allow = refuseCerts(svc, kept)
			store.certs = []*x509.Certificate{kept, added}
			launch(1, 2)
			_, err = svc.readTrustHash(family)
			require.ErrorIs(t, err, os.ErrNotExist, "a partial write leaves no hash")

			allow()
			store.certs = []*x509.Certificate{kept}
			launch(1, 3)
			assert.Contains(t, targetLabels(t, svc, family), expectedCertLabel(kept))
			launch(1, 3)
		})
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
