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

package truststore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openStore(t *testing.T, dir string) *truststore.FileStore {
	t.Helper()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// seed adds one certificate as general and returns its fingerprint.
func seed(t *testing.T, store truststore.TrustStore) string {
	t.Helper()
	roots := truststore.LoadEmbeddedRoots(truststore.PurposeAndroidHardware)
	require.NotEmpty(t, roots)
	require.NoError(t, store.AddCertificateWithOptions(roots[0], &truststore.AddCertificateOptions{Purpose: truststore.PurposeGeneral}))
	return truststore.Fingerprint(roots[0])
}

// TestSetPurpose_OverlappingWritersSeeEachOther has stores on the same files
// change one purpose at once. Every recorded change must start where another
// one ended.
func TestSetPurpose_OverlappingWritersSeeEachOther(t *testing.T) {
	dir := t.TempDir()
	first := openStore(t, dir)
	fp := seed(t, first)
	stores := []*truststore.FileStore{first, first, openStore(t, dir), openStore(t, dir)}
	purposes := []truststore.CertPurpose{
		truststore.PurposeUserCA, truststore.PurposeBootstrapCA,
		truststore.PurposeSynced, truststore.PurposeGeneral,
	}

	type change struct{ from, to truststore.CertPurpose }
	var changes []change // guarded by the lock under test
	var wg sync.WaitGroup
	for i, store := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				assert.NoError(t, SetPurpose(store, dir, fp, purposes[i], func(old truststore.CertPurpose) error {
					changes = append(changes, change{old, purposes[i]})
					return nil
				}))
			}
		}()
	}
	wg.Wait()

	require.Len(t, changes, 40)
	current := truststore.PurposeGeneral
	for i, c := range changes {
		require.Equal(t, current, c.from, "change %d", i)
		current = c.to
	}
	meta, err := openStore(t, dir).Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, current, meta.Purpose)
}

// A store with no files of its own, as behind the barrier, has no file lock:
// the writers of this process still take turns.
func TestUpdate_WritersOfOneProcessTakeTurns(t *testing.T) {
	store := openStore(t, t.TempDir())
	var inside, overlaps atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, Update(store, "", func() error {
				if inside.Add(1) != 1 {
					overlaps.Add(1)
				}
				time.Sleep(10 * time.Millisecond)
				inside.Add(-1)
				return nil
			}))
		}()
	}
	wg.Wait()
	assert.Zero(t, overlaps.Load())
}

// TestUpdate_WaitsForTheFileLock holds the lock as another process does.
func TestUpdate_WaitsForTheFileLock(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	unlock, err := lockFile(filepath.Join(dir, lockName))
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- Update(store, dir, func() error { return nil }) }()
	select {
	case <-done:
		t.Fatal("Update ran while the lock was held")
	case <-time.After(100 * time.Millisecond):
	}
	require.NoError(t, unlock())
	require.NoError(t, <-done)
}

func TestUpdate_Errors(t *testing.T) {
	never := func() error {
		t.Error("fn ran")
		return nil
	}

	t.Run("lock file cannot be opened", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, lockName), 0o700))
		require.Error(t, Update(openStore(t, dir), dir, never))
	})
	t.Run("closed store", func(t *testing.T) {
		dir := t.TempDir()
		store := openStore(t, dir)
		require.NoError(t, store.Close())
		require.Error(t, Update(store, dir, never))
	})
	t.Run("missing directory has no other writer", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "none")
		ran := false
		require.NoError(t, Update(openStore(t, t.TempDir()), missing, func() error {
			ran = true
			return nil
		}))
		assert.True(t, ran)
		assert.NoDirExists(t, missing)
	})
	t.Run("no directory leaves no lock file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		require.NoError(t, Update(openStore(t, t.TempDir()), "", func() error { return nil }))
		assert.NoFileExists(t, lockName)
	})
}

func TestSetPurpose_RefusedOrFailedChangeLeavesThePurpose(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	fp := seed(t, store)
	purpose := func() truststore.CertPurpose {
		meta, err := store.Metadata(fp)
		require.NoError(t, err)
		return meta.Purpose
	}

	refused := errors.New("refused")
	require.ErrorIs(t, SetPurpose(store, dir, fp, truststore.PurposeUserCA, func(truststore.CertPurpose) error { return refused }), refused)
	assert.Equal(t, truststore.PurposeGeneral, purpose())

	failing := &failingStore{TrustStore: store, err: errors.New("disk full")}
	require.ErrorIs(t, SetPurpose(failing, dir, fp, truststore.PurposeUserCA, nil), failing.err)
	assert.Equal(t, truststore.PurposeGeneral, purpose(), "the cache must not keep an unsaved purpose")

	require.ErrorIs(t, SetPurpose(store, dir, strings.Repeat("0", 64), truststore.PurposeUserCA, nil), truststore.ErrCertificateNotFound)
}

// failingStore changes its cached purpose and then fails, as a file store does
// when the index cannot be written.
type failingStore struct {
	truststore.TrustStore
	err error
}

func (f *failingStore) SetPurpose(fingerprint string, purpose truststore.CertPurpose) error {
	meta, err := f.Metadata(fingerprint)
	if err != nil {
		return err
	}
	meta.Purpose = purpose
	return f.err
}
