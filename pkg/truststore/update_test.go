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
	"encoding/pem"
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

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	store, err := Open(dir)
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
	stores := []*Store{first, first, openStore(t, dir), openStore(t, dir)}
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
				assert.NoError(t, store.Update(func(raw truststore.TrustStore) error {
					meta, err := raw.Metadata(fp)
					if err != nil {
						return err
					}
					changes = append(changes, change{meta.Purpose, purposes[i]})
					return raw.SetPurpose(fp, purposes[i])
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
	store := Share(&failingStore{TrustStore: openStore(t, t.TempDir())}, "")
	var inside, overlaps atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, store.Update(func(truststore.TrustStore) error {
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
	go func() { done <- store.Update(func(truststore.TrustStore) error { return nil }) }()
	select {
	case <-done:
		t.Fatal("Update ran while the lock was held")
	case <-time.After(100 * time.Millisecond):
	}
	require.NoError(t, unlock())
	require.NoError(t, <-done)
}

func TestUpdate_Errors(t *testing.T) {
	never := func(truststore.TrustStore) error {
		t.Error("fn ran")
		return nil
	}

	t.Run("lock file cannot be opened", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, lockName), 0o700))
		require.ErrorIs(t, openStore(t, dir).Update(never), ErrLock)
	})
	t.Run("closed store", func(t *testing.T) {
		dir := t.TempDir()
		store := openStore(t, dir)
		require.NoError(t, store.Close())
		require.Error(t, store.Update(never))
	})
	t.Run("directory of the files is gone", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		store := openStore(t, dir)
		require.NoError(t, os.RemoveAll(dir))
		require.ErrorIs(t, store.Update(never), ErrLock)
		assert.NoDirExists(t, dir)
	})
	t.Run("file store without its directory", func(t *testing.T) {
		raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
		require.NoError(t, err)
		t.Cleanup(func() { _ = raw.Close() })
		t.Chdir(t.TempDir())
		require.ErrorIs(t, Share(raw, "").Update(never), ErrNoDirectory)
		assert.NoFileExists(t, lockName)
	})
}

// LockDir waits for the holder of the lock that Update takes too.
func TestLockDir(t *testing.T) {
	dir := t.TempDir()
	unlock, err := LockDir(dir)
	require.NoError(t, err)

	second := make(chan error, 1)
	go func() {
		unlockSecond, lockErr := LockDir(dir)
		if lockErr == nil {
			lockErr = unlockSecond()
		}
		second <- lockErr
	}()
	select {
	case <-second:
		t.Fatal("the second lock did not wait for the first")
	case <-time.After(50 * time.Millisecond):
	}
	require.NoError(t, unlock())
	require.NoError(t, <-second)

	_, err = LockDir(filepath.Join(dir, "missing"))
	require.ErrorIs(t, err, ErrLock)
}

func TestSetPurpose_RefusedOrFailedChangeLeavesThePurpose(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	fp := seed(t, store)
	failingRaw := store.raw
	purpose := func() truststore.CertPurpose {
		meta, err := store.Metadata(fp)
		require.NoError(t, err)
		return meta.Purpose
	}

	refused := errors.New("refused")
	require.ErrorIs(t, store.Update(func(raw truststore.TrustStore) error {
		return errors.Join(raw.SetPurpose(fp, truststore.PurposeUserCA), refused)
	}), refused)
	assert.Equal(t, truststore.PurposeUserCA, purpose(), "a saved change stays")
	require.NoError(t, store.SetPurpose(fp, truststore.PurposeGeneral))

	failing := &failingStore{TrustStore: failingRaw, err: errors.New("disk full")}
	require.ErrorIs(t, Share(failing, "").SetPurpose(fp, truststore.PurposeUserCA), failing.err)
	assert.Equal(t, truststore.PurposeGeneral, purpose(), "the cache must not keep an unsaved purpose")

	require.ErrorIs(t, store.SetPurpose(strings.Repeat("0", 64), truststore.PurposeUserCA), truststore.ErrCertificateNotFound)
}

// TestStore_EveryWriteKeepsOtherChanges changes a purpose through one store and
// then writes through a store that was opened before that change.
func TestStore_EveryWriteKeepsOtherChanges(t *testing.T) {
	roots := truststore.LoadEmbeddedRoots(truststore.PurposeAndroidHardware)
	require.Greater(t, len(roots), 2)
	added := roots[1]
	addedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: added.Raw})
	second := roots[2]
	secondFP := truststore.Fingerprint(second)

	writes := map[string]func(s *Store) error{
		"AddCertificate":            func(s *Store) error { return s.AddCertificate(added) },
		"AddCertificateWithOptions": func(s *Store) error { return s.AddCertificateWithOptions(added, nil) },
		"AddPEM": func(s *Store) error {
			n, err := s.AddPEM(addedPEM)
			assert.Equal(t, 1, n)
			return err
		},
		"ImportPEM": func(s *Store) error {
			result, err := s.ImportPEM(addedPEM, nil)
			assert.Equal(t, 1, result.Added)
			return err
		},
		"RemoveCertificate":  func(s *Store) error { return s.RemoveCertificate(secondFP) },
		"SetPurpose":         func(s *Store) error { return s.SetPurpose(secondFP, truststore.PurposeUserCA) },
		"SetSource":          func(s *Store) error { return s.SetSource(secondFP, "test") },
		"SetSystemInstalled": func(s *Store) error { return s.SetSystemInstalled(secondFP, true) },
		"SetTags":            func(s *Store) error { return s.SetTags(secondFP, []string{"test"}) },
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			early := openStore(t, dir)
			fp := seed(t, early)
			require.NoError(t, early.AddCertificateWithOptions(second, &truststore.AddCertificateOptions{Purpose: truststore.PurposeGeneral}))
			require.NoError(t, openStore(t, dir).SetPurpose(fp, truststore.PurposeSynced))

			require.NoError(t, write(early))

			meta, err := openStore(t, dir).Metadata(fp)
			require.NoError(t, err)
			assert.Equal(t, truststore.PurposeSynced, meta.Purpose)
		})
	}
}

// TestStore_ReadsAndShare covers the reads, which go to the shared store.
func TestStore_ReadsAndShare(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	fp := seed(t, store)
	assert.Same(t, store, Share(store, "elsewhere"), "a shared store keeps its directory")

	certs, err := store.Certificates()
	require.NoError(t, err)
	assert.Len(t, certs, 1)
	certs, err = store.CertificatesByPurpose(truststore.PurposeGeneral)
	require.NoError(t, err)
	assert.Len(t, certs, 1)
	pool, err := store.CertPool()
	require.NoError(t, err)
	assert.NotNil(t, pool)
	held, err := store.Contains(fp)
	require.NoError(t, err)
	assert.True(t, held)
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	_, err = store.TLSRoots()
	require.NoError(t, err)
	require.NoError(t, store.Reload())

	_, err = Share(&failingStore{TrustStore: store}, "").TLSRoots()
	require.ErrorIs(t, err, ErrNoTLSRoots)

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = Open(file)
	require.Error(t, err, "a file is no store directory")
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
