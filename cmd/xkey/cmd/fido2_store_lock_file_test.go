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

import (
	"os"
	"path/filepath"
	"testing"
)

// These tests use only the lock of the platform and the standard library, so
// that they also build for Windows without the rest of the package.

// openLockFile opens the lock file at path as one start of the daemon does.
func openLockFile(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- a test's own directory
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// The first start gets the lock, a second one at the same time does not and
// does not wait, and the lock is free again after the release.
func TestTryLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.lock")
	first, second := openLockFile(t, path), openLockFile(t, path)

	if locked, err := tryLockFile(first); err != nil || !locked {
		t.Fatalf("first start: locked %v, error %v", locked, err)
	}
	if locked, err := tryLockFile(second); err != nil || locked {
		t.Fatalf("second start: locked %v, error %v", locked, err)
	}
	if err := releaseLockFile(first); err != nil {
		t.Fatal(err)
	}
	if locked, err := tryLockFile(second); err != nil || !locked {
		t.Fatalf("start after the release: locked %v, error %v", locked, err)
	}
	if err := releaseLockFile(second); err != nil {
		t.Fatal(err)
	}
}

// Closing the file drops the lock too, as the end of a process does.
func TestTryLockFile_FreeAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.lock")
	first := openLockFile(t, path)
	if locked, err := tryLockFile(first); err != nil || !locked {
		t.Fatalf("first start: locked %v, error %v", locked, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if locked, err := tryLockFile(openLockFile(t, path)); err != nil || !locked {
		t.Fatalf("next start: locked %v, error %v", locked, err)
	}
}

func TestTryLockFile_ClosedFile(t *testing.T) {
	f := openLockFile(t, filepath.Join(t.TempDir(), "store.lock"))
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if locked, err := tryLockFile(f); err == nil || locked {
		t.Fatalf("a closed file: locked %v, error %v", locked, err)
	}
	if err := releaseLockFile(f); err == nil {
		t.Fatal("unlocked a closed file")
	}
}
