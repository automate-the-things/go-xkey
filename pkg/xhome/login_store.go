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

package xhome

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	// loginStoreAsideSuffix is added to the path of the data directory to
	// name the login store while it is set aside. The two lie side by side,
	// so the renames stay on one file system.
	loginStoreAsideSuffix = ".login-store"

	// engineLockFile is the lock file of the storage engine. A refused open
	// leaves it behind.
	engineLockFile = ".qrdb-file-lock"

	// lostAndFoundDir is the directory that a file system makes in its root.
	lostAndFoundDir = "lost+found"

	// foreignDirErrorType is the type of the error with which the go-qrdb file
	// engine refuses a directory that is not empty and has no format file. The
	// SDK does not export it, so it is known by its name: were it renamed, the
	// refusal would be passed on as it is, and no login store moved.
	foreignDirErrorType = "*file.FormatMarkerMissingError"
)

// ErrLoginStoreConflict indicates that the login store was not moved, because
// something else has the name it would get.
var ErrLoginStoreConflict = errors.New("xhome: login store not moved: the name is taken")

// ForeignEntriesError is returned for a data directory that cannot become
// xKey storage, because it holds more than the login store.
type ForeignEntriesError struct {
	Dir     string   // The data directory
	Entries []string // What it holds beside the login store
	Err     error    // The refusal of the storage engine
}

// Error returns the formatted error message.
func (e *ForeignEntriesError) Error() string {
	return fmt.Sprintf("xhome: data directory %s holds entries that are not xKey storage: %s",
		e.Dir, strings.Join(e.Entries, ", "))
}

// Unwrap returns the underlying error.
func (e *ForeignEntriesError) Unwrap() error {
	return e.Err
}

// IsForeignDirError reports whether err is or wraps the refusal of the storage
// engine to open a directory it did not make.
func IsForeignDirError(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if fmt.Sprintf("%T", err) == foreignDirErrorType {
			return true
		}
	}
	return false
}

var (
	// loginStoreMu keeps RestoreLoginStore from undoing a move that
	// MakeStorage has not finished.
	loginStoreMu sync.Mutex

	// Replaced by tests.
	renameLoginStore = os.Rename
	syncDirectory    = syncDir
)

// MakeStorage has the storage engine make its storage in dataDir, where the
// login store may be already. open opens the engine on dataDir and closes it
// again; an engine that refuses the directory has made nothing in it.
//
// The engine takes no directory that holds something it did not make. When the
// login store is all there is, it is renamed to a name beside dataDir, open
// runs again, and the login store is renamed back, also when open fails. Any
// other entry is refused with a ForeignEntriesError before anything is moved.
// A stop between the renames is repaired by RestoreLoginStore.
//
// Nothing is done when dataDir does not exist. The caller has closed the login
// store. open must not call RestoreLoginStore.
func MakeStorage(dataDir string, open func() error) (err error) {
	loginStoreMu.Lock()
	defer loginStoreMu.Unlock()

	dir, err := filepath.EvalSymlinks(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	refusal := open()
	if !IsForeignDirError(refusal) {
		return refusal
	}
	hasLogin, others, err := listDataDir(dir)
	if err != nil {
		return errors.Join(refusal, err)
	}
	if len(others) > 0 {
		return &ForeignEntriesError{Dir: dataDir, Entries: others, Err: refusal}
	}
	if !hasLogin {
		return refusal
	}

	store, aside := filepath.Join(dir, AuthDirName), dir+loginStoreAsideSuffix
	defer func() { err = errors.Join(err, putLoginStoreBack(dir)) }()
	if err := moveLoginStore(store, aside); err != nil {
		return err
	}
	return open()
}

// CheckStorage returns the ForeignEntriesError that MakeStorage would return
// for dataDir, and moves nothing. open is called only when dataDir holds more
// than the login store, so no storage is made in a directory without entries of
// others. Any other failure is left to MakeStorage.
func CheckStorage(dataDir string, open func() error) error {
	_, others, err := listDataDir(dataDir)
	if err != nil || len(others) == 0 {
		return nil
	}
	if refusal := open(); IsForeignDirError(refusal) {
		return &ForeignEntriesError{Dir: dataDir, Entries: others, Err: refusal}
	}
	return nil
}

// RestoreLoginStore puts a login store back that a stopped MakeStorage left
// beside dataDir. It runs at each start, before a store in dataDir is opened.
// It changes nothing when dataDir has a login store or none was set aside.
func RestoreLoginStore(dataDir string) error {
	loginStoreMu.Lock()
	defer loginStoreMu.Unlock()

	dir, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		// No login store can go there. The caller finds out why when it uses
		// the directory.
		return nil
	}
	return putLoginStoreBack(dir)
}

// putLoginStoreBack renames the login store set aside for dir back into it,
// unless there is none or dir has one.
func putLoginStoreBack(dir string) error {
	store, aside := filepath.Join(dir, AuthDirName), dir+loginStoreAsideSuffix
	info, err := os.Lstat(aside)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !info.IsDir() {
		return nil
	}
	if err != nil {
		return err
	}
	err = moveLoginStore(aside, store)
	if errors.Is(err, ErrLoginStoreConflict) {
		return nil
	}
	return err
}

// moveLoginStore renames from to to, which must not exist, and makes the
// rename durable.
func moveLoginStore(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("%w: %s", ErrLoginStoreConflict, to)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := renameLoginStore(from, to); err != nil {
		return err
	}
	// The new name first: a crash then leaves the store at one of the two.
	return errors.Join(syncDirectory(filepath.Dir(to)), syncDirectory(filepath.Dir(from)))
}

// listDataDir reports whether dir holds the login store, and names the entries
// that the storage engine would refuse beside it.
func listDataDir(dir string) (hasLogin bool, others []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, nil, err
	}
	for _, entry := range entries {
		switch name := entry.Name(); {
		case name == AuthDirName && entry.IsDir():
			hasLogin = true
		case name == lostAndFoundDir && entry.IsDir(), name == engineLockFile && !entry.IsDir():
		default:
			others = append(others, name)
		}
	}
	return hasLogin, others, nil
}

// syncDir writes the entries of the directory dir to the disk.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // directories cannot be synced there
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
