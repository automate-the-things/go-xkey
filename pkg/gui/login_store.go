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

//go:build !nogui

package gui

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// errLoginStoreUnavailable reports that it is not known which logins are
// stored: the data directory cannot be used, or the store in it not opened.
var errLoginStoreUnavailable = errors.New("gui: login store unavailable")

// errNoLoginStore is returned for a write to a login token store that does not
// exist: `xkey auth login` creates it, the GUI never does.
var errNoLoginStore = errors.New("gui: no login token store; run `xkey auth login` first")

// loginStore is the login token store in the data directory, the one
// `xkey auth login` writes. Each use finds the directory again, so a login is
// found as soon as the directory is usable: after an unlock or a repair.
//
// Opening the store creates its directory below the data directory, which must
// stay empty until setup has put its storage there, so it is opened only once
// it exists; until then it holds no login. When that cannot be found out, each
// use returns errLoginStoreUnavailable, so that no server call goes out
// without the login it should present.
type loginStore struct {
	resolve func() (string, error) // finds the data directory

	mu     sync.Mutex
	store  *tokenstore.FileStore // nil until its directory exists
	closed bool
}

var _ tokenstore.TokenStore = (*loginStore)(nil)

// open returns the store, or nil when its directory does not exist.
func (l *loginStore) open() (*tokenstore.FileStore, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, tokenstore.ErrStoreClosed
	}
	dir, err := l.resolve()
	if err == nil {
		// The store has a directory of its own, which can lie elsewhere than
		// the one it is in.
		dir = filepath.Join(dir, xhome.AuthDirName)
		err = requireDataDirOnVolume(dir)
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: errLoginStoreUnavailable, Cause: err}
	}
	if l.store != nil {
		return l.store, nil
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	store, err := tokenstore.Open(dir)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: errLoginStoreUnavailable, Cause: err}
	}
	l.store = store
	return store, nil
}

// Load returns the login stored for serverURL.
func (l *loginStore) Load(ctx context.Context, serverURL string) (*tokenstore.TokenEntry, error) {
	store, err := l.open()
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, tokenstore.ErrTokenNotFound
	}
	return store.Load(ctx, serverURL)
}

// List returns the stored logins.
func (l *loginStore) List(ctx context.Context) ([]*tokenstore.TokenEntry, error) {
	store, err := l.open()
	if err != nil || store == nil {
		return nil, err
	}
	return store.List(ctx)
}

// Save stores a login in the store when there is one.
func (l *loginStore) Save(ctx context.Context, entry *tokenstore.TokenEntry) error {
	store, err := l.open()
	if err != nil {
		return err
	}
	if store == nil {
		return errNoLoginStore
	}
	return store.Save(ctx, entry)
}

// Delete removes the login stored for serverURL.
func (l *loginStore) Delete(ctx context.Context, serverURL string) error {
	store, err := l.open()
	if err != nil {
		return err
	}
	if store == nil {
		return tokenstore.ErrTokenNotFound
	}
	return store.Delete(ctx, serverURL)
}

// whileClosed runs fn while the store is closed. The next use opens it again.
func (l *loginStore) whileClosed(fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.store == nil || l.closed {
		return fn()
	}
	err := l.store.Close()
	l.store = nil
	return errors.Join(err, fn())
}

// Close closes the store; it does not open again.
func (l *loginStore) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.store == nil {
		return nil
	}
	return l.store.Close()
}
