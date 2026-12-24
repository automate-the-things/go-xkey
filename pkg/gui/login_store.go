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

// loginStore is the login token store in the data directory, the one
// `xkey auth login` writes. Each use finds the directory again, so a login is
// found as soon as the directory is usable: after an unlock or a repair. A
// read never creates the store, and finds no login where there is none; when
// that cannot be found out it returns errLoginStoreUnavailable, so that no
// server call goes out without the login it should present.
type loginStore struct {
	resolve func() (string, error) // finds the data directory

	mu     sync.Mutex
	store  *tokenstore.FileStore // nil until its directory exists
	closed bool
}

var _ tokenstore.TokenStore = (*loginStore)(nil)

// open returns the store, or nil when there is none and create is false.
func (l *loginStore) open(create bool) (*tokenstore.FileStore, error) {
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
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) && !create {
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
	store, err := l.open(false)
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
	store, err := l.open(false)
	if err != nil || store == nil {
		return nil, err
	}
	return store.List(ctx)
}

// Save stores a login, and creates the store when there is none.
func (l *loginStore) Save(ctx context.Context, entry *tokenstore.TokenEntry) error {
	store, err := l.open(true)
	if err != nil {
		return err
	}
	return store.Save(ctx, entry)
}

// Delete removes the login stored for serverURL.
func (l *loginStore) Delete(ctx context.Context, serverURL string) error {
	store, err := l.open(false)
	if err != nil {
		return err
	}
	if store == nil {
		return tokenstore.ErrTokenNotFound
	}
	return store.Delete(ctx, serverURL)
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
