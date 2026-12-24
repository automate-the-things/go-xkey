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
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// loginStore is the login token store in the data directory, the one
// `xkey auth login` writes. Each use finds the directory again, so a login is
// found as soon as the directory is usable: after an unlock or a repair. A
// read never creates the store, and without a usable one it finds no login:
// a server call then presents none.
type loginStore struct {
	resolve func() (string, error) // finds the data directory
	log     *slog.Logger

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
	if err != nil || l.store != nil {
		return l.store, err
	}
	dir = filepath.Join(dir, xhome.AuthDirName)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) && !create {
		return nil, nil
	}
	store, err := tokenstore.Open(dir)
	if err != nil {
		return nil, err
	}
	l.store = store
	return store, nil
}

// openToRead returns the store, or nil when there is none that can be read.
func (l *loginStore) openToRead() *tokenstore.FileStore {
	store, err := l.open(false)
	if err != nil {
		l.log.Error("login token store unavailable; server calls present no stored login", "error", err)
		return nil
	}
	return store
}

// Load returns the login stored for serverURL.
func (l *loginStore) Load(ctx context.Context, serverURL string) (*tokenstore.TokenEntry, error) {
	if store := l.openToRead(); store != nil {
		return store.Load(ctx, serverURL)
	}
	return nil, tokenstore.ErrTokenNotFound
}

// List returns the stored logins.
func (l *loginStore) List(ctx context.Context) ([]*tokenstore.TokenEntry, error) {
	if store := l.openToRead(); store != nil {
		return store.List(ctx)
	}
	return nil, nil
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
