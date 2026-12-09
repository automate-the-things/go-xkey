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

package services

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeACMEEABKey writes key base64url-encoded, as a server hands it out.
func writeACMEEABKey(t *testing.T, key []byte) (path, encoded string) {
	t.Helper()
	encoded = base64.RawURLEncoding.EncodeToString(key)
	path = filepath.Join(t.TempDir(), "eab.key")
	require.NoError(t, os.WriteFile(path, []byte(encoded+"\n"), 0o600))
	return path, encoded
}

func TestLoadACMEEABKey(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	path, encoded := writeACMEEABKey(t, key)
	got, err := LoadACMEEABKey(path)
	require.NoError(t, err)
	assert.Equal(t, key, got)

	padded := filepath.Join(t.TempDir(), "padded.key")
	require.NoError(t, os.WriteFile(padded, []byte(base64.URLEncoding.EncodeToString(key[:31])), 0o600))
	got, err = LoadACMEEABKey(padded)
	require.NoError(t, err)
	assert.Equal(t, key[:31], got)

	junk := filepath.Join(t.TempDir(), "junk.key")
	require.NoError(t, os.WriteFile(junk, []byte("not base64 !!"), 0o600))
	_, err = LoadACMEEABKey(junk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), junk)

	empty := filepath.Join(t.TempDir(), "empty.key")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	_, err = LoadACMEEABKey(empty)
	require.Error(t, err)

	_, err = LoadACMEEABKey("/nonexistent/eab.key")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), encoded)
}

// TestACMEService_PassesEAB: the GUI connection names the EAB key ID and
// the file of its HMAC key; the client options carry the decoded key.
func TestACMEService_PassesEAB(t *testing.T) {
	fx := newACMEFixture(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	path, _ := writeACMEEABKey(t, key)
	conn := fx.conn
	conn.EABKeyID = "kid-1"
	conn.EABHMACKeyPath = path
	_, err := fx.svc.RegisterAccount(conn, "")
	require.NoError(t, err)
	require.NotNil(t, fx.opts)
	assert.Equal(t, "kid-1", fx.opts.EABKeyID)
	assert.Equal(t, key, fx.eabKey)
}

// TestACMEService_WipesEABKey: the service zeroes the EAB HMAC key it
// loaded once the operation ends, whether the operation succeeds, fails,
// or the client cannot be built.
func TestACMEService_WipesEABKey(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	zeroed := func(b []byte) bool { return len(b) > 0 && bytes.Equal(b, make([]byte, len(b))) }
	setup := func(t *testing.T) (*acmeFixture, ACMEConnection) {
		fx := newACMEFixture(t)
		path, _ := writeACMEEABKey(t, key)
		conn := fx.conn
		conn.EABKeyID = "kid-1"
		conn.EABHMACKeyPath = path
		return fx, conn
	}

	t.Run("operation succeeds", func(t *testing.T) {
		fx, conn := setup(t)
		_, err := fx.svc.RegisterAccount(conn, "")
		require.NoError(t, err)
		require.NotNil(t, fx.opts)
		assert.Equal(t, key, fx.eabKey)
		assert.True(t, zeroed(fx.opts.EABHMACKey), "the EAB key is not zeroed after a successful operation")
	})
	t.Run("operation fails", func(t *testing.T) {
		fx, conn := setup(t)
		fx.fake.err = errors.New("server said no")
		_, err := fx.svc.RegisterAccount(conn, "")
		require.Error(t, err)
		require.NotNil(t, fx.opts)
		assert.Equal(t, key, fx.eabKey)
		assert.True(t, zeroed(fx.opts.EABHMACKey), "the EAB key is not zeroed after a failed operation")
	})
	t.Run("client construction fails", func(t *testing.T) {
		fx, conn := setup(t)
		fx.svc.newClient = func(o ACMEClientOptions) (ACMEClient, error) {
			fx.opts = &o
			fx.eabKey = bytes.Clone(o.EABHMACKey)
			return nil, errors.New("no client")
		}
		_, err := fx.svc.RegisterAccount(conn, "")
		require.Error(t, err)
		require.NotNil(t, fx.opts)
		assert.Equal(t, key, fx.eabKey)
		assert.True(t, zeroed(fx.opts.EABHMACKey), "the EAB key is not zeroed after the client could not be built")
	})
}

// TestACMEService_EABNeedsBoth: a key ID without a key file, or a key file
// without a key ID, is refused before a client is built.
func TestACMEService_EABNeedsBoth(t *testing.T) {
	path, encoded := writeACMEEABKey(t, []byte("0123456789abcdef0123456789abcdef"))
	for _, tc := range []struct{ kid, path string }{{"kid-1", ""}, {"", path}} {
		fx := newACMEFixture(t)
		conn := fx.conn
		conn.EABKeyID = tc.kid
		conn.EABHMACKeyPath = tc.path
		_, err := fx.svc.RegisterAccount(conn, "")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), encoded)
		assert.Zero(t, fx.builds, "client built with half an EAB")
	}
}
