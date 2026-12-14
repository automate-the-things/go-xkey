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

package secretservice

import (
	"bytes"
	"encoding/hex"
	"log/slog"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// lockedBuffer is a bytes.Buffer safe to share between slog handlers.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogger(out *lockedBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// assertNoPasswordID fails when the log output names the password entry,
// either verbatim or in its hex-encoded D-Bus item path form.
func assertNoPasswordID(t *testing.T, out, id string) {
	t.Helper()
	assert.NotContains(t, out, id, "the password entry's id must not reach the log")
	assert.NotContains(t, out, hex.EncodeToString([]byte(id)), "the item path (hex of the id) must not reach the log")
}

// TestItem_AuditOmitsPasswordID covers CodeQL go/clear-text-logging on the
// secret-service audit path: the audit event is still written, with its
// operation and outcome, but never with the password entry's id.
func TestItem_AuditOmitsPasswordID(t *testing.T) {
	const id = "bank-login-label-7f3c"

	store := newMemoryStore()
	d := newBusDaemon(t, store).Daemon
	var out lockedBuffer
	d.SetAuditLogger(audit.NewSlogLogger(captureLogger(&out)))

	item := newTestItem(t, d, store, &xkms.StaticPassword{ID: id, Name: "Bank", Password: "s3cret"})

	require.NotNil(t, item.SetSecret(SecretStruct{Session: "/no/such/session", Value: []byte("x")}))
	require.Nil(t, item.SetSecret(testSecret(t, d, "new-secret")))
	_, dbusErr := item.Delete()
	require.Nil(t, dbusErr)

	logged := out.String()
	assert.Contains(t, logged, string(audit.OpSecretServiceSecretAccessed), "the set_secret audit event is kept")
	assert.Contains(t, logged, "op=set_secret")
	assert.Contains(t, logged, string(audit.OpSecretServiceItemDeleted), "the delete audit event is kept")
	assertNoPasswordID(t, logged, id)
	assert.NotContains(t, logged, "new-secret")
}

// TestDaemon_GetSecrets_WarningsOmitPasswordID covers CodeQL
// go/clear-text-logging in GetSecrets: a skipped item is still reported,
// by its position in the request, never by its id or item path.
func TestDaemon_GetSecrets_WarningsOmitPasswordID(t *testing.T) {
	const id = "payroll-portal-label-91ab"

	store := newMemoryStore()
	d := newBusDaemon(t, store)
	var out lockedBuffer
	d.logger = captureLogger(&out)

	_, sessionPath, dbusErr := d.OpenSession(testSender, AlgorithmPlain, dbus.MakeVariant(""))
	require.Nil(t, dbusErr)

	collectionPath := d.mapper.CollectionPathFromFolder("")
	items := []dbus.ObjectPath{
		d.mapper.ItemPathFromPassword(collectionPath, id), // decodes, not in the store
		dbus.ObjectPath("/" + id),                         // does not parse
	}

	secrets, dbusErr := d.GetSecrets(items, sessionPath)
	require.Nil(t, dbusErr)
	assert.Empty(t, secrets)

	logged := out.String()
	assert.Contains(t, logged, "failed to get password")
	assert.Contains(t, logged, "item=0")
	assert.Contains(t, logged, "failed to parse item path")
	assert.Contains(t, logged, "item=1")
	assertNoPasswordID(t, logged, id)
}
