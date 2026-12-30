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
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// errAuditSinkDown is injected by failingAuditLogger to exercise the
// SeveritySecurity write-failure path (go-xkms#688/#765): a failed
// security-event audit write must refuse the operation it would have
// recorded, not let it silently proceed unaudited.
var errAuditSinkDown = errors.New("audit sink unavailable")

// failingAuditLogger always fails to persist, for tests that must observe
// every SeveritySecurity operation in this package fail closed rather than
// succeed unaudited.
type failingAuditLogger struct {
	audit.Logger
}

func (failingAuditLogger) Log(audit.Entry) error { return errAuditSinkDown }

func TestDaemon_Lock_AuditWriteFailureFailsTheCall(t *testing.T) {
	d := newBusDaemon(t, newMemoryStore()).Daemon
	d.SetAuditLogger(failingAuditLogger{})

	_, _, dbusErr := d.Lock(nil)
	require.NotNil(t, dbusErr)
	assert.Contains(t, dbusErr.Error(), errAuditSinkDown.Error())
	assert.True(t, d.barrier.IsSealed(), "Seal already succeeded and stays sealed -- the fail-safe direction -- even though the call reports failure")
}

func TestDaemon_Unlock_AlreadyUnsealed_AuditWriteFailureFailsTheCall(t *testing.T) {
	d := newBusDaemon(t, newMemoryStore()).Daemon
	d.SetAuditLogger(failingAuditLogger{})

	_, _, dbusErr := d.Unlock(nil)
	require.NotNil(t, dbusErr)
	assert.Contains(t, dbusErr.Error(), errAuditSinkDown.Error())
}

// TestPrompt_ResolvesUnlock_AuditWriteFailureReSeals is the regression test
// for this package's most security-sensitive line: a successful Unseal
// whose audit write then fails must not leave the barrier open on an action
// nobody could prove happened (see resolveUnlockPrompt's doc comment).
func TestPrompt_ResolvesUnlock_AuditWriteFailureReSeals(t *testing.T) {
	barrier := newTestBarrier(t)
	d := newBusDaemonWithBarrier(t, newMemoryStore(), barrier).Daemon
	require.NoError(t, barrier.Seal())
	d.SetAuditLogger(failingAuditLogger{})

	d.SetUnlockFunc(func(ctx context.Context) (xkms.SealCredentials, error) {
		return testCredentials(t), nil
	})

	collectionPath := d.mapper.CollectionPathFromFolder("")
	_, promptPath, dbusErr := d.Unlock([]dbus.ObjectPath{collectionPath})
	require.Nil(t, dbusErr, "creating the prompt itself is not a SeveritySecurity write")

	p := &promptObject{daemon: d, path: promptPath}
	promptErr := p.Prompt("")
	require.NotNil(t, promptErr)
	assert.Contains(t, promptErr.Error(), errAuditSinkDown.Error())
	assert.True(t, barrier.IsSealed(), "an unlock that could not be audited must not leave the barrier open")
}

func TestCollection_CreateItem_AuditWriteFailureFailsTheCall(t *testing.T) {
	d := newBusDaemon(t, newMemoryStore()).Daemon
	collectionPath, err := d.exportCollection("Work")
	require.NoError(t, err)
	c := &collectionObject{daemon: d, path: collectionPath, folder: "Work"}

	// Obtain the session before installing the failing logger: OpenSession
	// audits too, and this test's failingAuditLogger fails every write
	// unconditionally (a real Logger only fails the caller for
	// SeveritySecurity ops -- see audit.handleWriteFailure -- but that
	// distinction is applied inside the Logger implementation, not by this
	// package, so a blanket-failing test double would fail OpenSession as
	// well if installed first).
	secret := testSecret(t, d, "s3cret")
	d.SetAuditLogger(failingAuditLogger{})

	_, _, dbusErr := c.CreateItem(map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label": dbus.MakeVariant("GitHub"),
	}, secret, false)
	require.NotNil(t, dbusErr)
	assert.Contains(t, dbusErr.Error(), errAuditSinkDown.Error())
}

func TestItem_Delete_AuditWriteFailureFailsTheCall(t *testing.T) {
	store := newMemoryStore()
	d := newBusDaemon(t, store).Daemon
	item := newTestItem(t, d, store, &xkms.StaticPassword{ID: "gh", Name: "GitHub", Password: "s3cret"})
	d.SetAuditLogger(failingAuditLogger{})

	_, dbusErr := item.Delete()
	require.NotNil(t, dbusErr)
	assert.Contains(t, dbusErr.Error(), errAuditSinkDown.Error())
}

// TestDelete_RecordsNoSuccessBeforeTheRemoval reads the audit log when the
// store is asked to remove the folder. A daemon that ends there leaves that
// log, so it must not say that the collection was deleted.
func TestDelete_RecordsNoSuccessBeforeTheRemoval(t *testing.T) {
	store := &folderErrStore{hookedAliasStore: hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}}
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	c.mustCreateItem(t, work, "Token", nil, "s3cret", false)
	recorded := &recordingAudit{}
	c.SetAuditLogger(recorded)
	var atRemoval []audit.Entry
	store.onRemoveFolder = func() { atRemoval = recorded.deletes() }

	require.NoError(t, c.deleteCollection(work))
	require.Len(t, atRemoval, 1)
	requireStarted(t, atRemoval[0], "Work", 1)
	entries := recorded.deletes()
	require.Len(t, entries, 2)
	id := requireStarted(t, entries[0], "Work", 1)
	assert.Equal(t, id, requireDeleted(t, entries[1], "Work", 1))
}

// TestDelete_GivesEachCallItsOwnID deletes a collection, creates it again and
// deletes it again: the folder and the count are the same, the ids are not. A
// call that is refused before its start is recorded has no id.
func TestDelete_GivesEachCallItsOwnID(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	recorded := &recordingAudit{}
	c.SetAuditLogger(recorded)
	var work dbus.ObjectPath
	for range 2 {
		work = c.newCollection(t, "Work", "")
		require.NoError(t, c.deleteCollection(work))
	}
	entries := recorded.deletes()
	require.Len(t, entries, 4)
	first := requireStarted(t, entries[0], "Work", 0)
	assert.Equal(t, first, requireDeleted(t, entries[1], "Work", 0))
	second := requireStarted(t, entries[2], "Work", 0)
	assert.Equal(t, second, requireDeleted(t, entries[3], "Work", 0))
	assert.NotEqual(t, first, second)

	require.NoError(t, c.barrier.Seal())
	_, dbusErr := (&collectionObject{daemon: c.Daemon, path: work, folder: "Work"}).Delete()
	require.NotNil(t, dbusErr)
	entries = recorded.deletes()
	require.Len(t, entries, 5)
	assert.Equal(t, map[string]any{"folder": "Work"}, entries[4].Details)
}

// secondFailsAudit records every entry but the second one, which it fails to
// write.
type secondFailsAudit struct {
	recordingAudit
	calls atomic.Int32
}

func (l *secondFailsAudit) Log(e audit.Entry) error {
	if l.calls.Add(1) == 2 {
		return errAuditSinkDown
	}
	return l.recordingAudit.Log(e)
}

// TestDelete_CompletesWhenTheOutcomeIsNotRecorded deletes a collection through
// aliases/default while the record of the outcome cannot be written. The call
// succeeds, so the client does not repeat it on the alias, which names the
// default collection by then: that one keeps its items.
func TestDelete_CompletesWhenTheOutcomeIsNotRecorded(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	kept := c.mustCreateItem(t, defaultPath, "Mail", nil, "kept secret", false)
	work := c.newCollection(t, "Work", "")
	c.mustCreateItem(t, work, "Token", nil, "s3cret", false)
	c.setAlias(t, DefaultCollection, work)
	var out lockedBuffer
	c.logger = captureLogger(&out)
	auditLog := &secondFailsAudit{}
	c.SetAuditLogger(auditLog)

	require.NoError(t, c.deleteCollection(defaultAlias))
	assert.Equal(t, int32(2), auditLog.calls.Load())
	entries := auditLog.recorded()
	require.Len(t, entries, 1)
	requireStarted(t, entries[0], "Work", 1)
	logged := out.String()
	assert.Contains(t, logged, "failed to audit the finished delete")
	assert.Contains(t, logged, errAuditSinkDown.Error())
	assert.NotContains(t, logged, "Token")
	assert.NotContains(t, logged, "s3cret")

	c.requireNoObject(t, work)
	left, err := store.ListByFolderDirect("Work")
	require.NoError(t, err)
	assert.Empty(t, left)
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
	assert.Equal(t, "kept secret", c.secret(t, kept))
}
