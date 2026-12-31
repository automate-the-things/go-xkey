// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package services

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// setupAuthorizedKeys returns an authorized key service over backend, and the
// client it works on.
func setupAuthorizedKeys(t *testing.T, backend storage.Backend) (*SSHAuthorizedKeyService, sshclient.Client) {
	t.Helper()
	client, err := sshclient.NewEmbedded(sshclient.EmbeddedOptions{Stores: sshStores(t, sshDAOs(t, backend))})
	require.NoError(t, err)
	svc := NewSSHAuthorizedKeyService(nil)
	svc.SetContext(context.Background())
	svc.SetEmbeddedClient(client)
	return svc, client
}

// newAuthorizedLine returns the authorized_keys line of a new public key, and
// the fingerprint of the key.
func newAuthorizedLine(t *testing.T, comment string) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	line = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment
	return line, ssh.FingerprintSHA256(key)
}

// newKeyLineName returns a public key line that the stores accept as the name
// of an entry, which holds no "/", with its fingerprint.
func newKeyLineName(t *testing.T) (line, fingerprint string) {
	t.Helper()
	for {
		line, fingerprint = newAuthorizedLine(t, "swapped")
		if !strings.Contains(line, "/") {
			return line, fingerprint
		}
	}
}

// requireNoKeyLine checks that no field of the recorded entries holds the key
// line or its base64 part.
func requireNoKeyLine(t *testing.T, log *recordingAuditLogger, line string) {
	t.Helper()
	require.NotEmpty(t, log.entries)
	for _, e := range log.entries {
		text := fmt.Sprintf("%+v", e)
		require.NotContains(t, text, line)
		require.NotContains(t, text, strings.Fields(line)[1])
	}
}

func TestSSHAuthorizedKeyService_ListAddRemove(t *testing.T) {
	svc, client := setupAuthorizedKeys(t, storage.New())

	got, err := svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Empty(t, got)

	zuluLine, zuluFP := newAuthorizedLine(t, "zulu@host")
	alphaLine, alphaFP := newAuthorizedLine(t, "alpha@host")
	require.NoError(t, svc.AddAuthorizedKey("zulu", zuluLine))
	require.NoError(t, svc.AddAuthorizedKey("alpha", "no-pty "+alphaLine))
	// The same name under another owner is not an entry of the app.
	otherLine, _ := newAuthorizedLine(t, "other@host")
	require.NoError(t, client.AuthorizedKeys().Add(context.Background(), sshclient.AddAuthorizedKeyRequest{
		Scope: sshDefaultScope, Owner: "someone-else", Name: "alpha", Line: otherLine,
	}))

	got, err = svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Equal(t, []*SSHAuthorizedKeyInfo{
		{
			Name: "alpha", Line: "no-pty " + alphaLine, Fingerprint: alphaFP,
			Algorithm: ssh.KeyAlgoED25519, Options: []string{"no-pty"}, Comment: "alpha@host",
		},
		{
			Name: "zulu", Line: zuluLine, Fingerprint: zuluFP,
			Algorithm: ssh.KeyAlgoED25519, Comment: "zulu@host",
		},
	}, got)

	require.NoError(t, svc.RemoveAuthorizedKey("alpha"))

	got, err = svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "zulu", got[0].Name)
	left, err := client.AuthorizedKeys().Get(context.Background(), sshDefaultScope, "someone-else", "alpha")
	require.NoError(t, err)
	require.Equal(t, otherLine, left.Line)
}

func TestSSHAuthorizedKeyService_InvalidKeyRefused(t *testing.T) {
	svc, client := setupAuthorizedKeys(t, storage.New())

	for _, line := range []string{"", "# a comment", "laptop", "ssh-ed25519 not-base64 laptop"} {
		err := svc.AddAuthorizedKey("laptop", line)
		var invalid *SSHAuthorizedKeyInvalidError
		require.ErrorAs(t, err, &invalid, "line %q", line)
		require.Error(t, errors.Unwrap(invalid))
		require.ErrorContains(t, err, "not a valid SSH public key")
	}

	stored, err := client.AuthorizedKeys().List(context.Background(), sshclient.ListAuthorizedKeysRequest{})
	require.NoError(t, err)
	require.Empty(t, stored)
}

func TestSSHAuthorizedKeyService_WithoutClient(t *testing.T) {
	svc := NewSSHAuthorizedKeyService(nil)
	line, _ := newAuthorizedLine(t, "laptop")

	got, err := svc.ListAuthorizedKeys()
	require.ErrorIs(t, err, ErrSSHUnavailable)
	require.Nil(t, got)
	require.ErrorIs(t, svc.AddAuthorizedKey("laptop", line), ErrSSHUnavailable)
	require.ErrorIs(t, svc.RemoveAuthorizedKey("laptop"), ErrSSHUnavailable)
}

func TestSSHAuthorizedKeyService_EmptyNameRefused(t *testing.T) {
	_, client := setupAuthorizedKeys(t, storage.New())
	svc := NewSSHAuthorizedKeyService(client) // before startup: no context set
	line, _ := newAuthorizedLine(t, "laptop")

	require.ErrorIs(t, svc.AddAuthorizedKey("", line), ErrSSHMissingName)
	require.ErrorIs(t, svc.RemoveAuthorizedKey(""), ErrSSHMissingName)
	got, err := svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Empty(t, got)
}

// faultyAuthorizedKeyStore is a faultyHostKeyStore that also refuses new
// entries, with the error that is set.
type faultyAuthorizedKeyStore struct {
	*faultyHostKeyStore
	writeErr error
}

func (f *faultyAuthorizedKeyStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if f.writeErr != nil {
		return false, f.writeErr
	}
	return f.faultyHostKeyStore.PutIfAbsent(ctx, key, value)
}

func TestSSHAuthorizedKeyService_BackendErrorIsReturned(t *testing.T) {
	errStore := errors.New("test storage fault")
	backend := &faultyAuthorizedKeyStore{faultyHostKeyStore: &faultyHostKeyStore{Backend: storage.New()}}
	svc, _ := setupAuthorizedKeys(t, backend)
	line, fingerprint := newAuthorizedLine(t, "laptop")
	require.NoError(t, svc.AddAuthorizedKey("laptop", line))

	backend.listErr = errStore
	got, err := svc.ListAuthorizedKeys()
	require.ErrorIs(t, err, errStore)
	require.Nil(t, got)
	backend.listErr = nil

	backend.writeErr = errStore
	require.ErrorIs(t, svc.AddAuthorizedKey("desktop", line), errStore)
	backend.writeErr = nil

	backend.deleteErr = errStore
	require.ErrorIs(t, svc.RemoveAuthorizedKey("laptop"), errStore)
	backend.deleteErr = nil

	got, err = svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "laptop", got[0].Name)
	require.Equal(t, fingerprint, got[0].Fingerprint)
}

// requireSSHAudit checks the only entry in log, and empties log.
func requireSSHAudit(t *testing.T, log *recordingAuditLogger, op audit.OperationType, backend, name, fingerprint string, failure error) {
	t.Helper()
	require.Len(t, log.entries, 1)
	e := log.entries[0]
	log.entries = nil
	require.Equal(t, op, e.Operation)
	require.Equal(t, backend, e.Backend)
	require.Equal(t, name, e.KeyID)
	require.False(t, e.Timestamp.IsZero())
	require.Equal(t, failure == nil, e.Success)
	if failure == nil {
		require.Empty(t, e.Error)
	} else {
		require.Equal(t, failure.Error(), e.Error)
	}
	if fingerprint == "" {
		require.Empty(t, e.Details)
	} else {
		require.Equal(t, map[string]any{"fingerprint": fingerprint}, e.Details)
	}
}

func TestSSHAuthorizedKeyService_ChangesAreAudited(t *testing.T) {
	svc, _ := setupAuthorizedKeys(t, storage.New())
	log := &recordingAuditLogger{}
	svc.SetAuditLogger(log)
	line, fingerprint := newAuthorizedLine(t, "laptop")
	blob := strings.Fields(line)[1]
	check := func(op audit.OperationType, name, fingerprint string, failure error) {
		t.Helper()
		require.NotContains(t, fmt.Sprintf("%+v", log.entries), blob)
		requireSSHAudit(t, log, op, sshAuditAuthorizedKeys, name, fingerprint, failure)
	}

	require.NoError(t, svc.AddAuthorizedKey("laptop", line))
	check(audit.OpKeyCreated, "laptop", fingerprint, nil)

	err := svc.AddAuthorizedKey("laptop", line)
	require.Error(t, err, "the name is taken")
	check(audit.OpKeyCreated, "laptop", fingerprint, err)

	// The name and the line are swapped.
	err = svc.AddAuthorizedKey(line, "laptop")
	require.Error(t, err)
	check(audit.OpKeyCreated, fingerprint, "", err)

	require.NoError(t, svc.RemoveAuthorizedKey("laptop"))
	check(audit.OpKeyDeleted, "laptop", fingerprint, nil)

	err = svc.RemoveAuthorizedKey("laptop")
	require.Error(t, err, "the entry is gone")
	check(audit.OpKeyDeleted, "laptop", "", err)

	_, err = svc.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Empty(t, log.entries)

	// A key line is given as the name. The caller gets the error of the store,
	// and the entry gives the same reason with the fingerprint for the line.
	name, nameFingerprint := newKeyLineName(t)
	checkFailure := func(t *testing.T, log *recordingAuditLogger, op audit.OperationType, fingerprint, reason string, failure error) {
		t.Helper()
		require.ErrorContains(t, failure, reason)
		require.ErrorContains(t, failure, name)
		requireNoKeyLine(t, log, name)
		requireSSHAudit(t, log, op, sshAuditAuthorizedKeys, nameFingerprint, fingerprint,
			errors.New(strings.ReplaceAll(failure.Error(), name, nameFingerprint)))
	}

	t.Run("failed remove of a key line", func(t *testing.T) {
		svc, _ := setupAuthorizedKeys(t, storage.New())
		log := &recordingAuditLogger{}
		svc.SetAuditLogger(log)
		checkFailure(t, log, audit.OpKeyDeleted, "", "not found", svc.RemoveAuthorizedKey(name))
	})

	t.Run("repeated add of a key line", func(t *testing.T) {
		svc, _ := setupAuthorizedKeys(t, storage.New())
		log := &recordingAuditLogger{}
		svc.SetAuditLogger(log)
		require.NoError(t, svc.AddAuthorizedKey(name, name))
		requireNoKeyLine(t, log, name)
		requireSSHAudit(t, log, audit.OpKeyCreated, sshAuditAuthorizedKeys, nameFingerprint, nameFingerprint, nil)

		checkFailure(t, log, audit.OpKeyCreated, nameFingerprint, "already exists", svc.AddAuthorizedKey(name, name))

		require.NoError(t, svc.RemoveAuthorizedKey(name))
		requireNoKeyLine(t, log, name)
		requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditAuthorizedKeys, nameFingerprint, nameFingerprint, nil)
	})
}

// failingLogAuditLogger is an audit logger whose Log fails with err.
type failingLogAuditLogger struct {
	recordingAuditLogger
	err error
}

func (l *failingLogAuditLogger) Log(audit.Entry) error { return l.err }

// A change that cannot be recorded is reported, and does not hide the error of
// the store.
func TestSSHAuthorizedKeyService_AuditErrorIsReturned(t *testing.T) {
	errAudit := errors.New("test audit fault")
	errStore := errors.New("test storage fault")
	backend := &faultyHostKeyStore{Backend: storage.New()}
	svc, _ := setupAuthorizedKeys(t, backend)
	svc.SetAuditLogger(&failingLogAuditLogger{err: errAudit})
	line, _ := newAuthorizedLine(t, "laptop")

	require.ErrorIs(t, svc.AddAuthorizedKey("laptop", line), errAudit)

	backend.deleteErr = errStore
	err := svc.RemoveAuthorizedKey("laptop")
	require.ErrorIs(t, err, errAudit)
	require.ErrorIs(t, err, errStore)
}
