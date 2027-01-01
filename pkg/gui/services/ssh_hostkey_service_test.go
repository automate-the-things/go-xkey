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
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// setupHostKeys returns a host key service over backend, and the client it
// works on.
func setupHostKeys(t *testing.T, backend storage.Backend) (*SSHHostKeyService, sshclient.Client) {
	t.Helper()
	client, err := sshclient.NewEmbedded(sshclient.EmbeddedOptions{Stores: sshStores(t, sshDAOs(t, backend))})
	require.NoError(t, err)
	svc := NewSSHHostKeyService(nil)
	svc.SetContext(context.Background())
	svc.SetEmbeddedClient(client)
	return svc, client
}

// pinTestHost pins a new host key for host under owner, in the scope the app
// uses, and returns its fingerprint.
func pinTestHost(t *testing.T, client sshclient.Client, owner, host string) string {
	t.Helper()
	return pinTestHostInScope(t, client, sshConnectScope, owner, host)
}

// pinTestHostInScope is pinTestHost for any scope.
func pinTestHostInScope(t *testing.T, client sshclient.Client, scope, owner, host string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	fingerprint := ssh.FingerprintSHA256(key)
	require.NoError(t, client.KnownHosts().Add(context.Background(), sshclient.AddKnownHostRequest{
		Scope: scope, Owner: owner, Host: host,
		Fingerprint: fingerprint,
		Algorithm:   key.Type(),
		Source:      "test",
		PublicKey:   string(ssh.MarshalAuthorizedKey(key)),
	}))
	return fingerprint
}

func TestSSHHostKey_ListAndRemove(t *testing.T) {
	svc, client := setupHostKeys(t, storage.New())
	before := time.Now().Add(-time.Second)
	zuluFP := pinTestHost(t, client, sshConnectOwner, "zulu.example.com")
	alphaFP := pinTestHost(t, client, sshConnectOwner, "alpha.example.com")
	otherFP := pinTestHost(t, client, "someone-else", "mike.example.com")
	// The same host and owner as the pin that is removed below.
	serviceFP := pinTestHostInScope(t, client, "service", sshConnectOwner, "alpha.example.com")

	got, err := svc.ListHostKeys()
	require.NoError(t, err)
	require.Len(t, got, 2)
	for i, want := range []struct{ host, fingerprint string }{
		{"alpha.example.com", alphaFP},
		{"zulu.example.com", zuluFP},
	} {
		require.Equal(t, want.host, got[i].Host)
		require.Equal(t, want.fingerprint, got[i].Fingerprint)
		require.Equal(t, ssh.KeyAlgoED25519, got[i].Algorithm)
		require.Equal(t, "test", got[i].Source)
		added, perr := time.Parse(time.RFC3339, got[i].AddedAt)
		require.NoError(t, perr)
		require.WithinRange(t, added, before.Truncate(time.Second), time.Now())
	}

	require.NoError(t, svc.RemoveHostKey("alpha.example.com"))

	got, err = svc.ListHostKeys()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, zuluFP, got[0].Fingerprint)

	left, err := client.KnownHosts().List(context.Background(), sshclient.ListKnownHostsRequest{})
	require.NoError(t, err)
	fingerprints := make([]string, 0, len(left))
	for _, p := range left {
		fingerprints = append(fingerprints, p.Fingerprint)
	}
	require.ElementsMatch(t, []string{zuluFP, otherFP, serviceFP}, fingerprints)
}

func TestSSHHostKey_ListWithoutPinsIsEmptyNotNil(t *testing.T) {
	_, client := setupHostKeys(t, storage.New())
	svc := NewSSHHostKeyService(client) // before startup: no context set

	got, err := svc.ListHostKeys()
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Empty(t, got)
}

func TestSSHHostKey_WithoutClient(t *testing.T) {
	svc := NewSSHHostKeyService(nil)

	got, err := svc.ListHostKeys()
	require.ErrorIs(t, err, ErrSSHUnavailable)
	require.Nil(t, got)
	require.ErrorIs(t, svc.RemoveHostKey("alpha.example.com"), ErrSSHUnavailable)
}

func TestSSHHostKey_RemoveEmptyHost(t *testing.T) {
	svc, _ := setupHostKeys(t, storage.New())

	err := svc.RemoveHostKey("")
	var missing *SSHHostKeyMissingHostError
	require.ErrorAs(t, err, &missing)
	require.EqualError(t, err, "ssh_hostkey_service: host is required")
}

// A host the app has no pin for gives exactly the SDK's error, also when
// another owner has pinned it.
func TestSSHHostKey_RemoveHostWithoutPin(t *testing.T) {
	svc, client := setupHostKeys(t, storage.New())
	pinTestHost(t, client, "someone-else", "mike.example.com")

	for _, host := range []string{"unknown.example.com", "mike.example.com"} {
		want := client.KnownHosts().Remove(context.Background(), sshclient.RemoveKnownHostRequest{
			Scope: sshConnectScope, Owner: sshConnectOwner, Host: host,
		})
		require.Error(t, want)
		require.Equal(t, want, svc.RemoveHostKey(host))
	}
}

// faultyHostKeyStore is a working storage backend whose lists and deletes fail
// with the errors that are set.
type faultyHostKeyStore struct {
	storage.Backend
	listErr, deleteErr error
}

func (f *faultyHostKeyStore) List(ctx context.Context, prefix string) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.Backend.List(ctx, prefix)
}

func (f *faultyHostKeyStore) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if f.listErr != nil {
		return f.listErr
	}
	return f.Backend.Scan(ctx, prefix, fn)
}

func (f *faultyHostKeyStore) Delete(ctx context.Context, key string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	return f.Backend.Delete(ctx, key)
}

// CompareAndSwap forwards to the wrapped backend so the DAO layer keeps its
// guarded writes; embedding alone does not promote it.
func (f *faultyHostKeyStore) CompareAndSwap(ctx context.Context, key string, expected, value []byte) (bool, []byte, error) {
	return f.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, value)
}

// CompareAndDelete is the guarded delete of the DAO layer; see CompareAndSwap.
func (f *faultyHostKeyStore) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if f.deleteErr != nil {
		return false, f.deleteErr
	}
	return f.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func TestSSHHostKey_StoreErrors(t *testing.T) {
	errStore := errors.New("test storage fault")
	backend := &faultyHostKeyStore{Backend: storage.New()}
	svc, client := setupHostKeys(t, backend)
	fingerprint := pinTestHost(t, client, sshConnectOwner, "alpha.example.com")

	backend.listErr = errStore
	got, err := svc.ListHostKeys()
	require.ErrorIs(t, err, errStore)
	require.Nil(t, got)
	backend.listErr = nil

	backend.deleteErr = errStore
	require.ErrorIs(t, svc.RemoveHostKey("alpha.example.com"), errStore)
	backend.deleteErr = nil

	got, err = svc.ListHostKeys()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, fingerprint, got[0].Fingerprint)
}

func TestSSHHostKeyService_RemoveIsAudited(t *testing.T) {
	errStore := errors.New("test storage fault")
	backend := &faultyHostKeyStore{Backend: storage.New()}
	svc, client := setupHostKeys(t, backend)
	log := &recordingAuditLogger{}
	svc.SetAuditLogger(log)
	const host = "alpha.example.com"
	fingerprint := pinTestHost(t, client, sshConnectOwner, host)

	backend.deleteErr = errStore
	err := svc.RemoveHostKey(host)
	require.ErrorIs(t, err, errStore)
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, host, fingerprint, err)
	backend.deleteErr = nil

	require.NoError(t, svc.RemoveHostKey(host))
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, host, fingerprint, nil)

	err = svc.RemoveHostKey(host)
	require.Error(t, err, "the pin is gone")
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, host, "", err)

	// A pin that cannot be read is removed and recorded all the same.
	pinTestHost(t, client, sshConnectOwner, host)
	backend.listErr = errStore
	require.NoError(t, svc.RemoveHostKey(host))
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, host, "", nil)
	backend.listErr = nil

	// A key line is given as the host.
	line, lineFingerprint := newKeyLineName(t)
	pinned := pinTestHost(t, client, sshConnectOwner, line)
	require.NoError(t, svc.RemoveHostKey(line))
	requireNoKeyLine(t, log, line)
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, lineFingerprint, pinned, nil)

	err = svc.RemoveHostKey(line)
	require.ErrorContains(t, err, "not found")
	require.ErrorContains(t, err, line)
	requireNoKeyLine(t, log, line)
	requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, lineFingerprint, "",
		errors.New(strings.ReplaceAll(err.Error(), line, lineFingerprint)))
}

func TestSSHHostKeyService_SettersDuringOperations(t *testing.T) {
	svc, client := setupHostKeys(t, storage.New())
	log := &recordingAuditLogger{}
	const host = "alpha.example.com"

	runWithSetters(t, func() {
		svc.SetContext(context.Background())
		svc.SetEmbeddedClient(client)
		svc.SetAuditLogger(log)
	}, func() {
		pinTestHost(t, client, sshConnectOwner, host)
		got, err := svc.ListHostKeys()
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NoError(t, svc.RemoveHostKey(host))
	})
}

func TestSSHHostKeyService_CallKeepsItsSet(t *testing.T) {
	const host = "alpha.example.com"
	// The two clients have different pins for one host.
	setupBoth := func(t *testing.T) (svc *SSHHostKeyService, first, second sshclient.Client, fingerprint, otherFingerprint string) {
		t.Helper()
		svc, first = setupHostKeys(t, storage.New())
		_, second = setupHostKeys(t, storage.New())
		return svc, first, second, pinTestHost(t, first, sshConnectOwner, host), pinTestHost(t, second, sshConnectOwner, host)
	}

	t.Run("remove", func(t *testing.T) {
		svc, first, second, fingerprint, otherFingerprint := setupBoth(t)
		log, otherLog := runAcrossSetters(t, svc, first, second, func() error {
			return svc.RemoveHostKey(host)
		}, "List", "Remove")
		pins, err := listSSHHostKeys(context.Background(), first)
		require.NoError(t, err)
		require.Empty(t, pins)
		require.Equal(t, otherFingerprint, pinnedSSHFingerprint(context.Background(), second, host))
		requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditHostKeys, host, fingerprint, nil)
		require.Empty(t, otherLog.entries)
	})

	t.Run("list", func(t *testing.T) {
		svc, first, second, fingerprint, _ := setupBoth(t)
		var got []*SSHHostKeyInfo
		runAcrossSetters(t, svc, first, second, func() (err error) {
			got, err = svc.ListHostKeys()
			return err
		}, "List")
		require.Len(t, got, 1)
		require.Equal(t, fingerprint, got[0].Fingerprint)
	})
}

// TestSSHHostKeyE2E_RemovedPinIsAskedAgain accepts a host key in the console,
// reconnects without a question, removes the pin through the service, and is
// asked for the same key again.
func TestSSHHostKeyE2E_RemovedPinIsAskedAgain(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	srv := startEchoSSHTestServer(t)
	console := setupConsole(t)
	defer console.Shutdown()
	svc := NewSSHHostKeyService(console.sshClient)

	connect := func() *websocket.Conn {
		t.Helper()
		ep, err := console.OpenConsole(SSHConnectParams{
			Host: srv.host, Port: srv.port, User: "tester", KeyName: "laptop",
		})
		require.NoError(t, err)
		return dialConsoleWS(t, ep.URL)
	}

	first := connect()
	asked := readTextFrame(t, first)
	require.Equal(t, "hostkey", asked.Type)
	require.Equal(t, "confirm", asked.Mode)
	require.NoError(t, first.WriteMessage(websocket.TextMessage, []byte(`{"type":"hostkey-response","accept":true}`)))
	expectEcho(t, first, "xkey-hostkey-accepted")

	expectEcho(t, connect(), "xkey-hostkey-pinned")

	pins, err := svc.ListHostKeys()
	require.NoError(t, err)
	require.Len(t, pins, 1)
	require.Equal(t, srv.host, pins[0].Host)
	require.Equal(t, asked.Fingerprint, pins[0].Fingerprint)
	require.NoError(t, svc.RemoveHostKey(pins[0].Host))

	again := readTextFrame(t, connect())
	require.Equal(t, "hostkey", again.Type)
	require.Equal(t, "confirm", again.Mode)
	require.Equal(t, asked.Fingerprint, again.Fingerprint)
}

// launchTestTerminal starts a managed system terminal session that syncs its
// host keys every interval, with a stub in place of the terminal.
func launchTestTerminal(t *testing.T, connect *SSHConnectService, interval time.Duration) *sshclient.ConnectSession {
	t.Helper()
	sshSyncIntervalOverride.Store(int64(interval))
	t.Cleanup(func() { sshSyncIntervalOverride.Store(0) })
	t.Cleanup(connect.StopAll)
	require.NoError(t, connect.ConnectOneTime(SSHConnectParams{
		Host: "accepted.example.com", User: "deploy",
		KeyScope: "user", KeyOwner: "local", KeyName: "laptop",
	}))
	connect.mu.Lock()
	defer connect.mu.Unlock()
	require.Len(t, connect.sessions, 1)
	for _, live := range connect.sessions {
		return live.sess
	}
	return nil
}

// endTestTerminal ends every session of connect and waits until the last sync
// of each is done.
func endTestTerminal(t *testing.T, connect *SSHConnectService) {
	t.Helper()
	connect.StopAll()
	require.Eventually(t, func() bool {
		connect.mu.Lock()
		defer connect.mu.Unlock()
		return len(connect.sessions) == 0
	}, 10*time.Second, 5*time.Millisecond, "the session did not end")
}

// pinnedFingerprints returns the fingerprints of the pins svc lists.
func pinnedFingerprints(t *testing.T, svc *SSHHostKeyService) []string {
	t.Helper()
	pins, err := svc.ListHostKeys()
	require.NoError(t, err)
	fingerprints := make([]string, 0, len(pins))
	for _, p := range pins {
		fingerprints = append(fingerprints, p.Fingerprint)
	}
	return fingerprints
}

// TestSSHHostKey_RunningTerminalSessionBringsPinBack holds what the comment of
// RemoveHostKey says about a running system terminal session: its periodic sync
// pins a removed key again, and only a removal after its end is final.
func TestSSHHostKey_RunningTerminalSessionBringsPinBack(t *testing.T) {
	connect, _ := setupConnect(t)
	svc := NewSSHHostKeyService(connect.sshClient)
	sess := launchTestTerminal(t, connect, 20*time.Millisecond)
	require.Empty(t, pinnedFingerprints(t, svc))

	// The ssh client appends a key the user accepts to the session's file.
	line := testKnownHostsLine(t)
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	require.NoError(t, err)
	file, err := os.OpenFile(sess.KnownHostsFile(), os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = file.WriteString(line)
	require.NoError(t, err)
	require.NoError(t, file.Close())

	want := []string{ssh.FingerprintSHA256(key)}
	pinned := func() bool { return slices.Equal(want, pinnedFingerprints(t, svc)) }
	require.Eventually(t, pinned, 10*time.Second, 5*time.Millisecond, "the accepted key was not pinned")

	require.NoError(t, svc.RemoveHostKey("accepted.example.com"))
	require.Eventually(t, pinned, 10*time.Second, 5*time.Millisecond, "a later sync did not pin the key again")

	endTestTerminal(t, connect)
	require.Equal(t, want, pinnedFingerprints(t, svc))

	require.NoError(t, svc.RemoveHostKey("accepted.example.com"))
	require.Empty(t, pinnedFingerprints(t, svc))
}

// TestSSHHostKey_EndOfTerminalSessionBringsPinBack removes a pin that existed
// before the session started. No periodic sync runs, so it is the sync at the
// end of the session that pins the key again.
func TestSSHHostKey_EndOfTerminalSessionBringsPinBack(t *testing.T) {
	connect, _ := setupConnect(t)
	svc := NewSSHHostKeyService(connect.sshClient)
	fingerprint := pinTestHost(t, connect.sshClient, sshConnectOwner, "alpha.example.com")
	launchTestTerminal(t, connect, time.Hour)

	require.NoError(t, svc.RemoveHostKey("alpha.example.com"))
	require.Empty(t, pinnedFingerprints(t, svc))

	endTestTerminal(t, connect)
	require.Equal(t, []string{fingerprint}, pinnedFingerprints(t, svc))
}
