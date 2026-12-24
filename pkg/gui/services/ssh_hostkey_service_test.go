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
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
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

// pinTestHost pins a new host key for host under owner and returns its
// fingerprint.
func pinTestHost(t *testing.T, client sshclient.Client, owner, host string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	fingerprint := ssh.FingerprintSHA256(key)
	require.NoError(t, client.KnownHosts().Add(context.Background(), sshclient.AddKnownHostRequest{
		Scope: sshConnectScope, Owner: owner, Host: host,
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
	require.ElementsMatch(t, []string{zuluFP, otherFP}, fingerprints)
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
