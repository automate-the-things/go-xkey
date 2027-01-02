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
	"sync"
	"testing"
	"time"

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

// A text that is not exactly one line with one key is refused whole, and the
// refusal is recorded without the text.
func TestSSHAuthorizedKeyService_OnlyOneKeyPerText(t *testing.T) {
	first, firstFP := newAuthorizedLine(t, "first@host")
	second, _ := newAuthorizedLine(t, "second@host")
	blob := strings.Fields(first)[1]

	for name, text := range map[string]string{
		"two keys":                       first + "\n" + second,
		"two keys and a break":           first + "\n" + second + "\n",
		"two keys with carriage returns": first + "\r\n" + second + "\r\n",
		"text after the key":             first + "\nnot a key",
		"two line breaks at the end":     first + "\n\n",
		"line break before the key":      "\n" + first,
		"line break in the comment":      first + "\nmore",
		"carriage return in the comment": first + "\rmore",
		"carriage return in the key":     strings.Replace(first, blob, blob[:20]+"\r"+blob[20:], 1),
		"NUL in the comment":             first + "\x00more",
		"NUL at the end":                 first + "\x00",
		"the key as its own type":        blob + " " + blob,
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := setupAuthorizedKeys(t, storage.New())
			stored, _ := newAuthorizedLine(t, "stored@host")
			require.NoError(t, svc.AddAuthorizedKey("stored", stored))
			before, err := svc.ListAuthorizedKeys()
			require.NoError(t, err)
			log := &recordingAuditLogger{}
			svc.SetAuditLogger(log)

			err = svc.AddAuthorizedKey("laptop", text)
			var invalid *SSHAuthorizedKeyInvalidError
			require.ErrorAs(t, err, &invalid)
			require.NotContains(t, err.Error(), text)
			require.NotContains(t, err.Error(), blob)
			requireNoKeyLine(t, log, first)
			requireSSHAudit(t, log, audit.OpKeyCreated, sshAuditAuthorizedKeys, "laptop", "", err)

			after, err := svc.ListAuthorizedKeys()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}

	for name, end := range map[string]string{"no break": "", "line feed": "\n", "carriage return and line feed": "\r\n"} {
		t.Run("accepted with "+name+" at the end", func(t *testing.T) {
			svc, _ := setupAuthorizedKeys(t, storage.New())
			require.NoError(t, svc.AddAuthorizedKey("laptop", first+end))
			got, err := svc.ListAuthorizedKeys()
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, first, got[0].Line)
			require.Equal(t, firstFP, got[0].Fingerprint)
		})
	}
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

// The caller gets the error of the store as it is, and the audit entry has the
// fingerprint in the place of the line and of the key in it.
func TestSSHAuthorizedKeyService_AuditHidesTheLineInAStoreError(t *testing.T) {
	line, fingerprint := newKeyLineName(t)
	blob, comment := strings.Fields(line)[1], strings.Fields(line)[2]
	bare := strings.TrimSuffix(line, " "+comment)

	for name, tc := range map[string]struct{ entry, text, fault, reason string }{
		"line":                     {"laptop", line, "cannot write <" + line + ">", "cannot write <" + fingerprint + ">"},
		"line with a break":        {"laptop", line + "\n", "cannot write <" + line + ">", "cannot write <" + fingerprint + ">"},
		"quoted line":              {"laptop", "from=\"10.0.0.1\" " + line, fmt.Sprintf("cannot write %q", "from=\"10.0.0.1\" "+line), "cannot write \"" + fingerprint + "\""},
		"quoted line with a break": {"laptop", "from=\"10.0.0.1\" " + line + "\n", fmt.Sprintf("cannot write %q", "from=\"10.0.0.1\" "+line), "cannot write \"" + fingerprint + "\""},
		"key data":                 {"laptop", line, "cannot write <" + blob + ">", "cannot write <" + fingerprint + ">"},
		"line and the key data":    {"laptop", line, line + ": " + blob, fingerprint + ": " + fingerprint},
		"name without the comment of the line": {bare, line, "cannot write <" + line + "> as <" + bare + ">",
			"cannot write <" + fingerprint + "> as <" + fingerprint + ">"},
		"name with a comment the line has not": {line, bare, "cannot write <" + bare + "> as <" + line + ">",
			"cannot write <" + fingerprint + "> as <" + fingerprint + ">"},
	} {
		t.Run(name, func(t *testing.T) {
			errStore := errors.New(tc.fault)
			svc, _ := setupAuthorizedKeys(t, &faultyAuthorizedKeyStore{
				faultyHostKeyStore: &faultyHostKeyStore{Backend: storage.New()}, writeErr: errStore,
			})
			log := &recordingAuditLogger{}
			svc.SetAuditLogger(log)

			err := svc.AddAuthorizedKey(tc.entry, tc.text)
			require.ErrorIs(t, err, errStore)
			require.ErrorContains(t, err, tc.fault)
			requireNoKeyLine(t, log, line)
			require.NotContains(t, fmt.Sprintf("%+v", log.entries), comment)
			require.NotContains(t, fmt.Sprintf("%+v", log.entries), "10.0.0.1")
			keyID := tc.entry
			if keyID != "laptop" {
				keyID = fingerprint
			}
			// The store names the entry in front of its fault.
			reason := strings.ReplaceAll(err.Error(), tc.fault, tc.reason)
			requireSSHAudit(t, log, audit.OpKeyCreated, sshAuditAuthorizedKeys, keyID, fingerprint,
				errors.New(strings.ReplaceAll(reason, tc.entry, keyID)))
		})
	}
}

// A key in the name does not reach the audit log, wherever it stands in it.
func TestSSHAuthorizedKeyService_AuditHidesAKeyInTheName(t *testing.T) {
	line, fingerprint := newKeyLineName(t)
	blob := strings.Fields(line)[1]
	require.NotContains(t, blob, "=")

	for name, entry := range map[string]string{
		"one word before the line":   "laptop " + line,
		"some words before the line": "the key of my laptop " + line,
		"words before the key data":  "the key of my laptop " + blob,
		"key data alone":             blob,
		"key data in brackets":       "my laptop (" + blob + ")",
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := setupAuthorizedKeys(t, storage.New())
			log := &recordingAuditLogger{}
			svc.SetAuditLogger(log)

			err := svc.RemoveAuthorizedKey(entry)
			require.ErrorContains(t, err, entry)
			requireNoKeyLine(t, log, line)
			requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditAuthorizedKeys, fingerprint, "",
				errors.New(strings.ReplaceAll(err.Error(), entry, fingerprint)))
		})
	}
}

// runWithSetters calls operation again and again while set runs in another
// goroutine, for the race detector.
func runWithSetters(t *testing.T, set func(), operation func()) {
	t.Helper()
	const rounds = 50
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range rounds {
			set()
		}
	}()
	for range rounds {
		operation()
	}
	wg.Wait()
}

func TestSSHAuthorizedKeyService_SettersDuringOperations(t *testing.T) {
	svc, client := setupAuthorizedKeys(t, storage.New())
	line, _ := newAuthorizedLine(t, "laptop")
	log := &recordingAuditLogger{}

	runWithSetters(t, func() {
		svc.SetContext(context.Background())
		svc.SetEmbeddedClient(client)
		svc.SetAuditLogger(log)
	}, func() {
		require.NoError(t, svc.AddAuthorizedKey("laptop", line))
		got, err := svc.ListAuthorizedKeys()
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NoError(t, svc.RemoveAuthorizedKey("laptop"))
	})
}

// gatedSSHClient is an SSH client whose first use waits for the gate to open. It
// records every use as the name of the method and the set its context is from.
type gatedSSHClient struct {
	sshclient.Client
	once    sync.Once
	entered chan struct{} // closed when the first use begins
	gate    chan struct{} // closed to let the first use go on
	uses    []string
}

func newGatedSSHClient(client sshclient.Client) *gatedSSHClient {
	return &gatedSSHClient{Client: client, entered: make(chan struct{}), gate: make(chan struct{})}
}

func (c *gatedSSHClient) use(ctx context.Context, method string) {
	set, _ := ctx.Value(sshSetKey{}).(string)
	c.uses = append(c.uses, method+" "+set)
	c.once.Do(func() {
		close(c.entered)
		<-c.gate
	})
}

func (c *gatedSSHClient) AuthorizedKeys() sshclient.AuthorizedKeysClient {
	return gatedAuthorizedKeys{c.Client.AuthorizedKeys(), c}
}

func (c *gatedSSHClient) KnownHosts() sshclient.KnownHostsClient {
	return gatedKnownHosts{c.Client.KnownHosts(), c}
}

type gatedAuthorizedKeys struct {
	sshclient.AuthorizedKeysClient
	client *gatedSSHClient
}

func (k gatedAuthorizedKeys) Add(ctx context.Context, req sshclient.AddAuthorizedKeyRequest) error {
	k.client.use(ctx, "Add")
	return k.AuthorizedKeysClient.Add(ctx, req)
}

func (k gatedAuthorizedKeys) Get(ctx context.Context, scope, owner, name string) (*sshclient.AuthorizedEntry, error) {
	k.client.use(ctx, "Get")
	return k.AuthorizedKeysClient.Get(ctx, scope, owner, name)
}

func (k gatedAuthorizedKeys) List(ctx context.Context, req sshclient.ListAuthorizedKeysRequest) ([]*sshclient.AuthorizedEntry, error) {
	k.client.use(ctx, "List")
	return k.AuthorizedKeysClient.List(ctx, req)
}

func (k gatedAuthorizedKeys) Remove(ctx context.Context, scope, owner, name string) error {
	k.client.use(ctx, "Remove")
	return k.AuthorizedKeysClient.Remove(ctx, scope, owner, name)
}

func (k gatedAuthorizedKeys) Emit(ctx context.Context, req sshclient.EmitRequest) (string, error) {
	k.client.use(ctx, "Emit")
	return k.AuthorizedKeysClient.Emit(ctx, req)
}

type gatedKnownHosts struct {
	sshclient.KnownHostsClient
	client *gatedSSHClient
}

func (k gatedKnownHosts) List(ctx context.Context, req sshclient.ListKnownHostsRequest) ([]*sshclient.Pin, error) {
	k.client.use(ctx, "List")
	return k.KnownHostsClient.List(ctx, req)
}

func (k gatedKnownHosts) Remove(ctx context.Context, req sshclient.RemoveKnownHostRequest) error {
	k.client.use(ctx, "Remove")
	return k.KnownHostsClient.Remove(ctx, req)
}

// sshSetKey is the key of the context value that names the set a context is from.
type sshSetKey struct{}

// sshSetters are the setters that the two SSH key services have in common.
type sshSetters interface {
	SetContext(ctx context.Context)
	SetEmbeddedClient(c sshclient.Client)
	SetAuditLogger(l audit.Logger)
}

// runAcrossSetters calls operation with a first set of context, client and
// logger, and sets a second one while the call is at its first use of the
// client. It requires that the setters return before the call goes on, that the
// call makes the uses that are given, all with the first set, and none of the
// second. It returns the loggers of the two sets.
func runAcrossSetters(t *testing.T, svc sshSetters, firstClient, secondClient sshclient.Client, operation func() error, uses ...string) (firstLog, secondLog *recordingAuditLogger) {
	t.Helper()
	wait := func(done <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			require.FailNow(t, "time limit: "+what)
		}
	}
	first, second := newGatedSSHClient(firstClient), newGatedSSHClient(secondClient)
	openGate := sync.OnceFunc(func() { close(first.gate) })
	defer openGate()
	close(second.gate)
	firstLog, secondLog = &recordingAuditLogger{}, &recordingAuditLogger{}
	set := func(name string, client sshclient.Client, log audit.Logger) {
		svc.SetContext(context.WithValue(context.Background(), sshSetKey{}, name))
		svc.SetEmbeddedClient(client)
		svc.SetAuditLogger(log)
	}

	set("first", first, firstLog)
	var err error
	called, changed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(called)
		err = operation()
	}()
	wait(first.entered, "the call does not use the client")
	go func() {
		defer close(changed)
		set("second", second, secondLog)
	}()
	wait(changed, "the setters wait for the running call")
	openGate()
	wait(called, "the call does not return")

	require.NoError(t, err)
	want := make([]string, 0, len(uses))
	for _, use := range uses {
		want = append(want, use+" first")
	}
	require.Equal(t, want, first.uses)
	require.Empty(t, second.uses)
	return firstLog, secondLog
}

func TestSSHAuthorizedKeyService_CallKeepsItsSet(t *testing.T) {
	const name = "laptop"
	line, fingerprint := newAuthorizedLine(t, "first")
	otherLine, _ := newAuthorizedLine(t, "second")
	lines := func(t *testing.T, client sshclient.Client) []string {
		t.Helper()
		entries, err := client.AuthorizedKeys().List(context.Background(), sshclient.ListAuthorizedKeysRequest{
			Scope: sshDefaultScope, Owner: sshDefaultOwner,
		})
		require.NoError(t, err)
		out := []string{}
		for _, e := range entries {
			out = append(out, e.Line)
		}
		return out
	}

	t.Run("add", func(t *testing.T) {
		svc, first := setupAuthorizedKeys(t, storage.New())
		_, second := setupAuthorizedKeys(t, storage.New())
		log, otherLog := runAcrossSetters(t, svc, first, second, func() error {
			return svc.AddAuthorizedKey(name, line)
		}, "Emit", "Add")
		require.Equal(t, []string{line}, lines(t, first))
		require.Empty(t, lines(t, second))
		requireSSHAudit(t, log, audit.OpKeyCreated, sshAuditAuthorizedKeys, name, fingerprint, nil)
		require.Empty(t, otherLog.entries)
	})

	// The two clients have different keys under one name.
	setupBoth := func(t *testing.T) (svc *SSHAuthorizedKeyService, first, second sshclient.Client) {
		t.Helper()
		svc, first = setupAuthorizedKeys(t, storage.New())
		require.NoError(t, svc.AddAuthorizedKey(name, line))
		other, second := setupAuthorizedKeys(t, storage.New())
		require.NoError(t, other.AddAuthorizedKey(name, otherLine))
		return svc, first, second
	}

	t.Run("remove", func(t *testing.T) {
		svc, first, second := setupBoth(t)
		log, otherLog := runAcrossSetters(t, svc, first, second, func() error {
			return svc.RemoveAuthorizedKey(name)
		}, "Get", "Remove")
		require.Empty(t, lines(t, first))
		require.Equal(t, []string{otherLine}, lines(t, second))
		requireSSHAudit(t, log, audit.OpKeyDeleted, sshAuditAuthorizedKeys, name, fingerprint, nil)
		require.Empty(t, otherLog.entries)
	})

	t.Run("list", func(t *testing.T) {
		svc, first, second := setupBoth(t)
		var got []*SSHAuthorizedKeyInfo
		runAcrossSetters(t, svc, first, second, func() (err error) {
			got, err = svc.ListAuthorizedKeys()
			return err
		}, "List")
		require.Len(t, got, 1)
		require.Equal(t, line, got[0].Line)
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
