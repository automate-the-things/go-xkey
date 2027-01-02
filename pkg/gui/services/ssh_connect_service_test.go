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
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

// sshDAOs returns a DAO factory over backend, the way the GUI wires its SSH
// stores over the SSH storage.
func sshDAOs(t *testing.T, backend storage.Backend) *qrdbsdk.DAOFactory {
	t.Helper()
	kv, err := xkmssdk.NewKVStoreAdapter(backend)
	if err != nil {
		t.Fatalf("NewKVStoreAdapter: %v", err)
	}
	return xkmssdk.NewStoreDAOFactory(kv)
}

// sshStores returns the SSH key, known-hosts and authorized-keys stores over
// daos.
func sshStores(t *testing.T, daos *qrdbsdk.DAOFactory) *sshclient.Stores {
	t.Helper()
	stores, err := sshclient.NewStores(daos)
	if err != nil {
		t.Fatalf("NewStores: %v", err)
	}
	return stores
}

// setupConnect builds a connect service backed by a real embedded SSH client
// with a software key, plus injected lookPath/execCommand so no real terminal
// is spawned. It returns the service and a pointer to the captured exec call.
func setupConnect(t *testing.T) (*SSHConnectService, *capturedExec) {
	t.Helper()
	ctx := context.Background()
	daos := sshDAOs(t, storage.New())

	client, err := sshclient.NewEmbedded(sshclient.EmbeddedOptions{Stores: sshStores(t, daos)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	if _, err := client.Keys().Generate(ctx, sshclient.GenerateRequest{
		Scope: "user", Owner: "local", Name: "laptop", Algorithm: "ed25519",
	}); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	hostKeys, err := sshclient.NewHostKeyStore(daos)
	if err != nil {
		t.Fatalf("NewHostKeyStore: %v", err)
	}

	svc := NewSSHConnectService()
	svc.SetContext(ctx)
	svc.SetSSHClient(client)
	svc.SetHostKeyStore(hostKeys)

	cap := &capturedExec{}
	svc.lookPath = func(name string) (string, error) {
		if name == "x-terminal-emulator" {
			return "/usr/bin/x-terminal-emulator", nil
		}
		return "", exec.ErrNotFound
	}
	svc.execCommand = func(ctx context.Context, name string, arg ...string) *exec.Cmd {
		cap.name = name
		cap.args = arg
		// Return a harmless command so Start() succeeds without a terminal.
		return exec.CommandContext(ctx, "true")
	}
	return svc, cap
}

type capturedExec struct {
	name string
	args []string
}

func (c *capturedExec) argsContain(want string) bool {
	for _, a := range c.args {
		if a == want {
			return true
		}
	}
	return false
}

func TestSSHConnect_OneTimeLaunch(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", Port: 2222, User: "deploy",
		KeyScope: "user", KeyOwner: "local", KeyName: "laptop",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}

	if !strings.HasSuffix(cap.name, "x-terminal-emulator") {
		t.Fatalf("unexpected terminal: %s", cap.name)
	}
	if !cap.argsContain("-e") || !cap.argsContain("ssh") {
		t.Fatalf("missing terminal/ssh args: %v", cap.args)
	}
	if !cap.argsContain("deploy@server.example.com") {
		t.Fatalf("missing target: %v", cap.args)
	}
	if !cap.argsContain("-p") || !cap.argsContain("2222") {
		t.Fatalf("missing port: %v", cap.args)
	}
	var hasKH bool
	for _, a := range cap.args {
		if strings.HasPrefix(a, "UserKnownHostsFile=") {
			hasKH = true
		}
	}
	if !hasKH {
		t.Fatalf("missing UserKnownHostsFile option: %v", cap.args)
	}
}

// TestSSHConnectService_KeyOwnerDefault pins the GUI default owner to local: its client is always the embedded store (#2284).
func TestSSHConnectService_KeyOwnerDefault(t *testing.T) {
	svc, _ := setupConnect(t)
	defer svc.StopAll()
	if _, err := svc.sshClient.Keys().Generate(context.Background(), sshclient.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "work", Algorithm: "ed25519",
	}); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	cases := []struct {
		name, owner, key string
		ok               bool
	}{
		{"empty owner is local", "", "laptop", true},
		{"empty owner reaches no other owner", "", "work", false},
		{"given owner is sent as given", "alice", "work", true},
		{"given owner local", "local", "laptop", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.ConnectOneTime(SSHConnectParams{
				Host: "server.example.com", User: "deploy", KeyScope: "user", KeyOwner: tc.owner, KeyName: tc.key,
			})
			if tc.ok && err != nil {
				t.Fatalf("ConnectOneTime: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("ConnectOneTime resolved a key outside the local owner")
			}
		})
	}
}

func TestSSHConnect_TerminalOverride(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()
	svc.SetTerminalCommand("kitty -e")

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "h", User: "u", KeyScope: "user", KeyOwner: "local", KeyName: "laptop",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}
	if cap.name != "kitty" || cap.args[0] != "-e" || cap.args[1] != "ssh" {
		t.Fatalf("override not applied: name=%s args=%v", cap.name, cap.args)
	}
}

func TestSSHConnect_LocalPassthrough_HostPort(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", Port: 2222, User: "deploy",
		KeySource: "local",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}

	if !cap.argsContain("-p") || !cap.argsContain("2222") {
		t.Fatalf("missing port: %v", cap.args)
	}
	if !cap.argsContain("deploy@server.example.com") {
		t.Fatalf("missing target: %v", cap.args)
	}
	// No agent/known_hosts option injection for a passthrough connection.
	for _, a := range cap.args {
		if strings.HasPrefix(a, "UserKnownHostsFile=") || strings.HasPrefix(a, "IdentitiesOnly") {
			t.Fatalf("unexpected managed-connection option in passthrough args: %v", cap.args)
		}
	}
}

func TestSSHConnect_LocalPassthrough_ConfigAlias(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		KeySource: "local", SSHConfigAlias: "bastion",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}
	if len(cap.args) < 2 || cap.args[len(cap.args)-1] != "bastion" {
		t.Fatalf("expected plain alias invocation, got %v", cap.args)
	}
}

func TestSSHConnect_ConnectConfigHost(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectConfigHost("prod-bastion"); err != nil {
		t.Fatalf("ConnectConfigHost: %v", err)
	}
	if cap.args[len(cap.args)-1] != "prod-bastion" {
		t.Fatalf("expected alias in argv, got %v", cap.args)
	}
}

func TestSSHConnect_ConnectConfigHost_MissingAlias(t *testing.T) {
	svc := NewSSHConnectService()
	if err := svc.ConnectConfigHost("  "); !errors.Is(err, ErrSSHConnectMissingTarget) {
		t.Fatalf("expected ErrSSHConnectMissingTarget, got %v", err)
	}
}

func TestSSHConnect_LocalPassthrough_MissingTarget(t *testing.T) {
	svc := NewSSHConnectService()
	// KeySource == "local" bypasses the "not configured" check entirely
	// (no sshClient/hostKeys are required for a passthrough connection), so
	// an empty target must fail with ErrSSHConnectMissingTarget specifically.
	if err := svc.ConnectOneTime(SSHConnectParams{KeySource: "local"}); !errors.Is(err, ErrSSHConnectMissingTarget) {
		t.Fatalf("expected ErrSSHConnectMissingTarget, got %v", err)
	}
}

func TestSSHConnect_Bg_FallsBackToBackground(t *testing.T) {
	svc := NewSSHConnectService()
	if svc.bg() == nil {
		t.Fatal("expected a non-nil background context")
	}
}

func TestSSHConnect_SetProfileServiceAndSetLogger(t *testing.T) {
	svc := NewSSHConnectService()
	if svc.profiles != nil {
		t.Fatal("expected nil profiles by default")
	}
	if svc.logger != nil {
		t.Fatal("expected nil logger by default")
	}

	profiles := NewSSHProfileService(nil)
	svc.SetProfileService(profiles)
	if svc.profiles != profiles {
		t.Fatal("SetProfileService did not store the profile service")
	}

	logger := slog.Default()
	svc.SetLogger(logger)
	if svc.logger != logger {
		t.Fatal("SetLogger did not store the logger")
	}
}

func TestSSHConnect_ConnectProfile_NoProfileService(t *testing.T) {
	svc := NewSSHConnectService()
	if err := svc.ConnectProfile("any"); !errors.Is(err, ErrSSHConnectNotConfigured) {
		t.Fatalf("expected ErrSSHConnectNotConfigured, got %v", err)
	}
}

func TestSSHConnect_ConnectProfile_NotFound(t *testing.T) {
	svc, _ := setupConnect(t)
	defer svc.StopAll()

	store, err := sshclient.NewProfileStore(sshDAOs(t, storage.New()))
	if err != nil {
		t.Fatalf("NewProfileStore: %v", err)
	}
	svc.SetProfileService(NewSSHProfileService(store))

	if err := svc.ConnectProfile("does-not-exist"); !errors.Is(err, ErrSSHConnectProfileNotFound) {
		t.Fatalf("expected ErrSSHConnectProfileNotFound, got %v", err)
	}
}

// TestSSHConnect_ConnectProfile_StoreErrorIsNotNotFound proves a profile store
// that cannot be read is reported as such, not as a missing profile.
func TestSSHConnect_ConnectProfile_StoreErrorIsNotNotFound(t *testing.T) {
	svc, _ := setupConnect(t)
	defer svc.StopAll()

	errStore := errors.New("test: store unavailable")
	svc.SetProfileService(NewSSHProfileService(failingProfileStore{err: errStore}))

	err := svc.ConnectProfile("prod-web")
	if !errors.Is(err, errStore) {
		t.Fatalf("expected the store error, got %v", err)
	}
	if errors.Is(err, ErrSSHConnectProfileNotFound) {
		t.Fatalf("a store error must not match ErrSSHConnectProfileNotFound: %v", err)
	}
}

func TestSSHConnect_ConnectProfile_Success(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	store, err := sshclient.NewProfileStore(sshDAOs(t, storage.New()))
	if err != nil {
		t.Fatalf("NewProfileStore: %v", err)
	}
	profileSvc := NewSSHProfileService(store)
	svc.SetProfileService(profileSvc)

	entry, err := profileSvc.AddProfile(SSHProfileParams{
		Name: "bastion", Host: "bastion.example.com", User: "ops",
		KeySource: "local",
	})
	if err != nil {
		t.Fatalf("AddProfile: %v", err)
	}

	if err := svc.ConnectProfile(entry.ID); err != nil {
		t.Fatalf("ConnectProfile: %v", err)
	}
	if !cap.argsContain("ops@bastion.example.com") {
		t.Fatalf("expected target in argv, got %v", cap.args)
	}
}

func TestSSHConnect_NotConfigured(t *testing.T) {
	svc := NewSSHConnectService()
	if err := svc.ConnectOneTime(SSHConnectParams{Host: "h", KeyName: "k"}); err == nil {
		t.Fatal("expected error when not configured")
	}
}

// TestSSHConnect_NoKeyPassthrough verifies that a connection with no key
// selected launches a plain passthrough `ssh` (agent/password auth handled by
// the system client) instead of failing to resolve a nameless managed key.
func TestSSHConnect_NoKeyPassthrough(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", Port: 2222, User: "deploy",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}

	if !cap.argsContain("deploy@server.example.com") || !cap.argsContain("2222") {
		t.Fatalf("missing target/port: %v", cap.args)
	}
	for _, a := range cap.args {
		if strings.HasPrefix(a, "UserKnownHostsFile=") || a == "-i" {
			t.Fatalf("unexpected managed/identity option in no-key passthrough: %v", cap.args)
		}
	}
}

// TestSSHConnect_LocalPassthrough_IdentityFile verifies that a file-backed
// LocalIdentity is forwarded to ssh as -i <path>.
func TestSSHConnect_LocalPassthrough_IdentityFile(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", User: "deploy",
		KeySource: "local", LocalIdentity: "/home/op/.ssh/id_ed25519",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}

	iAt := -1
	for i, a := range cap.args {
		if a == "-i" {
			iAt = i
		}
	}
	if iAt == -1 || iAt+1 >= len(cap.args) || cap.args[iAt+1] != "/home/op/.ssh/id_ed25519" {
		t.Fatalf("missing -i <path>: %v", cap.args)
	}
	if cap.args[len(cap.args)-1] != "deploy@server.example.com" {
		t.Fatalf("target must come last: %v", cap.args)
	}
}

// TestSSHConnect_LocalPassthrough_AgentIdentityNoFlag verifies that an
// agent-held LocalIdentity ("agent:<fp>") adds no -i flag — the system agent
// offers the key itself.
func TestSSHConnect_LocalPassthrough_AgentIdentityNoFlag(t *testing.T) {
	svc, cap := setupConnect(t)
	defer svc.StopAll()

	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", User: "deploy",
		KeySource: "local", LocalIdentity: "agent:SHA256:abcdef",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}
	if cap.argsContain("-i") {
		t.Fatalf("agent identity must not add -i: %v", cap.args)
	}
	if cap.args[len(cap.args)-1] != "deploy@server.example.com" {
		t.Fatalf("missing target: %v", cap.args)
	}
}

// captureCmd makes svc start a stub in place of the terminal and returns a
// pointer to the command of the last launch.
func captureCmd(svc *SSHConnectService, name string, arg ...string) **exec.Cmd {
	var started *exec.Cmd
	svc.execCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		started = exec.CommandContext(ctx, name, arg...)
		return started
	}
	return &started
}

// requireReaped fails unless the ended child is reaped: a zombie still accepts
// signal 0, a reaped process does not.
func requireReaped(t *testing.T, child *os.Process) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !errors.Is(child.Signal(syscall.Signal(0)), os.ErrProcessDone) {
		if time.Now().After(deadline) {
			t.Fatalf("child %d was not reaped", child.Pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLaunchPassthrough_ReapsChild(t *testing.T) {
	// A failing terminal is reaped like one that ends well.
	for _, stub := range []string{"true", "false"} {
		t.Run(stub, func(t *testing.T) {
			svc, _ := setupConnect(t)
			cmd := captureCmd(svc, stub)
			if err := svc.ConnectConfigHost("myserver"); err != nil {
				t.Fatalf("ConnectConfigHost: %v", err)
			}
			requireReaped(t, (*cmd).Process)
		})
	}
}

// TestLaunch_ReapsChild verifies that the terminal of a managed connection is
// reaped, and that its end does not end the session.
func TestLaunch_ReapsChild(t *testing.T) {
	svc, _ := setupConnect(t)
	defer svc.StopAll()
	cmd := captureCmd(svc, "true")
	if err := svc.ConnectOneTime(SSHConnectParams{
		Host: "server.example.com", User: "deploy",
		KeyScope: "user", KeyOwner: "local", KeyName: "laptop",
	}); err != nil {
		t.Fatalf("ConnectOneTime: %v", err)
	}
	requireReaped(t, (*cmd).Process)

	svc.mu.Lock()
	live := len(svc.sessions)
	svc.mu.Unlock()
	if live != 1 {
		t.Fatalf("live sessions after the terminal ended = %d, want 1", live)
	}
}

// TestLaunchPassthrough_DoesNotWaitForTerminal verifies that the launch call
// returns while the terminal still runs.
func TestLaunchPassthrough_DoesNotWaitForTerminal(t *testing.T) {
	svc, _ := setupConnect(t)
	cmd := captureCmd(svc, "sleep", "60")
	if err := svc.ConnectConfigHost("myserver"); err != nil {
		t.Fatalf("ConnectConfigHost: %v", err)
	}
	child := (*cmd).Process
	if err := child.Kill(); err != nil {
		t.Fatalf("the terminal ended before the launch call returned: %v", err)
	}
	requireReaped(t, child)
}

// testConnectSigner builds an ed25519 signer for a connect session.
func testConnectSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	sg, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return sg
}

// testKnownHostsLine renders a known_hosts entry the poll will try to import.
func testKnownHostsLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	hostPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return "accepted.example.com " + string(ssh.MarshalAuthorizedKey(hostPub))
}

// wedgedStore ignores the context it is handed and blocks until released,
// standing in for a barrier-backed store that has stopped answering.
type wedgedStore struct {
	storage.Backend
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (w *wedgedStore) Get(ctx context.Context, key string) ([]byte, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return w.Backend.Get(ctx, key)
}

// CompareAndSwap forwards to the wrapped backend so the DAO layer keeps its
// guarded writes; embedding alone does not promote it.
func (w *wedgedStore) CompareAndSwap(ctx context.Context, key string, expected, value []byte) (bool, []byte, error) {
	return w.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, value)
}

// CompareAndDelete forwards to the wrapped backend; see CompareAndSwap.
func (w *wedgedStore) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return w.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// TestSSHConnect_WatcherShutdownIsNotBlockedByAWedgedStore covers the failure
// StopAll cannot recover from on its own. The watcher polls Sync; if that call
// is synchronous, a store that ignores its context parks the loop inside it and
// the ctx.Done branch is never reached — so cancelling has no effect and the
// signing socket stays alive for as long as the backend stays wedged, through
// application shutdown included.
//
// The poll interval is shortened rather than waited out, so the test is
// deterministic and fast and needs no skip guard: every step either happens or
// fails.
func TestSSHConnect_WatcherShutdownIsNotBlockedByAWedgedStore(t *testing.T) {
	sshSyncIntervalOverride.Store(int64(20 * time.Millisecond))
	t.Cleanup(func() { sshSyncIntervalOverride.Store(0) })

	wedged := &wedgedStore{
		Backend: storage.New(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	defer close(wedged.release)

	hostKeys, err := sshclient.NewHostKeyStore(sshDAOs(t, wedged))
	if err != nil {
		t.Fatalf("NewHostKeyStore: %v", err)
	}
	sess, err := sshclient.StartConnect(context.Background(), sshclient.ConnectOptions{
		Host:     "host.example.com",
		User:     "root",
		Signer:   testConnectSigner(t),
		HostKeys: hostKeys,
		Scope:    "user",
		Owner:    "alice",
	})
	if err != nil {
		t.Fatalf("StartConnect: %v", err)
	}
	sockPath := strings.TrimPrefix(sess.Env[0], "SSH_AUTH_SOCK=")

	// A host the poll will try to import, so the wedged Get is actually
	// reached. Every step is checked: a silent setup failure here would leave
	// the store never entered and the behaviour under test never exercised.
	f, oerr := os.OpenFile(sess.KnownHostsFile(), os.O_APPEND|os.O_WRONLY, 0o600)
	if oerr != nil {
		t.Fatalf("open known_hosts: %v", oerr)
	}
	if _, werr := f.WriteString(testKnownHostsLine(t)); werr != nil {
		t.Fatalf("write known_hosts: %v", werr)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatalf("close known_hosts: %v", cerr)
	}

	svc := &SSHConnectService{sessions: map[string]*liveSession{"s1": {sess: sess}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); svc.watch(ctx, "s1", sess) }()

	// Wait until the poll is genuinely stuck inside the store.
	select {
	case <-wedged.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the poll never reached the store; the behaviour under test was not exercised")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the watcher never shut down; its poll is blocking the ctx.Done branch")
	}

	if _, serr := os.Stat(sockPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("the agent socket outlived shutdown: %v", serr)
	}
}

// --- SetKnownHostsPolicy / SetStrictHostKeyChecking ---

// TestSSHConnectService_SetKnownHostsPolicy_ValidatesInput pins the
// validating switch: only "system" and "both" are accepted verbatim.
func TestSSHConnectService_SetKnownHostsPolicy_ValidatesInput(t *testing.T) {
	svc := NewSSHConnectService()

	svc.SetKnownHostsPolicy("both")
	if svc.knownHostsPolicy != "both" {
		t.Fatalf("knownHostsPolicy = %q, want %q", svc.knownHostsPolicy, "both")
	}

	svc.SetKnownHostsPolicy("system")
	if svc.knownHostsPolicy != "system" {
		t.Fatalf("knownHostsPolicy = %q, want %q", svc.knownHostsPolicy, "system")
	}
}

// TestSSHConnectService_SetKnownHostsPolicy_UnknownValueFailsClosed pins the
// default branch: a value that isn't one of the recognized policies resets
// to "barrier" (the strictest option) rather than silently accepting
// garbage or leaving a stale value in place.
func TestSSHConnectService_SetKnownHostsPolicy_UnknownValueFailsClosed(t *testing.T) {
	svc := NewSSHConnectService()
	svc.SetKnownHostsPolicy("system")

	svc.SetKnownHostsPolicy("not-a-real-policy")

	if svc.knownHostsPolicy != "barrier" {
		t.Fatalf("knownHostsPolicy = %q, want %q (an unrecognized policy must fail closed)", svc.knownHostsPolicy, "barrier")
	}
}

// TestSSHConnectService_SetStrictHostKeyChecking_EmptyResetsToAsk pins the
// normalization: an empty policy is not stored as-is, it resets to the
// documented default "ask".
func TestSSHConnectService_SetStrictHostKeyChecking_EmptyResetsToAsk(t *testing.T) {
	svc := NewSSHConnectService()
	svc.SetStrictHostKeyChecking("yes")

	svc.SetStrictHostKeyChecking("")

	if svc.strictPolicy != "ask" {
		t.Fatalf("strictPolicy = %q, want %q", svc.strictPolicy, "ask")
	}
}

// --- envPrefix / shellJoin ---

func TestEnvPrefix(t *testing.T) {
	if got := envPrefix(nil); got != "" {
		t.Fatalf("envPrefix(nil) = %q, want empty", got)
	}
	if got := envPrefix([]string{}); got != "" {
		t.Fatalf("envPrefix([]) = %q, want empty", got)
	}
	if got := envPrefix([]string{"FOO=bar"}); got != "FOO=bar " {
		t.Fatalf("envPrefix single = %q, want %q", got, "FOO=bar ")
	}
	if got := envPrefix([]string{"FOO=bar", "BAZ=qux"}); got != "FOO=bar BAZ=qux " {
		t.Fatalf("envPrefix multiple = %q, want %q", got, "FOO=bar BAZ=qux ")
	}
}

func TestShellJoin(t *testing.T) {
	if got := shellJoin([]string{"ssh", "-p", "22", "host"}); got != "ssh -p 22 host" {
		t.Fatalf("shellJoin plain = %q", got)
	}
	if got := shellJoin([]string{"echo", "hello world"}); got != `echo 'hello world'` {
		t.Fatalf("shellJoin with space = %q, want %q", got, `echo 'hello world'`)
	}
	if got := shellJoin([]string{"echo", "it's a test"}); got != `echo 'it'\''s a test'` {
		t.Fatalf("shellJoin with embedded quote = %q, want %q", got, `echo 'it'\''s a test'`)
	}
	if got := shellJoin(nil); got != "" {
		t.Fatalf("shellJoin(nil) = %q, want empty", got)
	}
}
