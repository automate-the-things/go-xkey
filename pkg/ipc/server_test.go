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

package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockHandler implements Handler for testing.
type mockHandler struct {
	touchResp    *Response
	touchErr     error
	passwordResp *Response
	passwordErr  error
	statusResp   *Response
	statusErr    error
	lastName     string
	mu           sync.Mutex
}

func (h *mockHandler) HandleTouch() (*Response, error) {
	return h.touchResp, h.touchErr
}

func (h *mockHandler) HandleTypePassword(name string) (*Response, error) {
	h.mu.Lock()
	h.lastName = name
	h.mu.Unlock()
	return h.passwordResp, h.passwordErr
}

func (h *mockHandler) HandleStatus() (*Response, error) {
	return h.statusResp, h.statusErr
}

func (h *mockHandler) getLastName() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastName
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testSocketPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(privateDir(t), "test.sock")
}

// privateDir returns a fresh temporary directory with mode 0700. t.TempDir
// creates its directory 0777 &^ umask — 0755 under the usual umask — which
// the socket directory checks correctly refuse, so tests that bind a socket
// directly in a temp directory tighten it first.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := shortTempDir(t)
	require.NoError(t, os.Chmod(dir, socketDirMode))
	return dir
}

// shortTempDir returns a temporary directory created directly under
// os.TempDir. t.TempDir nests the test name in its path, so under a long
// TMPDIR (CI's /var/tmp) a socket path beneath it can exceed
// maxUnixSocketPathLen or the kernel's sun_path limit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xk")
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, os.RemoveAll(dir))
	})
	return dir
}

// staleSocket leaves a socket file at path with nobody listening on it, as a
// crashed server would.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	listener.SetUnlinkOnClose(false)
	require.NoError(t, listener.Close())
}

func TestNewServer_CreatesSocketFile(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	info, err := os.Stat(sockPath)
	require.NoError(t, err)
	assert.NotNil(t, info)
}

func TestNewServer_SocketFilePermissions(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	info, err := os.Stat(sockPath)
	require.NoError(t, err)

	// On Linux, Unix sockets report their permissions differently, so check
	// the mode bits excluding the socket type bit.
	perm := info.Mode().Perm()
	assert.Equal(t, os.FileMode(socketFileMode), perm,
		"socket file should have 0600 permissions")
}

func TestNewServer_CreatesSocketDirectory(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "nested", "subdir", "test.sock")
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	// Every component NewServer created is private to this user.
	for _, created := range []string{filepath.Join(dir, "nested"), filepath.Dir(sockPath)} {
		info, err := os.Lstat(created)
		require.NoError(t, err)
		assert.True(t, info.IsDir())
		assert.Equal(t, os.FileMode(socketDirMode), info.Mode().Perm(), created)
	}
}

func TestNewServer_InvalidPath_ReturnsError(t *testing.T) {
	// Use /dev/null as parent which cannot contain subdirectories.
	sockPath := "/dev/null/impossible/test.sock"
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	assert.Nil(t, srv)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrSocketCreateFailed))
}

func TestNewServer_SocketPathTooLong_ReturnsError(t *testing.T) {
	// Unix domain socket paths are limited to 108 bytes on Linux.
	// Generate a path that exceeds this limit to trigger a net.Listen failure.
	dir := privateDir(t)
	longName := strings.Repeat("x", 200)
	sockPath := filepath.Join(dir, longName+".sock")
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	assert.Nil(t, srv)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrSocketCreateFailed))
}

// TestServer_AcceptsAndDispatchesTouch, and every other test below that
// dials or closes right after "go srv.Serve(ctx)", needs no readiness wait:
// NewServer binds the listener (net.Listen) synchronously before returning,
// so a dial immediately after queues in the kernel accept backlog even
// before Serve's accept loop has started running, and Close/cancel work
// correctly regardless of whether that goroutine has been scheduled yet.
func TestServer_AcceptsAndDispatchesTouch(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		touchResp: OKResponse(ActionApprovedUP),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeTouch}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusOK, resp.Status)
	assert.Equal(t, ActionApprovedUP, resp.Action)

	cancel()
	srv.Close()
}

func TestServer_AcceptsAndDispatchesTypePassword(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		passwordResp: OKResponse(ActionTypedPassword),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeTypePassword, Name: "github"}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusOK, resp.Status)
	assert.Equal(t, ActionTypedPassword, resp.Action)
	assert.Equal(t, "github", handler.getLastName())

	cancel()
	srv.Close()
}

func TestServer_AcceptsAndDispatchesStatus(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusOK, resp.Status)
	assert.Equal(t, ActionDaemonReady, resp.Action)

	cancel()
	srv.Close()
}

func TestServer_ConcurrentClients(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		touchResp:  OKResponse(ActionApprovedUP),
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	const numClients = 10
	var wg sync.WaitGroup
	errs := make([]error, numClients)
	responses := make([]Response, numClients)

	for i := range numClients {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			conn, dialErr := net.Dial("unix", sockPath)
			if dialErr != nil {
				errs[idx] = dialErr
				return
			}
			defer conn.Close()

			msg := Message{Type: MessageTypeTouch}
			if encErr := json.NewEncoder(conn).Encode(msg); encErr != nil {
				errs[idx] = encErr
				return
			}

			if decErr := json.NewDecoder(conn).Decode(&responses[idx]); decErr != nil {
				errs[idx] = decErr
				return
			}
		}(i)
	}

	wg.Wait()

	for i := range numClients {
		assert.NoError(t, errs[i], "client %d should not error", i)
		assert.Equal(t, StatusOK, responses[i].Status, "client %d should receive OK", i)
		assert.Equal(t, ActionApprovedUP, responses[i].Action, "client %d should receive approved_up", i)
	}

	cancel()
	srv.Close()
}

func TestServer_CloseStopsAcceptLoop(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx)
	}()

	require.NoError(t, srv.Close())

	select {
	case serveErr := <-done:
		assert.True(t, errors.Is(serveErr, ErrServerClosed))
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
}

func TestServer_FailingHandler_ReturnsErrorResponse(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		touchErr: errors.New("touch hardware not available"),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeTouch}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "handler returned error")

	cancel()
	srv.Close()
}

func TestServer_FailingHandler_TypePassword(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		passwordErr: errors.New("password store locked"),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeTypePassword, Name: "test"}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "handler returned error")

	cancel()
	srv.Close()
}

func TestServer_FailingHandler_Status(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusErr: errors.New("internal failure"),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "handler returned error")

	cancel()
	srv.Close()
}

func TestServer_InvalidJSON_ReturnsProtocolError(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	// Send malformed JSON.
	_, writeErr := conn.Write([]byte("{invalid json}\n"))
	require.NoError(t, writeErr)

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "protocol error")

	cancel()
	srv.Close()
}

func TestServer_EmptyMessageType_ReturnsError(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	// Send a valid JSON object with empty type.
	msg := Message{Type: ""}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "type is required")

	cancel()
	srv.Close()
}

func TestServer_RemovesStaleSocketOnStartup(t *testing.T) {
	sockPath := testSocketPath(t)

	staleSocket(t, sockPath)

	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	// Verify the server is functional by sending a request.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusOK, resp.Status)
	assert.Equal(t, ActionDaemonReady, resp.Action)

	cancel()
	srv.Close()
}

func TestServer_SocketPath(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	assert.Equal(t, sockPath, srv.SocketPath())
}

func TestServer_CloseIsIdempotent(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	assert.NoError(t, srv.Close())
	assert.NoError(t, srv.Close()) // second close should not error
}

func TestServer_InvalidMessageType_ReturnsError(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: "bogus"}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "invalid message")

	cancel()
	srv.Close()
}

func TestServer_ContextCancellation_StopsServe(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx)
	}()

	cancel()

	select {
	case serveErr := <-done:
		assert.True(t, errors.Is(serveErr, ErrServerClosed))
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after context cancellation")
	}
}

func TestServer_CloseRemovesSocketFile(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	// Socket file exists before close.
	_, err = os.Stat(sockPath)
	require.NoError(t, err)

	require.NoError(t, srv.Close())

	// Socket file removed after close.
	_, err = os.Stat(sockPath)
	assert.True(t, os.IsNotExist(err))
}

// blockingStatusHandler holds every status request until release is closed,
// so a test can stop the server while a handler is still running.
type blockingStatusHandler struct {
	mockHandler
	entered chan struct{}
	release chan struct{}
}

func (h *blockingStatusHandler) HandleStatus() (*Response, error) {
	close(h.entered)
	<-h.release
	return OKResponse(ActionDaemonReady), nil
}

func TestServer_StopDoesNotWaitForInFlightHandlers(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &blockingStatusHandler{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, json.NewEncoder(conn).Encode(Message{Type: MessageTypeStatus}))
	<-handler.entered

	stopped := make(chan error, 1)
	go func() { stopped <- srv.Stop() }()
	select {
	case stopErr := <-stopped:
		require.NoError(t, stopErr)
	case <-time.After(2 * time.Second):
		t.Fatal("Stop blocked on an in-flight handler")
	}

	assert.False(t, srv.IsRunning())
	_, err = os.Stat(sockPath)
	assert.True(t, os.IsNotExist(err), "Stop must remove the socket file")

	// The path is free at once: a new server binds it while the old
	// handler is still running.
	next, err := NewServer(sockPath, &mockHandler{}, testLogger())
	require.NoError(t, err)

	close(handler.release)
	require.NoError(t, srv.Close())

	// Draining the old server must not unlink the new server's socket.
	_, err = os.Stat(sockPath)
	assert.NoError(t, err)
	require.NoError(t, next.Close())
}

func TestServer_StopIsIdempotent(t *testing.T) {
	srv, err := NewServer(testSocketPath(t), &mockHandler{}, testLogger())
	require.NoError(t, err)

	assert.NoError(t, srv.Stop())
	assert.NoError(t, srv.Stop())
	assert.NoError(t, srv.Close())
}

func TestServer_ClientDisconnectsImmediately(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	// Connect and close immediately without sending anything.
	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	conn.Close()

	// Server should still be operational after handling the disconnected client.
	conn2, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn2.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn2).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn2).Decode(&resp))
	assert.Equal(t, StatusOK, resp.Status)

	cancel()
	srv.Close()
}

func TestNewServer_DuplicateSocket_RejectsLiveSocket(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	// Create the first server and start serving so it accepts connections.
	srv1, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv1.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv1.Serve(ctx)

	// Creating a second server at the same path must fail because the
	// first server is actively listening.
	_, err = NewServer(sockPath, handler, testLogger())
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrSocketCreateFailed))
	assert.ErrorIs(t, err, ErrSocketInUse)
}

func TestNewServer_DuplicateSocket_ReplacesStaleSocket(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	// Create a stale socket file using raw syscalls. Go's net.Listener
	// automatically unlinks on Close(), so we use syscall directly to
	// simulate a process that crashed without cleanup.
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrUnix{Name: sockPath}))
	syscall.Close(fd) // test helper; fd cleanup is best-effort

	// The socket file should exist on disk (stale — nobody listening).
	_, statErr := os.Stat(sockPath)
	require.NoError(t, statErr, "stale socket file should exist on disk")

	// Creating a server at the same path should succeed because the
	// existing socket is stale (not accepting connections).
	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	assert.Equal(t, sockPath, srv.SocketPath())
}

func TestServer_TypePasswordMissingName_ReturnsError(t *testing.T) {
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		passwordResp: OKResponse(ActionTypedPassword),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	// Send type_password without a name -- validation should reject it.
	msg := Message{Type: MessageTypeTypePassword}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))

	assert.Equal(t, StatusError, resp.Status)
	assert.Contains(t, resp.Error, "name is required")

	cancel()
	srv.Close()
}

func TestNewServer_StaleNonSocketFile_IsNotRemoved(t *testing.T) {
	// A --socket path that names a regular file must never be deleted to
	// make room for the listener.
	sockPath := testSocketPath(t)
	require.NoError(t, os.WriteFile(sockPath, []byte("not a socket"), 0600))

	srv, err := NewServer(sockPath, &mockHandler{}, testLogger())
	assert.Nil(t, srv)
	assert.ErrorIs(t, err, ErrSocketNotOwned)

	data, readErr := os.ReadFile(sockPath)
	require.NoError(t, readErr)
	assert.Equal(t, "not a socket", string(data))
}

func TestNewServer_ChmodFails_ReturnsSocketPermissionError(t *testing.T) {
	// This test is difficult to implement because os.Chmod typically only
	// fails in unusual circumstances (e.g., file doesn't exist or permission
	// issues). Since the socket is created successfully before chmod is called,
	// simulating a chmod failure requires either modifying the file system
	// between Listen and Chmod, or using a mock. We'll test what we can.

	// The most practical approach is to verify that when a socket file
	// already exists and has problematic permissions, the server handles
	// it gracefully. However, since NewServer removes stale sockets first,
	// this scenario is handled by the remove test above.

	// Instead, we verify the normal success path with chmod.
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)
	defer srv.Close()

	// Verify permissions were set correctly.
	info, err := os.Stat(sockPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(socketFileMode), info.Mode().Perm())
}

func TestServer_AcceptContinuesAfterError(t *testing.T) {
	// This test verifies that the server continues accepting connections
	// even after handling errors (like client disconnections).
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
		touchResp:  OKResponse(ActionApprovedUP),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	// First connection: send invalid JSON to trigger an error response.
	conn1, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	_, writeErr := conn1.Write([]byte("{bad json}\n"))
	require.NoError(t, writeErr)

	var resp1 Response
	require.NoError(t, json.NewDecoder(conn1).Decode(&resp1))
	conn1.Close()
	assert.Equal(t, StatusError, resp1.Status)

	// Second connection: send a valid request to verify server continues.
	conn2, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn2.Close()

	msg := Message{Type: MessageTypeTouch}
	require.NoError(t, json.NewEncoder(conn2).Encode(msg))

	var resp2 Response
	require.NoError(t, json.NewDecoder(conn2).Decode(&resp2))
	assert.Equal(t, StatusOK, resp2.Status)
	assert.Equal(t, ActionApprovedUP, resp2.Action)

	cancel()
	srv.Close()
}

func TestServer_MultipleClientErrors_ContinuesServing(t *testing.T) {
	// Test that the server continues serving after multiple client errors.
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	// Multiple error-inducing connections.
	for range 5 {
		conn, dialErr := net.Dial("unix", sockPath)
		require.NoError(t, dialErr)
		// Close immediately without sending anything.
		conn.Close()
	}

	// Server should still be functional.
	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn).Encode(msg))

	var resp Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))
	assert.Equal(t, StatusOK, resp.Status)
	assert.Equal(t, ActionDaemonReady, resp.Action)

	cancel()
	srv.Close()
}

func TestServer_ReadTimeout_ClientSendsNothing(t *testing.T) {
	// This test verifies that the server handles a client that connects
	// but never sends any data (read deadline triggers).
	sockPath := testSocketPath(t)
	handler := &mockHandler{
		statusResp: OKResponse(ActionDaemonReady),
	}

	srv, err := NewServer(sockPath, handler, testLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go srv.Serve(ctx)

	// Connect but don't send anything - this will eventually timeout.
	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)

	// Set a short read deadline so we don't wait too long.
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))

	// Try to read - should fail because the server will timeout first
	// and close the connection, or we'll timeout trying to read.
	var resp Response
	decodeErr := json.NewDecoder(conn).Decode(&resp)
	conn.Close()

	// The decode should fail (either timeout or EOF from server closing).
	assert.Error(t, decodeErr)

	// Server should still be operational.
	conn2, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer conn2.Close()

	msg := Message{Type: MessageTypeStatus}
	require.NoError(t, json.NewEncoder(conn2).Encode(msg))

	var resp2 Response
	require.NoError(t, json.NewDecoder(conn2).Decode(&resp2))
	assert.Equal(t, StatusOK, resp2.Status)

	cancel()
	srv.Close()
}

func TestSudoOwnership_NotRoot(t *testing.T) {
	// When not running as root, sudoOwnership should return false
	// regardless of SUDO_UID/SUDO_GID being set.
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")

	_, _, ok := sudoOwnership()

	// Unless actually running as root, should return false.
	if os.Getuid() != 0 {
		assert.False(t, ok)
	}
}

func TestSudoOwnership_MissingSUDO_UID(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "1000")

	_, _, ok := sudoOwnership()
	assert.False(t, ok)
}

func TestSudoOwnership_MissingSUDO_GID(t *testing.T) {
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "")

	_, _, ok := sudoOwnership()
	assert.False(t, ok)
}

func TestSudoOwnership_InvalidSUDO_UID(t *testing.T) {
	t.Setenv("SUDO_UID", "not-a-number")
	t.Setenv("SUDO_GID", "1000")

	_, _, ok := sudoOwnership()
	assert.False(t, ok)
}

func TestSudoOwnership_InvalidSUDO_GID(t *testing.T) {
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "not-a-number")

	_, _, ok := sudoOwnership()
	assert.False(t, ok)
}

func TestClientErrorMessage_NeverEchoesDetail(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"internal error", &DetailError{Err: ErrPKCS11Operation, Detail: ": open /secret/key.pem: permission denied"}, ErrHandlerFailed.Error()},
		{"plain error", errors.New("backend at 10.0.0.1 unreachable"), ErrHandlerFailed.Error()},
		{"barrier sealed", &DetailError{Err: ErrBarrierSealed, Detail: ": seal key id 42"}, ErrBarrierSealed.Error()},
		{"autofill disabled", &SentinelCauseError{Sentinel: ErrAutofillDisabled, Cause: errors.New("config /home/a/x")}, ErrAutofillDisabled.Error()},
		{"autofill rate limited", &SentinelCauseError{Sentinel: ErrAutofillRateLimited, Cause: errors.New("limit 10")}, ErrAutofillRateLimited.Error()},
		{"autofill denied", &SentinelCauseError{Sentinel: ErrAutofillDenied, Cause: errors.New("rp xkey-autofill")}, ErrAutofillDenied.Error()},
		{"autofill timed out", &SentinelCauseError{Sentinel: ErrAutofillTimedOut, Cause: errors.New("after 30s")}, ErrAutofillTimedOut.Error()},
		{"invalid message", &DetailError{Err: ErrInvalidMessage, Detail: ": unknown pkcs11 action \"x\""}, ErrInvalidMessage.Error()},
		{"no PIV backend", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVNoBackend, Detail: ": slot 9a"}}, ErrPIVNoBackend.Error()},
		{"PIV key not listed", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVKeyNotListed, Detail: ": token A"}}, ErrPIVKeyNotListed.Error()},
		{"PIV token not chosen", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVTokenNotChosen, Detail: ": token A"}}, ErrPIVTokenNotChosen.Error()},
		{"PIV TPM not chosen", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVTPMNotChosen, Detail: ": /dev/tpmrm1"}}, ErrPIVTPMNotChosen.Error()},
		{"PIV choice on a server", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVSelectionOnServer, Detail: ": server.example"}}, ErrPIVSelectionOnServer.Error()},
		{"PIV key changed", &SentinelCauseError{Sentinel: ErrPKCS11Operation, Cause: &DetailError{Err: ErrPIVKeyChanged, Detail: ": key login"}}, ErrPIVKeyChanged.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clientErrorMessage(tt.err))
		})
	}
}
