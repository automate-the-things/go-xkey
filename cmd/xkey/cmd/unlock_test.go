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

package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
)

// unlockTestHandler is a daemon stand-in for the unlock CLI tests. It reports
// an unlock outcome and, separately, the lock state a later status query sees.
// The two are deliberately independent: the whole point of #250 defect 2 is
// that they can disagree.
type unlockTestHandler struct {
	unlockResult *ipc.UnlockResult
	statusAction string
}

func (h *unlockTestHandler) HandleTouch() (*ipc.Response, error) {
	return ipc.OKResponse(ipc.ActionApprovedUP), nil
}

func (h *unlockTestHandler) HandleTypePassword(string) (*ipc.Response, error) {
	return ipc.OKResponse(ipc.ActionTypedPassword), nil
}

func (h *unlockTestHandler) HandleStatus() (*ipc.Response, error) {
	return ipc.OKResponse(h.statusAction), nil
}

func (h *unlockTestHandler) HandleUnlock(string) (*ipc.UnlockResult, error) {
	return h.unlockResult, nil
}

// serveUnlockDaemon starts an IPC server backed by handler and returns its
// socket path. The server is torn down when the test ends.
func serveUnlockDaemon(t *testing.T, handler ipc.Handler) string {
	t.Helper()

	sockPath := filepath.Join(privateTempDir(t), "xkey.sock")
	srv, err := ipc.NewServer(sockPath, handler, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	// NewServer has already bound the listener, so a connection made before
	// Serve reaches Accept simply waits in the backlog. There is nothing to
	// wait for, and a timed sleep here would be both slower and racy.
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-served
	})
	return sockPath
}

// newUnlockTestCmd builds an unlock command bound to the given socket and
// PIN, with its output captured. The PIN travels through XKEY_PIN rather
// than a flag: the "--pin" value flag was removed (go-xkms#272), so the
// environment is the resolver's lowest-precedence source that still
// carries a value in a test.
func newUnlockTestCmd(t *testing.T, socketPath, pin string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()

	t.Setenv(pinEnvVar, pin)

	cmd := &cobra.Command{Use: "unlock", RunE: runUnlock}
	cmd.Flags().Bool("pin-stdin", false, "")
	cmd.Flags().String("socket", "", "")
	_ = setFlagForTest(t, cmd.Flags(), "socket", socketPath)

	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	return cmd, out
}

// TestRunUnlock_RefusedUnlockIsNotReportedAsSuccess covers the plain fail-open:
// the daemon refused the unlock, and unlock printed "Unlocked" and exited zero.
func TestRunUnlock_RefusedUnlockIsNotReportedAsSuccess(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{Success: false, Error: "app lock: setup is incomplete"},
		statusAction: ipc.ActionLocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "1234")
	err := runUnlock(cmd, nil)

	require.Error(t, err, "a refused unlock must exit non-zero")
	assert.ErrorIs(t, err, ErrUnlockFailed)
	assert.Contains(t, err.Error(), "setup is incomplete",
		"the daemon's reason must reach the operator")
	assert.NotContains(t, out.String(), "Unlocked",
		"a refused unlock must not print a success line")
}

// TestRunUnlock_SuccessWithLockedDaemonIsReportedAsFailure is the heart of
// #250 defect 2. The daemon grants the unlock but is still locked afterwards —
// the degraded path where the PIN verifies but the barrier never unseals. The
// reported state must match the actual state, so unlock has to verify what it
// claims and exit non-zero when the two disagree. An exit-code-only assertion
// would pass against the bug; this asserts the daemon's own status agrees.
func TestRunUnlock_SuccessWithLockedDaemonIsReportedAsFailure(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{Success: true},
		statusAction: ipc.ActionLocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "1234")
	err := runUnlock(cmd, nil)

	require.Error(t, err, "unlock must not report success while the daemon is still locked")
	assert.ErrorIs(t, err, ErrUnlockStillLocked)
	assert.NotContains(t, out.String(), "Unlocked",
		"the success line must not be printed when the daemon is still locked")

	// The failure must name the lock, not something unrelated: an operator who
	// sees this message must not go looking at the authenticator.
	assert.Contains(t, strings.ToLower(err.Error()), "locked")
}

// TestRunUnlock_SuccessWithUnlockedDaemonReportsSuccess is the working path:
// the daemon granted the unlock and confirms it is unlocked.
func TestRunUnlock_SuccessWithUnlockedDaemonReportsSuccess(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{Success: true},
		statusAction: ipc.ActionUnlocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "1234")
	err := runUnlock(cmd, nil)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Unlocked")
}

// TestRunUnlock_DaemonWithoutAppLockReportsWhatItDid covers a daemon that owns
// no app lock (the FIDO2 device daemon reports daemon_ready). There is no lock
// state to confirm, so unlock reports the unlock it was granted and says the
// state could not be confirmed rather than claiming a lock it cannot see.
func TestRunUnlock_DaemonWithoutAppLockReportsWhatItDid(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{Success: true},
		statusAction: ipc.ActionDaemonReady,
	})

	cmd, out := newUnlockTestCmd(t, sock, "1234")
	err := runUnlock(cmd, nil)

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Unlocked")
	assert.Contains(t, out.String(), "could not be confirmed",
		"an unverifiable state must be named, not reported as a confirmed unlock")
}

// TestRunUnlock_DaemonNotRunning covers the no-daemon case.
func TestRunUnlock_DaemonNotRunning(t *testing.T) {
	cmd, _ := newUnlockTestCmd(t, filepath.Join(privateTempDir(t), "absent.sock"), "1234")
	err := runUnlock(cmd, nil)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnlockDaemonNotRunning)
}

// TestRunUnlock_MissingPIN covers the input-validation path.
func TestRunUnlock_MissingPIN(t *testing.T) {
	t.Setenv("XKEY_PIN", "")

	cmd, _ := newUnlockTestCmd(t, filepath.Join(privateTempDir(t), "absent.sock"), "")
	err := runUnlock(cmd, nil)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnlockMissingPIN)
}

// --- per-subsystem reporting ---
//
// The daemon's status action reports the APP LOCK and nothing else, so it
// cannot express a PIN that released the app lock without unsealing the
// barrier: status answers "unlocked" and the confirmation above passes. That
// is the state the reported ceremony ran in. The unlock result carries the
// per-subsystem outcome so the CLI can catch it and say which half worked.

// A subsystem left locked is a failure even though the daemon granted the
// unlock and reports itself unlocked.
func TestRunUnlock_PartialUnlockIsAFailure(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{
			Success:     true,
			Unlocked:    []string{"app lock"},
			StillLocked: []string{"barrier"},
		},
		statusAction: ipc.ActionUnlocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "123456")
	err := runUnlock(cmd, nil)

	require.Error(t, err, "a sealed barrier must fail the unlock even when the app lock opened")
	assert.ErrorIs(t, err, ErrUnlockIncomplete)
	assert.Contains(t, err.Error(), "still locked: barrier")
	assert.Contains(t, err.Error(), "unlocked: app lock")
	assert.NotContains(t, out.String(), "Unlocked:")
}

// A full unlock names every subsystem it released rather than printing a
// blanket "Unlocked", which tells an operator nothing about what opened.
func TestRunUnlock_NamesTheSubsystemsItReleased(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{
			Success:  true,
			Unlocked: []string{"barrier", "app lock"},
		},
		statusAction: ipc.ActionUnlocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "123456")
	require.NoError(t, runUnlock(cmd, nil))

	// Rendered in a stable order so the line is diffable and scriptable.
	assert.Contains(t, out.String(), "Unlocked: app lock, barrier")
}

// A daemon that does not report subsystems still gets the bare success line:
// the richer report is additive, not a new requirement on the daemon.
func TestRunUnlock_UnnamedSubsystemsStillReportSuccess(t *testing.T) {
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{Success: true},
		statusAction: ipc.ActionUnlocked,
	})

	cmd, out := newUnlockTestCmd(t, sock, "123456")
	require.NoError(t, runUnlock(cmd, nil))
	assert.Contains(t, out.String(), "Unlocked")
}

// joinSubsystems orders names so the output does not vary between runs.
func TestJoinSubsystems(t *testing.T) {
	assert.Equal(t, "app lock, barrier", joinSubsystems([]string{"barrier", "app lock"}))
	assert.Equal(t, "", joinSubsystems(nil))
}

// TestRunUnlock_RejectionSurfacesRemainingAttempts proves a credential
// rejection reaches the operator with the app lock's own unlock-attempt
// budget (go-xkms#272) left on it, not just a bare failure: the daemon's
// UnlockResult.Error already carries the count in its message, and unlock
// relays it verbatim rather than replacing it with a generic failure.
func TestRunUnlock_RejectionSurfacesRemainingAttempts(t *testing.T) {
	remaining := 5
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{
			Success:           false,
			Error:             "app_lock: invalid PIN (5 attempt(s) remaining)",
			StillLocked:       []string{"app lock"},
			RemainingAttempts: &remaining,
		},
		statusAction: ipc.ActionLocked,
	})

	cmd, _ := newUnlockTestCmd(t, sock, "wrong-pin")
	err := runUnlock(cmd, nil)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnlockFailed)
	assert.Contains(t, err.Error(), "5 attempt(s) remaining",
		"the operator must see how many attempts are left, not just that it failed")
}

// TestRunUnlock_BlockedReportsZeroAttemptsRemaining is the same path once
// the budget is exhausted: the daemon refuses without evaluating the PIN,
// and unlock must still report that plainly rather than as an ordinary
// wrong-PIN failure.
func TestRunUnlock_BlockedReportsZeroAttemptsRemaining(t *testing.T) {
	zero := 0
	sock := serveUnlockDaemon(t, &unlockTestHandler{
		unlockResult: &ipc.UnlockResult{
			Success: false,
			Error: "app_lock: unlock attempts exhausted - blocked until SO-PIN reset " +
				"(0 attempt(s) remaining)",
			StillLocked:       []string{"app lock"},
			RemainingAttempts: &zero,
		},
		statusAction: ipc.ActionLocked,
	})

	cmd, _ := newUnlockTestCmd(t, sock, "any-pin")
	err := runUnlock(cmd, nil)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnlockFailed)
	assert.Contains(t, err.Error(), "blocked")
	assert.Contains(t, err.Error(), "0 attempt(s) remaining")
}

// TestUnlockCmd_PINValueFlagRemoved proves "--pin" no longer parses: it was
// a value flag visible to every other process on the host via 'ps'
// (go-xkms#272). Only "--pin-stdin" and XKEY_PIN remain.
func TestUnlockCmd_PINValueFlagRemoved(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	buf := &bytes.Buffer{}
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	t.Cleanup(func() {
		RootCmd.SetOut(nil)
		RootCmd.SetErr(nil)
	})
	RootCmd.SetArgs([]string{"unlock", "--pin", "1234", "--socket", filepath.Join(privateTempDir(t), "absent.sock")})

	err := RootCmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown flag")
}
