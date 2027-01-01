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
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostileNotifyValues are WebAuthn caller-controlled values (rp.name,
// user.name) crafted to break naive shell-string assembly.
var hostileNotifyValues = []string{
	`alice'; rm -rf / #`,
	`alice"; rm -rf / #`,
	"$(id)",
	"`id`",
	"--help",
	"-rf",
}

func textArgOf(t *testing.T, argv []string) string {
	t.Helper()
	for _, a := range argv {
		if strings.HasPrefix(a, "--text=") {
			return a
		}
	}
	t.Fatal("argv has no --text= element")
	return ""
}

func TestBuildSudoDialogArgv(t *testing.T) {
	req := &notify.TouchRequest{Operation: "register", RPID: "example.com", UserName: "alice"}
	argv := buildSudoDialogArgv("alice", req, 30*time.Second)

	want := []string{
		"runuser", "-u", "alice", "--",
		"env", "DISPLAY=:0",
		"zenity", "--question", "--no-markup",
		"--icon-name=security-high",
		"--title=xKey: Touch Required",
		"--text=register request from example.com\n\nUser: alice\n\nClick Approve to authorize this action.",
		"--ok-label=✓ Approve",
		"--cancel-label=✗ Deny",
		"--width=350",
		"--timeout=30",
	}
	assert.Equal(t, want, argv)
}

// TestBuildSudoDialogArgv_HostileValuesStayInOneElement is the regression
// test for #1273's sudo dialog path: a hostile RPID/UserName must land
// inside the single "--text=" argv element, verbatim, and every other argv
// element must remain exactly the fixed flag/label text -- never split,
// widened, or replaced by caller-controlled data.
func TestBuildSudoDialogArgv_HostileValuesStayInOneElement(t *testing.T) {
	for _, hostile := range hostileNotifyValues {
		t.Run(hostile, func(t *testing.T) {
			req := &notify.TouchRequest{Operation: "register", RPID: "example.com", UserName: hostile}
			argv := buildSudoDialogArgv("alice", req, 30*time.Second)

			require.Len(t, argv, 16)
			text := textArgOf(t, argv)
			assert.Contains(t, text, hostile)

			for _, a := range argv {
				if a == text {
					continue
				}
				assert.NotContains(t, a, hostile)
			}

			// The fixed argv skeleton around the hostile value is untouched.
			assert.Equal(t, []string{"runuser", "-u", "alice", "--", "env", "DISPLAY=:0", "zenity"}, argv[:7])
			assert.Equal(t, []string{"--question", "--no-markup", "--icon-name=security-high", "--title=xKey: Touch Required"}, argv[7:11])
		})
	}
}

func TestBuildSudoPassiveArgv(t *testing.T) {
	req := &notify.TouchRequest{Operation: "authenticate", RPID: "example.com", UserName: "alice"}
	argv := buildSudoPassiveArgv("alice", "1000", req)

	want := []string{
		"runuser", "-u", "alice", "--",
		"env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
		"notify-send", "-u", "critical", "--",
		"xKey: Touch Required",
		"authenticate request from example.com\nUser: alice\nRun: xkey touch",
	}
	assert.Equal(t, want, argv)
}

// TestBuildSudoPassiveArgv_HostileValuesStayInOneElement mirrors the dialog
// test above for the passive notify-send path, and confirms the body
// element -- the only one built from caller data -- always sits after the
// "--" end-of-options marker so notify-send cannot parse a hostile value
// that starts with '-' as a flag.
func TestBuildSudoPassiveArgv_HostileValuesStayInOneElement(t *testing.T) {
	for _, hostile := range hostileNotifyValues {
		t.Run(hostile, func(t *testing.T) {
			req := &notify.TouchRequest{Operation: "authenticate", RPID: "example.com", UserName: hostile}
			argv := buildSudoPassiveArgv("alice", "1000", req)

			require.Len(t, argv, 12)
			body := argv[len(argv)-1]
			assert.Contains(t, body, hostile)
			assert.Equal(t, "--", argv[len(argv)-3])

			for i, a := range argv {
				if i == len(argv)-1 {
					continue
				}
				assert.NotContains(t, a, hostile)
			}
		})
	}
}

// writeFakeRunuserScript writes a stand-in for runuser(1) into dir and
// returns dir so it can be prepended to PATH. The script never actually
// switches users (the test does not run as root); it records every argv it
// receives -- one line per element, calls separated by a marker line -- to
// $DUMP_FILE, then exits 0, unless its own argv contains "zenity", in which
// case it exits with $DIALOG_EXIT (default 0) to simulate the dialog's
// approve/deny/timeout result. If $DIALOG_GATE is set, the dialog stays open
// until that file exists.
func writeFakeRunuserScript(t *testing.T, dir string) string {
	t.Helper()

	script := "#!/bin/sh\n" +
		"{\n" +
		"  for a in \"$@\"; do printf '%s\\n' \"$a\"; done\n" +
		"  printf -- '---CALL---\\n'\n" +
		"} >> \"$DUMP_FILE\"\n" +
		"case \"$*\" in\n" +
		"  *zenity*)\n" +
		"    while [ -n \"$DIALOG_GATE\" ] && [ ! -e \"$DIALOG_GATE\" ]; do sleep 0.02; done\n" +
		"    exit \"${DIALOG_EXIT:-0}\" ;;\n" +
		"esac\n" +
		"exit 0\n"

	path := filepath.Join(dir, "runuser")
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))
	return dir
}

// readCalls returns the argv of each finished call recorded in dumpFile (see
// writeFakeRunuserScript). The stand-in writes a record line by line, so what
// follows the last marker line is still being written and is not a call yet. A
// file that cannot be read has no calls.
func readCalls(dumpFile string) [][]string {
	data, err := os.ReadFile(dumpFile)
	if err != nil {
		return nil
	}
	blocks := strings.Split(string(data), "---CALL---\n")
	var calls [][]string
	for _, b := range blocks[:len(blocks)-1] {
		b = strings.TrimSuffix(b, "\n")
		if b == "" {
			continue
		}
		calls = append(calls, strings.Split(b, "\n"))
	}
	return calls
}

// TestReadCalls_OnlyFinishedRecords reads dump files the stand-in is still
// writing: a record counts only once its marker line is complete.
func TestReadCalls_OnlyFinishedRecords(t *testing.T) {
	finished := []string{"-u", "alice", "--", "env"}
	tests := []struct {
		name string
		dump string
		want [][]string
	}{
		{"empty file", "", nil},
		{"unfinished record", "-u\nalice\n", nil},
		{"unfinished marker line", "-u\nalice\n---CALL---", nil},
		{"finished record", "-u\nalice\n--\nenv\n---CALL---\n", [][]string{finished}},
		{"finished and unfinished record", "-u\nalice\n--\nenv\n---CALL---\n-u\nbob\n", [][]string{finished}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dumpFile := filepath.Join(t.TempDir(), "dump.txt")
			require.NoError(t, os.WriteFile(dumpFile, []byte(tt.dump), 0o600))
			assert.Equal(t, tt.want, readCalls(dumpFile))
		})
	}
}

// waitForCalls polls dumpFile until it contains at least want finished calls
// (see readCalls) and returns each call's argv.
func waitForCalls(t *testing.T, dumpFile string, want int) [][]string {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	var calls [][]string
	for time.Now().Before(deadline) {
		calls = readCalls(dumpFile)
		if len(calls) >= want {
			return calls
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d fake-runuser calls, got %d", want, len(calls))
	return nil
}

// notifierFunc is a notifier made of one function.
type notifierFunc func(*notify.TouchRequest) error

func (f notifierFunc) NotifyTouchRequired(req *notify.TouchRequest) error { return f(req) }
func (f notifierFunc) Close() error                                       { return nil }

// messageSignal is a log handler that passes on each message.
type messageSignal struct {
	slog.Handler
	messages chan string
}

func (h *messageSignal) Enabled(context.Context, slog.Level) bool { return true }
func (h *messageSignal) Handle(_ context.Context, record slog.Record) error {
	h.messages <- record.Message
	return nil
}

// newSudoDialogHandler returns a presence handler whose requests raise the sudo
// dialog, run by the fake runuser. The dialog ends with the given exit code.
// If later is not nil, only the first request raises the dialog, and each one
// after it goes to later.
func newSudoDialogHandler(t *testing.T, exit string, later notify.Notifier) (h *presence.SocketHandler, dumpFile string, messages <-chan string) {
	t.Helper()
	dir := t.TempDir()
	writeFakeRunuserScript(t, dir)
	dumpFile = filepath.Join(dir, "dump.txt")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DUMP_FILE", dumpFile)
	t.Setenv("DIALOG_EXIT", exit)

	log := &messageSignal{Handler: slog.DiscardHandler, messages: make(chan string, 8)}
	h, err := presence.NewSocketHandlerWith(func(h *presence.SocketHandler) (notify.Notifier, error) {
		dialog := newSudoDialogNotifier("alice", h, 30*time.Second, slog.New(log))
		if later == nil {
			return dialog, nil
		}
		var raised atomic.Bool
		return notifierFunc(func(req *notify.TouchRequest) error {
			if raised.Swap(true) {
				return later.NotifyTouchRequired(req)
			}
			return dialog.NotifyTouchRequired(req)
		}), nil
	}, discardLogger())
	require.NoError(t, err)
	return h, dumpFile, log.messages
}

// startSudoRequest starts a presence request of a hostile caller and returns
// the channel that carries the error it ends with.
func startSudoRequest(t *testing.T, h *presence.SocketHandler) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := h.RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
			Operation: "register", RPID: "example.com", UserName: `bob'; rm -rf / #`, Timeout: time.Hour,
		})
		done <- err
	}()
	return done
}

func awaitMessage(t *testing.T, messages <-chan string, want string) {
	t.Helper()
	select {
	case got := <-messages:
		require.Contains(t, got, want)
	case <-time.After(touchTestLimit):
		t.Fatalf("no log message %q", want)
	}
}

func TestSudoDialogNotifier_ApprovedAnswersItsRequest(t *testing.T) {
	h, dumpFile, _ := newSudoDialogHandler(t, "0", nil)

	require.NoError(t, awaitPresence(t, startSudoRequest(t, h)))

	// The zenity dialog, run as alice, is the only command: the approval
	// itself goes straight to the handler.
	calls := waitForCalls(t, dumpFile, 1)
	require.Len(t, calls, 1)
	require.GreaterOrEqual(t, len(calls[0]), 6, "argv: %q", calls[0])
	assert.Equal(t, []string{"-u", "alice", "--", "env", "DISPLAY=:0", "zenity"}, calls[0][:6])
}

func TestSudoDialogNotifier_DeniedApprovesNothing(t *testing.T) {
	h, dumpFile, messages := newSudoDialogHandler(t, "1", nil) // zenity's --cancel-label exit code

	done := startSudoRequest(t, h)
	awaitMessage(t, messages, "denied")

	assert.True(t, h.HasPending(), "a denied dialog must not approve its request")
	assert.Len(t, waitForCalls(t, dumpFile, 1), 1)
	require.True(t, h.Deny())
	require.ErrorIs(t, awaitPresence(t, done), authenticator.ErrUserPresenceDenied)
}

// TestSudoDialogNotifier_StaleApprovalIsRefused approves the dialog of a
// request that was settled while the dialog was open. The request waiting by
// then is not approved.
func TestSudoDialogNotifier_StaleApprovalIsRefused(t *testing.T) {
	// The second request raises no dialog, so only the first one's can answer.
	raised := make(chan struct{}, 1)
	h, dumpFile, messages := newSudoDialogHandler(t, "0",
		notifierFunc(func(*notify.TouchRequest) error { raised <- struct{}{}; return nil }))
	gate := filepath.Join(t.TempDir(), "gate")
	t.Setenv("DIALOG_GATE", gate)

	first := startSudoRequest(t, h)
	waitForCalls(t, dumpFile, 1)
	require.True(t, h.Deny())
	require.ErrorIs(t, awaitPresence(t, first), authenticator.ErrUserPresenceDenied)

	second := startSudoRequest(t, h)
	<-raised

	require.NoError(t, os.WriteFile(gate, nil, 0o600))
	awaitMessage(t, messages, "too late")
	require.True(t, h.HasPending(), "the dialog of the first request answered the second")
	require.True(t, h.Deny())
	require.ErrorIs(t, awaitPresence(t, second), authenticator.ErrUserPresenceDenied)
}

// TestSudoDialogNotifier_SettledRequestShowsNoDialog raises the notifier for a
// prompt whose request is already gone.
func TestSudoDialogNotifier_SettledRequestShowsNoDialog(t *testing.T) {
	log := &messageSignal{Handler: slog.DiscardHandler, messages: make(chan string, 1)}
	n := newSudoDialogNotifier("alice", presence.NewSocketHandler(nil, discardLogger()), 30*time.Second, slog.New(log))
	require.NoError(t, n.NotifyTouchRequired(&notify.TouchRequest{Operation: "register", RPID: "example.com"}))
	awaitMessage(t, log.messages, "no dialog shown")
}

func TestSudoDialogNotifier_NotifyAfterClose(t *testing.T) {
	n := newSudoDialogNotifier("alice", presence.NewSocketHandler(nil, discardLogger()), 30*time.Second, slog.Default())
	require.NoError(t, n.Close())
	require.NoError(t, n.Close()) // idempotent

	err := n.NotifyTouchRequired(&notify.TouchRequest{Operation: "register", RPID: "example.com"})
	require.Error(t, err)
	assert.ErrorIs(t, err, notify.ErrNotifierClosed)
}

func TestSudoPassiveNotifier_RunsNotifySend(t *testing.T) {
	dir := t.TempDir()
	writeFakeRunuserScript(t, dir)
	dumpFile := filepath.Join(dir, "dump.txt")

	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DUMP_FILE", dumpFile)

	n := newSudoPassiveNotifier("alice", "1000", slog.Default())
	req := &notify.TouchRequest{Operation: "authenticate", RPID: "example.com", UserName: `bob"; rm -rf / #`}
	require.NoError(t, n.NotifyTouchRequired(req))

	calls := waitForCalls(t, dumpFile, 1)
	require.GreaterOrEqual(t, len(calls[0]), 6, "argv: %q", calls[0])
	assert.Equal(t, []string{"-u", "alice", "--", "env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "notify-send"}, calls[0][:6])
}

func TestSudoPassiveNotifier_NotifyAfterClose(t *testing.T) {
	n := newSudoPassiveNotifier("alice", "1000", slog.Default())
	require.NoError(t, n.Close())
	require.NoError(t, n.Close()) // idempotent

	err := n.NotifyTouchRequired(&notify.TouchRequest{Operation: "authenticate", RPID: "example.com"})
	require.Error(t, err)
	assert.ErrorIs(t, err, notify.ErrNotifierClosed)
}
