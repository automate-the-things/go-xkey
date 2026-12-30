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

package notify

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// processState returns the state letter and the parent PID of a process, or
// "" when there is no such process.
func processState(t *testing.T, pid int) (string, int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", 0
	}
	stat := string(data)
	fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:])
	require.GreaterOrEqual(t, len(fields), 2, "stat of process %d: %q", pid, stat)
	ppid, err := strconv.Atoi(fields[1])
	require.NoError(t, err)
	return fields[0], ppid
}

// processEnded reports whether the process can run no more. A process whose
// new parent has not waited for it yet is a zombie, and that counts as ended.
func processEnded(t *testing.T, pid int) bool {
	t.Helper()
	state, _ := processState(t, pid)
	return state == "" || state == "Z" || state == "X"
}

// readPID waits for the PID that a command writes to path, and kills that
// process at the end of a test that left it running.
func readPID(t *testing.T, path string) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(string(waitForNonEmptyFile(t, path, 30*time.Second))))
	require.NoError(t, err)
	t.Cleanup(func() {
		if !processEnded(t, pid) {
			assert.NoError(t, syscall.Kill(pid, syscall.SIGKILL))
		}
	})
	return pid
}

// pollEnded waits until the process has ended or limit is over, and reports
// whether it ended.
func pollEnded(t *testing.T, pid int, limit time.Duration) bool {
	t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if processEnded(t, pid) {
			return true
		}
	}
	return processEnded(t, pid)
}

// TestCommandNotifier_CloseKillsProgramOfShell pins that Close ends a program
// that the command's shell runs in the foreground, and not only the shell.
func TestCommandNotifier_CloseKillsProgramOfShell(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	n, err := NewCommandNotifier(
		`sh -c 'echo $$ > "$0.shell"; sh -c "echo \$\$ > \"\$0\"; exec sleep 60" "$0"; :' `+path, slog.Default())
	require.NoError(t, err)
	require.NoError(t, n.NotifyTouchRequired(&TouchRequest{Operation: "register"}))

	shell := readPID(t, path+".shell")
	program := readPID(t, path)
	_, parent := processState(t, program)
	require.Equal(t, shell, parent, "the shell must be the parent of the program")

	require.NoError(t, n.Close())

	assert.True(t, processEnded(t, shell), "the shell is still there after Close")
	assert.True(t, pollEnded(t, program, 10*time.Second), "the program of the shell outlives Close")
}

// TestCommandNotifier_CloseSparesEndedCommand pins that Close leaves alone
// what a command that ended by itself left running in the background.
func TestCommandNotifier_CloseSparesEndedCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	n, err := NewCommandNotifier(`sh -c 'sleep 60 & echo $! > "$0"' `+path, slog.Default())
	require.NoError(t, err)
	require.NoError(t, n.NotifyTouchRequired(&TouchRequest{Operation: "register"}))
	background := readPID(t, path)
	n.running.Wait()

	require.NoError(t, n.Close())

	assert.False(t, pollEnded(t, background, 200*time.Millisecond),
		"Close killed what an ended command left in the background")
}
