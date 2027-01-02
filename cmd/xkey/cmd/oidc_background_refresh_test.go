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
	"errors"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

// These tests cover the refusals that happen before a background refresh
// worker is spawned, and the replacement of a worker that already runs. A
// refusal must leave no worker behind, so none of them reaches the spawn.

// writeOwnPID records the test process as the running worker for pidFile.
func writeOwnPID(t *testing.T, pidFile string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(pidFile), 0700))
	require.NoError(t, os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0600))
}

// writeBlocker creates a regular file at path, so that nothing can be
// created beneath it.
func writeBlocker(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte("a file, not a directory"), 0600))
}

// storeHolding returns a token store of its own that holds session.
func storeHolding(t *testing.T, session oidcSession) *oidcCLITokenStore {
	t.Helper()
	store := newFileOIDCStore(t)
	token := mustOIDCStoredToken(t, "", session.issuer, session.clientID, "access", "refresh", "", time.Now().Add(time.Hour), nil)
	defer token.Destroy()
	token.SessionID = session.id
	require.NoError(t, store.Save(token))
	return store
}

func startOIDCRefresh(t *testing.T, tokenStore, logFile string) (string, error) {
	t.Helper()
	return startNamedOIDCRefresh(t, "corp", tokenStore, logFile)
}

// startNamedOIDCRefresh starts the worker of a login with the provider name.
func startNamedOIDCRefresh(t *testing.T, name, tokenStore, logFile string) (string, error) {
	t.Helper()
	session := oidcSession{issuer: "https://idp.example.com", clientID: "client"}
	var out bytes.Buffer
	err := startBackgroundRefresh(&out, oidcBackgroundRefresh{
		name:          name,
		session:       session,
		store:         storeHolding(t, session),
		tokenEndpoint: "https://idp.example.com/token",
		tokenStore:    tokenStore,
		tokenStoreSet: tokenStore != defaultOIDCTokenStorePath,
		logFile:       logFile,
		autoRefresh:   60,
	})
	return out.String(), err
}

// startOldWorker starts a process that carries the arguments of the worker
// named name of tokenStore, records it in pidFile and returns the channel its
// exit goes to. setup is shell code the process runs first.
func startOldWorker(t *testing.T, pidFile, tokenStore, name, setup string) (pid int, exited <-chan error) {
	t.Helper()
	return startWorkerProcess(t, withShellAsWorker(t), pidFile, setup,
		"oidc", "login", "--background-worker", "--provider-name", name, "--token-store", tokenStore)
}

// withShellAsWorker makes the shell the program a worker is expected to run,
// and returns its path.
func withShellAsWorker(t *testing.T) string {
	t.Helper()
	shell, err := exec.LookPath("sh")
	require.NoError(t, err)
	shell, err = filepath.EvalSymlinks(shell)
	require.NoError(t, err)
	previous := workerExecutable
	workerExecutable = func() (string, error) { return shell, nil }
	t.Cleanup(func() { workerExecutable = previous })
	return shell
}

// waitForArguments waits until the system shows the arguments of the started
// process cmd. For a moment after the start its command line is empty, and a
// login cannot tell then that the process is a worker.
func waitForArguments(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	path := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/cmdline"
	want := strings.Join(cmd.Args, "\x00") + "\x00"
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err == nil && string(data) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s does not show the arguments of the process: got %q, want %q, error %v", path, data, want, err)
		}
		time.Sleep(time.Millisecond)
	}
}

// startWorkerProcess runs shell with exactly args, the first of which names
// the script it runs in a directory of its own, records the process in
// pidFile and returns the channel its exit goes to.
func startWorkerProcess(t *testing.T, shell, pidFile, setup string, args ...string) (pid int, exited <-chan error) {
	t.Helper()
	old := exec.Command(shell, args...)
	old.Dir = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(old.Dir, args[0]), []byte(setup+"while :; do sleep 0.05; done\n"), 0600))
	require.NoError(t, old.Start())
	ended, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		ended <- old.Wait()
	}()
	t.Cleanup(func() {
		if err := old.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("kill the old worker: %v", err)
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("the old worker (PID %d) still runs after it was killed", old.Process.Pid)
		}
	})
	waitForArguments(t, old)
	require.NoError(t, os.MkdirAll(filepath.Dir(pidFile), 0700))
	require.NoError(t, os.WriteFile(pidFile, []byte(strconv.Itoa(old.Process.Pid)), 0600))
	return old.Process.Pid, ended
}

// longStandInWorker makes a background login start a process that runs until
// the test ends, and returns the PID of the last one started.
func longStandInWorker(t *testing.T) func() int {
	t.Helper()
	workers := runningWorkers(t)
	return func() int {
		t.Helper()
		started := workers()
		require.NotEmpty(t, started, "a new worker must start")
		return started[len(started)-1].Process.Pid
	}
}

// TestStartBackgroundRefresh_ReplacesTheRunningWorker proves that the worker
// of a new login takes the place of the one that runs under its name: the old
// one is stopped and the PID file names the new one.
func TestStartBackgroundRefresh_ReplacesTheRunningWorker(t *testing.T) {
	newPID := longStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pidFile := getPIDFile(tokenStore, "corp")
	oldPID, exited := startOldWorker(t, pidFile, tokenStore, "corp", "")

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "logs", "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")
	assert.Contains(t, out, "Background refresh started for 'corp'")

	var exitErr *exec.ExitError
	select {
	case err := <-exited:
		require.ErrorAs(t, err, &exitErr)
	case <-time.After(10 * time.Second):
		t.Fatalf("the worker of the previous login (PID %d) still runs: the login did not stop it", oldPID)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	assert.Equal(t, syscall.SIGTERM, status.Signal())
	pid, running := isProcessRunning(pidFile)
	assert.True(t, running)
	assert.Equal(t, newPID(), pid)
}

// A worker in the middle of a request does not exit at once. The new worker
// starts all the same, and the output says that the old one still ends.
func TestStartBackgroundRefresh_DoesNotWaitForABusyWorker(t *testing.T) {
	newPID := longStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pidFile := getPIDFile(tokenStore, "corp")
	ready := filepath.Join(dir, "ready")
	oldPID, _ := startOldWorker(t, pidFile, tokenStore, "corp", "trap '' TERM; : > '"+ready+"'; ")
	require.Eventually(t, func() bool {
		_, err := os.Stat(ready)
		return err == nil
	}, 10*time.Second, 10*time.Millisecond)

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "logs", "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "The worker of the previous login (PID "+strconv.Itoa(oldPID)+") stops after its current refresh")
	pid, running := isProcessRunning(pidFile)
	assert.True(t, running)
	assert.Equal(t, newPID(), pid)
}

// TestStartBackgroundRefresh_LeavesAnotherProcessAlone proves that a PID file
// left behind, whose PID now belongs to a process that is not the worker of
// that name, neither stops that process nor keeps a new worker from starting.
func TestStartBackgroundRefresh_LeavesAnotherProcessAlone(t *testing.T) {
	newPID := longStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pidFile := getPIDFile(tokenStore, "corp")
	_, exited := startOldWorker(t, pidFile, tokenStore, "another", "")

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "logs", "refresh.log"))
	require.NoError(t, err)
	assert.NotContains(t, out, "previous login")
	select {
	case err := <-exited:
		t.Fatalf("the process was stopped: %v", err)
	default:
	}
	pid, running := isProcessRunning(pidFile)
	assert.True(t, running)
	assert.Equal(t, newPID(), pid)
}

// runningWorkers makes each background login start a process that carries the
// worker's whole command line, as `<shell> oidc login ...`, and runs until it
// is stopped. started returns those that were started, in order, once the
// system has shown their arguments.
func runningWorkers(t *testing.T) (started func() []*exec.Cmd) {
	t.Helper()
	shell := withShellAsWorker(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "oidc"), []byte("while :; do sleep 0.05; done\n"), 0600))
	var mu sync.Mutex
	var workers []*exec.Cmd
	withWorkerCommand(t, func(args ...string) (*exec.Cmd, error) {
		mu.Lock()
		defer mu.Unlock()
		worker := exec.Command(shell, args...)
		worker.Dir = dir
		workers = append(workers, worker)
		return worker, nil
	})
	running := func() []*exec.Cmd {
		mu.Lock()
		defer mu.Unlock()
		return slices.DeleteFunc(slices.Clone(workers), func(worker *exec.Cmd) bool { return worker.Process == nil })
	}
	t.Cleanup(func() {
		for _, worker := range running() {
			if err := worker.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("kill a worker: %v", err)
			}
		}
	})
	shown := 0
	return func() []*exec.Cmd {
		t.Helper()
		workers := running()
		for ; shown < len(workers); shown++ {
			waitForArguments(t, workers[shown])
		}
		return workers
	}
}

// waitForFile waits until path exists.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := os.Stat(path)
		return err == nil
	}, 20*time.Second, 10*time.Millisecond, path)
}

// TestOIDCLogin_ALateLoginLeavesTheNewerWorker holds one login back after it
// stored its tokens until a second login of the same provider has started its
// worker. The first then starts no worker and stops none.
func TestOIDCLogin_ALateLoginLeavesTheNewerWorker(t *testing.T) {
	workers := runningWorkers(t)
	idp, _, _ := newHeldOIDCTestIdP(t, 0)
	dir := t.TempDir()
	stored, proceed := filepath.Join(dir, "stored"), filepath.Join(dir, "proceed")
	flags := map[string]string{"provider": "corp", "auto-refresh": "60", "background": "true"}

	late, store := oidcFlowCmd(t, flags)
	setOIDCFlags(t, late, map[string]string{
		"exec": ": > '" + stored + "'; while [ ! -e '" + proceed + "' ]; do sleep 0.02; done",
	})
	newer, _ := oidcFlowCmd(t, flags)
	setOIDCFlags(t, newer, map[string]string{"token-store": store, "redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/callback"})
	addStandardProvider(t, store, map[string]string{
		"name": "corp", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
		"redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/callback",
	})

	lateFlow := completeOIDCLogin(t, late, idp)
	released := false
	release := func() {
		if !released {
			released = true
			writeBlocker(t, proceed)
		}
	}
	defer release()
	waitForFile(t, stored)
	require.NoError(t, completeOIDCLogin(t, newer, idp).result(t))
	require.Len(t, workers(), 1)
	newerPID := workers()[0].Process.Pid

	release()
	require.NoError(t, lateFlow.result(t))
	assert.Len(t, workers(), 1, "the late login starts no worker")
	pid, running := isProcessRunning(getPIDFile(store, "corp"))
	assert.True(t, running, "the newer login's worker still runs")
	assert.Equal(t, newerPID, pid, "the PID file names the newer login's worker")
	assert.NotContains(t, lateFlow.out.String(), "Background refresh started")
	assert.Contains(t, lateFlow.out.String(), "No background refresh started for 'corp'")
}

// TestStartBackgroundRefresh_WaitsForTheLock proves that a login replaces
// nothing while another command holds the lock of its worker, and that it
// looks at the stored session only once it has the lock.
func TestStartBackgroundRefresh_WaitsForTheLock(t *testing.T) {
	workers := runningWorkers(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pidFile := getPIDFile(tokenStore, "corp")
	require.NoError(t, os.MkdirAll(filepath.Dir(pidFile), 0700))
	release, err := lockWorkerPIDFile(pidFile, os.O_CREATE)
	require.NoError(t, err)

	session := oidcSession{issuer: "https://idp.example.com", clientID: "client", id: "session-1"}
	store := storeHolding(t, session)
	done := make(chan error, 1)
	go func() {
		done <- startBackgroundRefresh(&bytes.Buffer{}, oidcBackgroundRefresh{
			name: "corp", session: session, store: store, tokenStore: tokenStore, tokenStoreSet: true,
			tokenEndpoint: "https://idp.example.com/token", logFile: filepath.Join(dir, "refresh.log"), autoRefresh: 60,
		})
	}()
	select {
	case err := <-done:
		t.Errorf("the login did not wait: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	_, err = store.Clear()
	require.NoError(t, err)
	release()
	require.NoError(t, <-done)
	assert.Empty(t, workers(), "a login whose session is gone starts no worker")
	assert.NoFileExists(t, pidFile)
}

// copyOfShell copies shell to a path of its own and returns that.
func copyOfShell(t *testing.T, shell string) string {
	t.Helper()
	program, err := os.ReadFile(shell)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "xkey")
	require.NoError(t, os.WriteFile(path, program, 0700))
	return path
}

// TestStartBackgroundRefresh_StopsOnlyItsOwnKindOfWorker proves that the PID
// file alone stops nothing: the process must be this program's `oidc login`
// worker for the same provider and token store.
func TestStartBackgroundRefresh_StopsOnlyItsOwnKindOfWorker(t *testing.T) {
	tests := []struct {
		name  string
		args  func(tokenStore string) []string
		other bool // the process runs another program
	}{
		{name: "another program", other: true, args: func(store string) []string {
			return []string{"oidc", "login", "--background-worker", "--provider-name", "corp", "--token-store", store}
		}},
		{name: "AWS worker", args: func(string) []string {
			return []string{"oidc", "aws", "--background-worker", "--region", "us-east-1", "--provider-name", "corp"}
		}},
		{name: "another command", args: func(store string) []string {
			return []string{"login", "oidc", "--background-worker", "--provider-name", "corp", "--token-store", store}
		}},
		{name: "another token store", args: func(store string) []string {
			return []string{"oidc", "login", "--background-worker", "--provider-name", "corp", "--token-store", store + "-2"}
		}},
		{name: "the default token store", args: func(string) []string {
			return []string{"oidc", "login", "--background-worker", "--provider-name", "corp"}
		}},
		{name: "a login that is no worker", args: func(store string) []string {
			return []string{"oidc", "login", "--exec", "--background-worker", "--provider-name", "corp", "--token-store", store}
		}},
		{name: "the name as another flag's value", args: func(store string) []string {
			return []string{"oidc", "login", "--background-worker", "--provider-name", "other", "--token-store", store,
				"--exec", "--provider-name", "--log-file", "corp"}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newPID := longStandInWorker(t)
			dir := t.TempDir()
			tokenStore := filepath.Join(dir, "tokens")
			pidFile := getPIDFile(tokenStore, "corp")
			shell := withShellAsWorker(t)
			if tt.other {
				shell = copyOfShell(t, shell)
			}
			oldPID, exited := startWorkerProcess(t, shell, pidFile, "", tt.args(tokenStore)...)

			out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
			require.NoError(t, err)
			assert.NotContains(t, out, "previous login")
			assert.NotEqual(t, oldPID, newPID())
			select {
			case err := <-exited:
				t.Errorf("the process was stopped: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

// TestStartBackgroundRefresh_StopsAWorkerOfAReplacedProgram proves that the
// worker an upgrade left running, whose program file is gone, is stopped.
func TestStartBackgroundRefresh_StopsAWorkerOfAReplacedProgram(t *testing.T) {
	longStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	program := copyOfShell(t, withShellAsWorker(t))
	workerExecutable = func() (string, error) { return program, nil }
	oldPID, _ := startWorkerProcess(t, program, getPIDFile(tokenStore, "corp"), "",
		"oidc", "login", "--background-worker", "--provider-name", "corp", "--token-store", tokenStore)
	require.NoError(t, os.Remove(program))

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")
}

// TestStartBackgroundRefresh_StopsAWorkerWithARelativeStore proves that a
// relative --token-store is the one in the worker's own directory.
func TestStartBackgroundRefresh_StopsAWorkerWithARelativeStore(t *testing.T) {
	longStandInWorker(t)
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "old.pid")
	oldPID, _ := startOldWorker(t, pidFile, "tokens", "corp", "")
	cwd, err := os.Readlink("/proc/" + strconv.Itoa(oldPID) + "/cwd")
	require.NoError(t, err)
	tokenStore := filepath.Join(cwd, "tokens")
	require.NoError(t, os.MkdirAll(filepath.Dir(getPIDFile(tokenStore, "corp")), 0700))
	require.NoError(t, os.Rename(pidFile, getPIDFile(tokenStore, "corp")))

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")
}

// commandLineEmptyFor makes the first reads of a process's command line find
// it empty, as Linux shows it for a moment after the process has started.
func commandLineEmptyFor(t *testing.T, reads int) {
	t.Helper()
	previous := readCommandLine
	readCommandLine = func(proc string) ([]byte, error) {
		if reads > 0 {
			reads--
			return nil, nil
		}
		return previous(proc)
	}
	t.Cleanup(func() { readCommandLine = previous })
}

// TestStartBackgroundRefresh_StopsAWorkerThatJustStarted proves that a login
// right after another one stops the worker of that login, although the system
// does not show the worker's arguments yet.
func TestStartBackgroundRefresh_StopsAWorkerThatJustStarted(t *testing.T) {
	newPID := longStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pidFile := getPIDFile(tokenStore, "corp")
	oldPID, _ := startOldWorker(t, pidFile, tokenStore, "corp", "")
	commandLineEmptyFor(t, 3)

	out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")
	pid, running := isProcessRunning(pidFile)
	assert.True(t, running)
	assert.Equal(t, newPID(), pid)
}

// TestOIDCStop_LeavesAJustStartedWorkerOfAnotherStore proves that a stop does
// not take the worker of another store for its own while the system does not
// show the worker's arguments yet.
func TestOIDCStop_LeavesAJustStartedWorkerOfAnotherStore(t *testing.T) {
	stores := storesInOneDirectory(t)
	_, exited := startOldWorker(t, filepath.Join(getPIDDir(stores[1]), "corp.pid"), stores[1], "corp", "")
	commandLineEmptyFor(t, 3)

	cmd, _ := storeCommand(t, stores[2])
	assert.ErrorContains(t, runOIDCStop(cmd, []string{"corp"}), "no running process for 'corp'")
	select {
	case err := <-exited:
		t.Errorf("the worker was stopped: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestOIDCStop_ALoginMeanwhileDoesNotSwapTheWorker proves that a stop ends the
// worker it chose: while it looks at the worker, a login of the default store
// wants to move that worker to its own PID file and to write its own PID into
// the shared one.
func TestOIDCStop_ALoginMeanwhileDoesNotSwapTheWorker(t *testing.T) {
	workers := runningWorkers(t)
	stores := storesInOneDirectory(t)
	oldPID, exited := startOldWorker(t, filepath.Join(getPIDDir(stores[1]), "corp.pid"), stores[1], "corp", "")

	login := make(chan error, 1)
	var once sync.Once
	previous := readCommandLine
	readCommandLine = func(proc string) ([]byte, error) {
		once.Do(func() {
			go func() {
				_, err := startOIDCRefresh(t, stores[0], filepath.Join(t.TempDir(), "refresh.log"))
				login <- err
			}()
			// Time for the login to finish, if nothing holds it back.
			select {
			case err := <-login:
				login <- err
			case <-time.After(time.Second):
			}
		})
		return previous(proc)
	}
	t.Cleanup(func() { readCommandLine = previous })

	cmd, out := storeCommand(t, stores[1])
	require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
	require.NoError(t, <-login)
	assert.Contains(t, out.String(), "(PID "+strconv.Itoa(oldPID)+")")
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Errorf("the worker of the store (PID %d) still runs", oldPID)
	}
	require.Len(t, workers(), 1)
	assert.Contains(t, statusOfStore(t, stores[0]), pidLine(workers()[0].Process.Pid), "the login's worker runs on")
}

// TestReadLoginWorker_GivesUpOnAnEmptyCommandLine proves that the wait for the
// arguments of a process ends: one that never shows any is not a worker.
func TestReadLoginWorker_GivesUpOnAnEmptyCommandLine(t *testing.T) {
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	pid, _ := startOldWorker(t, filepath.Join(dir, "corp.pid"), tokenStore, "corp", "")
	_, ok := readLoginWorker(pid)
	require.True(t, ok)
	commandLineEmptyFor(t, math.MaxInt)

	_, ok = readLoginWorker(pid)
	assert.False(t, ok)
}

// storeCommand returns a command whose --token-store is tokenStore, not set
// for the default one, and the buffer it prints to.
func storeCommand(t *testing.T, tokenStore string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd, out := &cobra.Command{Use: "oidc-test"}, &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.Flags().String("token-store", defaultOIDCTokenStorePath, "")
	cmd.Flags().Bool("all", false, "")
	if tokenStore != defaultOIDCTokenStorePath {
		require.NoError(t, cmd.Flags().Set("token-store", tokenStore))
	}
	return cmd, out
}

// statusOfStore returns what `oidc status` prints for tokenStore.
func statusOfStore(t *testing.T, tokenStore string) string {
	t.Helper()
	cmd, out := storeCommand(t, tokenStore)
	require.NoError(t, runOIDCStatus(cmd, nil))
	return out.String()
}

// pidLine is the line of `oidc status` that names process pid.
func pidLine(pid int) string { return "  PID:          " + strconv.Itoa(pid) + "\n" }

// storesInOneDirectory returns three token stores whose files are in the same
// directory. The first is the default one, which no --token-store names.
func storesInOneDirectory(t *testing.T) (stores []string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XKEY_HOME", filepath.Join(home, ".xkey"))
	return []string{defaultOIDCTokenStorePath, filepath.Join(home, ".xkey", "work"), filepath.Join(home, ".xkey", "tokens")}
}

// TestBackgroundWorkers_StoresInOneDirectoryStayApart proves that each token
// store has its own worker for a provider: status lists it, and a stop ends
// it, for that store only.
func TestBackgroundWorkers_StoresInOneDirectoryStayApart(t *testing.T) {
	workers := runningWorkers(t)
	stores := storesInOneDirectory(t)
	for _, store := range stores {
		_, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
		require.NoError(t, err)
	}
	started := workers()
	require.Len(t, started, len(stores))

	for i, store := range stores {
		status := statusOfStore(t, store)
		assert.Contains(t, status, "Background Refresh Processes (1):", store)
		assert.Contains(t, status, pidLine(started[i].Process.Pid), store)
	}

	cmd, out := storeCommand(t, stores[1])
	require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
	assert.Contains(t, out.String(), "(PID "+strconv.Itoa(started[1].Process.Pid)+")")
	cmd, out = storeCommand(t, stores[2])
	require.NoError(t, cmd.Flags().Set("all", "true"))
	require.NoError(t, runOIDCStop(cmd, nil))
	assert.Contains(t, out.String(), "(PID "+strconv.Itoa(started[2].Process.Pid)+")")
	assert.Contains(t, out.String(), "Stopped 1 background refresh process(es).")

	assert.Contains(t, statusOfStore(t, stores[0]), pidLine(started[0].Process.Pid))
	assert.Contains(t, statusOfStore(t, stores[1]), "No background refresh processes running.")
	assert.Contains(t, statusOfStore(t, stores[2]), "No background refresh processes running.")
}

// namesOfTheDefaultStore returns the two names of a default store that is a
// plain directory: none, and its path. With apart, that directory is not
// beside the PID files of the default store.
func namesOfTheDefaultStore(t *testing.T, apart bool) (names []string) {
	t.Helper()
	stores := storesInOneDirectory(t)
	dir := filepath.Join(filepath.Dir(stores[1]), "data")
	if apart {
		dir = filepath.Join(t.TempDir(), "data")
		t.Setenv("XKEY_DATA_DIR", dir)
	}
	require.NoError(t, os.MkdirAll(dir, 0700))
	return []string{stores[0], dir}
}

// TestBackgroundWorkers_TheDefaultStoreByItsPathIsTheSame proves that a login
// without --token-store and one with the directory of the default store have
// one worker: each finds, replaces and stops the one of the other.
func TestBackgroundWorkers_TheDefaultStoreByItsPathIsTheSame(t *testing.T) {
	for _, apart := range []bool{false, true} {
		for first := range 2 {
			t.Run("apart "+strconv.FormatBool(apart)+", first "+strconv.Itoa(first), func(t *testing.T) {
				newPID := longStandInWorker(t)
				names := namesOfTheDefaultStore(t, apart)
				_, err := startOIDCRefresh(t, names[first], filepath.Join(t.TempDir(), "refresh.log"))
				require.NoError(t, err)
				oldPID := newPID()

				out, err := startOIDCRefresh(t, names[1-first], filepath.Join(t.TempDir(), "refresh.log"))
				require.NoError(t, err)
				assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")
				pid := newPID()
				for _, name := range names {
					status := statusOfStore(t, name)
					assert.Contains(t, status, "Background Refresh Processes (1):", name)
					assert.Contains(t, status, pidLine(pid), name)
				}
				cmd, stopped := storeCommand(t, names[first])
				require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
				assert.Contains(t, stopped.String(), "(PID "+strconv.Itoa(pid)+")")
			})
		}
	}
}

// TestBackgroundWorkers_TheBarrierIsNotItsDirectory proves that the default
// store and its directory are two stores once a barrier protects the first.
func TestBackgroundWorkers_TheBarrierIsNotItsDirectory(t *testing.T) {
	names := namesOfTheDefaultStore(t, false)
	standard, given := loginWorkerAt(names[0], "corp"), loginWorkerAt(names[1], "corp")
	assert.True(t, standard.sameStore(given))
	assert.True(t, given.sameStore(standard))

	home := filepath.Dir(filepath.Dir(names[1]))
	require.Equal(t, names[1], initTestOATHBarrier(t, home, "correct-horse-battery-staple"))
	assert.False(t, standard.sameStore(given))
	assert.False(t, given.sameStore(standard))
	assert.True(t, standard.sameStore(standard))
	assert.NotContains(t, standard.pidFiles(), given.pidFile())
}

// TestBackgroundWorkers_OfAnOlderVersionAreFound proves that a worker whose
// PID is in the file that all stores of a directory shared is still listed,
// stopped and replaced for its own store, and for no other one.
func TestBackgroundWorkers_OfAnOlderVersionAreFound(t *testing.T) {
	start := func(t *testing.T) (stores []string, pid int, exited <-chan error) {
		t.Helper()
		stores = storesInOneDirectory(t)
		pid, exited = startOldWorker(t, filepath.Join(getPIDDir(stores[1]), "corp.pid"), stores[1], "corp", "")
		return stores, pid, exited
	}
	stillRuns := func(t *testing.T, exited <-chan error) {
		t.Helper()
		select {
		case err := <-exited:
			t.Errorf("the worker was stopped: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}

	t.Run("status", func(t *testing.T) {
		stores, pid, _ := start(t)
		assert.Contains(t, statusOfStore(t, stores[1]), pidLine(pid))
		assert.NotContains(t, statusOfStore(t, stores[0]), pidLine(pid))
		assert.NotContains(t, statusOfStore(t, stores[2]), pidLine(pid))
	})
	t.Run("stop", func(t *testing.T) {
		stores, pid, exited := start(t)
		for _, other := range []string{stores[0], stores[2]} {
			cmd, _ := storeCommand(t, other)
			assert.ErrorContains(t, runOIDCStop(cmd, []string{"corp"}), "no running process for 'corp'")
		}
		stillRuns(t, exited)
		cmd, out := storeCommand(t, stores[1])
		require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
		assert.Contains(t, out.String(), "(PID "+strconv.Itoa(pid)+")")
	})
	t.Run("login to its store", func(t *testing.T) {
		stores, pid, _ := start(t)
		newPID := longStandInWorker(t)
		out, err := startOIDCRefresh(t, stores[1], filepath.Join(t.TempDir(), "refresh.log"))
		require.NoError(t, err)
		assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(pid)+")")
		status := statusOfStore(t, stores[1])
		assert.Contains(t, status, "Background Refresh Processes (1):")
		assert.Contains(t, status, pidLine(newPID()))
	})
	t.Run("login to the default store", func(t *testing.T) {
		stores, pid, exited := start(t)
		newPID := longStandInWorker(t)
		out, err := startOIDCRefresh(t, stores[0], filepath.Join(t.TempDir(), "refresh.log"))
		require.NoError(t, err)
		assert.NotContains(t, out, "previous login")
		stillRuns(t, exited)
		assert.Contains(t, statusOfStore(t, stores[0]), pidLine(newPID()))
		assert.Contains(t, statusOfStore(t, stores[1]), pidLine(pid))
	})
}

// assertStillRuns fails the test if the process whose exit goes to exited has
// ended.
func assertStillRuns(t *testing.T, exited <-chan error) {
	t.Helper()
	select {
	case err := <-exited:
		t.Errorf("the process was stopped: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
}

// assertEnds fails the test unless the process whose exit goes to exited ends.
func assertEnds(t *testing.T, exited <-chan error) {
	t.Helper()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Error("the process still runs")
	}
}

// TestBackgroundWorkers_AnUnknownProcessIsLeftAlone proves that no command
// signals a process it cannot identify as the worker, or takes its PID file:
// it names both instead. A login still gets a worker that can be found.
func TestBackgroundWorkers_AnUnknownProcessIsLeftAlone(t *testing.T) {
	workerArgs := []string{"oidc", "login", "--background-worker", "--provider-name", "corp"}
	kinds := []struct {
		name  string
		args  []string
		other bool // the process runs another program
	}{
		{name: "another program", args: workerArgs, other: true},
		{name: "another command", args: []string{"serve", "oidc"}},
	}
	places := []struct {
		name   string
		store  int // index in storesInOneDirectory
		shared bool
	}{
		{name: "default store", store: 0, shared: true},
		{name: "own file", store: 1},
		{name: "shared file", store: 1, shared: true},
	}
	for _, kind := range kinds {
		for _, place := range places {
			t.Run(kind.name+" in the "+place.name, func(t *testing.T) {
				newPID := longStandInWorker(t)
				shell := withShellAsWorker(t)
				if kind.other {
					shell = copyOfShell(t, shell)
				}
				store := storesInOneDirectory(t)[place.store]
				pidFile := getPIDFile(store, "corp")
				if place.shared {
					pidFile = filepath.Join(getPIDDir(store), "corp.pid")
				}
				pid, exited := startWorkerProcess(t, shell, pidFile, "", kind.args...)
				names := func(text string) {
					t.Helper()
					assert.Contains(t, text, "process "+strconv.Itoa(pid)+", which "+pidFile+" names, cannot be identified")
				}
				leftAlone := func() {
					t.Helper()
					assertStillRuns(t, exited)
					recorded, err := os.ReadFile(pidFile)
					require.NoError(t, err)
					assert.Equal(t, strconv.Itoa(pid), string(recorded))
				}

				status := statusOfStore(t, store)
				names(status)
				assert.Contains(t, status, "No background refresh processes running.")
				cmd, _ := storeCommand(t, store)
				err := runOIDCStop(cmd, []string{"corp"})
				require.ErrorContains(t, err, "no running process for 'corp'")
				names(err.Error())
				cmd, out := storeCommand(t, store)
				require.NoError(t, cmd.Flags().Set("all", "true"))
				require.NoError(t, runOIDCStop(cmd, nil))
				assert.Contains(t, out.String(), "No background refresh processes were running.")
				leftAlone()

				login, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
				require.NoError(t, err)
				names(login)
				leftAlone()
				status = statusOfStore(t, store)
				assert.Contains(t, status, "Background Refresh Processes (1):")
				assert.Contains(t, status, pidLine(newPID()))
				cmd, out = storeCommand(t, store)
				require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
				assert.Contains(t, out.String(), "(PID "+strconv.Itoa(newPID())+")")
				leftAlone()
			})
		}
	}
}

// TestBackgroundWorkers_OfAnotherProviderAreLeftAlone proves that a PID file
// whose PID now belongs to the worker of another provider stops nothing.
func TestBackgroundWorkers_OfAnotherProviderAreLeftAlone(t *testing.T) {
	store := storesInOneDirectory(t)[0]
	for name, args := range map[string][]string{
		"login": {"oidc", "login", "--background-worker", "--provider-name", "another"},
		"aws":   {"oidc", "aws", "--background-worker", "--region", "us-east-1", "--provider-name", "another"},
	} {
		t.Run(name, func(t *testing.T) {
			pid, exited := startWorkerProcess(t, withShellAsWorker(t), getPIDFile(store, "corp"), "", args...)
			assert.NotContains(t, statusOfStore(t, store), pidLine(pid))
			cmd, _ := storeCommand(t, store)
			assert.ErrorContains(t, runOIDCStop(cmd, []string{"corp"}), "no running process for 'corp'")
			assertStillRuns(t, exited)
		})
	}
}

// TestBackgroundWorkers_OfAnotherInstallationAreFound proves that a worker
// that an older version started from another directory is still listed,
// replaced and stopped.
func TestBackgroundWorkers_OfAnotherInstallationAreFound(t *testing.T) {
	longStandInWorker(t)
	shell := withShellAsWorker(t)
	older, current := copyOfShell(t, shell), copyOfShell(t, shell)
	workerExecutable = func() (string, error) { return current, nil }
	store := storesInOneDirectory(t)[1]
	start := func(t *testing.T) (pid int, exited <-chan error) {
		t.Helper()
		return startWorkerProcess(t, older, getPIDFile(store, "corp"), "",
			"oidc", "login", "--background-worker", "--provider-name", "corp", "--token-store", store)
	}

	pid, exited := start(t)
	assert.Contains(t, statusOfStore(t, store), pidLine(pid))
	cmd, _ := storeCommand(t, store)
	require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
	assertEnds(t, exited)

	pid, exited = start(t)
	out, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(pid)+")")
	assertEnds(t, exited)
}

// TestBackgroundWorkers_OfAWSAreFound proves that status and stop know a
// worker of `oidc aws` by its own arguments.
func TestBackgroundWorkers_OfAWSAreFound(t *testing.T) {
	storesInOneDirectory(t)
	for name, provider := range map[string]string{"aws-us-east-1": "", "work": "work"} {
		t.Run(name, func(t *testing.T) {
			pidFile := getAWSPIDFile("~/.xkey/aws-session", "us-east-1", provider)
			args := []string{"oidc", "aws", "--background-worker", "--region", "us-east-1"}
			if provider != "" {
				args = append(args, "--provider-name", provider)
			}
			pid, exited := startWorkerProcess(t, withShellAsWorker(t), pidFile, "", args...)
			assert.Contains(t, statusOfStore(t, defaultOIDCTokenStorePath), pidLine(pid))
			cmd, _ := storeCommand(t, defaultOIDCTokenStorePath)
			require.NoError(t, runOIDCStop(cmd, []string{name}))
			assertEnds(t, exited)
			assert.NoFileExists(t, pidFile)
		})
	}
}

// TestOIDCStop_NamesTheWorkersThatStillRun runs a worker in the main and in
// the spare PID file of one provider: the command that stops the first names
// the second and the command that stops it.
func TestOIDCStop_NamesTheWorkersThatStillRun(t *testing.T) {
	for i, store := range []string{"default", "given"} {
		t.Run(store, func(t *testing.T) {
			tokenStore := storesInOneDirectory(t)[i]
			files := loginWorkerAt(tokenStore, "corp").pidFiles()
			spare := files[slices.IndexFunc(files, func(file string) bool {
				return filepath.Base(filepath.Dir(file)) == sparePIDDir
			})]
			args := []string{"oidc", "login", "--background-worker", "--provider-name", "corp"}
			if tokenStore != defaultOIDCTokenStorePath {
				args = append(args, "--token-store", tokenStore)
			}
			_, firstExited := startWorkerProcess(t, withShellAsWorker(t), files[0], "", args...)
			second, secondExited := startWorkerProcess(t, withShellAsWorker(t), spare, "", args...)

			cmd, out := storeCommand(t, tokenStore)
			require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
			assertEnds(t, firstExited)
			command := "xkey oidc stop corp"
			if tokenStore != defaultOIDCTokenStorePath {
				command += " --token-store " + tokenStore
			}
			assert.Contains(t, out.String(), "'xkey oidc login' (PID "+strconv.Itoa(second)+") has the same name and still runs; stop it with: "+command+"\n")
			assertStillRuns(t, secondExited)

			cmd, out = storeCommand(t, tokenStore)
			require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
			assertEnds(t, secondExited)
			assert.NotContains(t, out.String(), "still runs")
		})
	}
}

// TestOIDCStop_AllNamesNoWorkerItStops runs the same two workers: both end,
// so the command names none as still running.
func TestOIDCStop_AllNamesNoWorkerItStops(t *testing.T) {
	tokenStore := storesInOneDirectory(t)[1]
	files := loginWorkerAt(tokenStore, "corp").pidFiles()
	_, firstExited := startOldWorker(t, files[0], tokenStore, "corp", "")
	_, secondExited := startOldWorker(t, filepath.Join(filepath.Dir(files[0]), sparePIDDir, "corp.pid"), tokenStore, "corp", "")

	cmd, out := storeCommand(t, tokenStore)
	require.NoError(t, cmd.Flags().Set("all", "true"))
	require.NoError(t, runOIDCStop(cmd, nil))
	assertEnds(t, firstExited)
	assertEnds(t, secondExited)
	assert.Contains(t, out.String(), "Stopped 2 background refresh process(es).")
	assert.NotContains(t, out.String(), "still runs")
}

// refusingStore refuses the first saves of refreshed tokens.
type refusingStore struct {
	xkms.StorageBackend
	refuse   int
	refused  int
	onRefuse func() // called for each refused save, when set
}

var errStoreFull = errors.New("no space left in the store")

func (s *refusingStore) CompareAndSwap(ctx context.Context, key string, expected, data []byte) (bool, []byte, error) {
	if s.refused < s.refuse {
		s.refused++
		if s.onRefuse != nil {
			s.onRefuse()
		}
		return false, nil, errStoreFull
	}
	return s.StorageBackend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, data)
}

// newRotatingIdP returns a provider that answers request n with access-n and
// refresh-n, and with an error for the request failing.
func newRotatingIdP(t *testing.T, failing int) *oidcTestIdP {
	t.Helper()
	idToken := signedTestIDToken(t, OIDCIDTokenClaims{Subject: "subject"})
	var count atomic.Int64
	return newOIDCTestIdP(t, func(w http.ResponseWriter) {
		n := int(count.Add(1))
		if n == failing {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		replyWithTokens(OIDCTokenResponse{
			AccessToken:  xkms.SecretBytes("access-" + strconv.Itoa(n)),
			RefreshToken: xkms.SecretBytes("refresh-" + strconv.Itoa(n)),
			IDToken:      xkms.SecretBytes(idToken),
			ExpiresIn:    600,
		})(w)
	})
}

// refreshRounds runs the refresh loop of session for a number of rounds and
// returns its log, the status it left and its error.
func refreshRounds(t *testing.T, idp *oidcTestIdP, session oidcSession, store *oidcCLITokenStore, execCmd string, rounds int) (log string, status *OIDCRefreshStatus, err error) {
	t.Helper()
	ticks, out := withRefreshTicks(t), &lockedBuffer{}
	path := filepath.Join(t.TempDir(), "tokens")
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- runAutoRefresh(idp.URL+"/token", session.clientID, "", &session, store,
			path, execCmd, "corp", time.Second, out, oidc.TokenEncodingForm, stop)
	}()
	for range rounds {
		sendTick(t, ticks, done)
	}
	close(stop)
	err = <-done
	status, statusErr := loadStatusFile(loginWorkerAt(path, "corp").statusFile())
	require.NoError(t, statusErr)
	assert.NotContains(t, out.String(), "access-", "the log holds no token")
	assert.NotContains(t, out.String(), "refresh-", "the log holds no token")
	return out.String(), status, err
}

// sentRefreshTokens returns the refresh token of each request idp got.
func sentRefreshTokens(idp *oidcTestIdP) (sent []string) {
	for _, request := range idp.tokenRequests() {
		sent = append(sent, request.Get("refresh_token"))
	}
	return sent
}

// assertStoredTokens checks the tokens store holds for session.
func assertStoredTokens(t *testing.T, store *oidcCLITokenStore, session oidcSession, access, refresh string) {
	t.Helper()
	record, err := loadOIDCSession(store)
	require.NoError(t, err)
	defer record.destroy()
	assert.Equal(t, session, record.session)
	assert.Equal(t, access, string(record.token.AccessToken()))
	assert.Equal(t, refresh, string(record.token.RefreshToken()))
}

// TestRunAutoRefresh_KeepsTokensTheStoreRefuses runs the loop on a store that
// refuses saves. The provider has replaced the refresh token by then, so each
// later round must send the new one and the store must get it in the end.
func TestRunAutoRefresh_KeepsTokensTheStoreRefuses(t *testing.T) {
	const failure = "Error storing token: no space left in the store"
	for _, tt := range []struct {
		name            string
		refuse, failing int
		rounds          int
		sent            []string
		stored          string
		status          string
	}{
		{"the first save", 1, 0, 2, []string{"refresh", "refresh-1"}, "2", "success"},
		// Each later round tries twice, and the end of the loop once more.
		{"every save until the loop ends", 5, 0, 3, []string{"refresh", "refresh-1", "refresh-2"}, "3", "error"},
		{"the first save, and the provider fails next", 1, 2, 2, []string{"refresh", "refresh-1"}, "1", "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newRotatingIdP(t, tt.failing)
			session := oidcSession{issuer: idp.URL, clientID: "client", id: "session"}
			store := storeHolding(t, session)
			backend := &refusingStore{StorageBackend: store.backend, refuse: tt.refuse}
			store.backend = backend

			log, status, err := refreshRounds(t, idp, session, store, "", tt.rounds)
			require.NoError(t, err)
			assert.Equal(t, tt.refuse, backend.refused)
			assert.Equal(t, tt.sent, sentRefreshTokens(idp))
			assertStoredTokens(t, store, session, "access-"+tt.stored, "refresh-"+tt.stored)
			assert.Equal(t, 1, strings.Count(log, failure), log)
			assert.Equal(t, 1, strings.Count(log, "The refreshed tokens are saved now."), log)
			assert.Equal(t, tt.status, status.LastStatus, status.LastError)
		})
	}
}

// TestRunAutoRefresh_UnsavedTokensReachTheScript proves that the script gets
// the new tokens in the round whose save failed.
func TestRunAutoRefresh_UnsavedTokensReachTheScript(t *testing.T) {
	idp := newRotatingIdP(t, 0)
	session := oidcSession{issuer: idp.URL, clientID: "client", id: "session"}
	store := storeHolding(t, session)
	store.backend = &refusingStore{StorageBackend: store.backend, refuse: math.MaxInt}
	payload := filepath.Join(t.TempDir(), "payload")

	_, status, err := refreshRounds(t, idp, session, store, "cat > "+shellQuote(payload), 1)
	require.NoError(t, err)
	got, err := os.ReadFile(payload)
	require.NoError(t, err)
	assert.Contains(t, string(got), "access-1")
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, errStoreFull.Error())
}

// TestRunAutoRefresh_UnsavedTokensNeverReplaceOthers stores other tokens
// while the loop holds unsaved ones: those of another login end the loop, and
// those of the same session are the ones it goes on with.
func TestRunAutoRefresh_UnsavedTokensNeverReplaceOthers(t *testing.T) {
	for _, tt := range []struct {
		name, id string
		err      error
		sent     []string
		access   string
		refresh  string
	}{
		{"another login", "other", ErrOIDCSessionChanged, []string{"refresh"}, "access-other", "refresh-other"},
		{"the same session", "session", nil, []string{"refresh", "refresh-other"}, "access-2", "refresh-2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newRotatingIdP(t, 0)
			session := oidcSession{issuer: idp.URL, clientID: "client", id: "session"}
			store := storeHolding(t, session)
			other := mustOIDCStoredToken(t, "", idp.URL, "client", "access-other", "refresh-other", "", time.Now().Add(time.Hour), nil)
			defer other.Destroy()
			other.SessionID = tt.id
			plain := &oidcCLITokenStore{backend: store.backend, key: store.key}
			store.backend = &refusingStore{StorageBackend: store.backend, refuse: 1, onRefuse: func() {
				assert.NoError(t, plain.Save(other))
			}}

			_, _, err := refreshRounds(t, idp, session, store, "", 2)
			require.ErrorIs(t, err, tt.err)
			assert.Equal(t, tt.sent, sentRefreshTokens(idp))
			assertStoredTokens(t, store, oidcSession{issuer: idp.URL, clientID: "client", id: tt.id}, tt.access, tt.refresh)
		})
	}
}

// withoutProcReader makes the arguments of every process unreadable in /proc,
// as on a system that has none.
func withoutProcReader(t *testing.T) {
	t.Helper()
	previous := readCommandLine
	readCommandLine = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() { readCommandLine = previous })
}

// TestBackgroundWorkers_WithoutProcALoginReplacesTheWorker proves that each
// login finds the worker of the one before it on a system without /proc, so
// that a third login still has a PID file to use, and that stop ends the last.
func TestBackgroundWorkers_WithoutProcALoginReplacesTheWorker(t *testing.T) {
	for index, name := range []string{"default store", "given store"} {
		t.Run(name, func(t *testing.T) {
			newPID := longStandInWorker(t)
			store := storesInOneDirectory(t)[index]
			withoutProcReader(t)
			previous := 0
			for range 3 {
				out, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
				require.NoError(t, err)
				if previous != 0 {
					assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(previous)+")")
				}
				assert.NotContains(t, out, "cannot be identified")
				previous = newPID()
			}
			status := statusOfStore(t, store)
			assert.Contains(t, status, "Background Refresh Processes (1):")
			assert.Contains(t, status, pidLine(previous))

			cmd, out := storeCommand(t, store)
			require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
			assert.Contains(t, out.String(), "(PID "+strconv.Itoa(previous)+")")
			assert.Contains(t, statusOfStore(t, store), "No background refresh processes running.")
		})
	}
}

// TestBackgroundWorkers_WithoutProcStopAllFindsThem proves that stop ends the
// worker of the named provider alone, and stop --all the others, on a system
// without /proc.
func TestBackgroundWorkers_WithoutProcStopAllFindsThem(t *testing.T) {
	newPID := longStandInWorker(t)
	store := storesInOneDirectory(t)[1]
	withoutProcReader(t)
	pids := map[string]int{}
	for _, name := range []string{"home", "my work", "other"} {
		_, err := startNamedOIDCRefresh(t, name, store, filepath.Join(t.TempDir(), "refresh.log"))
		require.NoError(t, err)
		pids[name] = newPID()
	}

	cmd, out := storeCommand(t, store)
	require.NoError(t, runOIDCStop(cmd, []string{"my work"}))
	assert.Contains(t, out.String(), "Stopped background refresh for 'my work' (PID "+strconv.Itoa(pids["my work"])+")")
	status := statusOfStore(t, store)
	assert.Contains(t, status, pidLine(pids["home"]))
	assert.NotContains(t, status, pidLine(pids["my work"]))
	assert.Contains(t, status, pidLine(pids["other"]))

	cmd, out = storeCommand(t, store)
	require.NoError(t, cmd.Flags().Set("all", "true"))
	require.NoError(t, runOIDCStop(cmd, nil))
	assert.Contains(t, out.String(), "Stopped 2 background refresh process(es).")
	assert.Contains(t, statusOfStore(t, store), "No background refresh processes running.")
}

// TestBackgroundWorkers_WithoutProcALaterProcessIsLeftAlone proves that a
// process that started long after the PID file was written gets no signal: the
// PID belongs to another process by then.
func TestBackgroundWorkers_WithoutProcALaterProcessIsLeftAlone(t *testing.T) {
	store := storesInOneDirectory(t)[1]
	pidFile := getPIDFile(store, "corp")
	pid, exited := startOldWorker(t, pidFile, store, "corp", "")
	written := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(pidFile, written, written))
	withoutProcReader(t)

	cmd, _ := storeCommand(t, store)
	require.ErrorContains(t, runOIDCStop(cmd, []string{"corp"}), "process "+strconv.Itoa(pid)+", which")
	stopped, err := stopPreviousWorker(&bytes.Buffer{}, pidFile, loginWorkerAt(store, "corp"))
	require.NoError(t, err)
	assert.False(t, stopped)
	assertStillRuns(t, exited)
}

// TestStartBackgroundRefresh_GivesTheWorkerAnAbsoluteStore proves that the
// command line of a worker tells its store on its own. A system without /proc
// does not show the directory a relative path starts at.
func TestStartBackgroundRefresh_GivesTheWorkerAnAbsoluteStore(t *testing.T) {
	workers := runningWorkers(t)
	dir := t.TempDir()
	t.Chdir(dir)

	_, err := startOIDCRefresh(t, "tokens", filepath.Join(dir, "refresh.log"))
	require.NoError(t, err)
	args := workers()[0].Args
	at := slices.Index(args, "--token-store")
	require.Positive(t, at)
	assert.Equal(t, filepath.Join(dir, "tokens"), args[at+1])
}

// linkedStore returns a token store and a symbolic link to it that is in
// another directory.
func linkedStore(t *testing.T) (store, link string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	store, link = filepath.Join(dir, "data", "tokens"), filepath.Join(dir, "links", "work")
	require.NoError(t, os.MkdirAll(store, 0700))
	require.NoError(t, os.Mkdir(filepath.Dir(link), 0700))
	require.NoError(t, os.Symlink(store, link))
	return store, link
}

// TestBackgroundWorkers_ALinkNamesTheSameStore proves that a login, a status
// and a stop find the worker of a store through a symbolic link to it.
func TestBackgroundWorkers_ALinkNamesTheSameStore(t *testing.T) {
	workers := runningWorkers(t)
	store, link := linkedStore(t)
	_, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
	require.NoError(t, err)
	require.Len(t, workers(), 1)
	oldPID := workers()[0].Process.Pid

	newPID := longStandInWorker(t)
	out, err := startOIDCRefresh(t, link, filepath.Join(t.TempDir(), "refresh.log"))
	require.NoError(t, err)
	assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(oldPID)+")")

	for _, path := range []string{store, link} {
		status := statusOfStore(t, path)
		assert.Contains(t, status, "Background Refresh Processes (1):", path)
		assert.Contains(t, status, pidLine(newPID()), path)
	}
	cmd, _ := storeCommand(t, store)
	require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
	assert.Contains(t, statusOfStore(t, link), "No background refresh processes running.")
}

// TestBackgroundWorkers_OfAnEarlierLinkAreFound proves that the worker an
// earlier version recorded beside the link, not beside the store, is still
// listed, stopped and replaced.
func TestBackgroundWorkers_OfAnEarlierLinkAreFound(t *testing.T) {
	for _, place := range []string{"work.store", ""} {
		start := func(t *testing.T) (link, pidFile string, pid int) {
			t.Helper()
			_, link = linkedStore(t)
			pidFile = filepath.Join(filepath.Dir(link), "pids", place, "corp.pid")
			pid, _ = startOldWorker(t, pidFile, link, "corp", "")
			return link, pidFile, pid
		}
		t.Run("status and stop "+place, func(t *testing.T) {
			link, pidFile, pid := start(t)
			assert.Contains(t, statusOfStore(t, link), pidLine(pid))
			cmd, out := storeCommand(t, link)
			require.NoError(t, runOIDCStop(cmd, []string{"corp"}))
			assert.Contains(t, out.String(), "(PID "+strconv.Itoa(pid)+")")
			assert.NoFileExists(t, pidFile)
		})
		t.Run("login "+place, func(t *testing.T) {
			link, pidFile, pid := start(t)
			newPID := longStandInWorker(t)
			out, err := startOIDCRefresh(t, link, filepath.Join(t.TempDir(), "refresh.log"))
			require.NoError(t, err)
			assert.Contains(t, out, "Stopped the worker of the previous login (PID "+strconv.Itoa(pid)+")")
			assert.NoFileExists(t, pidFile)
			recorded, running := isProcessRunning(getPIDFile(link, "corp"))
			assert.True(t, running)
			assert.Equal(t, newPID(), recorded)
		})
	}
}

// TestCanonicalStorePath proves that every way to write the path of a token
// store leads to one path, before the store exists too.
func TestCanonicalStorePath(t *testing.T) {
	store, link := linkedStore(t)
	dir := filepath.Dir(link)
	require.NoError(t, os.Symlink("../data/later", filepath.Join(dir, "dangling")))
	require.NoError(t, os.Symlink(filepath.Dir(store), filepath.Join(dir, "data")))
	require.NoError(t, os.Symlink("loop", filepath.Join(dir, "loop")))
	later := filepath.Join(filepath.Dir(store), "later")

	assert.Equal(t, store, canonicalStorePath(link))
	assert.Equal(t, store, canonicalStorePath(link+"/"))
	assert.Equal(t, later, canonicalStorePath(later))
	assert.Equal(t, later, canonicalStorePath(filepath.Join(dir, "data", "later")))
	assert.Equal(t, later, canonicalStorePath(filepath.Join(dir, "dangling")))
	assert.Equal(t, filepath.Join(dir, "loop"), canonicalStorePath(filepath.Join(dir, "loop")))
	t.Chdir(filepath.Dir(store))
	assert.Equal(t, store, canonicalStorePath("tokens"))
}

func TestStartBackgroundRefresh_ReportsUnusableDirectories(t *testing.T) {
	t.Run("log directory", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "blocker")
		writeBlocker(t, blocker)

		_, err := startOIDCRefresh(t, filepath.Join(dir, "tokens"), filepath.Join(blocker, "refresh.log"))
		assert.ErrorContains(t, err, "failed to create log directory")
	})

	t.Run("PID directory", func(t *testing.T) {
		dir := t.TempDir()
		tokenStore := filepath.Join(dir, "tokens")
		writeBlocker(t, getPIDDir(tokenStore))

		_, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
		assert.ErrorContains(t, err, "failed to create PID directory")
	})

	t.Run("log file", func(t *testing.T) {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "refresh.log")
		require.NoError(t, os.Mkdir(logFile, 0700))

		_, err := startOIDCRefresh(t, filepath.Join(dir, "tokens"), logFile)
		assert.ErrorContains(t, err, "failed to open log file")
	})
}

func startAWSRefresh(t *testing.T, sessionStore, logFile, providerName string) (string, error) {
	t.Helper()
	parent, _ := awsTestCmd(t)
	parent.Flags().String("barrier-password-file", "", "")
	var out bytes.Buffer
	err := startAWSBackgroundRefresh(parent, &out, "us-east-1", "default", "", "credentials", "",
		sessionStore, sessionStore, logFile, 60, providerName)
	return out.String(), err
}

func TestStartAWSBackgroundRefresh_RefusesWhenAlreadyRunning(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	cases := []struct {
		providerName string
		want         string
	}{
		{"", "background refresh for AWS region 'us-east-1' is already running (PID " + pid + ")"},
		{"work", "background refresh for 'work' is already running (PID " + pid + ")"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			dir := t.TempDir()
			sessionStore := filepath.Join(dir, "aws-session")
			writeOwnPID(t, getAWSPIDFile(sessionStore, "us-east-1", tc.providerName))

			out, err := startAWSRefresh(t, sessionStore, filepath.Join(dir, "refresh.log"), tc.providerName)
			assert.ErrorContains(t, err, tc.want)
			assert.Empty(t, out)
		})
	}
}

func TestStartAWSBackgroundRefresh_RequiresAStoredSession(t *testing.T) {
	dir := t.TempDir()

	_, err := startAWSRefresh(t, filepath.Join(dir, "absent"), filepath.Join(dir, "refresh.log"), "")
	require.ErrorIs(t, err, xkms.ErrStorageNotFound)
	assert.ErrorContains(t, err, "failed to load session")
	assert.Contains(t, err.Error(), "run login without --background first")
	assert.NoFileExists(t, filepath.Join(dir, "refresh.log"))
}

func TestStartAWSBackgroundRefresh_RequiresARefreshToken(t *testing.T) {
	dir := t.TempDir()
	sessionStore := filepath.Join(dir, "aws-session")
	require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, AWSStoredSession{Region: "us-east-1"}))

	_, err := startAWSRefresh(t, sessionStore, filepath.Join(dir, "refresh.log"), "")
	assert.ErrorContains(t, err, "no refresh token in session store")
	assert.NoFileExists(t, filepath.Join(dir, "refresh.log"))
}

func TestStartAWSBackgroundRefresh_ReportsUnusablePaths(t *testing.T) {
	t.Run("log directory", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "blocker")
		writeBlocker(t, blocker)

		_, err := startAWSRefresh(t, filepath.Join(dir, "aws-session"), filepath.Join(blocker, "refresh.log"), "")
		assert.ErrorContains(t, err, "failed to create log directory")
	})

	t.Run("PID directory", func(t *testing.T) {
		dir := t.TempDir()
		sessionStore := filepath.Join(dir, "aws-session")
		writeBlocker(t, filepath.Dir(getAWSPIDFile(sessionStore, "us-east-1", "")))

		_, err := startAWSRefresh(t, sessionStore, filepath.Join(dir, "refresh.log"), "")
		assert.ErrorContains(t, err, "failed to create PID directory")
	})

	t.Run("log file", func(t *testing.T) {
		dir := t.TempDir()
		sessionStore := filepath.Join(dir, "aws-session")
		require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, AWSStoredSession{
			Region: "us-east-1", RefreshToken: "refresh-token-value",
		}))
		logFile := filepath.Join(dir, "refresh.log")
		require.NoError(t, os.Mkdir(logFile, 0700))

		_, err := startAWSRefresh(t, sessionStore, logFile, "")
		assert.ErrorContains(t, err, "failed to open log file")
	})
}
