// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withStandInWorker records the arguments a background login spawns its
// worker with, and starts echo in its place: it prints PASS and exits. The
// race-instrumented test binary would do the same, but takes far longer to
// start on a loaded runner.
func withStandInWorker(t *testing.T) *[]string {
	t.Helper()
	var got []string
	previous := backgroundWorkerCommand
	backgroundWorkerCommand = func(args ...string) (*exec.Cmd, error) {
		got = append([]string(nil), args...)
		return exec.Command("echo", "PASS"), nil
	}
	t.Cleanup(func() { backgroundWorkerCommand = previous })
	return &got
}

func withWorkerCommand(t *testing.T, fn func(args ...string) (*exec.Cmd, error)) {
	t.Helper()
	previous := backgroundWorkerCommand
	backgroundWorkerCommand = fn
	t.Cleanup(func() { backgroundWorkerCommand = previous })
}

// workerExitLimit is generous for a loaded runner: the wait ends as soon as
// the PID file is gone, so only a real failure takes this long.
const workerExitLimit = 3 * time.Minute

// waitForWorkerExit waits for the stand-in to exit and for the spawner to
// clean up after it.
func waitForWorkerExit(t *testing.T, pidFile, logFile string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := os.Stat(pidFile)
		return errors.Is(err, os.ErrNotExist)
	}, workerExitLimit, 10*time.Millisecond, "the PID file is removed when the worker exits")

	log, err := os.ReadFile(logFile)
	require.NoError(t, err)
	assert.Contains(t, string(log), "PASS", "the worker's output goes to the log file")
}

// parseWorkerArgs resolves the worker's argv against the real command tree
// and parses its flags into a copy of that command's flag set, so the
// shared command's flag values are left alone. It returns the command the
// argv names and a command carrying the parsed flags.
func parseWorkerArgs(t *testing.T, args []string) (*cobra.Command, *cobra.Command) {
	t.Helper()
	// Resolve the subcommands by name: RootCmd.Find, like InheritedFlags
	// below, merges persistent flags into the shared commands' flag sets,
	// so a later flag reset on one of them would reset the parents' too.
	target, rest := RootCmd, args
	for len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		next := subcommand(target, rest[0])
		require.NotNil(t, next, "%q has no subcommand %q", target.CommandPath(), rest[0])
		target, rest = next, rest[1:]
	}

	worker := &cobra.Command{Use: target.Name()}
	fs := worker.Flags()
	clone := func(f *pflag.Flag) {
		if fs.Lookup(f.Name) != nil {
			return
		}
		switch f.Value.Type() {
		case "bool":
			fs.Bool(f.Name, false, "")
		case "int":
			fs.Int(f.Name, 0, "")
		default:
			fs.String(f.Name, f.DefValue, "")
		}
	}
	target.Flags().VisitAll(clone)
	for c := target.Parent(); c != nil; c = c.Parent() {
		c.PersistentFlags().VisitAll(clone)
	}

	require.NoError(t, worker.ParseFlags(rest), "every flag the worker is given exists on %q", target.CommandPath())
	require.Empty(t, fs.Args(), "the worker is given flags only")
	return target, worker
}

func subcommand(parent *cobra.Command, name string) *cobra.Command {
	for _, child := range parent.Commands() {
		if child.Name() == name {
			return child
		}
	}
	return nil
}

func flagString(t *testing.T, cmd *cobra.Command, name string) string {
	t.Helper()
	value, err := cmd.Flags().GetString(name)
	require.NoError(t, err)
	return value
}

// TestStartBackgroundRefresh_SpawnsTheLoginWorker pins the handoff a
// --background login makes: the worker is this executable re-run as
// `oidc login --background-worker`, with every setting the refresh loop
// needs, and the spawner cleans up its PID file when the worker exits.
func TestStartBackgroundRefresh_SpawnsTheLoginWorker(t *testing.T) {
	got := withStandInWorker(t)
	dir := t.TempDir()
	tokenStore := filepath.Join(dir, "tokens")
	logFile := filepath.Join(dir, "logs", "refresh.log")
	jsonEncoding := oidc.TokenEncoding("json")

	var out bytes.Buffer
	err := startBackgroundRefresh(&out, oidcBackgroundRefresh{
		name:                "corp",
		savedProvider:       "corp",
		registration:        "registration-1",
		session:             oidcSession{issuer: "https://idp.example.com", clientID: "client-1", id: "session-1"},
		store:               storeHolding(t, oidcSession{issuer: "https://idp.example.com", clientID: "client-1", id: "session-1"}),
		tokenEndpoint:       "https://idp.example.com/token",
		tokenStore:          tokenStore,
		tokenStoreSet:       true,
		execCmd:             "notify-send refreshed",
		logFile:             logFile,
		barrierPasswordFile: "/etc/xkey/barrier.pw",
		autoRefresh:         90,
		encoding:            jsonEncoding,
	})
	require.NoError(t, err)

	assert.Contains(t, out.String(), "Background refresh started for 'corp'")
	assert.Contains(t, out.String(), "Log file: "+logFile)
	assert.Contains(t, out.String(), "xkey oidc stop corp --token-store "+shellQuote(tokenStore)+"\n")
	waitForWorkerExit(t, getPIDFile(tokenStore, "corp"), logFile)

	target, worker := parseWorkerArgs(t, *got)
	assert.Same(t, oidcLoginCmd, target)
	isWorker, err := worker.Flags().GetBool("background-worker")
	require.NoError(t, err)
	assert.True(t, isWorker)
	interval, err := worker.Flags().GetInt("auto-refresh")
	require.NoError(t, err)
	assert.Equal(t, 90, interval)
	for flag, want := range map[string]string{
		"token-endpoint":        "https://idp.example.com/token",
		"issuer":                "https://idp.example.com",
		"client-id":             "client-1",
		"session-id":            "session-1",
		"provider-registration": "registration-1",
		"token-store":           tokenStore,
		"log-file":              logFile,
		"provider-name":         "corp",
		"provider":              "corp",
		"exec":                  "notify-send refreshed",
		"token-encoding":        string(jsonEncoding),
		"barrier-password-file": "/etc/xkey/barrier.pw",
	} {
		assert.Equal(t, want, flagString(t, worker, flag), "--%s", flag)
	}
	assert.NotContains(t, *got, "--barrier-password", "a barrier password value never goes on argv")
}

// TestRunBackgroundWorker_RunsWhatTheLoginHandedIt runs the worker on the
// exact argv the spawner built: it opens the token store it was pointed
// at, logs its settings and runs the refresh loop, which stops on a token
// that cannot be refreshed.
func TestRunBackgroundWorker_RunsWhatTheLoginHandedIt(t *testing.T) {
	got := withStandInWorker(t)
	seedCmd, _, tokenStore := oidcTestCmd(t)
	store, err := openOIDCTokenStore(seedCmd, tokenStore)
	require.NoError(t, err)
	seed := mustOIDCStoredToken(t, "", "https://idp.example.com", "client-1",
		"access", "", "", time.Now().Add(time.Hour), nil)
	defer seed.Destroy()
	require.NoError(t, store.Save(seed))

	spawnLog := filepath.Join(t.TempDir(), "spawn.log")
	require.NoError(t, startBackgroundRefresh(&bytes.Buffer{}, oidcBackgroundRefresh{
		name:          "corp",
		session:       oidcSession{issuer: "https://idp.example.com", clientID: "client-1"},
		store:         store,
		tokenEndpoint: "https://idp.example.com/token",
		tokenStore:    tokenStore,
		tokenStoreSet: true,
		logFile:       spawnLog,
		autoRefresh:   1,
		encoding:      oidc.TokenEncodingForm,
	}))
	waitForWorkerExit(t, getPIDFile(tokenStore, "corp"), spawnLog)

	_, worker := parseWorkerArgs(t, *got)
	workerLog := filepath.Join(t.TempDir(), "worker.log")
	require.NoError(t, worker.Flags().Set("log-file", workerLog))

	err = runBackgroundWorker(worker, nil)
	require.ErrorIs(t, err, ErrOIDCInvalidRefreshToken)

	log, readErr := os.ReadFile(workerLog)
	require.NoError(t, readErr)
	assert.Contains(t, string(log), "Background refresh started for 'corp'")
	assert.Contains(t, string(log), "Token endpoint: https://idp.example.com/token")
	assert.Contains(t, string(log), "Refresh interval: 1 seconds")
	assert.Contains(t, string(log), "No refresh token available. Stopping auto-refresh.")

	status, err := loadRefreshStatus(tokenStore, "corp")
	require.NoError(t, err)
	assert.Equal(t, "no refresh token available", status.LastError)
}

// TestBackgroundWorkers_ALoginKeepsTheAWSRecord proves that a login named
// "default" and the AWS provider of that name, whose PID files have the same
// path, both keep their worker: each is listed, replaced and stopped alone.
func TestBackgroundWorkers_ALoginKeepsTheAWSRecord(t *testing.T) {
	type fixture struct {
		awsFile, awsLog  string
		awsPID, loginPID int
		awsExited        <-chan error
		newPID           func() int
	}
	login := func(t *testing.T) string {
		t.Helper()
		out, err := startNamedOIDCRefresh(t, "default", defaultOIDCTokenStorePath, filepath.Join(t.TempDir(), "login.log"))
		require.NoError(t, err)
		return out
	}
	start := func(t *testing.T) fixture {
		t.Helper()
		storesInOneDirectory(t)
		f := fixture{newPID: longStandInWorker(t), awsFile: getAWSPIDFile("~/.xkey/aws-session", "us-east-1", "default"),
			awsLog: filepath.Join(t.TempDir(), "aws.log")}
		f.awsPID, f.awsExited = startWorkerProcess(t, withShellAsWorker(t), f.awsFile, "",
			"oidc", "aws", "--background-worker", "--region", "us-east-1", "--log-file", f.awsLog, "--provider-name", "default")
		login(t)
		f.loginPID = f.newPID()
		return f
	}
	keepsItsRecord := func(t *testing.T, f fixture) {
		t.Helper()
		assertStillRuns(t, f.awsExited)
		recorded, err := os.ReadFile(f.awsFile)
		require.NoError(t, err)
		assert.Equal(t, strconv.Itoa(f.awsPID), string(recorded))
	}

	t.Run("status and stop", func(t *testing.T) {
		f := start(t)
		keepsItsRecord(t, f)
		status := statusOfStore(t, defaultOIDCTokenStorePath)
		assert.Contains(t, status, "Background Refresh Processes (2):")
		assert.Contains(t, status, pidLine(f.awsPID))
		assert.Contains(t, status, pidLine(f.loginPID))
		assert.Contains(t, status, f.awsLog)
		assert.Contains(t, status, "login.log")

		cmd, out := storeCommand(t, defaultOIDCTokenStorePath)
		require.NoError(t, runOIDCStop(cmd, []string{"default"}))
		assert.Contains(t, out.String(), "Stopped background refresh for 'default' (PID "+strconv.Itoa(f.loginPID)+")")
		assert.Contains(t, out.String(), "the worker of 'xkey oidc aws' (PID "+strconv.Itoa(f.awsPID)+")")
		keepsItsRecord(t, f)
		cmd, out = storeCommand(t, defaultOIDCTokenStorePath)
		require.NoError(t, runOIDCStop(cmd, []string{"default"}))
		assert.Contains(t, out.String(), "Stopped background refresh for 'default' (PID "+strconv.Itoa(f.awsPID)+")")
		assertEnds(t, f.awsExited)
		assert.Contains(t, statusOfStore(t, defaultOIDCTokenStorePath), "No background refresh processes running.")
	})
	t.Run("stop all", func(t *testing.T) {
		f := start(t)
		cmd, out := storeCommand(t, defaultOIDCTokenStorePath)
		require.NoError(t, cmd.Flags().Set("all", "true"))
		require.NoError(t, runOIDCStop(cmd, nil))
		assert.Contains(t, out.String(), "(PID "+strconv.Itoa(f.loginPID)+")")
		assert.Contains(t, out.String(), "(PID "+strconv.Itoa(f.awsPID)+")")
		assert.Contains(t, out.String(), "Stopped 2 background refresh process(es).")
		assertEnds(t, f.awsExited)
	})
	t.Run("next login", func(t *testing.T) {
		f := start(t)
		assert.Contains(t, login(t), "Stopped the worker of the previous login (PID "+strconv.Itoa(f.loginPID)+")")
		keepsItsRecord(t, f)
		assert.Contains(t, statusOfStore(t, defaultOIDCTokenStorePath), pidLine(f.newPID()))
	})
	t.Run("removal of the AWS provider", func(t *testing.T) {
		f := start(t)
		require.NoError(t, saveOIDCConfig(getConfigPath(defaultOIDCTokenStorePath),
			OIDCConfig{Providers: []OIDCProvider{{Name: "default", Type: OIDCProviderTypeAWS, AWSRegion: "us-east-1"}}}))
		cmd, _ := storeCommand(t, defaultOIDCTokenStorePath)
		require.NoError(t, runOIDCProvidersRemove(cmd, []string{"default"}))
		assertEnds(t, f.awsExited)
		assert.Contains(t, statusOfStore(t, defaultOIDCTokenStorePath), pidLine(f.loginPID))
	})
}

// TestBackgroundWorkers_EachStoreHasItsOwnStatus runs the workers of two
// stores in one directory. One refresh succeeds and the other fails, and
// `oidc status` shows each store the result of its own worker.
func TestBackgroundWorkers_EachStoreHasItsOwnStatus(t *testing.T) {
	workers := runningWorkers(t)
	ticks := withRefreshTicks(t)
	stores := storesInOneDirectory(t)
	session := oidcSession{issuer: "https://idp.example.com", clientID: "client"}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("refresh_token") != "valid" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new","refresh_token":"next","expires_in":3600}`))
	}))
	defer idp.Close()
	for i, refreshToken := range []string{"valid", "expired"} {
		tokenStore := stores[i+1]
		cmd, _ := storeCommand(t, tokenStore)
		store, err := openOIDCTokenStore(cmd, tokenStore)
		require.NoError(t, err)
		seed := mustOIDCStoredToken(t, "", session.issuer, session.clientID, "access", refreshToken, "", time.Now().Add(time.Hour), nil)
		defer seed.Destroy()
		require.NoError(t, store.Save(seed))
		require.NoError(t, startBackgroundRefresh(&bytes.Buffer{}, oidcBackgroundRefresh{
			name: "corp", session: session, store: store, tokenEndpoint: idp.URL,
			tokenStore: tokenStore, tokenStoreSet: true, logFile: filepath.Join(t.TempDir(), "refresh.log"), autoRefresh: 60,
		}))

		// One refresh of this worker, done here with the arguments it got.
		_, worker := parseWorkerArgs(t, workers()[i].Args[1:])
		stop := withRefreshLoopStop(t)
		done := make(chan error, 1)
		go func() { done <- runBackgroundWorker(worker, nil) }()
		ticks <- time.Now()
		stop()
		require.NoError(t, <-done)
	}

	assert.Contains(t, statusOfStore(t, stores[1]), "Refreshes:    1 successful")
	assert.Contains(t, statusOfStore(t, stores[2]), "(last error: refresh failed:")
}

// writeStatusFile writes the status file of an older version, which every
// store of a directory shared.
func writeStatusFile(t *testing.T, tokenStore string, refreshes int) {
	t.Helper()
	data, err := json.Marshal(&OIDCRefreshStatus{LastRefresh: time.Now(), RefreshCount: refreshes, LastStatus: "success"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(getPIDDir(tokenStore), "corp.status.json"), data, 0600))
}

// TestBackgroundWorkers_StatusOfAnOlderVersionIsRead proves that the status
// an older worker writes is shown for its store, until the worker of the
// default store, which still has that file, runs beside it.
func TestBackgroundWorkers_StatusOfAnOlderVersionIsRead(t *testing.T) {
	newPID := longStandInWorker(t)
	stores := storesInOneDirectory(t)
	pid, _ := startOldWorker(t, filepath.Join(getPIDDir(stores[1]), "corp.pid"), stores[1], "corp", "")
	writeStatusFile(t, stores[1], 4)
	assert.Contains(t, statusOfStore(t, stores[1]), "Refreshes:    4 successful")

	_, err := startOIDCRefresh(t, stores[0], filepath.Join(t.TempDir(), "refresh.log"))
	require.NoError(t, err)
	writeStatusFile(t, stores[0], 7)
	status := statusOfStore(t, stores[1])
	assert.Contains(t, status, pidLine(pid))
	assert.NotContains(t, status, "Refreshes:    7")
	status = statusOfStore(t, stores[0])
	assert.Contains(t, status, pidLine(newPID()))
	assert.Contains(t, status, "Refreshes:    7 successful")
}

// TestStartBackgroundRefresh_NamesTheStoreInItsCommands runs the commands a
// login prints through a shell: they name the store the login used, unless it
// is the default one.
func TestStartBackgroundRefresh_NamesTheStoreInItsCommands(t *testing.T) {
	longStandInWorker(t)
	stores := storesInOneDirectory(t)
	spaced := filepath.Join(t.TempDir(), "my token's store")
	for store, flag := range map[string][]string{
		stores[0]: nil,
		stores[2]: {"--token-store", stores[2]},
		spaced:    {"--token-store", spaced},
	} {
		out, err := startOIDCRefresh(t, store, filepath.Join(t.TempDir(), "refresh.log"))
		require.NoError(t, err)
		var commands [][]string
		for line := range strings.Lines(out) {
			_, command, ok := strings.Cut(line, "xkey oidc ")
			if !ok {
				continue
			}
			words, err := exec.Command("sh", "-c", "printf '%s\\n' "+command).Output()
			require.NoError(t, err, line)
			commands = append(commands, strings.Split(strings.TrimSpace(string(words)), "\n"))
		}
		assert.Equal(t, [][]string{
			append([]string{"status"}, flag...),
			append([]string{"stop", "corp"}, flag...),
		}, commands)
	}
}

func TestRunBackgroundWorker_Refusals(t *testing.T) {
	t.Run("log file", func(t *testing.T) {
		cmd, _, _ := oidcTestCmd(t)
		cmd.Flags().String("provider-name", "", "")
		logFile := t.TempDir()
		require.NoError(t, cmd.Flags().Set("log-file", logFile))

		assert.ErrorContains(t, runBackgroundWorker(cmd, nil), "failed to open log file")
	})

	t.Run("token store", func(t *testing.T) {
		cmd, _, _ := oidcTestCmd(t)
		cmd.Flags().String("provider-name", "", "")
		blocker := filepath.Join(t.TempDir(), "blocker")
		writeBlocker(t, blocker)
		require.NoError(t, cmd.Flags().Set("token-store", filepath.Join(blocker, "tokens")))
		require.NoError(t, cmd.Flags().Set("log-file", filepath.Join(t.TempDir(), "worker.log")))

		require.ErrorIs(t, runBackgroundWorker(cmd, nil), ErrOIDCTokenStoreFailed)
	})
}

// TestStartBackgroundRefresh_ForwardsTheTokenStoreOnlyWhenSet proves that a
// login without --token-store leaves the flag off the worker's argv, where it
// would bypass the barrier, that a value the user gave is passed on, an empty
// one too, and that the worker finds its PID file from that flag alone.
func TestStartBackgroundRefresh_ForwardsTheTokenStoreOnlyWhenSet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XKEY_HOME", filepath.Join(home, ".xkey"))
	t.Chdir(t.TempDir()) // an empty --token-store puts the PID files beside it
	path := filepath.Join(t.TempDir(), "tokens")
	assert.Nil(t, oidcLoginCmd.Flags().Lookup("state-path"))

	tests := []struct {
		name  string
		value string
		set   bool
	}{
		{name: "not set", value: defaultOIDCTokenStorePath},
		{name: "path", value: path, set: true},
		{name: "empty value", value: "", set: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := withStandInWorker(t)
			logFile := filepath.Join(t.TempDir(), "refresh.log")
			require.NoError(t, startBackgroundRefresh(&bytes.Buffer{}, oidcBackgroundRefresh{
				name:          "default",
				session:       oidcSession{issuer: "https://idp.example.com", clientID: "client", id: "session-1"},
				store:         storeHolding(t, oidcSession{issuer: "https://idp.example.com", clientID: "client", id: "session-1"}),
				tokenEndpoint: "https://idp.example.com/token",
				tokenStore:    tt.value,
				tokenStoreSet: tt.set,
				logFile:       logFile,
				autoRefresh:   60,
			}))
			waitForWorkerExit(t, getPIDFile(tt.value, "default"), logFile)

			at := slices.Index(*got, "--token-store")
			require.Equal(t, tt.set, at >= 0)
			if tt.set {
				require.Greater(t, len(*got), at+1)
				assert.Equal(t, tt.value, (*got)[at+1])
			}
			_, worker := parseWorkerArgs(t, *got)
			assert.Equal(t, tt.set, worker.Flags().Changed("token-store"))
			assert.Equal(t, tt.value, flagString(t, worker, "token-store"), "the worker finds its files where login does")
			assert.False(t, worker.Flags().Changed("provider"), "the default name is a label, not a saved provider")
		})
	}
}

// runWorkerForOneTick runs the background worker on args until its first
// refresh and returns the status it recorded.
func runWorkerForOneTick(t *testing.T, args []string, statePath, name string) *OIDCRefreshStatus {
	t.Helper()
	_, worker := parseWorkerArgs(t, args)
	stop := withRefreshLoopStop(t)
	done := make(chan error, 1)
	go func() { done <- runBackgroundWorker(worker, nil) }()
	return waitForRefreshTick(t, done, stop, statePath, name)
}

// TestBackgroundWorker_LoadsTheClientSecretFromTheSavedProvider logs in with
// a saved confidential client, then runs the worker on the argv it was given:
// it refreshes, and the secret is in none of the places others can read.
func TestBackgroundWorker_LoadsTheClientSecretFromTheSavedProvider(t *testing.T) {
	var spawned *exec.Cmd
	var args []string
	withWorkerCommand(t, func(a ...string) (*exec.Cmd, error) {
		args = append([]string(nil), a...)
		spawned = exec.Command("echo", "PASS")
		return spawned, nil
	})
	idp := newConfidentialOIDCTestIdP(t)
	cmd, store := oidcFlowCmd(t, map[string]string{
		"provider":      "corp",
		"client-secret": testClientSecret, // the saved value, so the worker can load it
		"auto-refresh":  "1",
		"background":    "true",
	})
	addStandardProvider(t, store, map[string]string{
		"name": "corp", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
		"redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/cb",
	})

	flow := completeOIDCLogin(t, cmd, idp)
	require.NoError(t, flow.result(t))
	logFile := getDefaultLogFile(store, "corp")
	waitForWorkerExit(t, getPIDFile(store, "corp"), logFile)

	status := runWorkerForOneTick(t, args, store, "corp")
	assert.Equal(t, "success", status.LastStatus, status.LastError)
	token, err := loadToken(cmd, store)
	require.NoError(t, err)
	defer token.Destroy()
	assert.NotEqual(t, "access-1", string(token.AccessToken()), "the worker must have replaced the login's token")

	assert.NotContains(t, strings.Join(args, "\n"), testClientSecret)
	assert.NotContains(t, strings.Join(spawned.Environ(), "\n"), testClientSecret)
	assert.NotContains(t, flow.out.String(), testClientSecret)
	for _, path := range []string{logFile, getStatusFile(store, "corp")} {
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.NotContains(t, string(content), testClientSecret, path)
	}
}

// TestBackgroundWorker_DefaultNameLoadsNoProvider proves that the name a
// login without --provider runs under is not looked up as a saved provider.
func TestBackgroundWorker_DefaultNameLoadsNoProvider(t *testing.T) {
	got := withStandInWorker(t)
	idp := newOIDCTestIdP(t, replyWithTokens(OIDCTokenResponse{
		AccessToken: xkms.SecretBytes("access"), RefreshToken: xkms.SecretBytes("refresh"), ExpiresIn: 600,
	}))
	cmd, store := oidcFlowCmd(t, map[string]string{
		"issuer": idp.URL, "client-id": "client", "callback-port": freeLoopbackPort(t),
		"auto-refresh": "1", "background": "true",
	})
	addStandardProvider(t, store, map[string]string{
		"name": "default", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
	})

	require.NoError(t, completeOIDCLogin(t, cmd, idp).result(t))
	waitForWorkerExit(t, getPIDFile(store, "default"), getDefaultLogFile(store, "default"))
	status := runWorkerForOneTick(t, *got, store, "default")
	assert.Equal(t, "success", status.LastStatus, status.LastError)

	requests := idp.tokenRequests()
	require.GreaterOrEqual(t, len(requests), 2)
	for _, form := range requests {
		assert.NotContains(t, form, "client_secret")
	}
}

func TestRunBackgroundWorker_MissingSavedProviderIsTyped(t *testing.T) {
	cmd, _, store := oidcTestCmd(t)
	addStandardProvider(t, store, map[string]string{
		"name": "corp", "issuer": "https://idp.example.com", "client-id": "client",
		"redirect-url": "http://localhost:8085/callback",
	})
	logFile := filepath.Join(t.TempDir(), "worker.log")
	setOIDCFlags(t, cmd, map[string]string{"provider": "gone", "log-file": logFile})

	require.ErrorIs(t, runBackgroundWorker(cmd, nil), ErrOIDCProviderChanged)
	log, err := os.ReadFile(logFile)
	require.NoError(t, err)
	assert.Contains(t, string(log), "Stopping auto-refresh.")
}

// TestBackgroundWorker_OutlivesAnUnreadableConfigAtItsStart proves that a
// worker that cannot read the saved provider when it starts tries again, and
// refreshes once it can.
func TestBackgroundWorker_OutlivesAnUnreadableConfigAtItsStart(t *testing.T) {
	got := withStandInWorker(t)
	idp := newConfidentialOIDCTestIdP(t)
	cmd, store := oidcFlowCmd(t, map[string]string{
		"provider":      "corp",
		"client-secret": testClientSecret, // the saved value, so the worker can load it
		"auto-refresh":  "1",
		"background":    "true",
	})
	addStandardProvider(t, store, map[string]string{
		"name": "corp", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
		"redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/cb",
	})
	flow := completeOIDCLogin(t, cmd, idp)
	require.NoError(t, flow.result(t))
	waitForWorkerExit(t, getPIDFile(store, "corp"), getDefaultLogFile(store, "corp"))

	configPath := getConfigPath(store)
	saved, err := os.ReadFile(configPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, []byte("{"), 0600))

	_, worker := parseWorkerArgs(t, *got)
	stop := withRefreshLoopStop(t)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runBackgroundWorker(worker, nil) }()
	waitForStatus := func(want string) *OIDCRefreshStatus {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			if status, err := loadRefreshStatus(store, "corp"); err == nil && status.LastStatus == want {
				return status
			}
			select {
			case err := <-done:
				t.Fatalf("the worker ended: %v", err)
			case <-deadline:
				t.Fatalf("the worker recorded no %s", want)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	assert.Contains(t, waitForStatus("error").LastError, ErrOIDCConfigLoadFailed.Error())
	require.NoError(t, fsutil.WriteFileAtomic(configPath, saved, 0600))
	waitForStatus("success")
	stop()
	require.NoError(t, <-done)
}

// TestBackgroundWorker_UsesTheStoreOfALoginWithoutTokenStore proves that the
// worker loads and saves the session where a login without --token-store put
// it: in the barrier when there is one, else in the data directory.
func TestBackgroundWorker_UsesTheStoreOfALoginWithoutTokenStore(t *testing.T) {
	for _, barrier := range []bool{true, false} {
		t.Run(map[bool]string{true: "barrier", false: "no barrier"}[barrier], func(t *testing.T) {
			home := isolatedBackupHome(t)
			t.Chdir(t.TempDir())
			withLoadedConfig(t, nil)
			if barrier {
				const password = "correct-horse-battery-staple"
				initTestOATHBarrier(t, home, password)
				t.Setenv("XKEY_BARRIER_PASSWORD", password)
			}
			got := withStandInWorker(t)
			idp := newConfidentialOIDCTestIdP(t)
			addStandardProvider(t, defaultOIDCTokenStorePath, map[string]string{
				"name": "corp", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
				"redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/cb",
			})

			cmd, _ := newDetachedOIDCCmd(t, oidcLoginCmd)
			setOIDCFlags(t, cmd, map[string]string{
				"provider": "corp", "no-browser": "true", "auto-refresh": "1", "background": "true",
			})
			require.NoError(t, completeOIDCLogin(t, cmd, idp).result(t))
			waitForWorkerExit(t, getPIDFile(defaultOIDCTokenStorePath, "corp"),
				getDefaultLogFile(defaultOIDCTokenStorePath, "corp"))

			status := runWorkerForOneTick(t, *got, defaultOIDCTokenStorePath, "corp")
			assert.Equal(t, "success", status.LastStatus, status.LastError)

			token, err := loadToken(cmd, defaultOIDCTokenStorePath)
			require.NoError(t, err)
			defer token.Destroy()
			assert.NotEqual(t, "access-1", string(token.AccessToken()), "the worker must have replaced the login's token")
			raw := string(readStorageEntry(t, backupTestDataDir(home), oidcCLITokenStoreKey))
			assert.Equal(t, !barrier, strings.Contains(raw, string(token.AccessToken())),
				"only a store without a barrier is readable on disk")
			assert.NoDirExists(t, expandPath(defaultOIDCTokenStorePath), "no second store may appear")
		})
	}
}

func TestStartBackgroundRefresh_WorkerDoesNotStart(t *testing.T) {
	t.Run("no executable", func(t *testing.T) {
		withWorkerCommand(t, func(...string) (*exec.Cmd, error) { return nil, os.ErrNotExist })
		dir := t.TempDir()
		tokenStore := filepath.Join(dir, "tokens")

		_, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.ErrorContains(t, err, "failed to get executable path")
		assert.NoFileExists(t, getPIDFile(tokenStore, "corp"))
	})

	t.Run("start fails", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing-xkey")
		withWorkerCommand(t, func(args ...string) (*exec.Cmd, error) { return exec.Command(missing, args...), nil })
		dir := t.TempDir()
		tokenStore := filepath.Join(dir, "tokens")

		out, err := startOIDCRefresh(t, tokenStore, filepath.Join(dir, "refresh.log"))
		assert.ErrorContains(t, err, "failed to start background process")
		assert.Empty(t, out)
		assert.NoFileExists(t, getPIDFile(tokenStore, "corp"))
	})
}

// TestStartAWSBackgroundRefresh_SpawnsTheAWSWorker pins the AWS handoff:
// the worker is re-run as `oidc aws --background-worker` with the region,
// profile, output and session store the parent used.
func TestStartAWSBackgroundRefresh_SpawnsTheAWSWorker(t *testing.T) {
	tests := []struct {
		providerName string
		started      string
		stop         string
	}{
		{providerName: "work", started: "Background refresh started for 'work'", stop: "xkey oidc stop work"},
		{providerName: "", started: "Background refresh started for AWS region 'us-east-1'", stop: "xkey oidc stop aws-us-east-1"},
	}
	for _, tt := range tests {
		t.Run(tt.stop, func(t *testing.T) {
			got := withStandInWorker(t)
			dir := t.TempDir()
			sessionStore := filepath.Join(dir, "aws-session")
			require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, AWSStoredSession{
				Region: "us-east-1", RefreshToken: "refresh-token-value",
			}))
			logFile := filepath.Join(dir, "refresh.log")

			out, err := startAWSRefresh(t, sessionStore, logFile, tt.providerName)
			require.NoError(t, err)
			assert.Contains(t, out, tt.started)
			assert.Contains(t, out, tt.stop)
			waitForWorkerExit(t, getAWSPIDFile(sessionStore, "us-east-1", tt.providerName), logFile)

			target, worker := parseWorkerArgs(t, *got)
			assert.Same(t, oidcAWSCmd, target)
			interval, err := worker.Flags().GetInt("auto-refresh")
			require.NoError(t, err)
			assert.Equal(t, 60, interval)
			assert.Equal(t, "us-east-1", flagString(t, worker, "region"))
			assert.Equal(t, "default", flagString(t, worker, "profile"))
			assert.Equal(t, "credentials", flagString(t, worker, "output"))
			assert.Equal(t, sessionStore, flagString(t, worker, "session-store"))
			assert.Equal(t, logFile, flagString(t, worker, "log-file"))
			assert.Equal(t, tt.providerName, flagString(t, worker, "provider-name"))
		})
	}
}
