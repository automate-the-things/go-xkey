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
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// isolateServeHome points xKey's home at a fresh directory with local app
// access switched on, and returns the home's data directory.
func isolateServeHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	xhome.SetRoot(root)
	t.Cleanup(xhome.ResetRoot)
	enableLocalAppAccessForTest(t)
	return filepath.Join(root, "data")
}

// serveRunCmd builds `xkey extension serve` over the flags the real command
// registers, listening on socketPath and logging only errors.
func serveRunCmd(t *testing.T, socketPath string, noBarrier bool) *cobra.Command {
	t.Helper()
	cmd := newTestServeCmd()
	cmd.RunE = runExtensionServe
	cmd.SetArgs([]string{})
	require.NoError(t, cmd.Flags().Set("socket", socketPath))
	require.NoError(t, cmd.Flags().Set("log-level", "error"))
	require.NoError(t, cmd.Flags().Set("no-barrier", strconv.FormatBool(noBarrier)))
	return cmd
}

// startServe runs cmd until its socket appears and returns a client for it
// together with a stop function. Stopping cancels the run and requires a
// clean exit; it is idempotent and also runs at cleanup.
func startServe(t *testing.T, cmd *cobra.Command, socketPath string) (*ipc.Client, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	exited := false
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			if exited {
				return
			}
			bound := daemonWaitBound(t)
			select {
			case err := <-done:
				assert.NoError(t, err, "serve should stop cleanly")
			case <-time.After(bound):
				t.Errorf("serve did not stop within %s after its context was cancelled", bound)
			}
		})
	}
	t.Cleanup(stop)

	// Wait for a dial to succeed, not for the socket file to appear:
	// net.Listen binds (creating the file) before it listens, and a dial in
	// between is refused. Store init under slow fsync can take many seconds
	// on a loaded node (go-xkms#2788), so the wait is bounded by the test's
	// own deadline, not a fixed wall clock.
	waited, ready, exitErr := awaitDial("unix", socketPath, done, daemonWaitBound(t))
	if !ready {
		if exitErr != nil || waited < 0 {
			exited = true
			t.Fatalf("serve exited before listening: %v", exitErr)
		}
		t.Fatalf("serve never opened its socket (waited %s)", waited.Round(time.Millisecond))
	}

	client := ipc.NewClient(socketPath)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return client, stop
}

// daemonWaitFloor is how long a daemon test waits for the daemon to start
// or stop when the test has no deadline of its own.
const daemonWaitFloor = 2 * time.Minute

// daemonWaitMargin is kept back from the test's deadline so a wait that
// runs out reports its own failure before the test binary is killed.
const daemonWaitMargin = 10 * time.Second

// daemonWaitBound is how long a test waits for an in-process daemon to
// become ready or to stop: the time left before the test's deadline, less
// a margin, or daemonWaitFloor when the test has no deadline. A fixed
// short wall-clock wait flakes on a loaded node (go-xkms#2788).
func daemonWaitBound(t *testing.T) time.Duration {
	t.Helper()
	deadline, ok := t.Deadline()
	if !ok {
		return daemonWaitFloor
	}
	left := time.Until(deadline)
	if left > 2*daemonWaitMargin {
		return left - daemonWaitMargin
	}
	return left / 2
}

// awaitDial dials network/addr until a dial succeeds (ready), the daemon's
// done channel yields (it exited: waited is negative and exitErr is what
// it returned, which may be nil), or bound passes. waited is how long it
// waited.
func awaitDial(network, addr string, done <-chan error, bound time.Duration) (waited time.Duration, ready bool, exitErr error) {
	start := time.Now()
	timeout := time.NewTimer(bound)
	defer timeout.Stop()
	for {
		if conn, err := net.Dial(network, addr); err == nil {
			_ = conn.Close()
			return time.Since(start), true, nil
		}
		select {
		case err := <-done:
			return -1, false, err
		case <-timeout.C:
			return time.Since(start), false, nil
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// requireLockState asserts the lock state the running daemon reports.
func requireLockState(t *testing.T, client *ipc.Client, want string) {
	t.Helper()
	resp, err := client.Status()
	require.NoError(t, err)
	require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
	require.Equal(t, want, resp.Action)
}

// serveRequest sends msg to the daemon at socketPath and returns its response.
// ipc.Client gives a request ipc.DefaultTimeout, which a PIN attempt passes on
// a slow disk because the daemon syncs its state before it answers. This wait
// is bounded by the test's own deadline instead.
func serveRequest(t *testing.T, socketPath string, msg *ipc.Message) *ipc.Response {
	t.Helper()
	bound := daemonWaitBound(t)
	conn, err := ipc.Dial(socketPath, bound)
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(bound)))
	require.NoError(t, json.NewEncoder(conn).Encode(msg))
	var resp ipc.Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))
	return &resp
}

// TestExtensionServe_ReopensAnExistingPassphraseBarrier is the restart path:
// the first run initializes the barrier, and every later run must unseal that
// same barrier with the same password -- or refuse to start.
func TestExtensionServe_ReopensAnExistingPassphraseBarrier(t *testing.T) {
	dataDir := isolateServeHome(t)
	const password = "serve-barrier-password"
	socketPath := filepath.Join(privateTempDir(t), "serve.sock")

	t.Setenv(barrierPasswordSource.envVar, password)
	_, stop := startServe(t, serveRunCmd(t, socketPath, false), socketPath)
	stop()

	strategy, err := readBarrierStrategy(dataDir)
	require.NoError(t, err)
	require.Equal(t, "passphrase", string(strategy))

	t.Run("the same password from a file unseals it", func(t *testing.T) {
		t.Setenv(barrierPasswordSource.envVar, "")
		passwordFile := filepath.Join(t.TempDir(), "barrier-password")
		require.NoError(t, os.WriteFile(passwordFile, []byte(password+"\nignored second line\n"), 0o600))

		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		cmd := serveRunCmd(t, socketPath, false)
		require.NoError(t, cmd.Flags().Set("barrier-password-file", passwordFile))
		client, _ := startServe(t, cmd, socketPath)
		requireLockState(t, client, ipc.ActionUnlocked)
	})

	t.Run("a wrong password refuses to start", func(t *testing.T) {
		t.Setenv(barrierPasswordSource.envVar, "not-the-password")
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")

		err := serveRunCmd(t, socketPath, false).Execute()
		require.ErrorIs(t, err, ErrServeBarrierUnsealFailed)
		assert.NoFileExists(t, socketPath)
	})

	t.Run("an unreadable password file refuses to start", func(t *testing.T) {
		t.Setenv(barrierPasswordSource.envVar, "")
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		cmd := serveRunCmd(t, socketPath, false)
		require.NoError(t, cmd.Flags().Set("barrier-password-file", filepath.Join(t.TempDir(), "absent")))

		err := cmd.Execute()
		require.ErrorIs(t, err, ErrServeBarrierPasswordRequired)
		assert.NoFileExists(t, socketPath)
	})
}

// TestExtensionServe_RefusesABarrierItCannotDispatch proves an initialized
// barrier whose sealing strategy cannot be determined, or is not one serve
// knows, stops the daemon before it listens.
func TestExtensionServe_RefusesABarrierItCannotDispatch(t *testing.T) {
	tests := []struct {
		name    string
		rootKey string
		want    []error
	}{
		{
			name:    "unknown strategy",
			rootKey: `{"version":1,"strategy":"rot13","sealed_data":{},"created_at":"2026-01-01T00:00:00Z"}`,
			want:    []error{ErrServeStrategyUnsupported},
		},
		{
			name:    "root key names no strategy",
			rootKey: `{"version":1,"sealed_data":{},"created_at":"2026-01-01T00:00:00Z"}`,
			want:    []error{ErrServeStrategyReadFailed, ErrServeRootKeyMissingStrategy},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := isolateServeHome(t)
			writeBarrierRootKey(t, dataDir, []byte(tt.rootKey))
			socketPath := filepath.Join(privateTempDir(t), "serve.sock")

			err := serveRunCmd(t, socketPath, false).Execute()
			for _, want := range tt.want {
				require.ErrorIs(t, err, want)
			}
			assert.NoFileExists(t, socketPath)
		})
	}
}

// TestExtensionServe_TPM2BarrierWithoutATPMRefusesToStart covers a tpm2
// barrier with no auto-unseal policy on a host with no TPM: the fallback to a
// direct TPM unseal has nothing to open, so serve refuses to start.
func TestExtensionServe_TPM2BarrierWithoutATPMRefusesToStart(t *testing.T) {
	dataDir := isolateServeHome(t)
	writeSealedRootKey(t, dataDir, "tpm2")
	socketPath := filepath.Join(privateTempDir(t), "serve.sock")

	cmd := serveRunCmd(t, socketPath, false)
	require.NoError(t, cmd.Flags().Set("tpm-device", "/nonexistent/tpmrm0"))

	err := cmd.Execute()
	require.ErrorIs(t, err, ErrServeTPMOpenFailed)
	assert.NoFileExists(t, socketPath)
}

// TestExtensionServe_LocksAtStartupWhenAUserPINIsSet proves a daemon started
// over a device with a user PIN comes up locked, with or without a barrier,
// and that the user PIN -- not anything else -- unlocks it over IPC.
func TestExtensionServe_LocksAtStartupWhenAUserPINIsSet(t *testing.T) {
	for _, noBarrier := range []bool{true, false} {
		t.Run("no-barrier="+strconv.FormatBool(noBarrier), func(t *testing.T) {
			dataDir := isolateServeHome(t)
			t.Setenv(barrierPasswordSource.envVar, "serve-barrier-password")

			// A device gets its barrier on first start and its PINs later.
			socketPath := filepath.Join(privateTempDir(t), "serve.sock")
			_, stop := startServe(t, serveRunCmd(t, socketPath, noBarrier), socketPath)
			stop()

			pins, err := createPINService(dataDir)
			require.NoError(t, err)
			require.NoError(t, pins.SetSOPIN("", "so-pin-12345678"))
			require.NoError(t, pins.SetUserPIN("so-pin-12345678", "user-pin-1234"))

			socketPath = filepath.Join(privateTempDir(t), "serve.sock")
			startServe(t, serveRunCmd(t, socketPath, noBarrier), socketPath)
			unlock := func(pin string) *ipc.Response {
				return serveRequest(t, socketPath, &ipc.Message{
					Type:   ipc.MessageTypeUnlock,
					Unlock: &ipc.UnlockPayload{PIN: pin},
				})
			}
			requireState := func(want string) {
				resp := serveRequest(t, socketPath, &ipc.Message{Type: ipc.MessageTypeStatus})
				require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
				require.Equal(t, want, resp.Action)
			}
			requireState(ipc.ActionLocked)

			assert.NotEqual(t, ipc.StatusOK, unlock("not-the-pin").Status)
			requireState(ipc.ActionLocked)

			resp := unlock("user-pin-1234")
			require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
			requireState(ipc.ActionUnlocked)
		})
	}
}

// TestExtensionServe_RefusesAnUnusablePINStateDirectory proves serve stops
// with a typed error when the PIN state directory cannot be created.
func TestExtensionServe_RefusesAnUnusablePINStateDirectory(t *testing.T) {
	isolateServeHome(t)
	blocker := filepath.Join(t.TempDir(), "a-file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	socketPath := filepath.Join(privateTempDir(t), "serve.sock")

	cmd := serveRunCmd(t, socketPath, true)
	require.NoError(t, cmd.Flags().Set("pin-state", filepath.Join(blocker, "pin")))

	err := cmd.Execute()
	require.ErrorIs(t, err, ErrServePINManagerInitFailed)
	assert.NoFileExists(t, socketPath)
}

// sealEnterprisePolicy seals cfg's policy under testSOPIN in the isolated
// configuration directory, makes cfg the loaded configuration, and supplies
// the SO PIN the way a headless deployment does.
func sealEnterprisePolicy(t *testing.T, cfg *config.Config) {
	t.Helper()
	configDir := config.ConfigDir()
	require.NoError(t, os.MkdirAll(configDir, 0o700))
	require.NoError(t, config.WritePolicyHMAC(&cfg.Policy, testSOPIN, config.PolicyHMACPath(configDir)))
	withLoadedConfig(t, cfg)
	t.Setenv(soPINEnvVar, testSOPIN)
}

// TestExtensionServe_HonoursTheSealedEnterprisePolicy proves a verified
// enterprise policy governs the daemon: it can switch the extension off
// entirely, and its authentication requirement overrides the operator's
// --no-auth.
func TestExtensionServe_HonoursTheSealedEnterprisePolicy(t *testing.T) {
	t.Run("a disabled extension refuses to start", func(t *testing.T) {
		isolateServeHome(t)
		cfg := config.DefaultConfig()
		cfg.Policy.ExtensionEnabled = false
		sealEnterprisePolicy(t, cfg)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")

		err := serveRunCmd(t, socketPath, true).Execute()
		require.ErrorIs(t, err, ErrServeIPCStartFailed)
		assert.Contains(t, err.Error(), "disabled by enterprise policy")
		assert.NoFileExists(t, socketPath)
	})

	t.Run("required authentication overrides --no-auth", func(t *testing.T) {
		isolateServeHome(t)
		cfg := config.DefaultConfig()
		cfg.Policy.ExtensionRequireAuthentication = true
		cfg.Policy.ExtensionRequirePairing = true
		sealEnterprisePolicy(t, cfg)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")

		cmd := serveRunCmd(t, socketPath, true)
		require.NoError(t, cmd.Flags().Set("no-auth", "true"))
		require.NoError(t, cmd.Flags().Set("no-pairing", "true"))
		client, _ := startServe(t, cmd, socketPath)

		resp, err := client.AutofillPolicy()
		require.NoError(t, err)
		require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
		require.NotNil(t, resp.Autofill)
		require.NotNil(t, resp.Autofill.Policy)
		assert.True(t, resp.Autofill.Policy.RequireAuthentication, "--no-auth must not relax a sealed requirement")
	})
}

// seedServePassword stores one login for example.com in the plain password
// store a --no-barrier daemon opens under dataDir.
func seedServePassword(t *testing.T, dataDir, username, password string) {
	t.Helper()
	store, err := openPasswordStore(filepath.Join(dataDir, "staticpw"))
	require.NoError(t, err)
	require.NoError(t, store.Add(&staticpw.StaticPassword{
		Name:     "example",
		Title:    "example",
		Username: username,
		Password: password,
		URL:      "https://example.com",
	}))
	require.NoError(t, store.Close())
}

// serveCredentialID returns the ID the daemon reports for the one login
// seedServePassword stored.
func serveCredentialID(t *testing.T, client *ipc.Client) string {
	t.Helper()
	resp, err := client.AutofillSearch("example.com")
	require.NoError(t, err)
	require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
	require.NotNil(t, resp.Autofill)
	require.Len(t, resp.Autofill.Credentials, 1)
	return resp.Autofill.Credentials[0].ID
}

// requireSeededFill asserts resp is a successful fill holding the alice login
// the test seeded.
func requireSeededFill(t *testing.T, resp *ipc.Response) {
	t.Helper()
	require.Equal(t, ipc.StatusOK, resp.Status, resp.Error)
	require.NotNil(t, resp.Autofill)
	require.NotNil(t, resp.Autofill.Fill)
	assert.Equal(t, "alice", resp.Autofill.Fill.Username)
	assert.Equal(t, "s3cret", resp.Autofill.Fill.Password)
}

// TestExtensionServe_NoAuthUnderAnEnterprisePolicy proves --no-auth never
// leaves a daemon running whose fills all fail: an enterprise policy that
// refuses the flag stops the start with an error that names the policy, while
// a policy that permits it, or no enterprise policy at all, serves fills with
// no authentication.
func TestExtensionServe_NoAuthUnderAnEnterprisePolicy(t *testing.T) {
	sealOptionalAuthPolicy := func(t *testing.T, userCanConfigure bool) {
		t.Helper()
		cfg := config.DefaultConfig()
		cfg.Policy.ExtensionRequireAuthentication = false
		cfg.Policy.UserCanConfigureExtension = userCanConfigure
		sealEnterprisePolicy(t, cfg)
	}

	t.Run("a policy that forbids extension changes refuses the flag", func(t *testing.T) {
		isolateServeHome(t)
		sealOptionalAuthPolicy(t, false)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		cmd := serveRunCmd(t, socketPath, true)
		require.NoError(t, cmd.Flags().Set("no-auth", "true"))

		// Bounded, so a daemon that starts after all fails the assertions
		// below instead of blocking the test.
		ctx, cancel := context.WithTimeout(context.Background(), daemonWaitBound(t)/2)
		defer cancel()
		err := cmd.ExecuteContext(ctx)
		require.ErrorIs(t, err, ErrServeNoAuthRefused)
		assert.Contains(t, err.Error(), "enterprise policy")
		var denied *services.PolicyDeniedError
		require.ErrorAs(t, err, &denied)
		assert.Equal(t, "user_can_configure_extension", denied.Field)
		assert.NoFileExists(t, socketPath, "no daemon may be left to answer a fill")
	})

	t.Run("the same policy serves without the flag", func(t *testing.T) {
		dataDir := isolateServeHome(t)
		sealOptionalAuthPolicy(t, false)
		seedServePassword(t, dataDir, "alice", "s3cret")
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		client, _ := startServe(t, serveRunCmd(t, socketPath, true), socketPath)

		resp, err := client.AutofillGet(serveCredentialID(t, client), "")
		require.NoError(t, err)
		assert.NotEqual(t, ipc.StatusOK, resp.Status, "a fill without a challenge must be refused")
		assert.NotContains(t, resp.Error, services.ErrAutoFillNotConfigured.Error())

		challenge := base64.StdEncoding.EncodeToString([]byte("serve-recovery-challenge-32bytes"))
		resp, err = client.AutofillGet(serveCredentialID(t, client), challenge)
		require.NoError(t, err)
		requireSeededFill(t, resp)
		assertion := resp.Autofill.Fill.Assertion
		require.NotNil(t, assertion, "the fill must carry a CTAP2 assertion")
		assert.NotEmpty(t, assertion.AuthData)
		assert.NotEmpty(t, assertion.Signature)
		assert.NotEmpty(t, assertion.CredentialID)
	})

	t.Run("a policy that permits extension changes serves fills with the flag", func(t *testing.T) {
		dataDir := isolateServeHome(t)
		sealOptionalAuthPolicy(t, true)
		seedServePassword(t, dataDir, "alice", "s3cret")
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		cmd := serveRunCmd(t, socketPath, true)
		require.NoError(t, cmd.Flags().Set("no-auth", "true"))
		client, _ := startServe(t, cmd, socketPath)

		resp, err := client.AutofillGet(serveCredentialID(t, client), "")
		require.NoError(t, err)
		requireSeededFill(t, resp)
		assert.Nil(t, resp.Autofill.Fill.Assertion)
	})

	t.Run("without an enterprise policy the flag serves fills", func(t *testing.T) {
		dataDir := isolateServeHome(t)
		seedServePassword(t, dataDir, "alice", "s3cret")
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		cmd := serveRunCmd(t, socketPath, true)
		require.NoError(t, cmd.Flags().Set("no-auth", "true"))
		client, _ := startServe(t, cmd, socketPath)

		resp, err := client.AutofillGet(serveCredentialID(t, client), "")
		require.NoError(t, err)
		requireSeededFill(t, resp)
		assert.Nil(t, resp.Autofill.Fill.Assertion)
	})
}
