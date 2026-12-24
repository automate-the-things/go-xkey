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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// newTestPasswordStore opens a static password store over backend through a
// go-qrdb DAO factory.
func newTestPasswordStore(t *testing.T, backend xkms.StorageBackend) *xkms.StaticPasswordDAOStore {
	t.Helper()
	daos, err := xkms.NewBackendDAOFactory(backend)
	if err != nil {
		t.Fatalf("password DAO factory: %v", err)
	}
	store, err := xkms.NewStaticPasswordStore(daos)
	if err != nil {
		t.Fatalf("password store: %v", err)
	}
	return store
}

// TestOpenPasswordStore_CloseReleasesBackend verifies that closing a store
// from openPasswordStore also closes the file backend it opened, which the
// DAO store does not own, and that the data survives into a reopen.
func TestOpenPasswordStore_CloseReleasesBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwords")

	store, err := openPasswordStore(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Add(&xkms.StaticPassword{Name: "probe", Password: "secret"}); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := store.backend.List(context.Background(), ""); err == nil {
		t.Fatal("the backend must be closed once the store is closed")
	}

	reopened, err := openPasswordStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened store: %v", err)
		}
	}()
	pw, err := reopened.Get("probe")
	if err != nil {
		t.Fatalf("get after reopen: %v", err)
	}
	if pw.Password != "secret" {
		t.Fatalf("password after reopen = %q, want %q", pw.Password, "secret")
	}
}

// TestOpenPasswordStore_UnusablePath verifies that a store path that cannot
// hold a directory fails with ErrPasswordStoreOpenFailed.
func TestOpenPasswordStore_UnusablePath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	store, err := openPasswordStore(filepath.Join(file, "passwords"))
	if !errors.Is(err, ErrPasswordStoreOpenFailed) {
		t.Fatalf("open error = %v, want ErrPasswordStoreOpenFailed", err)
	}
	if store != nil {
		t.Fatal("a failed open must not return a store")
	}
}

// resetPasswordFlags resets all password subcommand flags to their default
// values. This is necessary because Cobra retains flag state across
// RootCmd.Execute() calls within the same process, which causes test
// pollution when multiple tests modify the same flags.
func resetPasswordFlags() {
	cmds := []*pflag.FlagSet{
		passwordAddCmd.Flags(),
		passwordListCmd.Flags(),
		passwordGetCmd.Flags(),
		passwordRemoveCmd.Flags(),
		passwordUnlockCmd.Flags(),
		passwordLockCmd.Flags(),
		passwordStatusCmd.Flags(),
		passwordAccessModeCmd.Flags(),
		passwordVaultEnrollCmd.Flags(),
		passwordVaultRotateCmd.Flags(),
		passwordVaultRemoveCmd.Flags(),
		passwordVaultRecoverCmd.Flags(),
	}
	for _, fs := range cmds {
		fs.VisitAll(func(f *pflag.Flag) {
			f.Changed = false
			_ = f.Value.Set(f.DefValue)
		})
	}
}

// clearXKEYEnv removes every XKEY_ variable except those in keep from the
// environment until the test ends. They are unset, not emptied, because the
// configuration loader reports some variables that are set to nothing. Call it
// before the test sets variables of its own: it removes those as well.
func clearXKEYEnv(t *testing.T, keep ...string) {
	t.Helper()
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if !strings.HasPrefix(name, "XKEY_") || slices.Contains(keep, name) {
			continue
		}
		t.Setenv(name, "") // restores the variable when the test ends
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
	}
}

// withTempXKEYHome gives a test that runs RootCmd a new home, so the command
// reads neither the home, the configuration nor the volume of whoever runs the
// tests. The home holds a configuration file, without which the loader reads
// the one of the system, and no XKEY_ variable from outside applies. What
// RootCmd resolved from that home is dropped at the end. Call it before the test
// sets variables of its own; only those in keep stay.
func withTempXKEYHome(t *testing.T, keep ...string) {
	t.Helper()
	isolateDataDirSources(t)
	clearXKEYEnv(t, keep...)
	home := xhome.Home{Root: t.TempDir()}
	if err := os.WriteFile(home.ConfigPath(), []byte("log:\n  level: info\n"), 0o600); err != nil {
		t.Fatalf("write the configuration of the temporary home: %v", err)
	}
	t.Setenv(xhome.EnvHome, home.Root)
	previousHome, previousConfig := resolvedHome, loadedConfig
	t.Cleanup(func() { resolvedHome, loadedConfig = previousHome, previousConfig })
}

func TestWithTempXKEYHome_InheritedVariablesDoNotApply(t *testing.T) {
	const ignoredWhenSet = "XKEY_BACKEND_TPM2_SIMULATOR"
	outside := filepath.Join(t.TempDir(), "outside.log")
	t.Setenv("XKEY_LOG_FILE", outside)
	t.Setenv(ignoredWhenSet, "")
	t.Setenv("XKEY_VAULT_PASSPHRASE", "inherited phrase")
	t.Setenv("XKEY_VAULT_RECOVERY_CODE", "INHERITED-CODE")

	t.Run("command", func(t *testing.T) {
		mock := &mockPasswordStoreClient{accessMode: AccessModeSessionBased}
		withOnlyMockPasswordClient(t, mock)
		for _, name := range []string{ignoredWhenSet, "XKEY_VAULT_PASSPHRASE", "XKEY_VAULT_RECOVERY_CODE"} {
			if _, set := os.LookupEnv(name); set {
				t.Errorf("%s is still set", name)
			}
		}
		if _, _, err := runPasswordCmd(t, "lock"); err != nil {
			t.Fatalf("password lock: %v", err)
		}
		if mock.lockCalls != 1 {
			t.Errorf("lock calls = %d, want 1", mock.lockCalls)
		}
	})

	if _, err := os.Stat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat of the inherited log file = %v, want it not to exist", err)
	}
	if got := os.Getenv("XKEY_LOG_FILE"); got != outside {
		t.Errorf("XKEY_LOG_FILE after the test = %q, want %q", got, outside)
	}
}

// The tests of the vault commands run again in a process that inherits vault
// secrets: a secret equal to the one the test sets does not remove it, and one
// the test does not set does not reach the command.
func TestPasswordVault_InheritedSecretsDoNotApply(t *testing.T) {
	for name, tt := range map[string]struct{ test, passphrase, recoveryCode string }{
		"same passphrase": {
			"TestPasswordVaultEnroll_LaterEnrollmentHasNoRecoveryBanner", "second phrase", "",
		},
		"same recovery code": {
			"TestPasswordVaultRecover_NewFactorCannotBePrepared", "", "OLD-CODE",
		},
		"same passphrase and recovery code": {
			"TestPasswordVaultRecover_Errors", "fresh phrase", "OLD-CODE",
		},
		"passphrase the test does not set": {
			"TestPasswordVaultRotate_NoNewPassphraseSendsNothing", "inherited phrase", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+tt.test+"$", "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(),
				"XKEY_VAULT_PASSPHRASE="+tt.passphrase, "XKEY_VAULT_RECOVERY_CODE="+tt.recoveryCode)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s with inherited secrets: %v\n%s", tt.test, err, out)
			}
			if !strings.Contains(string(out), "--- PASS: "+tt.test+" ") {
				t.Errorf("%s did not run:\n%s", tt.test, out)
			}
		})
	}
}

func TestWithTempXKEYHome_SystemConfigurationIsNotRead(t *testing.T) {
	withTempXKEYHome(t)
	home, err := xhome.Resolve()
	if err != nil {
		t.Fatalf("resolve the temporary home: %v", err)
	}

	errFallback := errors.New("the system configuration would be read")
	if _, err := xkeyconfig.LoadFromHomeGuarded(home, func() error { return errFallback }); err != nil {
		t.Fatalf("load the configuration of the temporary home: %v", err)
	}
}

// mockPasswordStoreClient implements PasswordStoreClientService for testing.
type mockPasswordStoreClient struct {
	mu            sync.Mutex
	accessMode    string
	isLocked      bool
	autoUnsealed  bool
	passwordCount int
	connectErr    error
	unlockErr     error
	lockErr       error
	statusErr     error
	setModeErr    error

	// Track calls for verification.
	unlockCalls  int
	lockCalls    int
	statusCalls  int
	setModeCalls int
	// vaultStatusCalls counts the requests for the status of the vault.
	vaultStatusCalls int

	// Track the last credential passed to unlock.
	lastUnlockReq *transport.PasswordStoreUnlockRequest

	// Personal vault responses and the requests that reached them.
	vaultStatusResp *transport.PasswordVaultStatusResponse
	vaultStatusErr  error
	vaultEnrollResp *transport.PasswordVaultEnrollResponse
	vaultEnrollErr  error
	vaultRemoveErr  error
	lastEnrollReq   *transport.PasswordVaultEnrollRequest
	lastRotateReq   *transport.PasswordVaultRotateRequest
	lastRemoveReq   *transport.PasswordVaultRemoveFactorRequest
	lastRecoverReq  *transport.PasswordVaultRecoverRequest

	// Track the last mode passed to set-access-mode.
	lastSetMode string
}

func newMockPasswordStoreClient() *mockPasswordStoreClient {
	return &mockPasswordStoreClient{
		accessMode:    AccessModePINPerOperation,
		isLocked:      true,
		autoUnsealed:  false,
		passwordCount: 5,
	}
}

func (m *mockPasswordStoreClient) Connect(_ context.Context) error {
	return m.connectErr
}

func (m *mockPasswordStoreClient) Close() error {
	return nil
}

func (m *mockPasswordStoreClient) PasswordStoreUnlock(_ context.Context, req *transport.PasswordStoreUnlockRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unlockCalls++
	m.lastUnlockReq = req
	if m.unlockErr != nil {
		return m.unlockErr
	}
	m.isLocked = false
	return nil
}

func (m *mockPasswordStoreClient) PasswordStoreLock(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lockCalls++
	if m.lockErr != nil {
		return m.lockErr
	}
	m.isLocked = true
	return nil
}

func (m *mockPasswordStoreClient) PasswordStoreStatus(_ context.Context) (*transport.PasswordStoreStatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusCalls++
	if m.statusErr != nil {
		return nil, m.statusErr
	}
	return &transport.PasswordStoreStatusResponse{
		AccessMode:    m.accessMode,
		IsLocked:      m.isLocked,
		AutoUnsealed:  m.autoUnsealed,
		PasswordCount: m.passwordCount,
	}, nil
}

func (m *mockPasswordStoreClient) PasswordStoreSetAccessMode(_ context.Context, req *transport.PasswordStoreSetAccessModeRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setModeCalls++
	m.lastSetMode = req.Mode
	if m.setModeErr != nil {
		return m.setModeErr
	}
	m.accessMode = req.Mode
	return nil
}

func (m *mockPasswordStoreClient) PasswordVaultStatus(_ context.Context) (*transport.PasswordVaultStatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vaultStatusCalls++
	return m.vaultStatusResp, m.vaultStatusErr
}

func (m *mockPasswordStoreClient) PasswordVaultEnroll(_ context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastEnrollReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

func (m *mockPasswordStoreClient) PasswordVaultRotate(_ context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastRotateReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

func (m *mockPasswordStoreClient) PasswordVaultRemoveFactor(_ context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastRemoveReq = req
	return m.vaultRemoveErr
}

func (m *mockPasswordStoreClient) PasswordVaultRecover(_ context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastRecoverReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

// withMockPasswordClient injects a mock password client factory for the duration
// of a test and restores the original factory on cleanup. The test
// also gets a temporary home. The vault secrets stay in the environment, because
// runPasswordVault calls this after the test has set them: newVaultTestClient
// has cleared the inherited ones before that. A test without that client uses
// withOnlyMockPasswordClient.
func withMockPasswordClient(t *testing.T, mock *mockPasswordStoreClient) {
	t.Helper()
	withTempXKEYHome(t, "XKEY_VAULT_PASSPHRASE", "XKEY_VAULT_RECOVERY_CODE")
	original := passwordClientFactory
	passwordClientFactory = func() (PasswordStoreClientService, error) {
		return mock, nil
	}
	t.Cleanup(func() {
		passwordClientFactory = original
	})
}

// withOnlyMockPasswordClient is withMockPasswordClient for a test that sets its
// variables afterwards: no XKEY_ variable from outside applies, the vault
// secrets included.
func withOnlyMockPasswordClient(t *testing.T, mock *mockPasswordStoreClient) {
	t.Helper()
	clearXKEYEnv(t)
	withMockPasswordClient(t, mock)
}

// withFailingPasswordClientFactory injects a factory that returns an error. The
// test also gets a temporary home.
func withFailingPasswordClientFactory(t *testing.T, err error) {
	t.Helper()
	withTempXKEYHome(t)
	original := passwordClientFactory
	passwordClientFactory = func() (PasswordStoreClientService, error) {
		return nil, err
	}
	t.Cleanup(func() {
		passwordClientFactory = original
	})
}

// --- Existing Tests ---

func TestPasswordCmd_Help(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "--help"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password --help failed: %v", err)
	}

	output := buf.String()
	expectedStrings := []string{
		"password",
		"static",
		"add",
		"list",
		"get",
		"remove",
		"unlock",
		"lock",
		"status",
		"access-mode",
	}

	for _, expected := range expectedStrings {
		if !strings.Contains(strings.ToLower(output), strings.ToLower(expected)) {
			t.Errorf("password help output missing %q", expected)
		}
	}
}

func TestPasswordCmd_SubcommandRegistration(t *testing.T) {
	subcommands := map[string]bool{
		"add":         false,
		"list":        false,
		"get":         false,
		"remove":      false,
		"unlock":      false,
		"lock":        false,
		"status":      false,
		"access-mode": false,
		"vault":       false,
	}

	for _, cmd := range PasswordCmd.Commands() {
		if _, ok := subcommands[cmd.Name()]; ok {
			subcommands[cmd.Name()] = true
		}
	}

	for name, found := range subcommands {
		if !found {
			t.Errorf("password subcommand %q not registered", name)
		}
	}
}

func TestPasswordCmd_AddMissingName(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-add-missing-name-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	t.Setenv("XKEY_STATIC_PASSWORD", "test")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "add", "--store", storePath})

	err = RootCmd.Execute()
	if err != ErrPasswordMissingName {
		t.Errorf("password add without --name: error = %v, want %v", err, ErrPasswordMissingName)
	}
}

func TestPasswordCmd_AddMissingSource(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)
	t.Setenv(passwordValueSource.envVar, "")

	storePath, err := os.MkdirTemp("", "pw-test-add-missing-source-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "add", "--name", "test", "--store", storePath})

	err = RootCmd.Execute()
	if err != ErrPasswordMissingSource {
		t.Errorf("password add without --password or --generate: error = %v, want %v", err, ErrPasswordMissingSource)
	}
}

// TestPasswordCmd_AddFromStdin pins the stdin source for the password value:
// piped input, trimmed of its trailing newline, is stored the same as the
// environment source.
func TestPasswordCmd_AddFromStdin(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)
	t.Setenv(passwordValueSource.envVar, "")

	storePath, err := os.MkdirTemp("", "pw-test-add-stdin-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	stubStdin(t, []byte("stdin-secret\n"), nil)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "StdinEntry",
		"--password-stdin",
		"--store", storePath,
	})

	if err := RootCmd.Execute(); err != nil {
		t.Fatalf("password add --password-stdin failed: %v", err)
	}

	backend, err := xkms.NewFileStorageBackend(storePath)
	if err != nil {
		t.Fatalf("failed to open store backend: %v", err)
	}
	store := newTestPasswordStore(t, backend)
	defer func() { _ = store.Close() }()

	pw, err := store.Get("StdinEntry")
	if err != nil {
		t.Fatalf("store.Get(StdinEntry) failed: %v", err)
	}
	if pw.Password != "stdin-secret" {
		t.Errorf("stored entry password = %q, want %q", pw.Password, "stdin-secret")
	}
}

// TestPasswordAddCmd_NoPasswordValueFlag pins go-xkms#1209: "xkey password
// add" does not accept the password as a flag value, which every other
// process on the host could read through 'ps'.
func TestPasswordAddCmd_NoPasswordValueFlag(t *testing.T) {
	if flag := passwordAddCmd.Flags().Lookup("password"); flag != nil {
		t.Error("--password value flag must not exist")
	}
	if passwordAddCmd.Flags().Lookup("password-stdin") == nil {
		t.Error("--password-stdin flag must exist")
	}
}

func TestPasswordCmd_AddMutuallyExclusive(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-add-mutex-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	t.Setenv("XKEY_STATIC_PASSWORD", "pw")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "test",
		"--generate",
		"--store", storePath,
	})

	err = RootCmd.Execute()
	if err != ErrPasswordMutuallyExclusive {
		t.Errorf("password add with --password and --generate: error = %v, want %v", err, ErrPasswordMutuallyExclusive)
	}
}

func TestPasswordCmd_GetMissingArg(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-get-missing-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "get", "--store", storePath})

	err = RootCmd.Execute()
	if err != ErrPasswordMissingGetArg {
		t.Errorf("password get with no args: error = %v, want %v", err, ErrPasswordMissingGetArg)
	}
}

func TestPasswordCmd_RemoveMissingArg(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-remove-missing-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "remove", "--force", "--store", storePath})

	err = RootCmd.Execute()
	if err != ErrPasswordMissingRemoveArg {
		t.Errorf("password remove with no args: error = %v, want %v", err, ErrPasswordMissingRemoveArg)
	}
}

func TestPasswordErrors(t *testing.T) {
	errs := []error{
		ErrPasswordMissingName,
		ErrPasswordMissingSource,
		ErrPasswordMutuallyExclusive,
		ErrPasswordMissingGetArg,
		ErrPasswordMissingRemoveArg,
		ErrPasswordStoreOpenFailed,
		ErrPasswordAddFailed,
		ErrPasswordListFailed,
		ErrPasswordGetFailed,
		ErrPasswordDeleteFailed,
		ErrPasswordGenerateFailed,
		ErrPasswordNotFound,
		ErrPasswordUnlockFailed,
		ErrPasswordLockFailed,
		ErrPasswordStatusFailed,
		ErrPasswordAccessModeFailed,
		ErrPasswordInvalidMode,
		ErrPasswordMissingMode,
		ErrPasswordMissingPassphrase,
		ErrPasswordMissingRecoveryCode,
		ErrPasswordMissingFactorID,
		ErrPasswordVaultSingleStdin,
		ErrPasswordVaultStatusFailed,
		ErrPasswordVaultEnrollFailed,
		ErrPasswordVaultRotateFailed,
		ErrPasswordVaultRemoveFailed,
		ErrPasswordVaultRecoverFailed,
		ErrPasswordConnectFailed,
	}

	for _, err := range errs {
		if err.Error() == "" {
			t.Errorf("password error has empty message: %v", err)
		}
		if !strings.HasPrefix(err.Error(), "password:") {
			t.Errorf("password error missing 'password:' prefix: %v", err)
		}
	}
}

func TestPasswordCmd_AddAndList(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-add-list-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	// Add a password entry via RootCmd.
	t.Setenv("XKEY_STATIC_PASSWORD", "s3cretP@ss!")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "TestService",
		"--store", storePath,
	})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("password add failed: %v", err)
	}

	// Verify the entry was persisted to the store by opening
	// the backend directly and reading it back.
	backend, err := xkms.NewFileStorageBackend(storePath)
	if err != nil {
		t.Fatalf("failed to open store backend: %v", err)
	}
	store := newTestPasswordStore(t, backend)
	defer func() { _ = store.Close() }()

	pw, err := store.Get("TestService")
	if err != nil {
		t.Fatalf("store.Get(TestService) failed: %v", err)
	}
	if pw.Name != "TestService" {
		t.Errorf("stored entry name = %q, want %q", pw.Name, "TestService")
	}
	if pw.Password != "s3cretP@ss!" {
		t.Errorf("stored entry password = %q, want %q", pw.Password, "s3cretP@ss!")
	}

	// Verify list returns the entry.
	passwords, err := store.List()
	if err != nil {
		t.Fatalf("store.List() failed: %v", err)
	}
	if len(passwords) != 1 {
		t.Fatalf("store.List() returned %d entries, want 1", len(passwords))
	}
	if passwords[0].Name != "TestService" {
		t.Errorf("listed entry name = %q, want %q", passwords[0].Name, "TestService")
	}
}

func TestPasswordCmd_AddGenerated(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)
	t.Setenv(passwordValueSource.envVar, "")

	storePath, err := os.MkdirTemp("", "pw-test-add-gen-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "GeneratedEntry",
		"--generate",
		"--store", storePath,
	})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("password add --generate failed: %v", err)
	}

	// Verify the generated entry was persisted to the store.
	backend, err := xkms.NewFileStorageBackend(storePath)
	if err != nil {
		t.Fatalf("failed to open store backend: %v", err)
	}
	store := newTestPasswordStore(t, backend)
	defer func() { _ = store.Close() }()

	pw, err := store.Get("GeneratedEntry")
	if err != nil {
		t.Fatalf("store.Get(GeneratedEntry) failed: %v", err)
	}
	if pw.Name != "GeneratedEntry" {
		t.Errorf("stored entry name = %q, want %q", pw.Name, "GeneratedEntry")
	}
	if pw.Password == "" {
		t.Error("generated password is empty")
	}

	// The default generated password length is 32 characters.
	if len(pw.Password) != xkms.StaticPasswordDefaultLength {
		t.Errorf("generated password length = %d, want %d", len(pw.Password), xkms.StaticPasswordDefaultLength)
	}

	// Verify the entry is stored under its ID. The staticpw store keys each
	// entry by an xxhash-based ID, not the entry name.
	entryID := xkms.GenerateStaticPasswordID("GeneratedEntry", "")
	byID, err := store.Get(entryID)
	if err != nil {
		t.Fatalf("store.Get(%s) failed: %v", entryID, err)
	}
	if byID.ID != entryID {
		t.Errorf("entry ID = %q, want %q", byID.ID, entryID)
	}
}

// --- Add with metadata flags tests ---

func TestPasswordCmd_AddWithMetadata(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-add-meta-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	const wantPassword = "correct horse battery staple"
	t.Setenv("XKEY_STATIC_PASSWORD", wantPassword)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "GitHubWork",
		"--title", "GitHub (Work)",
		"--username", "jdoe",
		"--url", "https://github.com",
		"--notes", "Work account",
		"--store", storePath,
	})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("password add with metadata failed: %v", err)
	}

	// Verify all fields were persisted.
	backend, err := xkms.NewFileStorageBackend(storePath)
	if err != nil {
		t.Fatalf("failed to open store backend: %v", err)
	}
	store := newTestPasswordStore(t, backend)
	defer func() { _ = store.Close() }()

	pw, err := store.Get("GitHubWork")
	if err != nil {
		t.Fatalf("store.Get(GitHubWork) failed: %v", err)
	}
	if pw.Name != "GitHubWork" {
		t.Errorf("stored entry name = %q, want %q", pw.Name, "GitHubWork")
	}
	if pw.Password != wantPassword {
		t.Errorf("stored entry password = %q, want %q", pw.Password, wantPassword)
	}
	if pw.Title != "GitHub (Work)" {
		t.Errorf("stored entry title = %q, want %q", pw.Title, "GitHub (Work)")
	}
	if pw.Username != "jdoe" {
		t.Errorf("stored entry username = %q, want %q", pw.Username, "jdoe")
	}
	if pw.URL != "https://github.com" {
		t.Errorf("stored entry url = %q, want %q", pw.URL, "https://github.com")
	}
	if pw.Notes != "Work account" {
		t.Errorf("stored entry notes = %q, want %q", pw.Notes, "Work account")
	}
}

func TestPasswordCmd_AddWithoutMetadata(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withTempXKEYHome(t)

	storePath, err := os.MkdirTemp("", "pw-test-add-nometa-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(storePath) })

	t.Setenv("XKEY_STATIC_PASSWORD", "simple123")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{
		"password", "add",
		"--name", "SimplePW",
		"--store", storePath,
	})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("password add without metadata failed: %v", err)
	}

	// Verify optional metadata fields default to empty.
	backend, err := xkms.NewFileStorageBackend(storePath)
	if err != nil {
		t.Fatalf("failed to open store backend: %v", err)
	}
	store := newTestPasswordStore(t, backend)
	defer func() { _ = store.Close() }()

	pw, err := store.Get("SimplePW")
	if err != nil {
		t.Fatalf("store.Get(SimplePW) failed: %v", err)
	}
	if pw.Title != "" {
		t.Errorf("stored entry title = %q, want empty", pw.Title)
	}
	if pw.Username != "" {
		t.Errorf("stored entry username = %q, want empty", pw.Username)
	}
	if pw.URL != "" {
		t.Errorf("stored entry url = %q, want empty", pw.URL)
	}
}

// --- Unlock Subcommand Tests ---

func TestPasswordCmd_Unlock(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	t.Setenv("XKEY_VAULT_PASSPHRASE", "correct horse")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "unlock"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password unlock failed: %v", err)
	}

	if mock.unlockCalls != 1 {
		t.Errorf("PasswordStoreUnlock called %d times, want 1", mock.unlockCalls)
	}

	if mock.lastUnlockReq == nil || mock.lastUnlockReq.Factor != "passphrase" ||
		mock.lastUnlockReq.Passphrase != "correct horse" {
		t.Errorf("unlock credential = %+v, want the passphrase factor", mock.lastUnlockReq)
	}

	if mock.isLocked {
		t.Error("store should be unlocked after unlock command")
	}

	output := buf.String()
	if !strings.Contains(output, "Password store unlocked.") {
		t.Errorf("unlock output missing confirmation, got: %q", output)
	}
}

func TestPasswordCmd_UnlockMissingPassphrase(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)
	t.Setenv("XKEY_VAULT_PASSPHRASE", "")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "unlock"})

	err := RootCmd.Execute()
	if !errors.Is(err, ErrPasswordMissingPassphrase) {
		t.Errorf("unlock without a passphrase: error = %v, want %v", err, ErrPasswordMissingPassphrase)
	}

	if mock.unlockCalls != 0 {
		t.Errorf("PasswordStoreUnlock should not have been called, was called %d times", mock.unlockCalls)
	}
}

func TestPasswordCmd_UnlockServerError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.unlockErr = errors.New("credential rejected")
	withOnlyMockPasswordClient(t, mock)

	t.Setenv("XKEY_VAULT_PASSPHRASE", "wrong")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "unlock"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("unlock with server error should fail")
	}
	if !errors.Is(err, ErrPasswordUnlockFailed) {
		t.Errorf("unlock server error: error = %v, want wrapping %v", err, ErrPasswordUnlockFailed)
	}
}

func TestPasswordCmd_UnlockConnectError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withFailingPasswordClientFactory(t, errors.New("no server"))

	t.Setenv("XKEY_VAULT_PASSPHRASE", "correct horse")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "unlock"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("unlock with connection error should fail")
	}
	if !errors.Is(err, ErrPasswordConnectFailed) {
		t.Errorf("unlock connect error: error = %v, want wrapping %v", err, ErrPasswordConnectFailed)
	}
}

// --- Lock Subcommand Tests ---

func TestPasswordCmd_Lock(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.isLocked = false
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "lock"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password lock failed: %v", err)
	}

	if mock.lockCalls != 1 {
		t.Errorf("PasswordStoreLock called %d times, want 1", mock.lockCalls)
	}

	if !mock.isLocked {
		t.Error("store should be locked after lock command")
	}

	output := buf.String()
	if !strings.Contains(output, "Password store locked.") {
		t.Errorf("lock output missing confirmation, got: %q", output)
	}
}

func TestPasswordCmd_LockServerError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.lockErr = errors.New("lock failed")
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "lock"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("lock with server error should fail")
	}
	if !errors.Is(err, ErrPasswordLockFailed) {
		t.Errorf("lock server error: error = %v, want wrapping %v", err, ErrPasswordLockFailed)
	}
}

func TestPasswordCmd_LockConnectError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withFailingPasswordClientFactory(t, errors.New("no server"))

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "lock"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("lock with connection error should fail")
	}
	if !errors.Is(err, ErrPasswordConnectFailed) {
		t.Errorf("lock connect error: error = %v, want wrapping %v", err, ErrPasswordConnectFailed)
	}
}

// --- Status Subcommand Tests ---

func TestPasswordCmd_Status(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.accessMode = AccessModeSessionBased
	mock.isLocked = false
	mock.autoUnsealed = true
	mock.passwordCount = 12
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "status", "--source", sourceXKMSd})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password status failed: %v", err)
	}

	if mock.statusCalls != 1 {
		t.Errorf("PasswordStoreStatus called %d times, want 1", mock.statusCalls)
	}

	output := buf.String()
	if !strings.Contains(output, "Password Store Status:") {
		t.Errorf("status output missing header, got: %q", output)
	}
	if !strings.Contains(output, "Access Mode:     session_based") {
		t.Errorf("status output missing Access Mode, got: %q", output)
	}
	if !strings.Contains(output, "Locked:          No") {
		t.Errorf("status output missing Locked, got: %q", output)
	}
	if !strings.Contains(output, "Auto-Unsealed:   Yes") {
		t.Errorf("status output missing Auto-Unsealed, got: %q", output)
	}
	if !strings.Contains(output, "Password Count:  12") {
		t.Errorf("status output missing Password Count, got: %q", output)
	}
}

func TestPasswordCmd_StatusLocked(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.accessMode = AccessModePINPerOperation
	mock.isLocked = true
	mock.autoUnsealed = false
	mock.passwordCount = 0
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "status", "--source", sourceXKMSd})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password status (locked) failed: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Access Mode:     pin_per_operation") {
		t.Errorf("status output missing Access Mode, got: %q", output)
	}
	if !strings.Contains(output, "Locked:          Yes") {
		t.Errorf("status output missing Locked, got: %q", output)
	}
	if !strings.Contains(output, "Auto-Unsealed:   No") {
		t.Errorf("status output missing Auto-Unsealed, got: %q", output)
	}
	if !strings.Contains(output, "Password Count:  0") {
		t.Errorf("status output missing Password Count, got: %q", output)
	}
}

func TestPasswordCmd_StatusServerError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.statusErr = errors.New("server down")
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "status", "--source", sourceXKMSd})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("status with server error should fail")
	}
	if !errors.Is(err, ErrPasswordStatusFailed) {
		t.Errorf("status server error: error = %v, want wrapping %v", err, ErrPasswordStatusFailed)
	}
}

func TestPasswordCmd_StatusConnectError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withFailingPasswordClientFactory(t, errors.New("no server"))

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "status", "--source", sourceXKMSd})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("status with connection error should fail")
	}
	if !errors.Is(err, ErrPasswordConnectFailed) {
		t.Errorf("status connect error: error = %v, want wrapping %v", err, ErrPasswordConnectFailed)
	}
}

// --- Access-Mode Subcommand Tests ---

func TestPasswordCmd_AccessModeSessionBased(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "session_based"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password access-mode failed: %v", err)
	}

	if mock.setModeCalls != 1 {
		t.Errorf("PasswordStoreSetAccessMode called %d times, want 1", mock.setModeCalls)
	}

	if mock.lastSetMode != AccessModeSessionBased {
		t.Errorf("set mode = %q, want %q", mock.lastSetMode, AccessModeSessionBased)
	}

	if mock.accessMode != AccessModeSessionBased {
		t.Errorf("access mode = %q, want %q", mock.accessMode, AccessModeSessionBased)
	}

	output := buf.String()
	if !strings.Contains(output, "Access mode set to: session_based") {
		t.Errorf("access-mode output missing confirmation, got: %q", output)
	}
}

func TestPasswordCmd_AccessModePINPerOperation(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.accessMode = AccessModeSessionBased
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "pin_per_operation"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("password access-mode failed: %v", err)
	}

	if mock.accessMode != AccessModePINPerOperation {
		t.Errorf("access mode = %q, want %q", mock.accessMode, AccessModePINPerOperation)
	}

	output := buf.String()
	if !strings.Contains(output, "Access mode set to: pin_per_operation") {
		t.Errorf("access-mode output missing confirmation, got: %q", output)
	}
}

func TestPasswordCmd_AccessModeMissingMode(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode"})

	err := RootCmd.Execute()
	if !errors.Is(err, ErrPasswordMissingMode) {
		t.Errorf("access-mode without --mode: error = %v, want %v", err, ErrPasswordMissingMode)
	}

	if mock.setModeCalls != 0 {
		t.Errorf("PasswordStoreSetAccessMode should not have been called, was called %d times", mock.setModeCalls)
	}
}

func TestPasswordCmd_AccessModeInvalidMode(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "invalid_mode"})

	err := RootCmd.Execute()
	if !errors.Is(err, ErrPasswordInvalidMode) {
		t.Errorf("access-mode with invalid mode: error = %v, want %v", err, ErrPasswordInvalidMode)
	}

	if mock.setModeCalls != 0 {
		t.Errorf("PasswordStoreSetAccessMode should not have been called, was called %d times", mock.setModeCalls)
	}
}

func TestPasswordCmd_AccessModeServerError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	mock.setModeErr = errors.New("access denied")
	withOnlyMockPasswordClient(t, mock)

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "session_based"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("access-mode with server error should fail")
	}
	if !errors.Is(err, ErrPasswordAccessModeFailed) {
		t.Errorf("access-mode server error: error = %v, want wrapping %v", err, ErrPasswordAccessModeFailed)
	}
}

func TestPasswordCmd_AccessModeConnectError(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	withFailingPasswordClientFactory(t, errors.New("no server"))

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "session_based"})

	err := RootCmd.Execute()
	if err == nil {
		t.Fatal("access-mode with connection error should fail")
	}
	if !errors.Is(err, ErrPasswordConnectFailed) {
		t.Errorf("access-mode connect error: error = %v, want wrapping %v", err, ErrPasswordConnectFailed)
	}
}

// --- Unlock/Lock Roundtrip Test ---

func TestPasswordCmd_UnlockLockRoundtrip(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	// Verify store starts locked.
	if !mock.isLocked {
		t.Fatal("store should start locked")
	}

	// Unlock the store.
	t.Setenv("XKEY_VAULT_PASSPHRASE", "my passphrase")

	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "unlock"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("unlock failed: %v", err)
	}

	if mock.isLocked {
		t.Error("store should be unlocked after unlock")
	}

	// Lock the store.
	resetPasswordFlags()
	buf.Reset()
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "lock"})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("lock failed: %v", err)
	}

	if !mock.isLocked {
		t.Error("store should be locked after lock")
	}

	if mock.unlockCalls != 1 {
		t.Errorf("unlock calls = %d, want 1", mock.unlockCalls)
	}
	if mock.lockCalls != 1 {
		t.Errorf("lock calls = %d, want 1", mock.lockCalls)
	}
}

// --- PasswordStoreError Type Tests ---

func TestPasswordStoreError_ErrorFormats(t *testing.T) {
	tests := []struct {
		name     string
		err      *PasswordStoreError
		expected string
	}{
		{
			name:     "operation only",
			err:      &PasswordStoreError{Operation: "test"},
			expected: "password: test",
		},
		{
			name:     "operation with message",
			err:      &PasswordStoreError{Operation: "test", Message: "some message"},
			expected: "password: test: some message",
		},
		{
			name:     "operation with error",
			err:      &PasswordStoreError{Operation: "test", Err: errors.New("inner")},
			expected: "password: test: inner",
		},
		{
			name:     "operation with message and error",
			err:      &PasswordStoreError{Operation: "test", Message: "context", Err: errors.New("inner")},
			expected: "password: test: context: inner",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestPasswordStoreError_Unwrap(t *testing.T) {
	inner := errors.New("inner error")
	pErr := &PasswordStoreError{Operation: "test", Err: inner}

	if pErr.Unwrap() != inner {
		t.Errorf("Unwrap() = %v, want %v", pErr.Unwrap(), inner)
	}

	noInner := &PasswordStoreError{Operation: "test"}
	if noInner.Unwrap() != nil {
		t.Errorf("Unwrap() on error without inner = %v, want nil", noInner.Unwrap())
	}
}

// --- Access Mode Constants Tests ---

func TestAccessModeConstants(t *testing.T) {
	if AccessModePINPerOperation != "pin_per_operation" {
		t.Errorf("AccessModePINPerOperation = %q, want %q", AccessModePINPerOperation, "pin_per_operation")
	}
	if AccessModeSessionBased != "session_based" {
		t.Errorf("AccessModeSessionBased = %q, want %q", AccessModeSessionBased, "session_based")
	}
}

// --- Default Factory Error Tests ---

func TestDefaultPasswordClientFactory_MissingURL(t *testing.T) {
	// Save and clear the xkmsdURL.
	original := xkmsdURL
	xkmsdURL = ""
	defer func() { xkmsdURL = original }()

	_, err := defaultPasswordClientFactory()
	if err == nil {
		t.Fatal("defaultPasswordClientFactory with empty URL should fail")
	}

	var storeErr *PasswordStoreError
	if !errors.As(err, &storeErr) {
		t.Fatalf("error should be *PasswordStoreError, got %T", err)
	}
	if storeErr.Operation != "connect" {
		t.Errorf("error operation = %q, want %q", storeErr.Operation, "connect")
	}
}

// TestDefaultPasswordClientFactory_WithURL previously asserted the STUB
// behavior — the factory always failed with "transport client creation
// requires a running xkmsd server". The factory now builds a real (not yet
// connected) transport client via the shared xkmsd endpoint helper, so a
// well-formed URL must yield a client; connection failures surface later,
// when a command actually dials.
func TestDefaultPasswordClientFactory_WithURL(t *testing.T) {
	original := xkmsdURL
	xkmsdURL = "http://localhost:8080"
	defer func() { xkmsdURL = original }()

	client, err := defaultPasswordClientFactory()
	if err != nil {
		t.Fatalf("defaultPasswordClientFactory with a valid URL: %v", err)
	}
	if client == nil {
		t.Fatal("defaultPasswordClientFactory returned a nil client without an error")
	}
	_ = client.Close()
}

// TestDefaultPasswordClientFactory_UnsupportedScheme verifies a bad scheme is
// rejected as a typed PasswordStoreError rather than yielding a dead client.
func TestDefaultPasswordClientFactory_UnsupportedScheme(t *testing.T) {
	original := xkmsdURL
	xkmsdURL = "ftp://localhost:8080"
	defer func() { xkmsdURL = original }()

	if _, err := defaultPasswordClientFactory(); err == nil {
		t.Fatal("expected an error for an unsupported scheme")
	} else {
		var storeErr *PasswordStoreError
		if !errors.As(err, &storeErr) {
			t.Fatalf("error should be *PasswordStoreError, got %T", err)
		}
		if storeErr.Operation != "connect" {
			t.Errorf("error operation = %q, want %q", storeErr.Operation, "connect")
		}
	}
}

// --- Status After Mode Change Integration Test ---

func TestPasswordCmd_AccessModeThenStatus(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	resetPasswordFlags()
	mock := newMockPasswordStoreClient()
	withOnlyMockPasswordClient(t, mock)

	// Set mode to session_based.
	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "access-mode", "--mode", "session_based"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("access-mode failed: %v", err)
	}

	// Check status reflects the change.
	resetPasswordFlags()
	buf.Reset()
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"password", "status", "--source", sourceXKMSd})

	err = RootCmd.Execute()
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Access Mode:     session_based") {
		t.Errorf("status should reflect session_based mode, got: %q", output)
	}
}

// --- passwordStorePath (go-xkms#929) ---

// TestPasswordStorePath_ExplicitFlagWins verifies that an explicit --store
// value is returned unchanged, without consulting the shared xkey
// data-directory chain at all.
func TestPasswordStorePath_ExplicitFlagWins(t *testing.T) {
	resetPasswordFlags()
	t.Cleanup(resetPasswordFlags)

	if err := setFlagForTest(t, passwordGetCmd.Flags(), "store", "/explicit/store/path"); err != nil {
		t.Fatalf("Set(store): %v", err)
	}

	got, err := passwordStorePath(passwordGetCmd)
	if err != nil {
		t.Fatalf("passwordStorePath: %v", err)
	}
	if got != "/explicit/store/path" {
		t.Errorf("got %q, want %q", got, "/explicit/store/path")
	}
}

// TestPasswordStorePath_DefaultsUnderXKEYHome verifies that an unset --store
// resolves to an absolute path under the resolved xkey data directory
// (<XKEY_HOME>/data/staticpw), never a path relative to the process's
// working directory (go-xkms#929).
func TestPasswordStorePath_DefaultsUnderXKEYHome(t *testing.T) {
	resetPasswordFlags()
	t.Cleanup(resetPasswordFlags)
	withTempXKEYHome(t)
	root := t.TempDir()
	xhome.SetRoot(root)

	got, err := passwordStorePath(passwordGetCmd)
	if err != nil {
		t.Fatalf("passwordStorePath: %v", err)
	}

	want := filepath.Join(root, "data", "staticpw")
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !filepath.IsAbs(got) {
		t.Errorf("got %q, want an absolute path", got)
	}
}

// TestPasswordStorePath_ErrorWhenHomeUnresolvable verifies that resolution
// fails with a typed error, instead of falling back to a cwd-relative path,
// when the xkey home cannot be resolved or created (go-xkms#929).
func TestPasswordStorePath_ErrorWhenHomeUnresolvable(t *testing.T) {
	resetPasswordFlags()
	t.Cleanup(resetPasswordFlags)
	isolateDataDirSources(t)

	// A regular file, not a directory: XKEY_HOME can neither be used nor
	// created as a directory.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv(xhome.EnvHome, blocker)

	if _, err := passwordStorePath(passwordGetCmd); err == nil {
		t.Error("passwordStorePath should fail when the xkey home cannot be resolved")
	}
}

// --- password type ---

// typePasswordHandler implements ipc.Handler for runPasswordType tests. It
// records the last name it was asked to type and returns a scripted
// response, so tests can exercise both the success and daemon-error paths
// without a display or a real virtual keyboard.
type typePasswordHandler struct {
	resp     *ipc.Response
	err      error
	lastName string
}

func (h *typePasswordHandler) HandleTouch() (*ipc.Response, error) {
	return ipc.OKResponse(ipc.ActionApprovedUP), nil
}

func (h *typePasswordHandler) HandleTypePassword(name string) (*ipc.Response, error) {
	h.lastName = name
	return h.resp, h.err
}

func (h *typePasswordHandler) HandleStatus() (*ipc.Response, error) {
	return ipc.OKResponse(ipc.ActionDaemonReady), nil
}

// newPasswordTypeTestCmd builds a detached type command carrying the
// --socket flag pointed at sockPath.
func newPasswordTypeTestCmd(t *testing.T, sockPath string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()

	cmd := &cobra.Command{}
	cmd.Flags().String("socket", sockPath, "")
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	return cmd, &buf
}

func TestRunPasswordType_TypesThroughRunningDaemon(t *testing.T) {
	sockPath := filepath.Join(privateTempDir(t), "xkey-ipc.sock")
	handler := &typePasswordHandler{resp: ipc.OKResponse(ipc.ActionTypedPassword)}

	srv, err := ipc.NewServer(sockPath, handler, nil)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); srv.Close() })

	cmd, buf := newPasswordTypeTestCmd(t, sockPath)
	if err := runPasswordType(cmd, []string{"github"}); err != nil {
		t.Fatalf("runPasswordType() error = %v", err)
	}
	if handler.lastName != "github" {
		t.Errorf("daemon received name = %q, want %q", handler.lastName, "github")
	}
	if !strings.Contains(buf.String(), "Typed password: github") {
		t.Errorf("output = %q, want it to report the typed entry", buf.String())
	}
}

func TestRunPasswordType_DaemonReportsError(t *testing.T) {
	sockPath := filepath.Join(privateTempDir(t), "xkey-ipc.sock")
	handler := &typePasswordHandler{resp: ipc.ErrorResponse("no such entry")}

	srv, err := ipc.NewServer(sockPath, handler, nil)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); srv.Close() })

	cmd, _ := newPasswordTypeTestCmd(t, sockPath)
	err = runPasswordType(cmd, []string{"missing"})
	if !errors.Is(err, ErrPasswordTypeFailed) {
		t.Errorf("error = %v, want %v", err, ErrPasswordTypeFailed)
	}
}

func TestRunPasswordType_DaemonNotRunning(t *testing.T) {
	sockPath := filepath.Join(privateTempDir(t), "no-daemon.sock")

	cmd, _ := newPasswordTypeTestCmd(t, sockPath)
	err := runPasswordType(cmd, []string{"github"})
	if !errors.Is(err, ErrTouchDaemonNotRunning) {
		t.Errorf("error = %v, want %v", err, ErrTouchDaemonNotRunning)
	}
}

func TestRunPasswordType_MissingArgument(t *testing.T) {
	cmd, _ := newPasswordTypeTestCmd(t, "")
	err := runPasswordType(cmd, nil)
	if !errors.Is(err, ErrPasswordMissingTypeArg) {
		t.Errorf("error = %v, want %v", err, ErrPasswordMissingTypeArg)
	}
}
