package cmd

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	guiapp "github.com/automate-the-things/go-xkey/pkg/gui"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// danglingXDGConfig gives the test a home without a config file and a separate
// XDG directory whose xkey.yaml is a symbolic link to a missing file. It
// returns the link.
func danglingXDGConfig(t *testing.T) string {
	t.Helper()
	home := isolateProvisionEnv(t)
	t.Setenv(xhome.EnvHome, home)
	// A command that gets past its config may look for a TPM.
	t.Setenv("TPM_DEVICE_PATH", filepath.Join(t.TempDir(), "tpmrm0"))
	isolateFIDO2ConfigDir(t)
	xkeyconfig.ResetConfigDir()
	enableLocalAppAccessForTest(t)

	link := xkeyconfig.ConfigPath()
	require.False(t, strings.HasPrefix(link, home), "precondition: home and XDG directory differ")
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing.yaml"), link))
	return link
}

// executeRoot runs the real command line and restores what it changes. A
// command that starts serving is stopped after a few seconds.
func executeRoot(t *testing.T, args ...string) error {
	t.Helper()
	isolateConfigFlags(t)
	resetCommandFlagsForTest(t, RootCmd)
	savedHome, savedExplicit := resolvedHome, logLevelExplicit
	t.Cleanup(func() {
		resolvedHome, logLevelExplicit = savedHome, savedExplicit
		RootCmd.SetArgs(nil)
	})
	pipeStdin(t, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd, _, err := RootCmd.Find(args)
	require.NoError(t, err)
	// Cobra keeps the context a command ran with, and a subcommand without one
	// takes that of the root: put both back, or later tests run cancelled.
	rootCtx, cmdCtx := RootCmd.Context(), cmd.Context()
	t.Cleanup(func() {
		RootCmd.SetContext(rootCtx)
		cmd.SetContext(cmdCtx)
	})
	cmd.SetContext(ctx)

	RootCmd.SetArgs(args)
	return RootCmd.ExecuteContext(ctx)
}

// TestExecuteRoot_RestoresTheContexts checks that a run leaves no cancelled
// context on the shared commands: a later test would run with it.
func TestExecuteRoot_RestoresTheContexts(t *testing.T) {
	cmd, _, err := RootCmd.Find([]string{"fido2", "profile", "show"})
	require.NoError(t, err)
	rootBefore, cmdBefore := RootCmd.Context(), cmd.Context()

	t.Run("run", func(t *testing.T) {
		danglingXDGConfig(t)
		require.Error(t, executeRoot(t, "fido2", "profile", "show"))
		require.Error(t, RootCmd.Context().Err(), "precondition: the run cancels its context")
	})

	assert.Equal(t, rootBefore, RootCmd.Context())
	assert.Equal(t, cmdBefore, cmd.Context())
}

// assertConfigLoadError checks that err is the load error and names link.
func assertConfigLoadError(t *testing.T, err error, link string) {
	t.Helper()
	require.ErrorIs(t, err, xkeyconfig.ErrConfigLoadFailed)
	assert.ErrorIs(t, err, guiapp.ErrConfigLoad)
	assert.ErrorContains(t, err, link, "the error names the link")
}

// TestFIDO2Commands_DanglingXDGConfigIsRefused runs every fido2 command on a
// home that loads and an XDG config that does not: each one returns the load
// error instead of running on the default storage. The storage type given to
// the daemon is invalid, so a run that got past the load could not start a
// device either.
func TestFIDO2Commands_DanglingXDGConfigIsRefused(t *testing.T) {
	for _, args := range [][]string{
		{"fido2", "--storage", "invalid"},
		{"fido2", "policy", "list"},
		{"fido2", "policy", "set", "--rpid", "example.com"},
		{"fido2", "policy", "get", "--rpid", "example.com"},
		{"fido2", "policy", "delete", "--rpid", "example.com"},
		{"fido2", "profile", "set", "--transports", "usb"},
		{"fido2", "profile", "show"},
		{"fido2", "init-token"},
		{"fido2", "change-so-pin"},
		{"fido2", "provision-attestation"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			link := danglingXDGConfig(t)
			assertConfigLoadError(t, executeRoot(t, args...), link)
		})
	}
}

// TestExtensionServe_DanglingXDGConfigIsRefused checks that the headless
// server does not start when the config that holds the attestation format
// cannot be loaded.
func TestExtensionServe_DanglingXDGConfigIsRefused(t *testing.T) {
	link := danglingXDGConfig(t)
	socket := filepath.Join(t.TempDir(), "x.sock")
	assertConfigLoadError(t, executeRoot(t, "extension", "serve", "--no-barrier", "--socket", socket), link)
	assert.NoFileExists(t, socket)
}

// explicitConfig writes a config file outside the default places.
func explicitConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "explicit.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// TestFIDO2_ExplicitConfigIgnoresTheDefaultOne gives a good file with --config
// while the default config cannot be loaded: the fido2 commands run on the
// file that was named.
func TestFIDO2_ExplicitConfigIgnoresTheDefaultOne(t *testing.T) {
	danglingXDGConfig(t)
	store := filepath.Join(t.TempDir(), "fido2")
	path := explicitConfig(t, "fido2:\n  storage: file\n  storage_path: "+store+"\n  device_name: ExplicitKey\n")

	require.NoError(t, executeRoot(t, "--config", path, "fido2", "profile", "show"))

	cfg := mustFIDO2Config(t)
	assert.Equal(t, FIDO2StorageTypeFile, cfg.StorageType)
	assert.Equal(t, store, cfg.StoragePath)
	assert.Equal(t, "ExplicitKey", cfg.DeviceName)
}

// TestExtensionServe_ExplicitConfigIgnoresTheDefaultOne is the same for the
// headless server: it starts with its authenticator and stops with the context.
func TestExtensionServe_ExplicitConfigIgnoresTheDefaultOne(t *testing.T) {
	danglingXDGConfig(t)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700)) // the socket needs a private directory
	logPath := filepath.Join(dir, "serve.log")

	// "tpm" is neither the default of the config nor that of the authenticator.
	require.NoError(t, executeRoot(t, "--config", explicitConfig(t, "fido2:\n  attestation: tpm\n"),
		"extension", "serve", "--no-barrier", "--socket", filepath.Join(dir, "x.sock"), "--log-file", logPath))

	logs, err := os.ReadFile(logPath)
	require.NoError(t, err)
	assert.Contains(t, string(logs), "CTAP2 authentication enabled for autofill")
	assert.Regexp(t, `attestation_format"?[:=]"?tpm\b`, string(logs), "the format of the running authenticator")
}

// assertNoFiles checks that nothing was stored below dir.
func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			assert.Fail(t, "a refused run must store nothing", path)
		}
		return err
	}))
}

// TestExtensionServe_RefusedConfigLeavesNoState checks that a start refused
// for its config comes before the barrier and the PIN state are set up.
func TestExtensionServe_RefusedConfigLeavesNoState(t *testing.T) {
	link := danglingXDGConfig(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", provisionTestBarrierPassword)
	home := os.Getenv(xhome.EnvHome)

	err := executeRoot(t, "extension", "serve", "--socket", filepath.Join(t.TempDir(), "x.sock"))

	assertConfigLoadError(t, err, link)
	assertNoFiles(t, home)
	assert.NoDirExists(t, filepath.Join(home, "data", "pin"))
}

// TestRunProvision_RefusedConfigCanBeRetried checks that a run refused for its
// config stores nothing, so that the same command works on a repaired config.
func TestRunProvision_RefusedConfigCanBeRetried(t *testing.T) {
	link := danglingXDGConfig(t)
	home := os.Getenv(xhome.EnvHome)
	args := []string{"--home", home, "--agent", "test-agent"}

	for _, logPath := range []string{
		filepath.Join(home, "provision.log"),
		filepath.Join(home, "missing", "provision.log"), // cannot be opened
	} {
		_, err := runProvisionCmd(t, happyPathSecrets(), append(args, "--log-file", logPath)...)
		assertConfigLoadError(t, err, link)
		assertNoFiles(t, home)
	}

	require.NoError(t, os.Remove(link))
	require.NoError(t, os.WriteFile(link, []byte("fido2:\n  storage: file\n"), 0o600))
	out, err := runProvisionCmd(t, happyPathSecrets(), args...)
	require.NoError(t, err)
	assert.Contains(t, out, "test-agent")
}

// TestRunProvision_StorageTypeOfTheConfig checks where the SO credential goes:
// a daemon with the same config must find it, so "barrier" from the file named
// with --config is used, and only a volatile type is replaced by "file".
func TestRunProvision_StorageTypeOfTheConfig(t *testing.T) {
	for _, tc := range []struct {
		name, storage string
		want          FIDO2StorageType
	}{
		{"barrier", "barrier", FIDO2StorageTypeBarrier},
		{"memory", "memory", FIDO2StorageTypeFile},
		{"file", "file", FIDO2StorageTypeFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.Remove(danglingXDGConfig(t)))
			isolateConfigFlags(t)
			home := os.Getenv(xhome.EnvHome)
			path := explicitConfig(t, "fido2:\n  storage: "+tc.storage+"\n")
			// The password comes from a file only: the FIDO2 store must open with
			// the one provisioning resolved, not with one of its own sources.
			passwordFile := filepath.Join(t.TempDir(), "password")
			require.NoError(t, os.WriteFile(passwordFile, []byte(provisionTestBarrierPassword+"\n"), 0o600))
			secrets := happyPathSecrets()
			secrets.omitBarrier = true

			out, err := runProvisionCmd(t, secrets, "--home", home, "--agent", "test-agent",
				"--config", path, "--barrier-password-file", passwordFile, "--json")
			require.NoError(t, err, out)
			var report AgentProvisionResult
			require.NoError(t, json.Unmarshal([]byte(out), &report))
			require.NotNil(t, report.FIDO2)

			cfg := mustFIDO2Config(t)
			require.Equal(t, FIDO2StorageType(tc.storage), cfg.StorageType, "provisioning leaves the setting alone")
			cfg.StorageType, cfg.BarrierPassword = tc.want, provisionTestBarrierPassword
			storage, err := createFIDO2Storage(cfg, slog.Default())
			require.NoError(t, err)
			defer func() { assert.NoError(t, storage.Close()) }()
			initialized, err := tokenInitialized(storage)
			require.NoError(t, err)
			assert.True(t, initialized, "the SO credential is in the %s store", tc.want)

			wantPath := cfg.StoragePath
			if tc.want == FIDO2StorageTypeBarrier {
				wantPath = cfg.barrierStoreDir
				assert.NoDirExists(t, filepath.Join(home, "data", "fido2"), "no file store beside the barrier")
			}
			assert.Equal(t, wantPath, report.FIDO2.StoragePath)
		})
	}
}
