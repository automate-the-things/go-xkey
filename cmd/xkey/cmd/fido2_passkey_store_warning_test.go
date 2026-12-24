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

// go-qrdb's seal barrier is the ONE at-rest encryption the daemon relies on
// for the FIDO2 passkey store; xkey adds no per-credential wrap of its own.
// `--storage-type file` has no barrier under it, so the daemon must warn once
// per store open that private keys land on disk in plaintext, and point at
// the remedy. `--storage-type memory` never touches disk, so it must not
// carry the same warning (#181).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
)

func TestCreateFIDO2Storage_FileWarnsUnencrypted(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := &FIDO2Config{
		StorageType: FIDO2StorageTypeFile,
		StoragePath: t.TempDir(),
	}

	storage, err := createFIDO2Storage(cfg, logger)
	require.NoError(t, err)
	defer func() { _ = storage.Close() }()

	got := buf.String()
	assert.Contains(t, got, "passkey store is unencrypted at rest",
		"a plain file store must warn that private keys are plaintext")
	assert.Contains(t, got, "xkey barrier init",
		"the warning must point the operator at the remedy")
}

func TestCreateFIDO2Storage_MemoryDoesNotWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := &FIDO2Config{StorageType: FIDO2StorageTypeMemory}

	storage, err := createFIDO2Storage(cfg, logger)
	require.NoError(t, err)
	defer func() { _ = storage.Close() }()

	assert.Empty(t, buf.String(),
		"in-memory storage never touches disk and must not carry the plaintext warning")
}

// The barrier the file-storage warning asks for is the one the daemon opens,
// also where XKEY_DATA_DIR leads elsewhere.
func TestCreateFIDO2Storage_FileWarningNamesTheDaemonsDirectory(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Setenv("XKEY_DATA_DIR", t.TempDir())
	var buf bytes.Buffer

	storage, err := createFIDO2Storage(&FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: t.TempDir()},
		slog.New(slog.NewTextHandler(&buf, nil)))
	require.NoError(t, err)
	defer func() { assert.NoError(t, storage.Close()) }()

	assert.Contains(t, buf.String(), "xkey barrier init --strategy software --data-dir '"+backupTestDataDir(home)+"'")
}

// Without a home to find, the command names no directory.
func TestFIDO2BarrierSetup_NoHome(t *testing.T) {
	isolatedBackupHome(t)
	t.Setenv("XKEY_HOME", "")
	t.Setenv("HOME", "")
	assert.Equal(t, "xkey barrier init --strategy software", fido2BarrierSetup())
}

// xkeyArguments runs command in a shell, as an operator does who pastes it,
// and returns the arguments xkey gets. No xkey program runs.
func xkeyArguments(t *testing.T, command string) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "sh", "-c", `xkey() { printf '%s\n' "$@"; }; `+command).Output()
	require.NoError(t, err, command)
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
}

// The setup command can be copied from the log line as it stands, in both
// formats of the log, also when the path has a space.
func TestFIDO2BarrierSetup_CopiedFromTheLogLine(t *testing.T) {
	home := filepath.Join(t.TempDir(), "my $HOME `xkey`")
	t.Setenv("XKEY_HOME", home)
	want := []string{"barrier", "init", "--strategy", "software", "--data-dir", filepath.Join(home, "data")}

	formats := map[string]struct {
		handler func(io.Writer) slog.Handler
		before  string
	}{
		"json": {func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) }, `"setup":"`},
		"text": {func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) }, `setup="`},
	}
	warnings := map[string]func(*testing.T, *slog.Logger){
		"session only": func(_ *testing.T, logger *slog.Logger) {
			warnFIDO2SessionOnlyPasskeys(&FIDO2Config{Backend: "software", StorageType: FIDO2StorageTypeMemory}, logger)
		},
		"unencrypted": func(t *testing.T, logger *slog.Logger) {
			storage, err := createFIDO2Storage(&FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: t.TempDir()}, logger)
			require.NoError(t, err)
			require.NoError(t, storage.Close())
		},
	}
	for format, f := range formats {
		for name, warn := range warnings {
			t.Run(format+"/"+name, func(t *testing.T) {
				var buf bytes.Buffer
				warn(t, slog.New(f.handler(&buf)))

				_, rest, found := strings.Cut(buf.String(), f.before)
				require.True(t, found, buf.String())
				command, _, found := strings.Cut(rest, `"`)
				require.True(t, found, buf.String())
				assert.Equal(t, want, xkeyArguments(t, command))
			})
		}
	}
}

// Any path is one word for the shell, once the log's own escapes are undone.
func TestFIDO2BarrierSetup_AnyPath(t *testing.T) {
	for _, name := range []string{"plain", "Jo's xkey", `a "b" c`, `back\slash`, "$(touch x);&|*"} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), name)
			t.Setenv("XKEY_HOME", home)
			args := xkeyArguments(t, fido2BarrierSetup())
			assert.Equal(t, filepath.Join(home, "data"), args[len(args)-1])
		})
	}
}

// The barrier alone does not encrypt a file store, so the warning names the
// start options that do, and says what happens to the passkeys on disk. The
// options are followed here: the old passkey stays as it is, and only the new
// one is in the barrier and not readable on disk.
func TestNewFIDO2Device_FileStorageRemedyEncryptsNewPasskeys(t *testing.T) {
	initFIDO2TestBarrier(t)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	fileStore := t.TempDir()
	passwordFile := filepath.Join(t.TempDir(), "barrier-password")
	require.NoError(t, os.WriteFile(passwordFile, []byte(fido2TestBarrierPassword+"\n"), 0o600))

	var buf bytes.Buffer
	cfg := seedPINConfig(t, FIDO2StorageTypeFile, fileStore, "")
	cfg.CDPEnabled = true
	device, err := newFIDO2Device(t.Context(), cfg, slog.New(slog.NewJSONHandler(&buf, nil)))
	require.NoError(t, err)
	require.NoError(t, device.storage.Store(&authenticator.StoredCredential{
		CredentialID: []byte("old-passkey"), RPID: "old.example.com", Algorithm: keybackend.COSEAlgES256,
	}))
	require.NoError(t, device.Close())

	var entry struct {
		Msg    string `json:"msg"`
		Remedy string `json:"remedy"`
	}
	require.NoError(t, json.NewDecoder(&buf).Decode(&entry))
	require.Contains(t, entry.Msg, "passkey store is unencrypted at rest")
	assert.Contains(t, entry.Remedy, "start with --storage barrier --barrier-password-file FILE")
	assert.Contains(t, entry.Remedy, "passkeys already on disk stay there as they are")
	assert.Contains(t, entry.Remedy, "no command moves them")

	xkms.Reset()
	cfg = seedPINConfig(t, FIDO2StorageTypeBarrier, "", "")
	cfg.CDPEnabled = true
	cfg.BarrierPasswordFile = passwordFile
	device, err = newFIDO2Device(t.Context(), cfg, discardLogger())
	require.NoError(t, err)
	defer func() { assert.NoError(t, device.Close()) }()
	_, err = device.storage.Load([]byte("old-passkey"))
	require.Error(t, err, "the barrier does not have the passkey of the file store")
	require.NoError(t, device.storage.Store(&authenticator.StoredCredential{
		CredentialID: []byte("new-passkey"), RPID: "new.example.com", Algorithm: keybackend.COSEAlgES256,
	}))

	barrierDir, err := fido2BarrierDataDir()
	require.NoError(t, err)
	assert.True(t, directoryContains(t, fileStore, "old.example.com"), "the file store keeps the old passkey as it is")
	assert.False(t, directoryContains(t, barrierDir, "new.example.com"), "the barrier encrypts the new passkey")
}

// directoryContains reports whether a file under dir has text in it.
func directoryContains(t *testing.T, dir, text string) bool {
	t.Helper()
	found := false
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		found = found || bytes.Contains(content, []byte(text))
		return err
	}))
	return found
}

// TestNewFIDO2Device_FileStorageWarnsUnencrypted proves the warning reaches
// the operator through the daemon's real construction path, not merely
// through the storage factory in isolation.
func TestNewFIDO2Device_FileStorageWarnsUnencrypted(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := seedPINConfig(t, FIDO2StorageTypeFile, t.TempDir(), "")

	device, err := newFIDO2Device(t.Context(), cfg, logger)
	require.NoError(t, err)
	defer func() { _ = device.Close() }()

	assert.Contains(t, buf.String(), "passkey store is unencrypted at rest")
}

// TestNewFIDO2Device_MemoryStorageDoesNotWarn is the counterpart: the CLI
// default (memory) must stay silent about at-rest encryption since nothing
// is written to disk.
func TestNewFIDO2Device_MemoryStorageDoesNotWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := seedPINConfig(t, FIDO2StorageTypeMemory, t.TempDir(), "")

	device, err := newFIDO2Device(t.Context(), cfg, logger)
	require.NoError(t, err)
	defer func() { _ = device.Close() }()

	assert.NotContains(t, buf.String(), "passkey store is unencrypted at rest")
}

const sessionOnlyWarning = "passkeys last for this session only"

// Every valid combination of key backend and storage either keeps passkeys
// after the daemon stops, or warns that it does not and names the option
// that does.
func TestWarnFIDO2SessionOnlyPasskeys(t *testing.T) {
	tests := []struct {
		backend string
		storage FIDO2StorageType
		cdp     bool
		lasts   bool
	}{
		{"software", FIDO2StorageTypeMemory, false, false},
		{"software", FIDO2StorageTypeFile, false, false},
		{"software", FIDO2StorageTypeBarrier, false, true},
		{"tpm2", FIDO2StorageTypeMemory, false, false},
		{"tpm2", FIDO2StorageTypeFile, false, false},
		{"tpm2", FIDO2StorageTypeBarrier, false, true},
		{"phone", FIDO2StorageTypeMemory, false, false},
		{"phone", FIDO2StorageTypeFile, false, true},
		{"phone", FIDO2StorageTypeBarrier, false, true},
		{"software", FIDO2StorageTypeMemory, true, false},
		{"software", FIDO2StorageTypeFile, true, true},
		{"software", FIDO2StorageTypeBarrier, true, true},
		{"tpm2", FIDO2StorageTypeMemory, true, false},
		{"tpm2", FIDO2StorageTypeFile, true, true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s/cdp=%t", tt.backend, tt.storage, tt.cdp), func(t *testing.T) {
			cfg := &FIDO2Config{Backend: tt.backend, StorageType: tt.storage, CDPEnabled: tt.cdp}
			assert.Equal(t, tt.lasts, fido2PasskeysOutlastProcess(cfg))

			var buf bytes.Buffer
			warnFIDO2SessionOnlyPasskeys(cfg, slog.New(slog.NewTextHandler(&buf, nil)))

			got := buf.String()
			if tt.lasts {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, 1, strings.Count(got, sessionOnlyWarning))
			assert.Contains(t, got, "--storage barrier")
			assert.Contains(t, got, "xkey barrier init --strategy software")
			assert.Contains(t, got, "--barrier-password-file")
			assert.Equal(t, tt.backend == "phone", strings.Contains(got, "--storage file"),
				"file storage keeps passkeys only for the phone backend")
		})
	}
}

// The daemon gives the session-only warning once per start, and not at all
// when the passkeys last.
func TestNewFIDO2Device_SessionOnlyWarning(t *testing.T) {
	for storageType, want := range map[FIDO2StorageType]int{
		FIDO2StorageTypeMemory:  1,
		FIDO2StorageTypeFile:    1,
		FIDO2StorageTypeBarrier: 0,
	} {
		t.Run(string(storageType), func(t *testing.T) {
			initFIDO2TestBarrier(t)
			t.Cleanup(xkms.Reset)
			var buf bytes.Buffer
			cfg := seedPINConfig(t, storageType, t.TempDir(), "")
			cfg.BarrierPassword = fido2TestBarrierPassword

			device, err := newFIDO2Device(t.Context(), cfg, slog.New(slog.NewTextHandler(&buf, nil)))
			require.NoError(t, err)
			defer func() { assert.NoError(t, device.Close()) }()

			assert.Equal(t, want, strings.Count(buf.String(), sessionOnlyWarning))
		})
	}
}

// The daemon does not call --cdp passkeys session-only when they are in file
// storage, and does when they are in memory.
func TestNewFIDO2Device_SessionOnlyWarningWithCDP(t *testing.T) {
	for storageType, want := range map[FIDO2StorageType]int{
		FIDO2StorageTypeMemory: 1,
		FIDO2StorageTypeFile:   0,
	} {
		t.Run(string(storageType), func(t *testing.T) {
			var buf bytes.Buffer
			cfg := seedPINConfig(t, storageType, t.TempDir(), "")
			cfg.CDPEnabled = true

			device, err := newFIDO2Device(t.Context(), cfg, slog.New(slog.NewTextHandler(&buf, nil)))
			require.NoError(t, err)
			defer func() { assert.NoError(t, device.Close()) }()

			assert.Equal(t, want, strings.Count(buf.String(), sessionOnlyWarning))
		})
	}
}

// An operator who follows the setup the warning names gets a barrier the
// daemon opens, and passkeys that sign after a restart. Every option in the
// text must exist on the command it is named for. The setup also works where
// XKEY_DATA_DIR or the data_dir setting leads `xkey barrier init` elsewhere,
// and leaves that other directory alone.
func TestWarnFIDO2SessionOnlyPasskeys_SuggestedSetupWorks(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, elsewhere string)
	}{
		{name: "default directory", setup: func(*testing.T, string) {}},
		{name: "XKEY_DATA_DIR", setup: func(t *testing.T, elsewhere string) { t.Setenv("XKEY_DATA_DIR", elsewhere) }},
		{name: "data_dir setting", setup: func(_ *testing.T, elsewhere string) { viper.Set("data_dir", elsewhere) }},
		{name: "home a shell would split", setup: func(t *testing.T, _ string) {
			t.Setenv("XKEY_HOME", filepath.Join(t.TempDir(), "my $HOME \"xkey\""))
		}},
		{name: "home with a single quote", setup: func(t *testing.T, _ string) {
			t.Setenv("XKEY_HOME", filepath.Join(t.TempDir(), "Jo's xkey"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			elsewhere := t.TempDir()
			requireSuggestedSetupWorks(t, func() { tt.setup(t, elsewhere) })
			barriers, err := filepath.Glob(filepath.Join(elsewhere, "barrier*"))
			require.NoError(t, err)
			assert.Empty(t, barriers, "the setup must not make a barrier in the other directory")
		})
	}
}

// requireInTestDirectory stops the test when path is outside its temporary
// directories, so that it never writes to the xkey home of the user.
func requireInTestDirectory(t *testing.T, path string) {
	t.Helper()
	rel, err := filepath.Rel(filepath.Dir(t.TempDir()), path)
	require.NoError(t, err)
	require.True(t, filepath.IsLocal(rel), "%s is outside the test directory", path)
}

// requireSuggestedSetupWorks follows the warning's text word by word on an
// empty home, after setup has changed the environment.
func requireSuggestedSetupWorks(t *testing.T, setup func()) {
	t.Helper()
	t.Setenv("XKEY_HOME", filepath.Join(isolatedBackupHome(t), ".xkey"))
	isolateBarrier(t)
	barrierDataDir = "" // only the text may name a directory
	setup()
	home, err := xhome.ResolvePlanned()
	require.NoError(t, err)
	requireInTestDirectory(t, home.DataDir())
	barrierStrategy = barrierInitCmd.Flags().Lookup("strategy").DefValue
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	var buf bytes.Buffer
	warnFIDO2SessionOnlyPasskeys(&FIDO2Config{Backend: "software", StorageType: FIDO2StorageTypeMemory},
		slog.New(slog.NewJSONHandler(&buf, nil)))
	var entry struct {
		Setup  string `json:"setup"`
		Remedy string `json:"remedy"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &entry))

	fields := xkeyArguments(t, entry.Setup)
	require.Greater(t, len(fields), 2, entry.Setup)
	require.Equal(t, []string{"barrier", "init"}, fields[:2])
	fields = fields[2:]
	require.Zero(t, len(fields)%2, "each option of barrier init has a value")
	for i := 0; i < len(fields); i += 2 {
		flag := barrierInitCmd.Flag(strings.TrimPrefix(fields[i], "--"))
		require.NotNil(t, flag, "barrier init has no option %s", fields[i])
		require.NoError(t, flag.Value.Set(fields[i+1]))
	}
	for _, word := range strings.Fields(entry.Remedy) {
		if name, isFlag := strings.CutPrefix(word, "--"); isFlag {
			assert.NotNil(t, fido2Cmd.Flags().Lookup(name), "the daemon has no option %s", word)
		}
	}
	require.Contains(t, entry.Remedy, "--barrier-password-file", "the text says how the daemon gets the password")

	initDir, err := resolveBarrierDataDir()
	require.NoError(t, err)
	requireInTestDirectory(t, initDir)
	pipeBarrier(t, fido2TestBarrierPassword, fido2TestBarrierPassword)
	_, err = runBarrierCmd(t, runBarrierInit)
	require.NoError(t, err)

	passwordFile := filepath.Join(t.TempDir(), "barrier-password")
	require.NoError(t, os.WriteFile(passwordFile, []byte(fido2TestBarrierPassword+"\n"), 0o600))
	start := func() *fido2Device {
		xkms.Reset()
		cfg := seedPINConfig(t, FIDO2StorageTypeBarrier, "", "")
		cfg.BarrierPasswordFile = passwordFile
		require.NoError(t, cfg.Validate())
		device, err := newFIDO2Device(t.Context(), cfg, discardLogger())
		require.NoError(t, err)
		return device
	}

	first := start()
	passkey := registerTestPasskey(t, first.auth)
	require.NoError(t, first.Close())

	second := start()
	defer func() { assert.NoError(t, second.Close()) }()
	requireTestPasskeySigns(t, second.auth, passkey)
}
