package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/sshstore"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// testSSHBarrierPassword unseals the barrier withBarrierSSHStore makes.
const testSSHBarrierPassword = "ssh-barrier-test-pw"

// withBarrierSSHStore isolates the local SSH store in a temp HOME under an
// initialized passphrase barrier, with no barrier password in the
// environment. The configuration names a TPM device that does not exist, so
// starting the key backends never reaches the host's TPM.
func withBarrierSSHStore(t *testing.T) (home, dataDir string) {
	t.Helper()
	home = withEmbeddedSSHStore(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	t.Setenv("SSH_AUTH_SOCK", "")
	dataDir = filepath.Join(home, ".xkey-store")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))

	svc := services.NewBarrierService(home, slog.Default())
	svc.SetDataDir(dataDir)
	require.NoError(t, svc.Initialize(testSSHBarrierPassword, string(xkmssdk.StrategyPassphrase)))
	require.NoError(t, svc.Seal())

	cfg := xkeyconfig.DefaultConfig()
	cfg.TPM.Device = filepath.Join(t.TempDir(), "no-tpm")
	loadedConfig = cfg
	return home, dataDir
}

// seedBarrierProfile stores p the way the xkey app does: in the "ssh/" view
// of its unsealed barrier.
func seedBarrierProfile(t *testing.T, dataDir string, p *sshsdk.Profile) {
	t.Helper()
	barrier, err := openBarrierBackend(testSSHBarrierPassword, dataDir, "")
	require.NoError(t, err)
	defer func() { require.NoError(t, barrier.Close()) }()
	view, err := sshstore.ResolveBackend("", "", barrier)
	require.NoError(t, err)
	kv, err := xkmssdk.NewKVStoreAdapter(view)
	require.NoError(t, err)
	store, err := sshsdk.NewProfileStore(xkmssdk.NewStoreDAOFactory(kv))
	require.NoError(t, err)
	require.NoError(t, store.Add(p))
}

// runSSHTestCmd runs handler on a fresh command and returns its output.
func runSSHTestCmd(t *testing.T, run func(*cobra.Command, []string) error, flags map[string]string, args ...string) (string, error) {
	t.Helper()
	cmd, out := sshTestCmd(t)
	for _, name := range []string{"folder", "user", "key-source", "ssh-config-alias", "identity", "key-scope", "key-owner", "notes"} {
		cmd.Flags().String(name, "", "")
	}
	cmd.Flags().Int("port", 22, "")
	cmd.Flags().Bool("persist-session", false, "")
	setSSHFlags(t, cmd, flags)
	err := run(cmd, args)
	return out.String(), err
}

// refuseSSHClientRuns fails the test if a command starts the ssh client.
func refuseSSHClientRuns(t *testing.T) {
	t.Helper()
	saved := runSSHClient
	runSSHClient = func(args, _ []string) error {
		t.Errorf("ssh was started with %q", args)
		return nil
	}
	t.Cleanup(func() { runSSHClient = saved })
}

// recordSSHClientRuns replaces the ssh client and returns the argument lists
// it was started with.
func recordSSHClientRuns(t *testing.T) *[][]string {
	t.Helper()
	runs := &[][]string{}
	saved := runSSHClient
	runSSHClient = func(args, _ []string) error {
		*runs = append(*runs, args)
		return nil
	}
	t.Cleanup(func() { runSSHClient = saved })
	return runs
}

// testAuthorizedKey returns the authorized_keys line of a new key.
func testAuthorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
}

// TestSSHBarrier_CommandsOpenTheStoreWithTheOperatorsPassword runs the SSH
// commands on an encrypted store: with the password they find what was stored
// before (a profile the app wrote included); with a wrong password, or none,
// they refuse with a typed error and change nothing.
func TestSSHBarrier_CommandsOpenTheStoreWithTheOperatorsPassword(t *testing.T) {
	_, dataDir := withBarrierSSHStore(t)
	seedBarrierProfile(t, dataDir, &sshsdk.Profile{Name: "app-profile", Host: "app.example.com"})

	sel := func(extra ...string) map[string]string {
		flags := map[string]string{"scope": "user", "owner": "alice"}
		for i := 0; i+1 < len(extra); i += 2 {
			flags[extra[i]] = extra[i+1]
		}
		return flags
	}
	line := testAuthorizedKey(t)

	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	_, err := runSSHTestCmd(t, runSSHKeysGenerate, sel("name", "laptop"))
	require.NoError(t, err)
	_, err = runSSHTestCmd(t, runSSHHostKeysAdd, sel("host", "pinned.example.com", "key", line))
	require.NoError(t, err)
	_, err = runSSHTestCmd(t, runSSHAuthorizedAdd, sel("name", "entry"), line)
	require.NoError(t, err)
	sessions, closeSessions, err := func() (sshsdk.ConsoleSessionStore, func(), error) {
		cmd, _ := sshTestCmd(t)
		return xkeySessionStore(cmd)
	}()
	require.NoError(t, err)
	require.NoError(t, sessions.Save(&sshsdk.ConsoleSessionRecord{ID: "sess-1", Title: "kept", Host: "h"}))
	closeSessions()

	reads := []struct {
		name string
		run  func(*cobra.Command, []string) error
		want string
	}{
		{"keys list", runSSHKeysList, "user/alice/laptop"},
		{"host-keys list", runSSHHostKeysList, "pinned.example.com"},
		{"authorized-keys list", runSSHAuthorizedList, strings.Fields(line)[1]},
		{"profile list", runSSHProfileList, "app-profile"},
		{"sessions list", runSSHSessionsList, "sess-1"},
	}
	writes := []struct {
		name  string
		run   func(*cobra.Command, []string) error
		flags map[string]string
		args  []string
	}{
		{"keys generate", runSSHKeysGenerate, sel("name", "second"), nil},
		{"keys delete", runSSHKeysDelete, sel("name", "laptop"), nil},
		{"host-keys remove", runSSHHostKeysRemove, sel("host", "pinned.example.com"), nil},
		{"authorized-keys remove", runSSHAuthorizedRemove, sel("name", "entry"), nil},
		{"profile add", runSSHProfileAdd, map[string]string{"name": "new", "host": "h"}, nil},
		{"profile remove", runSSHProfileRemove, nil, []string{"app-profile"}},
		{"sessions remove", runSSHSessionsRemove, nil, []string{"sess-1"}},
	}

	readAll := func(t *testing.T) map[string]string {
		t.Helper()
		t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
		got := map[string]string{}
		for _, r := range reads {
			out, err := runSSHTestCmd(t, r.run, nil)
			require.NoError(t, err, r.name)
			assert.Contains(t, out, r.want, r.name)
			got[r.name] = out
		}
		return got
	}
	before := readAll(t)

	t.Run("no password", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		check := func(name string, err error) {
			assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed, name)
			assert.ErrorIs(t, err, ErrServeBarrierPasswordRequired, name)
		}
		files := storeFiles(t, dataDir)
		for _, r := range reads {
			out, err := runSSHTestCmd(t, r.run, nil)
			check(r.name, err)
			assert.Empty(t, out, r.name)
		}
		for _, w := range writes {
			_, err := runSSHTestCmd(t, w.run, w.flags, w.args...)
			check(w.name, err)
		}
		assert.Equal(t, files, storeFiles(t, dataDir), "a refused command changes nothing")
	})

	t.Run("wrong password", func(t *testing.T) {
		const wrong = "not-the-password"
		t.Setenv("XKEY_BARRIER_PASSWORD", wrong)
		files := storeFiles(t, dataDir)
		// The barrier delays the unseal after a wrong password, so each
		// command gets its own copy of the store.
		refused := func(name string, run func(*cobra.Command, []string) error, flags map[string]string, args ...string) {
			home := t.TempDir()
			copied := filepath.Join(home, ".xkey-store")
			require.NoError(t, os.CopyFS(copied, os.DirFS(dataDir)))
			t.Setenv("HOME", home)
			out, err := runSSHTestCmd(t, run, flags, args...)
			assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed, name)
			assert.NotErrorIs(t, err, ErrServeBarrierPasswordRequired, name)
			if err != nil {
				assert.NotContains(t, err.Error(), wrong, name)
			}
			assert.Empty(t, out, name)
			assert.Equal(t, files, storeFiles(t, copied), "%s: a refused command changes nothing", name)
		}
		for _, r := range reads {
			refused(r.name, r.run, nil)
		}
		for _, w := range writes {
			refused(w.name, w.run, w.flags, w.args...)
		}
	})

	assert.Equal(t, before, readAll(t), "the entries are still there")
}

// storeFiles returns the content of every file under dir by its path, without
// the record of the barrier's sealed root key: the barrier itself counts
// refused unseals in it.
func storeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if rel, _ := filepath.Rel(dir, path); !strings.Contains(string(data), "barrier/root_key{") {
			files[rel] = string(data)
		}
		return err
	}))
	return files
}

// TestSSHBarrier_PasswordInputs gives the barrier password through the flags
// the other barrier-backed commands take.
func TestSSHBarrier_PasswordInputs(t *testing.T) {
	_, dataDir := withBarrierSSHStore(t)
	seedBarrierProfile(t, dataDir, &sshsdk.Profile{Name: "app-profile", Host: "app.example.com"})

	t.Run("stdin", func(t *testing.T) {
		saved := stdinReader
		stdinReader = func() ([]byte, error) { return []byte(testSSHBarrierPassword + "\n"), nil }
		t.Cleanup(func() { stdinReader = saved })
		out, err := runSSHTestCmd(t, runSSHProfileList, map[string]string{"barrier-password-stdin": "true"})
		require.NoError(t, err)
		assert.Contains(t, out, "app-profile")
	})
	t.Run("file", func(t *testing.T) {
		out, err := runSSHTestCmd(t, runSSHProfileList, map[string]string{"barrier-password-file": writeTestPasswordFile(t)})
		require.NoError(t, err)
		assert.Contains(t, out, "app-profile")
	})
	for _, name := range []string{"barrier-password-stdin", "barrier-password-file"} {
		assert.NotNil(t, SSHCmd.PersistentFlags().Lookup(name), "every ssh command takes --%s", name)
	}
}

func writeTestPasswordFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pw")
	require.NoError(t, os.WriteFile(path, []byte(testSSHBarrierPassword+"\n"), 0o600))
	return path
}

// countedFlag is a string flag that counts how often it is read.
type countedFlag struct {
	value string
	reads int
}

func (f *countedFlag) String() string     { f.reads++; return f.value }
func (f *countedFlag) Set(v string) error { f.value = v; return nil }
func (f *countedFlag) Type() string       { return "string" }

// countBarrierPasswordReads makes cmd take the barrier password from a file
// and counts how often the command asks for it.
func countBarrierPasswordReads(t *testing.T, cmd *cobra.Command) *countedFlag {
	t.Helper()
	counted := &countedFlag{value: writeTestPasswordFile(t)}
	flag := cmd.Flags().Lookup("barrier-password-file")
	require.NotNil(t, flag)
	flag.Value = counted
	return counted
}

// TestSSHBarrier_ConnectAndConsoleAskForThePasswordOnce runs both commands on
// a saved profile with a managed key: they open the store for the profile and
// again for the key and the pins, and read the password once.
func TestSSHBarrier_ConnectAndConsoleAskForThePasswordOnce(t *testing.T) {
	_, dataDir := withBarrierSSHStore(t)
	t.Setenv("TMPDIR", shortSocketTempDir(t))
	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{"scope": "user", "owner": "local", "name": "laptop"})
	require.NoError(t, err)
	pub, err := runSSHTestCmd(t, runSSHKeysExport, map[string]string{"scope": "user", "owner": "local", "name": "laptop"})
	require.NoError(t, err)
	clientKey, _, _, _, err := gossh.ParseAuthorizedKey([]byte(pub))
	require.NoError(t, err)

	server := startConsoleTestServerWith(t, clientKey, true)
	seedBarrierProfile(t, dataDir, &sshsdk.Profile{
		Name: "box", Host: "127.0.0.1", Port: server.port, User: "ops", KeyScope: "user", KeyName: "laptop",
	})
	_, err = runSSHTestCmd(t, runSSHHostKeysAdd, map[string]string{
		"scope": "user", "owner": "local", "host": "127.0.0.1",
		"key": strings.TrimSpace(string(gossh.MarshalAuthorizedKey(server.hostKey))),
	})
	require.NoError(t, err)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")

	t.Run("connect", func(t *testing.T) {
		runs := recordSSHClientRuns(t)
		cmd := newSSHConnectCmd(t)
		password := countBarrierPasswordReads(t, cmd)
		require.NoError(t, runSSHConnect(cmd, []string{"box"}))
		assert.Len(t, *runs, 1)
		assert.Equal(t, 1, password.reads)
	})
	t.Run("console", func(t *testing.T) {
		cmd := sshConsoleTestCmd()
		password := countBarrierPasswordReads(t, cmd)
		require.NoError(t, runSSHConsole(cmd, []string{"box"}))
		assert.Equal(t, "ops", <-server.users)
		assert.Equal(t, 1, password.reads)
	})
}

// TestSSHBarrier_TPM2BarrierAsksForNoPassword opens the store of a tpm2
// barrier on a host without a TPM: the TPM is what is missing, not a password.
func TestSSHBarrier_TPM2BarrierAsksForNoPassword(t *testing.T) {
	home := withEmbeddedSSHStore(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	writeTPM2BarrierRootKey(t, filepath.Join(home, ".xkey-store"))

	open := func(cmd *cobra.Command) {
		t.Helper()
		backend, err := xkeySSHBackend(cmd)
		require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
		require.ErrorIs(t, err, ErrBarrierStoreTPMUnavailable)
		require.NotErrorIs(t, err, ErrServeBarrierPasswordRequired)
		assert.Nil(t, backend)
	}

	cmd, _ := sshTestCmd(t)
	open(cmd)

	cmd, _ = sshTestCmd(t)
	password := countBarrierPasswordReads(t, cmd)
	open(cmd)
	assert.Zero(t, password.reads)
}

// TestSSHBarrier_TPM2BarrierOpensWithTheTPM opens the SSH store of a tpm2
// barrier the TPM unseals: a password is read only when the barrier was made
// with one, and once for all opens of a command.
func TestSSHBarrier_TPM2BarrierOpensWithTheTPM(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		reads          int
	}{
		{"without a password", "", 0},
		{"with a password", testSSHBarrierPassword, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := withEmbeddedSSHStore(t)
			dataDir := filepath.Join(home, ".xkey-store")
			require.NoError(t, os.MkdirAll(dataDir, 0o700))
			tpm := withTPM2Barrier(t, home, dataDir, tc.password)

			cmd, _ := sshTestCmd(t)
			password := countBarrierPasswordReads(t, cmd)
			for range 2 {
				backend, err := xkeySSHBackend(cmd)
				require.NoError(t, err)
				require.NoError(t, backend.Close())
			}
			assert.Equal(t, tc.reads, password.reads)
			assert.Equal(t, []string{tc.password, tc.password}, tpm.unseals)
		})
	}

	t.Run("wrong password", func(t *testing.T) {
		home := withEmbeddedSSHStore(t)
		dataDir := filepath.Join(home, ".xkey-store")
		require.NoError(t, os.MkdirAll(dataDir, 0o700))
		withTPM2Barrier(t, home, dataDir, testSSHBarrierPassword)
		t.Setenv("XKEY_BARRIER_PASSWORD", "not-the-password")

		cmd, _ := sshTestCmd(t)
		backend, err := xkeySSHBackend(cmd)
		require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
		require.ErrorIs(t, err, errFakeTPMAuth)
		assert.Nil(t, backend)
	})
}

// sshBarrierKinds prepares the SSH store of a temp HOME for each kind of
// barrier, and without one.
var sshBarrierKinds = map[string]func(t *testing.T){
	"tpm2": func(t *testing.T) {
		home := withEmbeddedSSHStore(t)
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		t.Setenv("SSH_AUTH_SOCK", "")
		writeTPM2BarrierRootKey(t, filepath.Join(home, ".xkey-store"))
	},
	"passphrase": func(t *testing.T) { withBarrierSSHStore(t) },
	"no barrier": func(t *testing.T) {
		withEmbeddedSSHStore(t)
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		t.Setenv("SSH_AUTH_SOCK", "")
	},
}

// TestRefuseSSHStdinConflict_ForEveryBarrier gives --barrier-password-stdin
// with each kind of barrier and without one.
func TestRefuseSSHStdinConflict_ForEveryBarrier(t *testing.T) {
	for kind, prepare := range sshBarrierKinds {
		t.Run(kind, func(t *testing.T) {
			prepare(t)
			cmd, _ := sshTestCmd(t)
			require.NoError(t, refuseSSHStdinConflict(cmd, "the test"), "without the flag nothing is refused")

			require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))
			var conflict *SSHStdinConflictError
			require.ErrorAs(t, refuseSSHStdinConflict(cmd, "the test"), &conflict)
			assert.Equal(t, "the test", conflict.Reader)
		})
	}
}

// pipePasswordOnStdin puts the barrier password on standard input, a pipe,
// and returns a check that nothing read it: neither the password source nor a
// session or a passphrase prompt.
func pipePasswordOnStdin(t *testing.T) (requireUnread func(t *testing.T)) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = io.WriteString(w, testSSHBarrierPassword+"\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	savedStdin, savedReader := os.Stdin, stdinReader
	os.Stdin = r
	stdinReader = func() ([]byte, error) {
		t.Error("the barrier password was read from standard input")
		return io.ReadAll(r)
	}
	t.Cleanup(func() {
		os.Stdin, stdinReader = savedStdin, savedReader
		_ = r.Close()
	})
	return func(t *testing.T) {
		t.Helper()
		left, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Equal(t, testSSHBarrierPassword+"\n", string(left), "standard input must stay unread")
	}
}

// refuseConnections listens on a local port and fails the test if a command
// connects to it.
func refuseConnections(t *testing.T) (port string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Error("a session was started")
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	_, port, err = net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return port
}

// TestSSHBarrier_PasswordOnStdinReachesNoSession runs every command that also
// reads standard input with --barrier-password-stdin: with each kind of
// barrier, and without one, it is refused before a session starts and the
// password stays on standard input.
func TestSSHBarrier_PasswordOnStdinReachesNoSession(t *testing.T) {
	importEncryptedKey := func(t *testing.T, flags map[string]string) error {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		block, err := gossh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("key-passphrase"))
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "id")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
		flags["barrier-password-stdin"] = "true"
		_, err = runSSHTestCmd(t, runSSHKeysImport, flags, path)
		return err
	}
	commands := map[string]struct {
		reader string
		run    func(t *testing.T) error
	}{
		"connect": {"ssh connect", func(t *testing.T) error {
			cmd := newSSHConnectCmd(t)
			setSSHFlags(t, cmd, map[string]string{"barrier-password-stdin": "true"})
			return runSSHConnect(cmd, []string{"127.0.0.1"})
		}},
		"connect to an alias": {"ssh connect", func(t *testing.T) error {
			cmd := newSSHConnectCmd(t)
			setSSHFlags(t, cmd, map[string]string{"barrier-password-stdin": "true", "ssh-config-alias": "box"})
			return runSSHConnect(cmd, nil)
		}},
		"console": {"ssh console", func(t *testing.T) error {
			cmd := sshConsoleTestCmd()
			setSSHFlags(t, cmd, map[string]string{
				"barrier-password-stdin": "true",
				"port":                   refuseConnections(t),
				"user":                   "ops",
				"identity":               writeTestIdentity(t),
			})
			return runSSHConsole(cmd, []string{"127.0.0.1"})
		}},
		"key passphrase": {"key passphrase", func(t *testing.T) error {
			return importEncryptedKey(t, map[string]string{})
		}},
		"key passphrase for a server": {"key passphrase", func(t *testing.T) error {
			return importEncryptedKey(t, map[string]string{"server": "https://127.0.0.1:1"})
		}},
	}
	for kind, prepare := range sshBarrierKinds {
		for name, command := range commands {
			t.Run(kind+"/"+name, func(t *testing.T) {
				prepare(t)
				refuseSSHClientRuns(t)
				requireUnread := pipePasswordOnStdin(t)

				err := command.run(t)
				var conflict *SSHStdinConflictError
				if assert.ErrorAs(t, err, &conflict) {
					assert.Contains(t, conflict.Reader, command.reader)
				}
				requireUnread(t)
			})
		}
	}
}

// TestSSHBarrier_PasswordIsNotPrintedWithTheContext checks that a printed
// command context does not show the password it carries.
func TestSSHBarrier_PasswordIsNotPrintedWithTheContext(t *testing.T) {
	withBarrierSSHStore(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	cmd, _ := sshTestCmd(t)
	password, err := sshBarrierPassword(cmd)
	require.NoError(t, err)
	require.Equal(t, testSSHBarrierPassword, password)
	assert.NotContains(t, fmt.Sprintf("%v %+v", cmd.Context(), cmd.Context()), testSSHBarrierPassword)
}

// TestSSHBarrier_StdinPasswordConflictsAreRefused combines
// --barrier-password-stdin with the other readers of standard input.
func TestSSHBarrier_StdinPasswordConflictsAreRefused(t *testing.T) {
	withBarrierSSHStore(t)
	refuseSSHClientRuns(t)
	savedReader := stdinReader
	stdinReader = func() ([]byte, error) { return []byte(testSSHBarrierPassword), nil }
	t.Cleanup(func() { stdinReader = savedReader })

	// Off a terminal: standard input is a pipe.
	r, w, err := os.Pipe()
	require.NoError(t, err)
	savedStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = savedStdin
		_ = r.Close()
		_ = w.Close()
	})

	refused := func(t *testing.T, err error, reader string) {
		t.Helper()
		var conflict *SSHStdinConflictError
		require.ErrorAs(t, err, &conflict)
		assert.Contains(t, err.Error(), "--barrier-password-stdin")
		assert.Contains(t, err.Error(), reader)
	}

	t.Run("connect", func(t *testing.T) {
		cmd := newSSHConnectCmd(t)
		require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))
		refused(t, runSSHConnect(cmd, []string{"box"}), "ssh connect")
	})
	t.Run("console", func(t *testing.T) {
		cmd := sshConsoleTestCmd()
		require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))
		refused(t, runSSHConsole(cmd, []string{"box"}), "ssh console")
	})
	t.Run("import of an encrypted key", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		block, err := gossh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("key-passphrase"))
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "id")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
		_, err = runSSHTestCmd(t, runSSHKeysImport, map[string]string{"barrier-password-stdin": "true"}, path)
		refused(t, err, "key passphrase")
	})
	t.Run("import of a plain key has one reader", func(t *testing.T) {
		out, err := runSSHTestCmd(t, runSSHKeysImport,
			map[string]string{"barrier-password-stdin": "true", "owner": "alice", "name": "plain"}, writeTestIdentity(t))
		require.NoError(t, err)
		assert.Contains(t, out, "user/alice/plain")
	})
}

// TestSSHProfileLookup_UnopenableStoreIsReported checks that connect and
// console report a profile store they cannot open and never take the name as
// a host name.
func TestSSHProfileLookup_UnopenableStoreIsReported(t *testing.T) {
	check := func(t *testing.T, want func(*testing.T, error)) {
		t.Helper()
		refuseSSHClientRuns(t)
		_, ok, err := lookupSSHProfile(newSSHConnectCmd(t), "box")
		assert.False(t, ok)
		want(t, err)
		want(t, runSSHConnect(newSSHConnectCmd(t), []string{"box"}))
		want(t, runSSHConsole(sshConsoleTestCmd(), []string{"box"}))
	}

	t.Run("barrier without its password", func(t *testing.T) {
		withBarrierSSHStore(t)
		check(t, func(t *testing.T, err error) { require.ErrorIs(t, err, ErrBarrierStoreOpenFailed) })
	})
	t.Run("plain store that is not a directory", func(t *testing.T) {
		home := withEmbeddedSSHStore(t)
		dataDir := filepath.Join(home, ".xkey-store")
		require.NoError(t, os.MkdirAll(dataDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dataDir, "ssh"), nil, 0o600))
		check(t, func(t *testing.T, err error) {
			var pathErr *os.PathError
			require.ErrorAs(t, err, &pathErr)
		})
	})
	t.Run("opened store without the profile", func(t *testing.T) {
		withEmbeddedSSHStore(t)
		runs := recordSSHClientRuns(t)
		require.NoError(t, runSSHConnect(newSSHConnectCmd(t), []string{"box"}))
		assert.Equal(t, [][]string{{"box"}}, *runs)
	})
}

// TestSSHConsole_AliasOnlyProfileUsesTheSSHConfiguration opens a console on a
// profile that has an ssh_config alias and no host.
func TestSSHConsole_AliasOnlyProfileUsesTheSSHConfiguration(t *testing.T) {
	home := withEmbeddedSSHStore(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientKey, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	block, err := gossh.MarshalPrivateKey(priv, "alias-test")
	require.NoError(t, err)
	identity := filepath.Join(t.TempDir(), "id_ed25519")
	require.NoError(t, os.WriteFile(identity, pem.EncodeToMemory(block), 0o600))

	server := startConsoleTestServerWith(t, clientKey, true)
	pinConsoleHost(t, "local", server.hostKey)
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte(
		"Host bastion\n  HostName 127.0.0.1\n  Port "+strconv.Itoa(server.port)+"\n  User deploy\n  IdentityFile "+identity+"\n"), 0o600))

	for name, alias := range map[string]string{"by-alias": "bastion", "by-unknown-alias": "nowhere"} {
		storeAliasOnlyProfile(t, name, alias)
	}

	require.NoError(t, runSSHConsole(sshConsoleTestCmd(), []string{"by-alias"}))
	assert.Equal(t, "deploy", <-server.users)

	t.Run("flags win over the configuration", func(t *testing.T) {
		cmd := sshConsoleTestCmd()
		require.NoError(t, cmd.Flags().Set("user", "root"))
		require.NoError(t, runSSHConsole(cmd, []string{"by-alias"}))
		assert.Equal(t, "root", <-server.users)

		cmd = sshConsoleTestCmd()
		require.NoError(t, cmd.Flags().Set("port", "2200"))
		assert.Equal(t, 2200, mustResolveSSHConsole(t, cmd, "by-alias").port)
	})
	t.Run("stored host equal to the alias", func(t *testing.T) {
		store, closeStore, err := xkeyProfileStore(nil)
		require.NoError(t, err)
		err = store.Add(&sshsdk.Profile{
			Name: "same", Host: "bastion", Port: 22, KeySource: "local", KeyOwner: "local", SSHConfigAlias: "bastion",
		})
		closeStore()
		require.NoError(t, err)

		require.NoError(t, runSSHConsole(sshConsoleTestCmd(), []string{"same"}))
		assert.Equal(t, "deploy", <-server.users)
	})
	t.Run("connect leaves the alias to ssh", func(t *testing.T) {
		runs := recordSSHClientRuns(t)
		require.NoError(t, runSSHConnect(newSSHConnectCmd(t), []string{"by-alias"}))
		assert.Equal(t, [][]string{{"bastion"}}, *runs)
	})
	t.Run("alias that is not configured", func(t *testing.T) {
		err := runSSHConsole(sshConsoleTestCmd(), []string{"by-unknown-alias"})
		var missing *sshsdk.LocalHostNotConfiguredError
		require.ErrorAs(t, err, &missing)
		assert.Equal(t, "nowhere", missing.Alias)
	})
}

// storeAliasOnlyProfile stores a profile with an ssh_config alias and no host
// in the plain store. The profile store refuses to add one, so the host is
// taken out of the stored record.
func storeAliasOnlyProfile(t *testing.T, name, alias string) {
	t.Helper()
	const host = "host-to-remove"
	_, err := runSSHTestCmd(t, runSSHProfileAdd, map[string]string{"name": name, "host": host, "ssh-config-alias": alias})
	require.NoError(t, err)

	backend, err := xkeySSHBackend(nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, backend.Close()) }()
	ctx := context.Background()
	records := map[string][]byte{}
	require.NoError(t, backend.Scan(ctx, "", func(key string, value []byte) error {
		if changed := bytes.ReplaceAll(value, []byte(`"`+host+`"`), []byte(`""`)); !bytes.Equal(changed, value) {
			records[key] = changed
		}
		return nil
	}))
	require.Len(t, records, 1)
	for key, value := range records {
		require.NoError(t, backend.Put(ctx, key, value))
	}

	p, ok, err := lookupSSHProfile(nil, name)
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, p.Host)
	require.Equal(t, alias, p.SSHConfigAlias)
}

// TestSSHConnect_KnownHostsPolicyValues runs connect with each policy value.
func TestSSHConnect_KnownHostsPolicyValues(t *testing.T) {
	t.Run("known values connect", func(t *testing.T) {
		withEmbeddedSSHStore(t)
		t.Setenv("TMPDIR", shortSocketTempDir(t))
		_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{"scope": "user", "owner": "local", "name": "laptop"})
		require.NoError(t, err)
		for _, policy := range []string{"barrier", "system", "both"} {
			runs := recordSSHClientRuns(t)
			cmd := newSSHConnectCmd(t)
			require.NoError(t, cmd.Flags().Set("known-hosts-policy", policy))
			require.NoError(t, cmd.Flags().Set("key", "laptop"))
			require.NoError(t, runSSHConnect(cmd, []string{"ops@host.example.com"}), policy)
			assert.Len(t, *runs, 1, policy)
		}
	})
	t.Run("another value is refused before the store opens", func(t *testing.T) {
		// Opening the store here would fail for want of a password.
		withBarrierSSHStore(t)
		refuseSSHClientRuns(t)
		for _, policy := range []string{"unknown", "Barrier", ""} {
			cmd := newSSHConnectCmd(t)
			require.NoError(t, cmd.Flags().Set("known-hosts-policy", policy))
			err := runSSHConnect(cmd, []string{"ops@host.example.com"})
			require.ErrorIs(t, err, ErrSSHKnownHostsPolicy, "%q", policy)
			assert.Contains(t, err.Error(), strconv.Quote(policy))
		}
	})
}

// TestSSHKeysGenerate_LocalBackend makes a key on a local key backend and
// signs with it in what is to xkey a new process.
func TestSSHKeysGenerate_LocalBackend(t *testing.T) {
	_, dataDir := withBarrierSSHStore(t)
	t.Cleanup(xkmssdk.Reset)
	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	ctx := context.Background()

	backendKeys := func(t *testing.T) []string {
		t.Helper()
		barrier, err := openBarrierBackend(testSSHBarrierPassword, dataDir, "")
		require.NoError(t, err)
		defer func() { require.NoError(t, barrier.Close()) }()
		keys, err := barrier.List(ctx, "keys/")
		require.NoError(t, err)
		return keys
	}

	for _, tc := range []struct{ algo, signAlgorithm string }{
		{"ed25519", ""},
		{"ecdsa-p256", ""},
		{"rsa", gossh.KeyAlgoRSASHA256},
	} {
		algo := tc.algo
		t.Run(algo, func(t *testing.T) {
			before := len(backendKeys(t))
			_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{
				"scope": "user", "owner": "alice", "name": algo, "type": algo, "backend": "software",
			})
			require.NoError(t, err)
			assert.False(t, xkmssdk.IsInitialized(), "the command stops the backends it started")
			assert.Greater(t, len(backendKeys(t)), before, "the backend holds the key")

			cmd, _ := sshTestCmd(t)
			client, closer, err := sshClient(cmd)
			require.NoError(t, err)
			defer closer()
			signer, err := client.Keys().Signer(ctx, sshsdk.GetKeyRequest{Scope: "user", Owner: "alice", Name: algo})
			require.NoError(t, err)
			// Sign uses SHA-1 for an RSA key, which GODEBUG=fips140=only refuses,
			// so the RSA case names an algorithm. "" is the default of the key.
			algorithmSigner, ok := signer.(gossh.AlgorithmSigner)
			require.True(t, ok, "%T", signer)
			sig, err := algorithmSigner.SignWithAlgorithm(rand.Reader, []byte("challenge"), tc.signAlgorithm)
			require.NoError(t, err)
			require.NoError(t, signer.PublicKey().Verify([]byte("challenge"), sig))
		})
	}

	for _, id := range []string{"nosuch", "tpm2"} {
		t.Run("unavailable "+id, func(t *testing.T) {
			_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{
				"scope": "user", "owner": "alice", "name": "none", "backend": id,
			})
			var unavailable *SSHKeyBackendError
			require.ErrorAs(t, err, &unavailable)
			assert.Equal(t, id, unavailable.Backend)
			out, err := runSSHTestCmd(t, runSSHKeysList, nil)
			require.NoError(t, err)
			assert.NotContains(t, out, "user/alice/none")
		})
	}
}

// TestSSHKeysGenerate_LocalBackendNeedsABarrier refuses a backend key that
// would be lost with the process.
func TestSSHKeysGenerate_LocalBackendNeedsABarrier(t *testing.T) {
	withEmbeddedSSHStore(t)
	_, err := runSSHTestCmd(t, runSSHKeysGenerate, map[string]string{
		"scope": "user", "owner": "alice", "name": "k", "backend": "software",
	})
	require.True(t, errors.Is(err, ErrSSHKeyBackendRequiresBarrier), "got %v", err)
}
