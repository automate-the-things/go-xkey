package cmd

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gitsigning"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// gitSignFixture is an xkey home with a barrier that a password opens, a key
// in it and a git repository that is set to sign with that key.
type gitSignFixture struct {
	home string
	repo string
}

func newGitSignFixture(t *testing.T, key ...string) gitSignFixture {
	t.Helper()
	root := t.TempDir()
	f := gitSignFixture{home: filepath.Join(root, "xkey"), repo: filepath.Join(root, "repo")}
	for _, dir := range []string{f.home, f.repo} {
		require.NoError(t, os.Mkdir(dir, 0o700))
	}
	isolateXKMSdEndpoint(t)
	isolateConfigFlags(t)
	savedHome, savedExplicit := resolvedHome, logLevelExplicit
	t.Cleanup(func() { resolvedHome, logLevelExplicit = savedHome, savedExplicit })
	for _, name := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "SSH_AUTH_SOCK", "XKEY_DATA_DIR", pivPKCS11PINSource.envVar} {
		t.Setenv(name, "") // restores it after the test
		require.NoError(t, os.Unsetenv(name))
	}
	t.Setenv("HOME", root)
	t.Setenv("USER", "alice")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(root, "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(xhome.EnvHome, f.home)
	t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
	t.Cleanup(xkmssdk.Reset)
	saved := openGitSignTerminal
	openGitSignTerminal = func() (*os.File, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() { openGitSignTerminal = saved })

	f.configure(t, "")
	dataDir := (&xhome.Home{Root: f.home}).DataDir()
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	barrier := services.NewBarrierService(f.home, slog.Default())
	barrier.SetDataDir(dataDir)
	require.NoError(t, barrier.Initialize(testSSHBarrierPassword, string(xkmssdk.StrategyPassphrase)))
	require.NoError(t, barrier.Seal())

	f.git(t, "init", "-q", "-b", "main")
	f.git(t, "config", "user.name", "Alice")
	f.git(t, "config", "user.email", "alice@example.com")
	t.Chdir(f.repo)
	f.xkey(t, append([]string{"ssh", "keys", "generate", "--name", "laptop"}, key...)...)
	f.xkey(t, "git-signing", "enable", "--key", "laptop")
	return f
}

// configure writes the configuration file of the home. extra is more YAML.
func (f gitSignFixture) configure(t *testing.T, extra string) {
	t.Helper()
	config := fmt.Sprintf("tpm:\n  device: %q\n%s", filepath.Join(f.home, "no-tpm"), extra)
	require.NoError(t, os.WriteFile((&xhome.Home{Root: f.home}).ConfigPath(), []byte(config), 0o600))
}

func (f gitSignFixture) git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = f.repo
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func (f gitSignFixture) tryXKey(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd, _, err := RootCmd.Find(args)
	require.NoError(t, err)
	var out bytes.Buffer
	cmd.SetOut(&out)
	defer cmd.SetOut(nil)
	// Each call starts with the flags of a new process.
	walkCommandFlags(cmd, func(flag *pflag.Flag) {
		if flag.Changed {
			require.NoError(t, flag.Value.Set(flag.DefValue))
			flag.Changed = false
		}
	})
	err = executeRoot(t, args...)
	return out.String(), err
}

func (f gitSignFixture) xkey(t *testing.T, args ...string) string {
	t.Helper()
	out, err := f.tryXKey(t, args...)
	require.NoError(t, err, "xkey %v", args)
	return out
}

// sign calls xkey as git does. It returns the exit code, standard error and
// the path of the signed file.
func (f gitSignFixture) sign(t *testing.T) (code int, stderr, file string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "payload")
	require.NoError(t, os.WriteFile(file, []byte("data to sign"), 0o600))
	var out bytes.Buffer
	stdin, err := os.Stdin, os.Stderr
	code = GitSign([]string{filepath.Join(f.home, gitsigning.ProgramName),
		"-Y", "sign", "-n", "git", "-f", f.git(t, "config", "user.signingkey"), file}, &out)
	assert.Same(t, stdin, os.Stdin, "standard input is put back")
	assert.Same(t, err, os.Stderr, "standard error is put back")
	return code, out.String(), file
}

// verify checks the signature of file with the allowed signers of the setup.
func (f gitSignFixture) verify(t *testing.T, file string) {
	t.Helper()
	data, err := os.Open(file)
	require.NoError(t, err)
	defer func() { require.NoError(t, data.Close()) }()
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-n", "git", "-I", "alice@example.com",
		"-f", f.git(t, "config", "gpg.ssh.allowedSignersFile"), "-s", file+".sig")
	cmd.Stdin = data
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
}

func TestGitSign_SignsWithTheHomeOfTheLink(t *testing.T) {
	f := newGitSignFixture(t)
	other := t.TempDir()
	t.Setenv(xhome.EnvHome, other)
	code, stderr, file := f.sign(t)
	require.Zero(t, code, stderr)
	f.verify(t, file)
	left, err := os.ReadDir(other)
	require.NoError(t, err)
	assert.Empty(t, left, "the home of the environment is not used")
}

func TestGitSign_SealedStoreRefuses(t *testing.T) {
	f := newGitSignFixture(t)
	t.Run("no password", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		code, stderr, file := f.sign(t)
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "not signed: cannot open the key user/alice/laptop")
		assert.Contains(t, stderr, gitsigning.ErrNoTerminal.Error())
		assert.NoFileExists(t, file+".sig")
	})
	t.Run("wrong password", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", "not-the-password")
		code, stderr, file := f.sign(t)
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, ErrBarrierStoreOpenFailed.Error())
		assert.NotContains(t, stderr, "not-the-password")
		assert.NoFileExists(t, file+".sig")
	})
	t.Run("typed errors", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		_, _, err := openGitSignKey(t.Context(), gitsigning.KeyRef{Scope: "user", Owner: "alice", Name: "laptop"}, nil)
		require.ErrorIs(t, err, gitsigning.ErrNoTerminal)
		require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
	})
}

func TestGitSign_NoTerminalForAPINRefuses(t *testing.T) {
	f := newGitSignFixture(t, "--backend", "software")
	f.configure(t, "piv:\n  pkcs11_token: a card\n")
	key := gitsigning.KeyRef{Scope: "user", Owner: "alice", Name: "laptop"}
	signer, closeKey, err := openGitSignKey(t.Context(), key, nil)
	if err == nil {
		// The backend may be opened by the signature only.
		_, err = signer.Sign(nil, []byte("data"))
		closeKey()
	}
	require.ErrorIs(t, err, gitsigning.ErrNoTerminal)

	code, stderr, file := f.sign(t)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "not signed")
	assert.NoFileExists(t, file+".sig")
}

func TestGitSign_AsksForThePasswordOnTheTerminal(t *testing.T) {
	f := newGitSignFixture(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	master := openTerminal(t, os.O_RDWR)
	tty := os.Stdin
	pipeStdin(t, "a commit message")
	openGitSignTerminal = func() (*os.File, error) { return tty, nil }

	// Answers when the prompt is there.
	asked := make(chan string, 1)
	go func() {
		seen := make([]byte, 0, 256)
		buf := make([]byte, 256)
		for !strings.Contains(string(seen), "Barrier password: ") {
			n, err := master.Read(buf)
			if err != nil {
				break
			}
			seen = append(seen, buf[:n]...)
		}
		_, _ = master.WriteString(testSSHBarrierPassword + "\n")
		asked <- string(seen)
	}()
	code, stderr, file := f.sign(t)
	require.Zero(t, code, stderr)
	f.verify(t, file)
	assert.NotContains(t, stderr, testSSHBarrierPassword)
	select {
	case seen := <-asked:
		assert.Contains(t, seen, "Barrier password: ")
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was asked on the terminal")
	}
}

func TestGitSign_OtherCallsKeepTheirExitCode(t *testing.T) {
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte("#!/bin/sh\nexit 42\n"), 0o700))
	t.Setenv("PATH", bin)
	var stderr bytes.Buffer
	assert.Equal(t, 42, GitSign([]string{gitsigning.ProgramName, "-Y", "verify", "-f", "sign"}, &stderr))
	assert.Empty(t, stderr.String())

	t.Setenv("PATH", t.TempDir())
	home := t.TempDir()
	t.Setenv(xhome.EnvHome, home) // a signature sets it for the process
	for _, op := range []string{"verify", "sign"} {
		stderr.Reset()
		assert.Equal(t, 1, GitSign([]string{filepath.Join(home, gitsigning.ProgramName), "-Y", op}, &stderr))
		assert.Contains(t, stderr.String(), "ssh-keygen")
	}
}

func TestGitSigningStatus_NamesAChangedValue(t *testing.T) {
	f := newGitSignFixture(t)
	out := f.xkey(t, "git-signing", "status")
	assert.Contains(t, out, "Git signs with user/alice/laptop in the repository "+f.repo)
	assert.Contains(t, out, "in the store (SHA256:")
	assert.NotContains(t, out, "Changed:")

	f.git(t, "config", "commit.gpgsign", "false")
	out = f.xkey(t, "git-signing", "status")
	assert.Contains(t, out, `commit.gpgsign is "false", xkey set "true"`)
	assert.Equal(t, 1, strings.Count(out, "Changed:"), "only that one is named")

	t.Run("without the password", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", "")
		assert.Contains(t, f.xkey(t, "git-signing", "status"), "not checked: ")
	})
	f.xkey(t, "ssh", "keys", "delete", "--name", "laptop")
	assert.Contains(t, f.xkey(t, "git-signing", "status"), "not in the store")

	out = f.xkey(t, "git-signing", "disable")
	assert.Contains(t, out, `commit.gpgsign stays "false"`)
	assert.Contains(t, out, `tag.gpgsign: "true" -> (not set)`)
	assert.Contains(t, f.xkey(t, "git-signing", "status"), "xkey has not set git to sign here.")
	_, err := f.tryXKey(t, "git-signing", "disable")
	require.ErrorIs(t, err, gitsigning.ErrNotEnabled)
}

func TestGitSigningEnable_Flags(t *testing.T) {
	f := newGitSignFixture(t)
	before := f.git(t, "config", "--local", "--list")
	_, err := f.tryXKey(t, "git-signing", "enable", "--key", "unknown")
	require.ErrorIs(t, err, ErrGitSigningKeyNotFound)
	_, err = f.tryXKey(t, "git-signing", "enable", "--key", "laptop", "--global", "--local")
	require.Error(t, err)
	_, err = f.tryXKey(t, "git-signing", "enable")
	require.Error(t, err)

	out := f.xkey(t, "git-signing", "enable", "--key", "laptop", "--global", "--principal", "bob", "--no-auto-sign", "--dry-run")
	assert.Contains(t, out, "nothing was changed")
	assert.Contains(t, out, "for this user")
	assert.Contains(t, out, "bob")
	assert.NotContains(t, out, "commit.gpgsign")
	assert.NoFileExists(t, os.Getenv("GIT_CONFIG_GLOBAL"))
	assert.Equal(t, before, f.git(t, "config", "--local", "--list"))
}

// TestGitSigningStore_Selection checks that the key is looked for where it was
// when signing was enabled, whatever server the environment names.
func TestGitSigningStore_Selection(t *testing.T) {
	isolateXKMSdEndpoint(t)
	t.Setenv(envXKMSdURL, "https://another.example.com")
	store := gitSigningStoreCmd(t.Context())
	require.NoError(t, selectKeyStore(store, gitsigning.KeyRef{Name: "k"}))
	_, remote, err := sshServerEndpoint(store)
	require.NoError(t, err)
	assert.False(t, remote)

	key := gitsigning.KeyRef{Name: "k", Server: "https://xkms.example.com", TLSCAFile: "/ca.pem"}
	require.NoError(t, selectKeyStore(store, key))
	t.Setenv(envXKMSdToken, "token")
	endpoint, remote, err := sshServerEndpoint(store)
	require.NoError(t, err)
	assert.True(t, remote)
	assert.Equal(t, key.Server, endpoint.URL)
	assert.Equal(t, key.TLSCAFile, endpoint.TLSCAFile)
}
