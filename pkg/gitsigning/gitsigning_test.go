package gitsigning

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

// testSeedFile is where the test binary finds the ed25519 seed of the key when
// git runs it under ProgramName. It stands for the store of xkey.
const testSeedFile = "test-key.seed"

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == ProgramName {
		os.Exit(answerGit())
	}
	os.Exit(m.Run())
}

// answerGit does what cmd/xkey does under ProgramName.
func answerGit() int {
	ctx := context.Background()
	args := os.Args[1:]
	std := Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	if !IsSign(args) {
		code, err := Passthrough(ctx, args, std)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		return code
	}
	home, err := HomeOf(os.Args[0])
	if err == nil {
		err = Sign(ctx, home, args, func(context.Context, KeyRef) (gossh.Signer, func(), error) {
			seed, err := os.ReadFile(filepath.Join(home, testSeedFile))
			if err != nil {
				return nil, nil, err
			}
			if len(seed) != ed25519.SeedSize {
				return nil, nil, fmt.Errorf("%s has %d bytes, want %d", testSeedFile, len(seed), ed25519.SeedSize)
			}
			signer, err := gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
			return signer, func() {}, err
		}, std)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	return 0
}

// isolate gives the test its own home, git configuration and temporary
// directory, and returns the xkey home.
func isolate(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "SSH_AUTH_SOCK", "XKEY_HOME"} {
		t.Setenv(name, "") // restores it after the test
		require.NoError(t, os.Unsetenv(name))
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(root, "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// git starts this binary again for each signature: a build with the race
	// detector would sleep for a second at the end of each one.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	home := filepath.Join(root, "xkey home")
	require.NoError(t, os.Mkdir(home, 0o700))
	return home
}

// newTestKey makes a key, stores it in home for answerGit and returns its
// signer.
func newTestKey(t *testing.T, home string) gossh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, testSeedFile), private.Seed(), 0o600))
	signer, err := gossh.NewSignerFromKey(private)
	require.NoError(t, err)
	return signer
}

func publicLine(signer gossh.Signer) string {
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))
}

func newRepository(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(os.Getenv("HOME"), "repo")
	require.NoError(t, os.Mkdir(dir, 0o700))
	gitIn(t, dir, "init", "-q", "-b", "main")
	gitIn(t, dir, "config", "user.name", "Alice")
	gitIn(t, dir, "config", "user.email", "alice@example.com")
	return dir
}

func tryGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := tryGit(dir, args...)
	require.NoError(t, err, "git %v: %s", args, out)
	return out
}

func enableOptions(t *testing.T, home, dir string, signer gossh.Signer) EnableOptions {
	t.Helper()
	program, err := os.Executable()
	require.NoError(t, err)
	return EnableOptions{
		Options:   Options{Home: home, Dir: dir},
		Program:   program,
		Key:       KeyRef{Scope: "user", Owner: "alice", Name: "laptop"},
		PublicKey: publicLine(signer) + " a comment",
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func TestEnable_CommitAndTagVerify(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	signer := newTestKey(t, home)
	result, err := Enable(t.Context(), enableOptions(t, home, dir, signer))
	require.NoError(t, err)
	assert.Equal(t, ScopeLocal, result.Scope)
	assert.Equal(t, "alice@example.com", result.Principal)

	gitIn(t, dir, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
	gitIn(t, dir, "tag", "-s", "v1", "-m", "signed tag")
	for _, args := range [][]string{{"verify-commit", "HEAD"}, {"verify-tag", "v1"}} {
		out := gitIn(t, dir, args...)
		assert.Contains(t, out, `Good "git" signature for alice@example.com`)
		assert.Contains(t, out, gossh.FingerprintSHA256(signer.PublicKey()))
	}
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "signed without -S")
	gitIn(t, dir, "verify-commit", "HEAD")

	// The key that the store no longer gives signs nothing.
	require.NoError(t, os.Remove(filepath.Join(home, testSeedFile)))
	before := gitIn(t, dir, "rev-parse", "HEAD")
	out, err := tryGit(dir, "commit", "--allow-empty", "-m", "not signed")
	require.Error(t, err)
	assert.Contains(t, out, "not signed: cannot open the key user/alice/laptop")
	assert.Contains(t, out, "failed to write commit object")
	assert.Equal(t, before, gitIn(t, dir, "rev-parse", "HEAD"))
}

func TestEnable_NoAutoSignLeavesTheSwitches(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	opts := enableOptions(t, home, dir, newTestKey(t, home))
	opts.NoAutoSign, opts.Principal = true, "bob@example.com"
	_, err := Enable(t.Context(), opts)
	require.NoError(t, err)
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "plain")
	assert.NotContains(t, gitIn(t, dir, "cat-file", "commit", "HEAD"), "gpgsig")
	gitIn(t, dir, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
	assert.Contains(t, gitIn(t, dir, "verify-commit", "HEAD"), "bob@example.com")
}

func TestDisable_RestoresWhatStood(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	theirs := filepath.Join(os.Getenv("HOME"), "their signers")
	theirLine := "carol@example.com " + publicLine(newTestKey(t, home))
	require.NoError(t, os.WriteFile(theirs, []byte(theirLine), 0o600))
	gitIn(t, dir, "config", "gpg.format", "openpgp")
	gitIn(t, dir, "config", "user.signingkey", "ABCDEF")
	gitIn(t, dir, "config", "gpg.ssh.allowedSignersFile", "~/their signers")
	gitIn(t, dir, "config", "--add", "commit.gpgsign", "false")
	gitIn(t, dir, "config", "--add", "commit.gpgsign", "true")
	before := gitIn(t, dir, "config", "--local", "--list")

	_, err := Enable(t.Context(), enableOptions(t, home, dir, newTestKey(t, home)))
	require.NoError(t, err)
	assert.Contains(t, readFile(t, gitIn(t, dir, "config", "gpg.ssh.allowedSignersFile")), theirLine, "their signers are taken over")

	result, err := Disable(t.Context(), Options{Home: home, Dir: dir})
	require.NoError(t, err)
	assert.Empty(t, result.Kept)
	assert.Empty(t, result.KeptFile)
	assert.ElementsMatch(t, strings.Split(before, "\n"), strings.Split(gitIn(t, dir, "config", "--local", "--list"), "\n"))
	assert.Equal(t, theirLine, readFile(t, theirs))
	left, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Len(t, left, 1, "xkey leaves none of its files")
	assert.Equal(t, testSeedFile, left[0].Name())

	_, err = Disable(t.Context(), Options{Home: home, Dir: dir})
	require.ErrorIs(t, err, ErrNotEnabled)
}

func TestDisable_LeavesAValueTheUserChanged(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	_, err := Enable(t.Context(), enableOptions(t, home, dir, newTestKey(t, home)))
	require.NoError(t, err)
	gitIn(t, dir, "config", "commit.gpgsign", "false")
	signers := gitIn(t, dir, "config", "gpg.ssh.allowedSignersFile")
	require.NoError(t, os.WriteFile(signers, []byte("somebody else\n"), 0o600))

	result, err := Disable(t.Context(), Options{Home: home, Dir: dir})
	require.NoError(t, err)
	assert.Equal(t, []Kept{{Name: "commit.gpgsign", Set: "true", Current: []string{"false"}}}, result.Kept)
	assert.Equal(t, "false", gitIn(t, dir, "config", "commit.gpgsign"))
	_, err = tryGit(dir, "config", "--local", "gpg.ssh.program")
	require.Error(t, err, "the other values are gone")
	assert.Equal(t, signers, result.KeptFile)
	assert.Equal(t, "somebody else\n", readFile(t, signers))
}

func TestEnable_TwiceKeepsTheFirstState(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	gitIn(t, dir, "config", "user.signingkey", "ABCDEF")
	first := newTestKey(t, home)
	_, err := Enable(t.Context(), enableOptions(t, home, dir, first))
	require.NoError(t, err)
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "by the first key")

	second := newTestKey(t, home)
	_, err = Enable(t.Context(), enableOptions(t, home, dir, second))
	require.NoError(t, err)
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "by the second key")
	assert.Contains(t, gitIn(t, dir, "verify-commit", "HEAD"), gossh.FingerprintSHA256(second.PublicKey()))
	assert.Contains(t, gitIn(t, dir, "verify-commit", "HEAD~"), gossh.FingerprintSHA256(first.PublicKey()))

	_, err = Disable(t.Context(), Options{Home: home, Dir: dir})
	require.NoError(t, err)
	assert.Equal(t, "ABCDEF", gitIn(t, dir, "config", "user.signingkey"))
	_, err = tryGit(dir, "config", "commit.gpgsign")
	require.Error(t, err)
}

func TestEnable_LocalLeavesGlobalAlone(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	gitIn(t, dir, "config", "--global", "user.signingkey", "ABCDEF")
	global := os.Getenv("GIT_CONFIG_GLOBAL")
	before := readFile(t, global)
	opts := enableOptions(t, home, dir, newTestKey(t, home))
	_, err := Enable(t.Context(), opts)
	require.NoError(t, err)
	assert.Equal(t, before, readFile(t, global))

	// And a global scope beside it leaves the repository alone.
	local := gitIn(t, dir, "config", "--local", "--list")
	opts.Scope, opts.Principal = ScopeGlobal, "alice@example.com"
	_, err = Enable(t.Context(), opts)
	require.NoError(t, err)
	assert.Equal(t, local, gitIn(t, dir, "config", "--local", "--list"))
	_, err = Disable(t.Context(), Options{Home: home, Dir: dir, Scope: ScopeGlobal})
	require.NoError(t, err)
	assert.Equal(t, "ABCDEF", gitIn(t, dir, "config", "--global", "user.signingkey"))
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "the repository still signs")
	gitIn(t, dir, "verify-commit", "HEAD")
}

func TestEnable_DryRunChangesNothing(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	opts := enableOptions(t, home, dir, newTestKey(t, home))
	opts.DryRun = true
	before := gitIn(t, dir, "config", "--local", "--list")
	result, err := Enable(t.Context(), opts)
	require.NoError(t, err)
	assert.Len(t, result.Changes, 6)
	assert.Equal(t, before, gitIn(t, dir, "config", "--local", "--list"))
	left, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Len(t, left, 1, "only the key of the test")
}

func TestEnable_NoGitIsATypedError(t *testing.T) {
	home := isolate(t)
	opts := enableOptions(t, home, "", newTestKey(t, home))
	t.Setenv("PATH", t.TempDir())
	_, err := Enable(t.Context(), opts)
	var missing *ToolMissingError
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "git", missing.Tool)
	require.ErrorIs(t, err, exec.ErrNotFound)
}

func TestEnable_NoSSHKeygenIsATypedError(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	onlyGit(t)
	_, err := Enable(t.Context(), enableOptions(t, home, dir, newTestKey(t, home)))
	var missing *ToolMissingError
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "ssh-keygen", missing.Tool)
}

// onlyGit leaves git alone in PATH, and returns that directory.
func onlyGit(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	require.NoError(t, err)
	bin := t.TempDir()
	require.NoError(t, os.Symlink(git, filepath.Join(bin, "git")))
	t.Setenv("PATH", bin)
	return bin
}

func TestEnable_Refusals(t *testing.T) {
	home := isolate(t)
	signer := newTestKey(t, home)
	outside := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
	_, err := Enable(t.Context(), enableOptions(t, home, outside, signer))
	require.ErrorIs(t, err, ErrNotInRepository)

	opts := enableOptions(t, home, outside, signer)
	opts.Scope = ScopeGlobal
	_, err = Enable(t.Context(), opts)
	require.ErrorIs(t, err, ErrNoPrincipal)
	for _, principal := range []string{"a b", "a\nb", `a"b`, "#a"} {
		opts.Principal = principal
		_, err = Enable(t.Context(), opts)
		require.ErrorIs(t, err, ErrInvalidPrincipal, "%q", principal)
	}
	opts.Principal, opts.PublicKey = "alice", "not a key"
	_, err = Enable(t.Context(), opts)
	require.ErrorIs(t, err, ErrInvalidPublicKey)
	assert.NoFileExists(t, filepath.Join(home, StateFile))
}

func TestEnable_AFailurePutsEverythingBack(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	opts := enableOptions(t, home, dir, newTestKey(t, home))
	before := gitIn(t, dir, "config", "--local", "--list")
	git, err := exec.LookPath("git")
	require.NoError(t, err)
	keygen, err := exec.LookPath("ssh-keygen")
	require.NoError(t, err)

	// A git that cannot write one of the values.
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in *--replace-all\\ user.signingkey*) echo refused >&2; exit 4;; esac\nexec '" + git + "' \"$@\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700))
	require.NoError(t, os.Symlink(keygen, filepath.Join(bin, "ssh-keygen")))
	path := os.Getenv("PATH")
	t.Setenv("PATH", bin)
	_, err = Enable(t.Context(), opts)
	var failed *ToolError
	require.ErrorAs(t, err, &failed)
	assert.Contains(t, failed.Error(), "refused")

	t.Setenv("PATH", path)
	assert.Equal(t, before, gitIn(t, dir, "config", "--local", "--list"))
	left, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Len(t, left, 1, "only the key of the test")
}

func TestStatus_NamesScopesAndChanges(t *testing.T) {
	home := isolate(t)
	dir := newRepository(t)
	found, err := Status(t.Context(), Options{Home: home, Dir: dir})
	require.NoError(t, err)
	assert.Empty(t, found)

	opts := enableOptions(t, home, dir, newTestKey(t, home))
	_, err = Enable(t.Context(), opts)
	require.NoError(t, err)
	gitIn(t, dir, "config", "--unset", "gpg.format")
	require.NoError(t, os.Remove(filepath.Join(home, ProgramName)))

	found, err = Status(t.Context(), Options{Home: home, Dir: dir})
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, ScopeLocal, found[0].Scope)
	assert.Equal(t, opts.Key, found[0].Key)
	require.Error(t, found[0].ProgramErr)
	for _, v := range found[0].Values {
		assert.Equal(t, v.Name == "gpg.format", v.Changed(), v.Name)
	}
}
