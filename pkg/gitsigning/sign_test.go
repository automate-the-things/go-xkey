package gitsigning

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

var errNotTouched = errors.New("the key was not touched")

// askingSigner is a key whose policy asks at each signature, as a key with a
// touch or a PIN policy does.
type askingSigner struct {
	gossh.Signer
	asked  atomic.Int32
	answer func() error
}

func (s *askingSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	s.asked.Add(1)
	if err := s.answer(); err != nil {
		return nil, err
	}
	return s.Signer.Sign(rand, data)
}

// signFixture is an xkey home with one enabled key, and a file to sign.
type signFixture struct {
	home   string
	tmp    string
	args   []string
	signer *askingSigner
	closed int
}

func newSignFixture(t *testing.T) *signFixture {
	t.Helper()
	f := &signFixture{home: isolate(t)}
	f.signer = &askingSigner{Signer: newTestKey(t, f.home), answer: func() error { return nil }}
	key := filepath.Join(f.home, "laptop.pub")
	require.NoError(t, os.WriteFile(key, []byte(publicLine(f.signer)+"\n"), 0o600))
	st := &state{Version: stateVersion, Entries: []*Entry{{
		Scope: ScopeGlobal, Key: KeyRef{Scope: "user", Owner: "alice", Name: "laptop"}, PublicKey: publicLine(f.signer),
	}}}
	require.NoError(t, st.save(f.home))

	// The sockets go here, so a test sees what is left of them. The path of a
	// socket must stay short.
	tmp, err := os.MkdirTemp("", "gs")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(tmp)) })
	f.tmp = tmp
	t.Setenv("TMPDIR", tmp)
	f.args = []string{"-Y", "sign", "-n", "git", "-f", key, f.payload(t, "payload")}
	return f
}

func (f *signFixture) payload(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(f.home, name)
	require.NoError(t, os.WriteFile(path, []byte("data to sign"), 0o600))
	return path
}

func (f *signFixture) open(context.Context, KeyRef) (gossh.Signer, func(), error) {
	return f.signer, func() { f.closed++ }, nil
}

func (f *signFixture) sign(ctx context.Context) error {
	return Sign(ctx, f.home, f.args, f.open, Stdio{Out: io.Discard, Err: io.Discard})
}

func (f *signFixture) assertNothingLeft(t *testing.T) {
	t.Helper()
	left, err := os.ReadDir(f.tmp)
	require.NoError(t, err)
	assert.Empty(t, left, "no socket and no directory stays")
}

// fakeKeygen puts a shell script in the place of ssh-keygen. It may call the
// true one as $REAL.
func fakeKeygen(t *testing.T, script string) {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	require.NoError(t, err)
	bin := t.TempDir()
	script = "#!/bin/sh\nREAL='" + keygen + "'\n" + script
	require.NoError(t, os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(script), 0o700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestSign_SocketEndsWithTheSignature(t *testing.T) {
	t.Run("signed", func(t *testing.T) {
		f := newSignFixture(t)
		seen := filepath.Join(f.home, "seen")
		fakeKeygen(t, `test -S "$SSH_AUTH_SOCK" && echo "$SSH_AUTH_SOCK" > '`+seen+`'; exec "$REAL" "$@"`)
		require.NoError(t, f.sign(t.Context()))
		assert.FileExists(t, f.args[len(f.args)-1]+".sig")
		socket := strings.TrimSpace(readFile(t, seen))
		assert.True(t, strings.HasPrefix(socket, f.tmp), "%s", socket)
		assert.NoFileExists(t, socket)
		f.assertNothingLeft(t)
		assert.Equal(t, 1, f.closed)
	})
	t.Run("ssh-keygen fails", func(t *testing.T) {
		f := newSignFixture(t)
		fakeKeygen(t, "exit 7")
		var failed *ToolError
		require.ErrorAs(t, f.sign(t.Context()), &failed)
		f.assertNothingLeft(t)
		assert.Equal(t, 1, f.closed)
	})
	t.Run("the key refuses", func(t *testing.T) {
		f := newSignFixture(t)
		f.signer.answer = func() error { return errNotTouched }
		var failed *ToolError
		require.ErrorAs(t, f.sign(t.Context()), &failed)
		assert.NoFileExists(t, f.args[len(f.args)-1]+".sig")
		f.assertNothingLeft(t)
		assert.Equal(t, 1, f.closed)
	})
	t.Run("interrupted while ssh-keygen runs", func(t *testing.T) {
		f := newSignFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		started := filepath.Join(f.home, "started")
		fakeKeygen(t, `: > '`+started+`'; exec sleep 60`)
		go func() {
			for ctx.Err() == nil {
				if _, err := os.Stat(started); err == nil {
					cancel()
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		require.ErrorIs(t, f.sign(ctx), ErrInterrupted)
		f.assertNothingLeft(t)
		assert.Equal(t, 1, f.closed)
	})
	t.Run("interrupted while the key waits for a touch", func(t *testing.T) {
		f := newSignFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})
		defer close(release)
		f.signer.answer = func() error {
			cancel()
			<-release
			return errNotTouched
		}
		require.ErrorIs(t, f.sign(ctx), ErrInterrupted)
		f.assertNothingLeft(t)
		assert.Zero(t, f.closed, "the store is not closed under a key that works")
	})
	t.Run("interrupted while the store asks for a password", func(t *testing.T) {
		f := newSignFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})
		defer close(release)
		err := Sign(ctx, f.home, f.args, func(context.Context, KeyRef) (gossh.Signer, func(), error) {
			cancel()
			<-release
			return nil, nil, errNotTouched
		}, Stdio{})
		require.ErrorIs(t, err, ErrInterrupted)
		f.assertNothingLeft(t)
	})
}

func TestSign_ServesOnlyTheNamedKey(t *testing.T) {
	f := newSignFixture(t)
	other := filepath.Join(f.home, "other.pub")
	require.NoError(t, os.WriteFile(other, []byte(publicLine(newTestKey(t, f.home))+"\n"), 0o600))
	list := filepath.Join(f.home, "list")
	sshAdd, err := exec.LookPath("ssh-add")
	require.NoError(t, err)
	fakeKeygen(t, `'`+sshAdd+`' -L > '`+list+`'; "$REAL" -Y sign -n git -f '`+other+`' '`+f.payload(t, "second")+`' && exit 9; exec "$REAL" "$@"`)
	require.NoError(t, f.sign(t.Context()))
	served := strings.Split(strings.TrimSpace(readFile(t, list)), "\n")
	require.Len(t, served, 1)
	assert.True(t, SamePublicKey(publicLine(f.signer), served[0]), "%s", served[0])
	assert.NoFileExists(t, filepath.Join(f.home, "second.sig"))

	open := func(context.Context, KeyRef) (gossh.Signer, func(), error) {
		t.Error("the store is opened for a key that xkey did not set")
		return nil, nil, errNotTouched
	}
	f.args[5] = other
	var unknown *UnknownKeyError
	require.ErrorAs(t, Sign(t.Context(), f.home, f.args, open, Stdio{}), &unknown)
	assert.Equal(t, other, unknown.File)
	f.args[5] = filepath.Join(f.home, "missing.pub")
	require.ErrorAs(t, Sign(t.Context(), f.home, f.args, open, Stdio{}), &unknown)
	require.ErrorIs(t, unknown, os.ErrNotExist)
	require.ErrorIs(t, Sign(t.Context(), f.home, []string{"-Y", "sign"}, open, Stdio{}), ErrNoKeyArgument)
}

func TestSign_AReplacedKeyRefuses(t *testing.T) {
	f := newSignFixture(t)
	f.signer.Signer = newTestKey(t, f.home)
	err := f.sign(t.Context())
	var refused *KeyOpenError
	require.ErrorAs(t, err, &refused)
	require.ErrorIs(t, err, ErrKeyReplaced)
	assert.Zero(t, f.signer.asked.Load())
	assert.Equal(t, 1, f.closed)
}

func TestSign_KeyWithTouchAsksEachTime(t *testing.T) {
	f := newSignFixture(t)
	for i := range int32(3) {
		f.args[len(f.args)-1] = f.payload(t, string('a'+i))
		require.NoError(t, f.sign(t.Context()))
		assert.Equal(t, i+1, f.signer.asked.Load())
	}
	// A signature that nobody confirms fails that one call only.
	f.signer.answer = func() error { return errNotTouched }
	f.args[len(f.args)-1] = f.payload(t, "refused")
	require.Error(t, f.sign(t.Context()))
	f.signer.answer = func() error { return nil }
	require.NoError(t, f.sign(t.Context()))
}

// envMarker is a variable without a secret that every ssh-keygen gets, as it
// gets each variable of the locale.
const envMarker = "LC_XKEY_TEST_MARKER"

// setCredentials gives each variable a random value of its own, which nothing
// else in the environment of a build can hold. It also sets envMarker.
func setCredentials(t *testing.T, names ...string) map[string]string {
	t.Helper()
	t.Setenv(envMarker, "set")
	credentials := make(map[string]string, len(names))
	for _, name := range names {
		credentials[name] = rand.Text()
		t.Setenv(name, credentials[name])
	}
	return credentials
}

// assertNotPassedOn looks for the names and the values of the credentials in
// env, the output of env(1), which must hold envMarker: without it, env is not
// the environment of ssh-keygen. A failure names the variable and prints
// nothing else of the environment.
func assertNotPassedOn(t *testing.T, credentials map[string]string, env string) {
	t.Helper()
	require.True(t, strings.Contains("\n"+env, "\n"+envMarker+"=set\n"), "the environment of ssh-keygen was not recorded")
	for name, value := range credentials {
		assert.False(t, strings.Contains("\n"+env, "\n"+name+"="), "the variable %s reached ssh-keygen", name)
		assert.False(t, strings.Contains(env, value), "the value of %s reached ssh-keygen", name)
	}
}

func TestSign_OtherOperationsGoToSSHKeygen(t *testing.T) {
	isolate(t)
	credentials := setCredentials(t, "XKEY_BARRIER_PASSWORD", "XKMSD_TOKEN")
	fakeKeygen(t, `printf '[%s]' "$@"; cat; env >&2; exit 42`)
	for _, args := range [][]string{
		{"-Y", "verify", "-n", "git", "-f", "a file", "-I", "me", "-s", "x"},
		{"-Y", "find-principals", "-f", "sign"},
		{"-Y", "check-novalidate", "-n", "sign"},
		{},
	} {
		require.False(t, IsSign(args))
		var out, env bytes.Buffer
		code, err := Passthrough(t.Context(), args, Stdio{In: strings.NewReader("payload"), Out: &out, Err: &env})
		require.NoError(t, err)
		assert.Equal(t, 42, code)
		want := "[" + strings.Join(args, "][") + "]payload"
		assert.Equal(t, want, out.String())
		assertNotPassedOn(t, credentials, env.String())
	}
	assert.True(t, IsSign([]string{"-Y", "sign", "-n", "git"}))
	assert.True(t, IsSign([]string{"-Ysign"}))

	onlyGit(t)
	_, err := Passthrough(t.Context(), nil, Stdio{})
	var missing *ToolMissingError
	require.ErrorAs(t, err, &missing)
	require.ErrorAs(t, Sign(t.Context(), "", nil, nil, Stdio{}), &missing)
}

func TestSign_NoSecretReachesSSHKeygen(t *testing.T) {
	f := newSignFixture(t)
	credentials := setCredentials(t, "XKEY_BARRIER_PASSWORD", "XKEY_PIV_PKCS11_PIN", "XKMSD_TOKEN", "AWS_SECRET_ACCESS_KEY", "VAULT_TOKEN")
	seen := filepath.Join(f.home, "seen")
	fakeKeygen(t, `env > '`+seen+`'; exec "$REAL" "$@"`)
	require.NoError(t, f.sign(t.Context()))
	assertNotPassedOn(t, credentials, readFile(t, seen))
}

func TestHomeOf(t *testing.T) {
	home, err := HomeOf("/a/b/" + ProgramName)
	require.NoError(t, err)
	assert.Equal(t, "/a/b", home)
	home, err = HomeOf(ProgramName)
	require.NoError(t, err)
	assert.Empty(t, home)
}
