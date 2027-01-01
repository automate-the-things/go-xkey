package gitsigning

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// ProgramName is the name under which git runs xkey for a signature.
const ProgramName = "xkey-git-sign"

// stopBound is how long the end of a session waits for a key that still works
// on a signature.
const stopBound = 2 * time.Second

// KeyOpener opens one key of the store. The second result closes the store.
type KeyOpener func(ctx context.Context, key KeyRef) (gossh.Signer, func(), error)

// Stdio is the standard input and output for a program of the system.
type Stdio struct {
	In       io.Reader
	Out, Err io.Writer
}

// HomeOf returns the xkey home that a call through the link belongs to: the
// directory of the link. It is empty when the program was not called by a path.
func HomeOf(argv0 string) (string, error) {
	if filepath.Base(argv0) == argv0 {
		return "", nil
	}
	return filepath.Abs(filepath.Dir(argv0))
}

// IsSign reports whether the arguments of ssh-keygen ask for a signature.
func IsSign(args []string) bool {
	return len(args) > 0 && args[0] == "-Ysign" || len(args) > 1 && args[0] == "-Y" && args[1] == "sign"
}

// Passthrough runs the ssh-keygen of the system for a call that needs no key,
// and returns its exit code.
func Passthrough(ctx context.Context, args []string, std Stdio) (int, error) {
	path, err := lookTool("ssh-keygen")
	if err != nil {
		return 1, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = toolEnv()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = std.In, std.Out, std.Err
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, &ToolError{Tool: "ssh-keygen", Args: args, Err: err}
	}
	return 0, nil
}

// Sign answers one call to sign. It opens the key that the arguments name,
// serves that key alone on a private socket to the ssh-keygen of the system,
// and ends the socket before it returns.
func Sign(ctx context.Context, home string, args []string, open KeyOpener, std Stdio) error {
	path, err := lookTool("ssh-keygen")
	if err != nil {
		return err
	}
	entry, err := requestedKey(home, args)
	if err != nil {
		return err
	}
	signer, closeStore, err := openKey(ctx, entry, open)
	if err != nil {
		return err
	}
	joined, err := signWith(ctx, path, args, signer, std)
	if joined {
		closeStore()
	}
	// A key that still works on an abandoned signature holds the store: the
	// end of the process closes it.
	return err
}

// requestedKey returns the entry of the key file that the arguments name.
func requestedKey(home string, args []string) (*Entry, error) {
	file := ""
	for i, arg := range args {
		if arg == "-f" && i+1 < len(args) {
			file = args[i+1]
			break
		}
	}
	if file == "" {
		return nil, ErrNoKeyArgument
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, &UnknownKeyError{File: file, Err: err}
	}
	st, err := loadState(home)
	if err != nil {
		return nil, err
	}
	for _, e := range st.Entries {
		if SamePublicKey(string(data), e.PublicKey) {
			return e, nil
		}
	}
	return nil, &UnknownKeyError{File: file}
}

// openKey opens the key and checks that it is the one that git asked for. An
// interruption does not wait for a password that nobody enters.
func openKey(ctx context.Context, entry *Entry, open KeyOpener) (gossh.Signer, func(), error) {
	type opened struct {
		signer gossh.Signer
		close  func()
		err    error
	}
	done := make(chan opened, 1)
	go func() {
		signer, closeStore, err := open(ctx, entry.Key)
		done <- opened{signer, closeStore, err}
	}()
	var o opened
	select {
	case <-ctx.Done():
		return nil, nil, ErrInterrupted
	case o = <-done:
	}
	if o.err != nil {
		return nil, nil, &KeyOpenError{Key: entry.Key, Err: o.err}
	}
	if !SamePublicKey(string(gossh.MarshalAuthorizedKey(o.signer.PublicKey())), entry.PublicKey) {
		o.close()
		return nil, nil, &KeyOpenError{Key: entry.Key, Err: ErrKeyReplaced}
	}
	return o.signer, o.close, nil
}

// signWith runs ssh-keygen over a session with one signer. The first result is
// false when the signer still works on a signature that nobody waits for.
func signWith(ctx context.Context, sshKeygen string, args []string, signer gossh.Signer, std Stdio) (joined bool, err error) {
	// The directory is this function's own, so that it goes also when the
	// session cannot wait for its signer.
	dir, err := os.MkdirTemp("", "xkey-git-")
	if err != nil {
		return true, &FileError{Op: "create", Path: os.TempDir(), Err: err}
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			err = errors.Join(err, &FileError{Op: "remove", Path: dir, Err: rmErr})
		}
	}()
	session, err := sshsdk.StartAgent(ctx, sshsdk.AgentOptions{
		Signers:   []gossh.Signer{signer},
		SocketDir: filepath.Join(dir, "agent"),
	})
	if err != nil {
		return true, err
	}
	defer func() {
		bound, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopBound)
		defer cancel()
		joined = session.Stop(bound).Joined
	}()

	// Standard input stays closed: the data to sign is a file.
	cmd := exec.CommandContext(ctx, sshKeygen, args...)
	cmd.Env = append(signEnv(), session.Env...)
	cmd.Stdout, cmd.Stderr = std.Out, std.Err
	cmd.WaitDelay = stopBound
	err = cmd.Run()
	if ctx.Err() != nil {
		return true, ErrInterrupted
	}
	if err != nil {
		return true, &ToolError{Tool: "ssh-keygen", Args: args, Err: err}
	}
	return true, nil
}

func lookTool(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", &ToolMissingError{Tool: name, Err: err}
	}
	return path, nil
}

// toolEnv is the environment without the variables of xkey and of xkms, some
// of which hold a password, a PIN or a token.
func toolEnv() []string {
	return filterEnv(func(name string) bool {
		return !strings.HasPrefix(name, "XKEY_") && !strings.HasPrefix(name, "XKMS")
	})
}

// signEnv is what ssh-keygen needs to sign and nothing else: a key may be
// opened with credentials of any backend from the environment.
func signEnv() []string {
	return filterEnv(func(name string) bool {
		switch name {
		case "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ", "LANG", "LANGUAGE":
			return true
		}
		return strings.HasPrefix(name, "LC_")
	})
}

func filterEnv(keep func(name string) bool) []string {
	env := []string{}
	for _, item := range os.Environ() {
		if name, _, _ := strings.Cut(item, "="); keep(name) {
			env = append(env, item)
		}
	}
	return env
}
