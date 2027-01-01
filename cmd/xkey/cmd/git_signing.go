package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/automate-the-things/go-xkey/pkg/gitsigning"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// ErrGitSigningKeyNotFound reports a key that is not in the SSH store.
var ErrGitSigningKeyNotFound = errors.New("no such SSH key in the store")

// gitSigningLocalStoreFlag is --local of the other SSH verbs. Here --local is
// the repository, as it is for git.
const gitSigningLocalStoreFlag = "local-store"

var gitSigningCmd = &cobra.Command{
	Use:   "git-signing",
	Short: "Sign git commits and tags with an xkey SSH key",
	Long: `Sign git commits and tags with an SSH key of xkey.

"enable" sets git to call xkey for each signature. xkey opens the one key,
serves it to ssh-keygen for that signature and ends; no agent keeps running.
A password or a PIN is asked for on the terminal. A store that stays locked
means no signature, and git makes no commit.

git needs the ssh-keygen program of OpenSSH 8.2 or later.`,
}

var gitSigningEnableCmd = &cobra.Command{
	Use:   "enable --key NAME",
	Short: "Set git to sign commits and tags with an xkey SSH key",
	Long: `Set git to sign commits and tags with an xkey SSH key.

Without --global the change is for the repository of the working directory.
What stood in the git configuration before is kept in the xkey home, and
"xkey git-signing disable" puts it back.

xkey keeps a list of allowed signers, so that "git verify-commit" accepts the
signatures of this key. A list that git already has is copied into it.`,
	Example: `  xkey ssh keys generate --name laptop
  xkey git-signing enable --key laptop
  xkey git-signing enable --key laptop --global --principal alice@example.com
  xkey git-signing enable --key laptop --dry-run`,
	Args: cobra.NoArgs,
	RunE: runGitSigningEnable,
}

var gitSigningStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show where git signs with an xkey SSH key",
	Long: `Show where git signs with an xkey SSH key: the scope, the key, whether the key
is in the store, and each value of the git configuration that is no longer what
xkey set. The store is opened for it, so a password may be asked for.`,
	Args: cobra.NoArgs,
	RunE: runGitSigningStatus,
}

var gitSigningDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Put back the git configuration that stood before",
	Long: `Put back the git configuration that stood before "xkey git-signing enable".

A value that was changed since is named and stays as it is.`,
	Args: cobra.NoArgs,
	RunE: runGitSigningDisable,
}

func init() {
	RootCmd.AddCommand(gitSigningCmd)
	gitSigningCmd.AddCommand(gitSigningEnableCmd, gitSigningStatusCmd, gitSigningDisableCmd)

	gitSigningEnableCmd.Flags().String("key", "", "name of the xkey SSH key (required)")
	gitSigningEnableCmd.Flags().String("scope", "user", "scope of the key (tenant, user or service)")
	gitSigningEnableCmd.Flags().String("owner", "", "owner of the key (default: $USER)")
	gitSigningEnableCmd.Flags().String("principal", "", "name of the signer in the list of allowed signers (default: user.email of git)")
	gitSigningEnableCmd.Flags().Bool("dry-run", false, "show the changes and make none")
	gitSigningEnableCmd.Flags().Bool("no-auto-sign", false, "sign only on request (git commit -S, git tag -s)")
	gitSigningEnableCmd.Flags().String("server", "", "xkmsd server that holds the key")
	if err := gitSigningEnableCmd.MarkFlagRequired("key"); err != nil {
		panic(err)
	}
	for _, c := range []*cobra.Command{gitSigningEnableCmd, gitSigningStatusCmd, gitSigningDisableCmd} {
		c.Flags().Bool("global", false, "the git configuration of the user")
		c.Flags().Bool("local", false, "the repository of the working directory")
		c.MarkFlagsMutuallyExclusive("global", "local")
	}
	gitSigningEnableCmd.Flags().String("tls-ca", "", "TLS CA certificate file used to verify the server")
	gitSigningEnableCmd.Flags().Bool(gitSigningLocalStoreFlag, false, "use the SSH store of this machine even when an xkmsd server is configured")
	addBarrierPasswordFlags(gitSigningEnableCmd)
	addBarrierPasswordFlags(gitSigningStatusCmd)
}

// gitSigningOptions reads the scope flags. No flag leaves the scope empty.
func gitSigningOptions(cmd *cobra.Command) (gitsigning.Options, error) {
	root, err := gitSigningHome()
	if err != nil {
		return gitsigning.Options{}, err
	}
	opts := gitsigning.Options{Home: root}
	for flag, scope := range map[string]gitsigning.Scope{"global": gitsigning.ScopeGlobal, "local": gitsigning.ScopeLocal} {
		set, err := commandFlagBool(cmd, flag)
		if err != nil {
			return gitsigning.Options{}, err
		}
		if set {
			opts.Scope = scope
		}
	}
	return opts, nil
}

func gitSigningHome() (string, error) {
	home := GetHome()
	if home == nil {
		var err error
		if home, err = xhome.Resolve(); err != nil {
			return "", err
		}
	}
	return filepath.Abs(home.Root)
}

// gitSigningStoreCmd returns a command with the flags that sshClient reads.
// The verbs here cannot pass their own: their --local is the repository.
func gitSigningStoreCmd(ctx context.Context) *cobra.Command {
	store := &cobra.Command{Use: "git-signing-store"}
	store.Flags().String("server", "", "")
	store.Flags().String(tlsCAFlagName, "", "")
	store.Flags().Bool("local", false, "")
	store.Flags().Bool(pivPKCS11PINSource.stdinFlag, false, "")
	addBarrierPasswordFlags(store)
	store.SetContext(ctx)
	return store
}

// copyFlags sets the flags of to that from has under the names given.
func copyFlags(from, to *cobra.Command, names map[string]string) error {
	for name, target := range names {
		flag := from.Flags().Lookup(name)
		if flag == nil || !flag.Changed {
			continue
		}
		if err := to.Flags().Set(target, flag.Value.String()); err != nil {
			return err
		}
	}
	return nil
}

var gitSigningPasswordFlags = map[string]string{
	"barrier-password-stdin": "barrier-password-stdin",
	"barrier-password-file":  "barrier-password-file",
}

// selectKeyStore points store at the store that holds key.
func selectKeyStore(store *cobra.Command, key gitsigning.KeyRef) error {
	return errors.Join(
		store.Flags().Set("server", key.Server),
		store.Flags().Set(tlsCAFlagName, key.TLSCAFile),
		store.Flags().Set("local", strconv.FormatBool(key.Server == "")),
	)
}

func gitSigningKeyRequest(key gitsigning.KeyRef) sshsdk.GetKeyRequest {
	return sshsdk.GetKeyRequest{Scope: key.Scope, Owner: key.Owner, Name: key.Name}
}

// getSigningKey reads the public part of key from its store.
func getSigningKey(store *cobra.Command, key gitsigning.KeyRef) (*sshsdk.Key, error) {
	client, closeStore, err := sshClient(store)
	if err != nil {
		return nil, err
	}
	defer closeStore()
	// Not Get: each transport has an error of its own for a missing key.
	keys, err := client.Keys().List(commandContext(store), sshsdk.ListKeysRequest{Scope: key.Scope, Owner: key.Owner})
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.Name == key.Name {
			return k, nil
		}
	}
	return nil, &SentinelCauseError{Sentinel: ErrGitSigningKeyNotFound, Cause: errors.New(key.String())}
}

func runGitSigningEnable(cmd *cobra.Command, _ []string) error {
	opts, err := gitSigningOptions(cmd)
	if err != nil {
		return err
	}
	enable := gitsigning.EnableOptions{Options: opts, Principal: commandFlagString(cmd, "principal")}
	if enable.DryRun, err = commandFlagBool(cmd, "dry-run"); err != nil {
		return err
	}
	if enable.NoAutoSign, err = commandFlagBool(cmd, "no-auto-sign"); err != nil {
		return err
	}
	if enable.Program, err = os.Executable(); err != nil {
		return err
	}

	store := gitSigningStoreCmd(commandContext(cmd))
	err = errors.Join(
		copyFlags(cmd, store, gitSigningPasswordFlags),
		copyFlags(cmd, store, map[string]string{"server": "server", "tls-ca": tlsCAFlagName, gitSigningLocalStoreFlag: "local"}),
	)
	if err != nil {
		return err
	}
	enable.Key = gitsigning.KeyRef{
		Scope: commandFlagString(cmd, "scope"),
		Owner: firstNonEmpty(commandFlagString(cmd, "owner"), defaultOwner()),
		Name:  commandFlagString(cmd, "key"),
	}
	// git calls from another place and with another environment, so the server
	// is kept with the key.
	endpoint, remote, err := sshServerEndpoint(store)
	if err != nil {
		return err
	}
	if remote {
		enable.Key.Server = endpoint.URL
		if endpoint.TLSCAFile != "" {
			if enable.Key.TLSCAFile, err = filepath.Abs(endpoint.TLSCAFile); err != nil {
				return err
			}
		}
	}
	key, err := getSigningKey(store, enable.Key)
	if err != nil {
		return err
	}
	enable.PublicKey, enable.Key.Backend = key.PublicKey, key.Backend

	result, err := gitsigning.Enable(commandContext(cmd), enable)
	if err != nil {
		return err
	}
	out := &strings.Builder{}
	verb := "Git signs"
	if enable.DryRun {
		verb = "Dry run, nothing was changed. Git would sign"
	}
	fmt.Fprintf(out, "%s with %s %s.\n", verb, enable.Key, gitSigningPlace(result.Scope, result.Repository))
	fmt.Fprintf(out, "  Fingerprint: %s\n  Principal:   %s\n", key.Fingerprint, result.Principal)
	writeGitChanges(out, result.Changes)
	return writeGitSigning(cmd, out)
}

func runGitSigningStatus(cmd *cobra.Command, _ []string) error {
	opts, err := gitSigningOptions(cmd)
	if err != nil {
		return err
	}
	scopes, err := gitsigning.Status(commandContext(cmd), opts)
	if err != nil {
		return err
	}
	out := &strings.Builder{}
	if len(scopes) == 0 {
		out.WriteString("xkey has not set git to sign here.\n")
	}
	// One command for all scopes: it keeps the password it was given.
	store := gitSigningStoreCmd(commandContext(cmd))
	if err := copyFlags(cmd, store, gitSigningPasswordFlags); err != nil {
		return err
	}
	for _, s := range scopes {
		fmt.Fprintf(out, "Git signs with %s %s.\n  Principal: %s\n", s.Key, gitSigningPlace(s.Scope, s.Repository), s.Principal)
		fmt.Fprintf(out, "  Key:       %s\n", signingKeyState(store, s))
		if s.ProgramErr != nil {
			fmt.Fprintf(out, "  Program:   git cannot call xkey: %v\n", s.ProgramErr)
		}
		for _, v := range s.Values {
			if v.Changed() {
				fmt.Fprintf(out, "  Changed:   %s is %s, xkey set %s\n", v.Name, gitValues(v.Current), strconv.Quote(v.Set))
			}
		}
	}
	return writeGitSigning(cmd, out)
}

// signingKeyState says whether the key of a scope is in its store.
func signingKeyState(store *cobra.Command, s gitsigning.ScopeStatus) string {
	if err := selectKeyStore(store, s.Key); err != nil {
		return "not checked: " + err.Error()
	}
	key, err := getSigningKey(store, s.Key)
	switch {
	case errors.Is(err, ErrGitSigningKeyNotFound):
		return "not in the store"
	case err != nil:
		return "not checked: " + err.Error()
	case !gitsigning.SamePublicKey(key.PublicKey, s.PublicKey):
		return "another key has this name in the store now (" + key.Fingerprint + ")"
	default:
		return "in the store (" + key.Fingerprint + ")"
	}
}

func runGitSigningDisable(cmd *cobra.Command, _ []string) error {
	opts, err := gitSigningOptions(cmd)
	if err != nil {
		return err
	}
	result, err := gitsigning.Disable(commandContext(cmd), opts)
	if err != nil {
		return err
	}
	out := &strings.Builder{}
	fmt.Fprintf(out, "xkey no longer signs for git %s.\n", gitSigningPlace(result.Scope, result.Repository))
	writeGitChanges(out, result.Restored)
	for _, k := range result.Kept {
		fmt.Fprintf(out, "  %s stays %s: it was changed after xkey set it\n", k.Name, gitValues(k.Current))
	}
	if result.KeptFile != "" {
		fmt.Fprintf(out, "  %s stays: it was changed after xkey wrote it\n", result.KeptFile)
	}
	return writeGitSigning(cmd, out)
}

func writeGitSigning(cmd *cobra.Command, out *strings.Builder) error {
	_, err := io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}

func writeGitChanges(out *strings.Builder, changes []gitsigning.Change) {
	for _, c := range changes {
		fmt.Fprintf(out, "  %s: %s -> %s\n", c.Name, gitValues(c.Before), gitValues(c.After))
	}
}

func gitSigningPlace(scope gitsigning.Scope, repository string) string {
	if scope == gitsigning.ScopeGlobal {
		return "for this user"
	}
	return "in the repository " + repository
}

func gitValues(values []string) string {
	if len(values) == 0 {
		return "(not set)"
	}
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = strconv.Quote(v)
	}
	return strings.Join(quoted, ", ")
}

// openGitSignTerminal opens the terminal of the process. git reads what a
// signing program writes to standard error, and its standard input may be the
// commit message, so neither can ask for a password.
var openGitSignTerminal = func() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// GitSign answers one call of git under the name gitsigning.ProgramName and
// returns the exit code. argv holds the arguments of ssh-keygen.
func GitSign(argv []string, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	std := gitsigning.Stdio{In: os.Stdin, Out: os.Stdout, Err: stderr}
	args := argv[1:]

	var err error
	code := 1
	if gitsigning.IsSign(args) {
		if err = gitSign(ctx, argv[0], args, std); err == nil {
			code = 0
		}
	} else {
		code, err = gitsigning.Passthrough(ctx, args, std)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func gitSign(ctx context.Context, argv0 string, args []string, std gitsigning.Stdio) error {
	home, err := gitsigning.HomeOf(argv0)
	if err != nil {
		return err
	}
	if home == "" {
		resolved, err := xhome.Resolve()
		if err != nil {
			return err
		}
		home = resolved.Root
	}
	// The home that signing was set up from, whatever git's environment says.
	if err := os.Setenv(xhome.EnvHome, home); err != nil {
		return err
	}

	tty, err := openGitSignTerminal()
	if err != nil {
		tty = nil
	} else {
		defer func() { _ = tty.Close() }()
		// An interrupted prompt leaves the echo off.
		if state, err := term.GetState(int(tty.Fd())); err == nil {
			defer func() { _ = term.Restore(int(tty.Fd()), state) }()
		}
	}
	return gitsigning.Sign(ctx, home, args, func(ctx context.Context, key gitsigning.KeyRef) (gossh.Signer, func(), error) {
		return openGitSignKey(ctx, key, tty)
	}, std)
}

// openGitSignKey opens the store that holds key as the other SSH verbs do, with
// the terminal in the place of standard input and standard error until the
// store is closed. tty is nil when there is no terminal.
func openGitSignKey(ctx context.Context, key gitsigning.KeyRef, tty *os.File) (signer gossh.Signer, closeKey func(), err error) {
	logs := os.Stderr
	restore, err := askOnTerminal(tty)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err == nil {
			return
		}
		restore()
		if tty == nil && errors.Is(err, ErrServeBarrierPasswordRequired) {
			err = errors.Join(gitsigning.ErrNoTerminal, err)
		}
	}()

	store := gitSigningStoreCmd(ctx)
	if err := selectKeyStore(store, key); err != nil {
		return nil, nil, err
	}
	if os.Getenv(pivPKCS11PINSource.envVar) == "" {
		if err := store.Flags().Set(pivPKCS11PINSource.stdinFlag, "true"); err != nil {
			return nil, nil, err
		}
	}
	if err := RootCmd.PersistentPreRunE(store, nil); err != nil {
		return nil, nil, err
	}
	if tty != nil {
		// The terminal is for the prompts, not for the log.
		os.Stderr = logs
		err := initLogging()
		os.Stderr = tty
		if err != nil {
			return nil, nil, err
		}
	}
	client, closeStore, err := sshClient(store)
	if err != nil {
		return nil, nil, err
	}
	signer, err = client.Keys().Signer(ctx, gitSigningKeyRequest(key))
	if err != nil {
		closeStore()
		return nil, nil, err
	}
	return signer, func() {
		closeStore()
		restore()
	}, nil
}

// askOnTerminal makes the prompts for a password and a PIN use tty, and returns
// what puts the former input and output back. Without a terminal, standard
// input is empty and a PIN is refused.
func askOnTerminal(tty *os.File) (func(), error) {
	stdin, stderr, reader := os.Stdin, os.Stderr, stdinReader
	restore := func() { os.Stdin, os.Stderr, stdinReader = stdin, stderr, reader }
	if tty == nil {
		null, err := os.Open(os.DevNull)
		if err != nil {
			return nil, err
		}
		os.Stdin = null
		stdinReader = func() ([]byte, error) { return nil, gitsigning.ErrNoTerminal }
		return func() {
			restore()
			_ = null.Close()
		}, nil
	}
	os.Stdin, os.Stderr = tty, tty
	stdinReader = func() ([]byte, error) {
		_, _ = fmt.Fprintf(tty, "%s: ", pivPKCS11PINSource.label)
		pin, err := term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(tty)
		return pin, err
	}
	return restore, nil
}
