// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package cmd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/term"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

var sshConsoleCmd = &cobra.Command{
	Use:   "console [profile|user@host]",
	Short: "Open an interactive SSH console in the current terminal",
	Long: `Open an interactive SSH PTY console using an xkey-managed key — or, with
--local/--identity, the operator's own ssh-agent/~/.ssh identities. Unlike
'ssh connect' (which execs the system ssh client), 'ssh console' runs the
session in-process through the xkms SDK console capability — the same capability
the embedded GUI terminal and other apps use. The argument is a saved profile
name or a user@host target. A profile that has only an ssh_config alias takes
its host, port, user and key from the local ssh configuration.`,
	Args: cobra.ExactArgs(1),
	RunE: runSSHConsole,
}

func init() {
	SSHCmd.AddCommand(sshConsoleCmd)
	sshConsoleCmd.Flags().String("key", "", "SSH key name to authenticate with")
	sshConsoleCmd.Flags().String("key-scope", "user", "Key scope")
	sshConsoleCmd.Flags().String("key-owner", "", "Key owner (default: none sent to an xkmsd server, which uses the caller; local for the local store, --local, --identity or no key)")
	sshConsoleCmd.Flags().Int("port", 0, "Target port (default 22)")
	sshConsoleCmd.Flags().String("user", "", "Remote user")
	sshConsoleCmd.Flags().Bool("local", false, "Authenticate using the local ssh-agent/~/.ssh identities instead of an xkey-managed key")
	sshConsoleCmd.Flags().String("identity", "", "Local identity to authenticate with: an identity file path or agent:<SHA256-fingerprint> (implies --local)")
}

// sshConsoleResolved is the target, key and key source runSSHConsole
// resolved from its flags and an optional saved profile.
type sshConsoleResolved struct {
	host, user                  string
	port                        int
	keyName, keyScope, keyOwner string
	identity                    string
	local                       bool

	// alias is the ssh_config(5) Host alias the target came from, for a
	// profile without a host of its own; it selects the local key.
	alias string
}

// resolveSSHConsole resolves the console flags and the saved profile named
// by target (if any) into the target, key and key source. A profile with an
// alias and no host, or with the alias as its host, is resolved from the local
// ssh configuration.
func resolveSSHConsole(cmd *cobra.Command, target string) (sshConsoleResolved, error) {
	if err := refuseSSHStdinConflict(cmd, "ssh console, whose session reads standard input"); err != nil {
		return sshConsoleResolved{}, err
	}
	keyName, _ := cmd.Flags().GetString("key")
	keyScope, _ := cmd.Flags().GetString("key-scope")
	keyOwner, _ := cmd.Flags().GetString("key-owner")
	port, _ := cmd.Flags().GetInt("port")
	user, _ := cmd.Flags().GetString("user")
	local, _ := cmd.Flags().GetBool("local")
	identity, _ := cmd.Flags().GetString("identity")
	identity = strings.TrimSpace(identity)
	if identity != "" {
		local = true
	}

	host, alias := target, ""
	p, ok, err := lookupSSHProfile(cmd, target)
	if err != nil {
		return sshConsoleResolved{}, err
	}
	if ok {
		host = p.Host
		// A profile added with only an alias stores the alias as its host too.
		if p.SSHConfigAlias != "" && (p.Host == "" || p.Host == p.SSHConfigAlias) {
			alias = p.SSHConfigAlias
			hc, err := sshConfigHost(alias)
			if err != nil {
				return sshConsoleResolved{}, err
			}
			// The alias, not the profile, says where to connect: a
			// profile saved without a port still carries the default.
			host = hc.HostName
			if port == 0 {
				port = hc.Port
			}
			if user == "" {
				user = firstNonEmpty(hc.User, p.User, currentOSUserName())
			}
		}
		if port == 0 {
			port = p.EffectivePort()
		}
		if user == "" {
			user = p.User
		}
		if keyName == "" {
			keyName = p.KeyName
			if p.KeyScope != "" {
				keyScope = p.KeyScope
			}
		}
		// The profile's owner applies with or without --key: only an
		// explicit --key-owner changes it.
		if keyOwner == "" {
			keyOwner = savedSSHKeyOwner(p, sshTargetsServer(cmd))
		}
		if p.KeySource == "local" {
			local = true
		}
		if identity == "" {
			identity = p.LocalIdentity
		}
	}
	if at := strings.Index(host, "@"); at >= 0 {
		if user == "" {
			user = host[:at]
		}
		host = host[at+1:]
	}
	// No key selected (and not explicitly local) also authenticates with
	// the operator's local identities, matching the GUI embedded console.
	if keyName == "" {
		local = true
	}
	// Only the local store path (local identities, or no xkmsd server)
	// defaults the owner to "local": it has no logged-in caller. A server
	// resolves an empty owner to the caller.
	keyOwner = defaultSSHKeyOwner(keyOwner, local || !sshTargetsServer(cmd))
	return sshConsoleResolved{
		host: host, user: user, port: port,
		keyName: keyName, keyScope: keyScope, keyOwner: keyOwner,
		identity: identity, local: local, alias: alias,
	}, nil
}

// sshConfigHost returns the host the local ssh configuration names alias. An
// alias it does not have is a *sshsdk.LocalHostNotConfiguredError.
func sshConfigHost(alias string) (*sshsdk.LocalHostConfig, error) {
	cfg, err := sshsdk.LoadLocalSSHConfig(sshsdk.DefaultLocalSSHConfigPaths()...)
	if err != nil {
		return nil, err
	}
	return cfg.LookupStrict(alias)
}

// currentOSUserName returns the login name ssh(1) defaults the remote user
// to, or "" when it cannot be read.
func currentOSUserName() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.Username
}

func runSSHConsole(cmd *cobra.Command, args []string) error {
	target := strings.TrimSpace(args[0])
	if target == "" {
		return ErrSSHConnectTarget
	}
	r, err := resolveSSHConsole(cmd, target)
	if err != nil {
		return err
	}

	// Initial terminal size + type.
	rows, cols := 24, 80
	fd := int(os.Stdin.Fd())
	if w, h, gerr := term.GetSize(fd); gerr == nil {
		cols, rows = w, h
	}
	termType := os.Getenv("TERM")
	if termType == "" {
		termType = "xterm-256color"
	}
	consoleCfg := sshsdk.ConsoleConfig{Term: termType, Rows: rows, Cols: cols}

	var cons sshsdk.ConsoleSession
	if r.local {
		signers, rerr := sshsdk.ResolveLocalSigners(context.Background(), sshsdk.LocalKeySelector{
			Identity: r.identity, Alias: r.alias, Host: r.host,
		}, os.Getenv("SSH_AUTH_SOCK"))
		if rerr != nil {
			return rerr
		}
		cons, err = openLocalSSHConsole(cmd, r, signers, consoleCfg)
		if err != nil {
			return err
		}
		return runConsoleSession(cons, fd)
	}

	cons, err = openSSHConsole(cmd, r, consoleCfg)
	if err != nil {
		return err
	}
	return runConsoleSession(cons, fd)
}

// openLocalSSHConsole opens a console authenticated by the caller's own SSH
// keys. The dial through the shell request runs under sshConsoleRemoteTimeout,
// and the pin store is released as soon as the handshake has used it, so a
// second command on the same xkey home can open it while this shell runs.
func openLocalSSHConsole(cmd *cobra.Command, r sshConsoleResolved, signers []gossh.Signer, cfg sshsdk.ConsoleConfig) (sshsdk.ConsoleSession, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	hostKeys, closeHostKeys, err := xkeyHostKeyStore(cmd)
	if err != nil {
		return nil, err
	}
	defer closeHostKeys()
	setupCtx, cancel := context.WithTimeout(ctx, sshConsoleRemoteTimeout)
	defer cancel()
	return sshsdk.OpenConsoleWithSigners(setupCtx, signers, sshsdk.ConsoleRequest{
		Host: r.host, Port: r.port, User: r.user,
		HostKeys: hostKeys, Scope: r.keyScope, Owner: r.keyOwner,
	}, cfg)
}

// sshConsoleRemoteTimeout bounds the setup of a console: the dial and
// handshake, and for a server-backed key also the remote key lookup and
// signing (a variable so tests can shorten it).
var sshConsoleRemoteTimeout = 30 * time.Second

// openSSHConsole opens the console for a managed (xkey-held) key r names.
// The PTY session runs in this process: the key signs through the
// client's Keys().Signer (an xkmsd server signs remotely; no owner is sent
// unless --key-owner gave one) and the host is verified against this
// machine's pin store under sshHostPinOwner, like `xkey ssh connect`.
// The returned session releases the client when it is closed.
// A server-held RSA key signs as rsa-sha2-256/512: the remote signers
// pass the algorithm x/crypto/ssh negotiates to the server, which signs
// with it.
func openSSHConsole(cmd *cobra.Command, r sshConsoleResolved, cfg sshsdk.ConsoleConfig) (sshsdk.ConsoleSession, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	// Every blocking step of console setup runs under one bounded
	// context: the server connection (MCP initialisation and health
	// probe), the public-key lookup, and the SSH dial through the
	// session, pty and shell requests. A server or target that never
	// answers fails the console instead of hanging it with the pin store
	// held. The bound is released once the console is open; the console
	// session itself is not bound by it.
	setupCtx, cancel := context.WithTimeout(ctx, sshConsoleRemoteTimeout)
	defer cancel()
	cmd.SetContext(setupCtx)
	client, hostKeys, release, err := sshConnectClient(cmd)
	cmd.SetContext(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := client.Keys().Signer(setupCtx, sshsdk.GetKeyRequest{Scope: r.keyScope, Owner: r.keyOwner, Name: r.keyName})
	if err != nil {
		releaseWithin(setupCtx, &release)
		return nil, err
	}
	// The remote signer outlives setupCtx; its handshake signatures are
	// part of the setup and run under setupCtx.
	signer = setupBoundSigner(setupCtx, signer)
	cons, err := sshsdk.OpenConsoleWithSigners(setupCtx, []gossh.Signer{signer}, sshsdk.ConsoleRequest{
		Host: r.host, Port: r.port, User: r.user,
		HostKeys: hostKeys, Scope: r.keyScope, Owner: sshHostPinOwner(r.keyOwner),
	}, cfg)
	// The pin store is only needed to verify the host key during the
	// handshake: release it now, so a second command on the same xkey home
	// can open it while this shell runs.
	release.releaseHostKeys()
	if err != nil {
		releaseWithin(setupCtx, &release)
		return nil, err
	}
	return &closingConsole{ConsoleSession: cons, release: release.all}, nil
}

// releaseWithin releases what a failed console setup opened without waiting
// past ctx: the local pin store at once, then the client, whose session
// DELETE to a stalled server is left to finish on its own bounded timeout
// once ctx is done.
func releaseWithin(ctx context.Context, release *sshConnectRelease) {
	release.releaseHostKeys()
	closeClient := release.client
	release.client = nil
	if closeClient == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		closeClient()
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// contextSigner is a remote signer whose signatures can run under a
// caller's context (the REST, gRPC and MCP signers).
type contextSigner interface {
	gossh.Signer
	SignContext(ctx context.Context, rand io.Reader, data []byte) (*gossh.Signature, error)
}

// setupBoundSigner runs every signature of a remote signer under ctx, so a
// cancelled or expired console setup ends a signature in flight. A local
// signer is returned unchanged. A remote signer that picks the signature
// algorithm keeps that ability, so an RSA key still signs rsa-sha2-*.
func setupBoundSigner(ctx context.Context, s gossh.Signer) gossh.Signer {
	cs, ok := s.(contextSigner)
	if !ok {
		return s
	}
	if as, ok := s.(contextAlgorithmSigner); ok {
		return &ctxAlgorithmSigner{ctxSigner: ctxSigner{ctx: ctx, s: cs}, as: as}
	}
	return &ctxSigner{ctx: ctx, s: cs}
}

// contextAlgorithmSigner is a remote signer that also signs with a chosen
// algorithm under a caller's context (rsa-sha2-256/512 for an RSA key).
type contextAlgorithmSigner interface {
	SignContextWithAlgorithm(ctx context.Context, rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error)
}

type ctxSigner struct {
	ctx context.Context
	s   contextSigner
}

func (b *ctxSigner) PublicKey() gossh.PublicKey { return b.s.PublicKey() }

func (b *ctxSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	return b.s.SignContext(b.ctx, rand, data)
}

// ctxAlgorithmSigner is a ctxSigner that also implements ssh.AlgorithmSigner.
type ctxAlgorithmSigner struct {
	ctxSigner
	as contextAlgorithmSigner
}

func (b *ctxAlgorithmSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	return b.as.SignContextWithAlgorithm(b.ctx, rand, data, algorithm)
}

// closingConsole runs release once after the wrapped session closes, so the
// client the session signs through outlives it.
type closingConsole struct {
	sshsdk.ConsoleSession
	release func()
	once    sync.Once
}

func (c *closingConsole) Close() error {
	err := c.ConsoleSession.Close()
	c.once.Do(c.release)
	return err
}

// runConsoleSession bridges a live console session to the current terminal:
// raw mode, SIGWINCH forwarding, and the stdin/stdout pumps. It owns Close.
func runConsoleSession(cons sshsdk.ConsoleSession, fd int) (err error) {
	defer func() {
		if closeErr := cons.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// Put the local terminal in raw mode so keystrokes pass through.
	if term.IsTerminal(fd) {
		oldState, merr := term.MakeRaw(fd)
		if merr == nil {
			defer func() {
				if restoreErr := term.Restore(fd, oldState); restoreErr != nil {
					slog.Warn("ssh console: failed to restore terminal state", "error", restoreErr)
				}
			}()
		}
	}

	// Forward SIGWINCH to the remote PTY.
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	go func() {
		for range winch {
			if w, h, gerr := term.GetSize(fd); gerr == nil {
				if resizeErr := cons.Resize(h, w); resizeErr != nil {
					slog.Debug("ssh console: failed to resize remote pty", "error", resizeErr)
				}
			}
		}
	}()

	// Pump stdin → console; console → stdout blocks until the session ends.
	// When local stdin ends (a piped script, or Ctrl-D on a non-raw stdin)
	// the write half is half-closed so the remote command sees EOF and can
	// exit — Close only tears the session down, it no longer signals EOF.
	go func() {
		_, _ = io.Copy(cons, os.Stdin)
		if closeErr := cons.CloseWrite(); closeErr != nil {
			slog.Debug("ssh console: failed to half-close console write side", "error", closeErr)
		}
	}()
	_, copyErr := io.Copy(os.Stdout, cons)
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		return copyErr
	}
	return nil
}
