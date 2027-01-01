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
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// sshShutdownBound caps teardown after the spawned ssh exits. A request can be
// parked in Signer.Sign on a hardware key awaiting touch, which closing the
// connection cannot interrupt; past this the session is torn down anyway and
// the abandoned count is reported.
const sshShutdownBound = 5 * time.Second

// ErrSSHConnectTarget is returned when `ssh connect` gets no usable target.
var ErrSSHConnectTarget = errors.New("ssh connect: a profile name or user@host target is required")

// ErrSSHProfileAddRequired is returned when `ssh profile add` is missing a
// name or a way to reach the host.
var ErrSSHProfileAddRequired = errors.New("ssh profile add: --name and (--host or --ssh-config-alias) are required")

// ErrSSHProfileHostIsAlias is returned when `ssh profile add` gets the same
// value for the host and the ssh_config alias. Such a profile is stored like
// one with only the alias, so the host the user named would not be used.
var ErrSSHProfileHostIsAlias = errors.New("ssh profile add: --host and --ssh-config-alias have the same value: leave --host out, so that the ssh configuration names the host")

// ErrSSHProfileMoveFolder is returned when `ssh profile mv` gets no target folder.
var ErrSSHProfileMoveFolder = errors.New("ssh profile mv: --folder is required")

// ErrSSHKnownHostsPolicy is returned when --known-hosts-policy is not one of
// barrier, system and both.
var ErrSSHKnownHostsPolicy = errors.New("ssh connect: --known-hosts-policy must be barrier, system or both")

// Values of --known-hosts-policy: where host-key pins are read and recorded.
const (
	sshKnownHostsBarrier = "barrier"
	sshKnownHostsSystem  = "system"
	sshKnownHostsBoth    = "both"
)

// checkSSHKnownHostsPolicy refuses a policy value the command does not know,
// so that a typing error never selects a place for the pins.
func checkSSHKnownHostsPolicy(policy string) error {
	switch policy {
	case sshKnownHostsBarrier, sshKnownHostsSystem, sshKnownHostsBoth:
		return nil
	}
	return &DetailError{Err: ErrSSHKnownHostsPolicy, Detail: fmt.Sprintf(": %q", policy)}
}

var sshConnectCmd = &cobra.Command{
	Use:   "connect [profile|user@host]",
	Short: "Open an SSH session in the current terminal using an xkey key",
	Long: `Open an SSH session using an xkey-managed key served over an in-process
SSH agent (the private key never leaves a hardware backend). The argument is
either a saved profile name or a user@host target for a one-time connection.

Host-key first contact is handled by the native ssh client; accepted keys are
pinned back into xkey. The session runs in the current terminal.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runSSHConnect,
}

var sshProfileCmd = &cobra.Command{
	Use:   "profile",
	Short: "Manage saved SSH connection profiles",
}

var sshProfileAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add an SSH connection profile",
	RunE:  runSSHProfileAdd,
}

var sshProfileListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List SSH connection profiles",
	RunE:    runSSHProfileList,
}

var sshProfileGetCmd = &cobra.Command{
	Use:   "get [name]",
	Short: "Show an SSH connection profile",
	Args:  cobra.ExactArgs(1),
	RunE:  runSSHProfileGet,
}

var sshProfileRemoveCmd = &cobra.Command{
	Use:     "remove [name]",
	Aliases: []string{"rm", "delete"},
	Short:   "Delete an SSH connection profile",
	Args:    cobra.ExactArgs(1),
	RunE:    runSSHProfileRemove,
}

var sshProfileMoveCmd = &cobra.Command{
	Use:   "mv [name]",
	Short: "Move a profile to a different folder",
	Args:  cobra.ExactArgs(1),
	RunE:  runSSHProfileMove,
}

func init() {
	SSHCmd.AddCommand(sshConnectCmd)
	sshConnectCmd.Flags().String("key", "", "SSH key name to authenticate with")
	sshConnectCmd.Flags().String("key-scope", "user", "Key scope")
	sshConnectCmd.Flags().String("key-owner", "", "Key owner (default: none sent to an xkmsd server, which uses the caller; local for the local store, --local, --identity or --ssh-config-alias)")
	sshConnectCmd.Flags().Int("port", 0, "Target port (default 22)")
	sshConnectCmd.Flags().String("user", "", "Remote user (for user@host targets without an inline user)")
	sshConnectCmd.Flags().String("known-hosts-policy", sshKnownHostsBarrier, "Where to record host-key pins: barrier|system|both")
	sshConnectCmd.Flags().Bool("local", false, "Authenticate using the local ssh-agent/~/.ssh identities instead of an xkey-managed key (plain passthrough `ssh`, no in-process agent)")
	sshConnectCmd.Flags().String("ssh-config-alias", "", "ssh_config(5) Host alias to connect through (implies --local)")
	sshConnectCmd.Flags().String("identity", "", "Local identity to authenticate with: an identity file path (passed to ssh as -i) or agent:<SHA256-fingerprint> for an agent-held key (implies --local)")

	SSHCmd.AddCommand(sshProfileCmd)
	sshProfileCmd.AddCommand(sshProfileAddCmd, sshProfileListCmd, sshProfileGetCmd, sshProfileRemoveCmd, sshProfileMoveCmd)
	sshProfileAddCmd.Flags().String("name", "", "Profile name (required)")
	sshProfileAddCmd.Flags().String("folder", "", "Folder path (e.g. work/prod)")
	sshProfileAddCmd.Flags().String("host", "", "Target host (required without --ssh-config-alias, and must differ from it)")
	sshProfileAddCmd.Flags().Int("port", 22, "Target port")
	sshProfileAddCmd.Flags().String("user", "", "Remote user")
	sshProfileAddCmd.Flags().String("key", "", "SSH key name")
	sshProfileAddCmd.Flags().String("key-scope", "user", "Key scope")
	sshProfileAddCmd.Flags().String("key-owner", "", "Key owner (default: none for a server profile, which uses the caller; local with --key-source=local)")
	sshProfileAddCmd.Flags().String("key-source", "", "Authentication key source: \"\" (xkey-managed, default) or \"local\" (ssh-agent/~/.ssh)")
	sshProfileAddCmd.Flags().String("ssh-config-alias", "", "ssh_config(5) Host alias to connect through when --key-source=local (implies --key-source=local); leave --host out to take the host from the ssh configuration")
	sshProfileAddCmd.Flags().String("identity", "", "Local identity pin: an identity file path or agent:<SHA256-fingerprint> (implies --key-source=local)")
	sshProfileAddCmd.Flags().Bool("persist-session", false, "Record embedded-console sessions from this profile in the persistent session store (GUI tabs restored after reload/restart; default memory-only)")
	sshProfileAddCmd.Flags().String("notes", "", "Free-form notes")
	sshProfileListCmd.Flags().String("folder", "", "Limit to a folder (and its subfolders)")
	sshProfileMoveCmd.Flags().String("folder", "", "Destination folder (required)")
}

// xkeyProfileStore builds the shared SSH profile store (see xkey/pkg/sshstore)
// and the closer that releases its backend.
func xkeyProfileStore(cmd *cobra.Command) (sshsdk.ProfileStore, func(), error) {
	return openSSHStore(cmd, sshsdk.NewProfileStore)
}

// xkeyHostKeyStore builds the shared SSH host-key pin store (see
// xkey/pkg/sshstore) and the closer that releases its backend.
func xkeyHostKeyStore(cmd *cobra.Command) (sshsdk.HostKeyStore, func(), error) {
	return openSSHStore(cmd, sshsdk.NewHostKeyStore)
}

// sshConnectResolved is the fully-resolved connection target for `ssh
// connect`, after applying CLI flags and — when the positional target names
// one — a saved profile's settings. Resolving is a pure, side-effect-free
// step (besides the profile store lookup) so it can be tested without
// spawning any process.
type sshConnectResolved struct {
	Host, User               string
	Port                     int
	KeyScope, KeyOwner, Name string
	KnownHostsPolicy         string

	// Local, when true, means "authenticate via the operator's own
	// ssh-agent/~/.ssh identities" (see buildLocalSSHArgs /
	// runSSHConnectLocal) rather than an xkey-managed key.
	Local bool
	Alias string

	// Identity pins one specific local key: an identity file path (passed
	// to ssh as -i) or "agent:<SHA256-fingerprint>" for an agent-held key
	// (no flag added — the agent offers it).
	Identity string
}

// resolveSSHConnect reads `ssh connect`'s flags and, when the positional
// target names a saved profile, merges in that profile's settings (a
// profile with KeySource == "local" forces Local, and its SSHConfigAlias
// fills Alias when the --ssh-config-alias flag left it empty).
func resolveSSHConnect(cmd *cobra.Command, args []string) (*sshConnectResolved, error) {
	var target string
	if len(args) > 0 {
		target = strings.TrimSpace(args[0])
	}

	// Every connect starts a session, also one with only --ssh-config-alias.
	if err := refuseSSHStdinConflict(cmd, "ssh connect, whose session reads standard input"); err != nil {
		return nil, err
	}

	r := &sshConnectResolved{}
	r.Name, _ = cmd.Flags().GetString("key")
	r.KeyScope, _ = cmd.Flags().GetString("key-scope")
	r.KeyOwner, _ = cmd.Flags().GetString("key-owner")
	r.Port, _ = cmd.Flags().GetInt("port")
	r.User, _ = cmd.Flags().GetString("user")
	r.KnownHostsPolicy, _ = cmd.Flags().GetString("known-hosts-policy")
	if err := checkSSHKnownHostsPolicy(r.KnownHostsPolicy); err != nil {
		return nil, err
	}
	r.Local, _ = cmd.Flags().GetBool("local")
	r.Alias, _ = cmd.Flags().GetString("ssh-config-alias")
	r.Alias = strings.TrimSpace(r.Alias)
	r.Identity, _ = cmd.Flags().GetString("identity")
	r.Identity = strings.TrimSpace(r.Identity)
	if r.Alias != "" || r.Identity != "" {
		r.Local = true
	}

	r.Host = target
	// If the target matches a saved profile, use its settings.
	p, ok, err := lookupSSHProfile(cmd, target)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.KeyOwner = defaultSSHKeyOwner(r.KeyOwner, r.Local || !sshTargetsServer(cmd))
		return r, nil
	}
	r.Host = p.Host
	if r.Port == 0 {
		r.Port = p.EffectivePort()
	}
	if r.User == "" {
		r.User = p.User
	}
	if r.Name == "" {
		r.Name = p.KeyName
		if p.KeyScope != "" {
			r.KeyScope = p.KeyScope
		}
	}
	// The profile's owner applies with or without --key: only an explicit
	// --key-owner changes it.
	if r.KeyOwner == "" {
		r.KeyOwner = savedSSHKeyOwner(p, sshTargetsServer(cmd))
	}
	if p.KeySource == "local" {
		r.Local = true
	}
	if r.Alias == "" {
		r.Alias = p.SSHConfigAlias
	}
	if r.Identity == "" {
		r.Identity = p.LocalIdentity
	}
	r.KeyOwner = defaultSSHKeyOwner(r.KeyOwner, r.Local || !sshTargetsServer(cmd))
	return r, nil
}

// defaultSSHKeyOwner returns the key owner to send. An owner given by flag
// or profile is kept. Otherwise the local store path gets "local": the local
// store (local identities, or the embedded store when no xkmsd server is
// configured) has no logged-in caller to resolve an owner to. A server gets no
// owner and resolves an empty user-scope owner to the caller (rulings 937,
// 938), so an account-bound caller's own keys are found.
func defaultSSHKeyOwner(owner string, local bool) string {
	if owner == "" && local {
		return "local"
	}
	return owner
}

// savedSSHKeyOwner returns the owner a saved profile contributes. A profile
// saved before the owner default changed stores "local" without KeySource
// "local"; against a server that "local" means the caller's own key, so it
// is treated as omitted and the server resolves the caller.
func savedSSHKeyOwner(p *sshsdk.Profile, toServer bool) string {
	if toServer && p.KeyOwner == "local" && p.KeySource != "local" {
		return ""
	}
	return p.KeyOwner
}

// sshHostPinOwner returns the owner of the host-key pins a connect seeds from
// and writes back to this machine's own pin store. Only the remote key owner
// may be omitted (the server resolves it to the caller): the local pin store
// has no caller to resolve, and an empty owner there lists every owner's pins
// and refuses to record new ones, so an omitted key owner pins under "local".
func sshHostPinOwner(keyOwner string) string {
	return defaultSSHKeyOwner(keyOwner, true)
}

// sshConnectClient opens the SSH client and the host-key pin store a managed
// key connect uses; tests replace it to stand in for an xkmsd server.
var sshConnectClient = sshClientWithHostKeys

// lookupSSHProfile returns the saved profile named name. It reports false
// only when name is empty or the store opened and holds no such profile: such
// a target is a plain host. A store that cannot be opened or read is an error,
// because whether name is a profile is then not known. The store is closed
// before it returns, so the caller may open the shared SSH store again.
func lookupSSHProfile(cmd *cobra.Command, name string) (*sshsdk.Profile, bool, error) {
	if name == "" {
		return nil, false, nil
	}
	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return nil, false, err
	}
	defer closeStore()
	p, err := store.Get(name)
	if errors.Is(err, sshsdk.ErrProfileNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return p, true, nil
}

func runSSHConnect(cmd *cobra.Command, args []string) error {
	r, err := resolveSSHConnect(cmd, args)
	if err != nil {
		return err
	}

	// No key selected (and not explicitly local) also falls through to the
	// plain passthrough — the system agent/identities or a password prompt
	// authenticate, exactly like typing `ssh user@host`.
	if r.Local || r.Name == "" {
		return runSSHConnectLocal(r.Host, r.Port, r.User, r.Alias, r.Identity)
	}

	host, user := r.Host, r.User
	// Parse an inline user@host target.
	if at := strings.Index(host, "@"); at >= 0 {
		if user == "" {
			user = host[:at]
		}
		host = host[at+1:]
	}
	if host == "" {
		return ErrSSHConnectTarget
	}

	client, hostKeys, closer, err := sshConnectClient(cmd)
	if err != nil {
		return err
	}
	defer closer.all()

	signer, err := client.Keys().Signer(context.Background(), sshsdk.GetKeyRequest{Scope: r.KeyScope, Owner: r.KeyOwner, Name: r.Name})
	if err != nil {
		return err
	}

	var extraKnownHosts []string
	skipStore := false
	if r.KnownHostsPolicy == sshKnownHostsSystem || r.KnownHostsPolicy == sshKnownHostsBoth {
		if home, herr := os.UserHomeDir(); herr == nil {
			extraKnownHosts = []string{home + "/.ssh/known_hosts"}
		}
		skipStore = r.KnownHostsPolicy == sshKnownHostsSystem
	}

	session, err := sshsdk.StartConnect(context.Background(), sshsdk.ConnectOptions{
		Host:            host,
		Port:            r.Port,
		User:            user,
		Signer:          signer,
		HostKeys:        hostKeys,
		Scope:           r.KeyScope,
		Owner:           sshHostPinOwner(r.KeyOwner),
		ExtraKnownHosts: extraKnownHosts,
		SkipStore:       skipStore,
	})
	if err != nil {
		return err
	}

	// Run ssh inheriting the current terminal so the native first-contact prompt
	// works inline; sync pins back when it exits.
	runErr := runSSHClient(session.Args, append(os.Environ(), session.Env...))

	// Bounded: ssh may have died with a request still parked in Signer.Sign on
	// a hardware key awaiting touch, and closing its connection cannot
	// interrupt that. Without a bound the command would simply never return.
	stopCtx, cancelStop := context.WithTimeout(context.Background(), sshShutdownBound)
	added, report, serr := session.SyncAndStop(stopCtx)
	cancelStop()
	if serr == nil && added > 0 {
		fmt.Fprintf(os.Stderr, "xkey: pinned %d new host key(s)\n", added)
	}
	if serr != nil {
		fmt.Fprintf(os.Stderr, "xkey: host-key sync failed: %v\n", serr)
	}
	if !report.Clean() {
		fmt.Fprintf(os.Stderr, "xkey: %d signing operation(s) still running at shutdown\n", report.Abandoned)
	}
	return sshConnectResult(runErr, serr)
}

// sshConnectResult decides the command's exit status once ssh has exited.
//
// ssh's own failure wins, because it is what the user was actually doing. But a
// host-key sync failure must NOT be swallowed when ssh succeeded: the host key
// ssh just accepted was not persisted, so the next connection is first contact
// all over again — the fail-open the import's error handling exists to close.
// Exiting zero there tells the user their trust decision was recorded when it
// was not. Both failures are printed regardless; this only picks the status.
func sshConnectResult(runErr, syncErr error) error {
	if runErr != nil {
		return runErr
	}
	return syncErr
}

// buildLocalSSHArgs computes the argv for a plain passthrough `ssh`
// invocation: no in-process agent, no temporary known_hosts, no option
// injection — just what a human would type. When alias is set the result is
// `[alias]` verbatim (letting ssh_config resolve host/port/user); otherwise
// it is `[-p port] [-i identity] [user@]host`. A file-backed identity is
// passed as -i; an agent-held one ("agent:<fp>") adds no flag — the system
// agent offers it. Returns ErrSSHConnectTarget when neither alias nor host
// is set.
func buildLocalSSHArgs(host string, port int, user, alias, identity string) ([]string, error) {
	if alias != "" {
		return []string{alias}, nil
	}
	if host == "" {
		return nil, ErrSSHConnectTarget
	}
	// Parse an inline user@host target.
	if at := strings.Index(host, "@"); at >= 0 {
		if user == "" {
			user = host[:at]
		}
		host = host[at+1:]
	}
	var args []string
	if port != 0 {
		args = append(args, "-p", strconv.Itoa(port))
	}
	if identity != "" && !strings.HasPrefix(identity, "agent:") {
		args = append(args, "-i", identity)
	}
	if user != "" {
		host = user + "@" + host
	}
	args = append(args, host)
	return args, nil
}

// runSSHConnectLocal spawns a plain passthrough `ssh` in the current
// terminal, authenticating however the operator's own ssh_config/ssh-agent
// resolves it: no in-process agent, no temporary known_hosts, no env
// injection beyond the inherited process environment (see buildLocalSSHArgs
// for the argv construction).
func runSSHConnectLocal(host string, port int, user, alias, identity string) error {
	sshArgs, err := buildLocalSSHArgs(host, port, user, alias, identity)
	if err != nil {
		return err
	}

	return runSSHClient(sshArgs, os.Environ())
}

// runSSHClient runs the native ssh client with args and env on the current
// terminal and returns its exit. Tests replace it so a connection runs to its
// host-key sync without an ssh binary or a server.
var runSSHClient = func(args, env []string) error {
	sshCmd := exec.Command("ssh", args...)
	sshCmd.Env = env
	sshCmd.Stdin = os.Stdin
	sshCmd.Stdout = os.Stdout
	sshCmd.Stderr = os.Stderr
	return sshCmd.Run()
}

func runSSHProfileAdd(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	name, _ := cmd.Flags().GetString("name")
	host, _ := cmd.Flags().GetString("host")
	keySource, _ := cmd.Flags().GetString("key-source")
	sshConfigAlias, _ := cmd.Flags().GetString("ssh-config-alias")
	localIdentity, _ := cmd.Flags().GetString("identity")
	persistSession, _ := cmd.Flags().GetBool("persist-session")
	if name == "" || (host == "" && sshConfigAlias == "") {
		return ErrSSHProfileAddRequired
	}
	if host != "" && host == sshConfigAlias {
		return ErrSSHProfileHostIsAlias
	}
	// The profile store needs a host, and the system's ssh takes an alias in
	// that place.
	if host == "" {
		host = sshConfigAlias
	}
	folder, _ := cmd.Flags().GetString("folder")
	port, _ := cmd.Flags().GetInt("port")
	user, _ := cmd.Flags().GetString("user")
	keyName, _ := cmd.Flags().GetString("key")
	keyScope, _ := cmd.Flags().GetString("key-scope")
	keyOwner, _ := cmd.Flags().GetString("key-owner")
	notes, _ := cmd.Flags().GetString("notes")
	if (sshConfigAlias != "" || localIdentity != "") && keySource == "" {
		keySource = "local"
	}
	// A profile stores no owner unless given: whether "local" applies
	// depends on the endpoint a later connect or console uses, so it is
	// resolved there. Only a local key source is pinned to the local store.
	keyOwner = defaultSSHKeyOwner(keyOwner, keySource == "local")

	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return err
	}
	defer closeStore()
	if aerr := store.Add(&sshsdk.Profile{
		Name: name, FolderPath: folder, Host: host, Port: port, User: user,
		KeyScope: keyScope, KeyOwner: keyOwner, KeyName: keyName, Notes: notes,
		KeySource: keySource, SSHConfigAlias: sshConfigAlias, LocalIdentity: localIdentity,
		PersistSession: persistSession,
	}); aerr != nil {
		return aerr
	}
	_, _ = fmt.Fprintf(out, "Added SSH profile %q (%s)\n", name, host)
	return nil
}

func runSSHProfileList(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	folder, _ := cmd.Flags().GetString("folder")
	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return err
	}
	defer closeStore()
	var profiles []*sshsdk.Profile
	if folder != "" {
		profiles, err = store.ListByFolder(folder)
	} else {
		profiles, err = store.List()
	}
	if err != nil {
		return err
	}
	if len(profiles) == 0 {
		_, _ = fmt.Fprintln(out, "No SSH profiles found")
		return nil
	}
	for _, p := range profiles {
		loc := p.Host
		if p.User != "" {
			loc = p.User + "@" + p.Host
		}
		_, _ = fmt.Fprintf(out, "%s\t%s:%d\t%s\tkey=%s\n", p.Name, loc, p.EffectivePort(), p.FolderPath, p.KeyName)
	}
	return nil
}

func runSSHProfileGet(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return err
	}
	defer closeStore()
	p, err := store.Get(args[0])
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "Name: %s\nFolder: %s\nHost: %s\nPort: %d\nUser: %s\nKey: %s/%s/%s\nNotes: %s\n",
		p.Name, p.FolderPath, p.Host, p.EffectivePort(), p.User, p.KeyScope,
		defaultSSHKeyOwner(savedSSHKeyOwner(p, sshTargetsServer(cmd)), p.KeySource == "local" || !sshTargetsServer(cmd)), p.KeyName, p.Notes)
	return nil
}

func runSSHProfileRemove(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return err
	}
	defer closeStore()
	if derr := store.Delete(args[0]); derr != nil {
		return derr
	}
	_, _ = fmt.Fprintf(out, "Deleted SSH profile %q\n", args[0])
	return nil
}

func runSSHProfileMove(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	folder, _ := cmd.Flags().GetString("folder")
	if folder == "" {
		return ErrSSHProfileMoveFolder
	}
	store, closeStore, err := xkeyProfileStore(cmd)
	if err != nil {
		return err
	}
	defer closeStore()
	if merr := store.MoveToFolder(args[0], folder); merr != nil {
		return merr
	}
	_, _ = fmt.Fprintf(out, "Moved %q to %q\n", args[0], folder)
	return nil
}
