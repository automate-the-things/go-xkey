// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	gossh "golang.org/x/crypto/ssh"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/sshstore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// Phase 1c xkey SSH surface. Every command goes through the SDK's
// sshsdk.Client — no direct imports of pkg/ssh/* are permitted here.
// Transport selection (REST vs. embedded) is driven by the XKMSD_URL
// env var or the xkmsd_url config key; both are handled through the
// common sshClient() helper so sub-command handlers stay transport-
// agnostic.

// SSH-command typed errors. All returned errors wrap one of these so
// callers (tests, scripts) can inspect via errors.Is / errors.As.
var (
	// ErrSSHMissingKeyName is returned when a required --name flag is
	// absent.
	ErrSSHMissingKeyName = errors.New("ssh: --name is required")

	// ErrSSHMissingImportFile is returned when xkey ssh keys import is
	// invoked without a path argument.
	ErrSSHMissingImportFile = errors.New("ssh: import file path is required")

	// ErrSSHInvalidKeyType is returned when --type is outside the
	// {ed25519, rsa, ecdsa-p256, ecdsa-p384, ecdsa-p521} set.
	ErrSSHInvalidKeyType = errors.New("ssh: invalid key type")

	// ErrSSHMissingHost is returned when a host argument is absent.
	ErrSSHMissingHost = errors.New("ssh: host is required")

	// ErrSSHMissingHostKey is returned when host-keys add is invoked with
	// neither --key nor --file. A pin now requires the full host public
	// key; a fingerprint alone is no longer accepted.
	ErrSSHMissingHostKey = errors.New("ssh: --key or --file is required")

	// ErrSSHReadHostKeyFile is the classifying sentinel for a failed
	// --file read in host-keys add.
	ErrSSHReadHostKeyFile = errors.New("ssh: cannot read host key file")

	// ErrSSHParseHostKey is the classifying sentinel for an
	// unparsable authorized_keys-format line supplied to host-keys add.
	ErrSSHParseHostKey = errors.New("ssh: cannot parse host public key")

	// ErrSSHClientConstruct wraps any sshsdk.NewREST / NewEmbeddedFile
	// failure.
	ErrSSHClientConstruct = errors.New("ssh: failed to construct client")

	// ErrSSHKeyBackendRequiresBarrier is returned when a key is asked for
	// on a local key backend while no barrier is initialized: xKey keeps
	// the backends' key store encrypted under the barrier and has nowhere
	// else to keep it.
	ErrSSHKeyBackendRequiresBarrier = errors.New("ssh: the local key backends need an initialized barrier; run \"xkey barrier init\"")

	// ErrSSHKeyStoreOpenFailed is returned when the local key backends
	// could not be started.
	ErrSSHKeyStoreOpenFailed = errors.New("ssh: failed to open the local key backends")
)

// SSHKeyBackendError reports a --backend this machine does not have: an
// unknown ID, or a backend that did not start here (no device, no token).
type SSHKeyBackendError struct {
	Backend string
	Err     error
}

// Error implements the error interface.
func (e *SSHKeyBackendError) Error() string {
	return fmt.Sprintf("ssh: key backend %q is not available on this machine: %v", e.Backend, e.Err)
}

// Unwrap returns the wrapped error.
func (e *SSHKeyBackendError) Unwrap() error { return e.Err }

// SSHStdinConflictError reports that --barrier-password-stdin was combined
// with something else that reads standard input. Reader names it.
type SSHStdinConflictError struct {
	Reader string
}

// Error implements the error interface.
func (e *SSHStdinConflictError) Error() string {
	return "ssh: --" + barrierPasswordSource.stdinFlag + " cannot be combined with " + e.Reader +
		": both read standard input; use --barrier-password-file or " + barrierPasswordSource.envVar
}

// SSHConfigError wraps a configuration-resolution failure. The Op
// field names the operation (resolve_home / open_store / etc.) that
// triggered the error.
type SSHConfigError struct {
	Op  string
	Err error
}

// Error implements the error interface.
func (e *SSHConfigError) Error() string {
	return "ssh: config: " + e.Op + ": " + e.Err.Error()
}

// Unwrap returns the wrapped error.
func (e *SSHConfigError) Unwrap() error { return e.Err }

// SSHCmd is the parent command for SSH key management.
var SSHCmd = &cobra.Command{
	Use:   "ssh",
	Short: "SSH key, host-key, and authorized-key management",
	Long: `SSH key, host-key, and authorized-key management.

Transport selection:
  * When XKMSD_URL is set (or the config file has xkmsd_url set) the
    CLI uses the REST transport to talk to xkmsd.
  * Otherwise the CLI uses the embedded transport with a store rooted
    at the resolved xhome data directory (or $HOME/.xkey-store as a
    fallback), using the configured storage engine (file by default).

Both transports expose the same operations, so scripts written
against one work unchanged against the other.

When the xkey barrier is initialized the local store is encrypted. Every
command that needs it opens it with the TPM alone, when a tpm2 barrier has no
password, or with the barrier password, taken from
--barrier-password-stdin, --barrier-password-file, XKEY_BARRIER_PASSWORD or a
prompt on the terminal, in that order. A command that takes standard input for
itself (connect, console, and import of an encrypted key off a terminal)
refuses --barrier-password-stdin.

Examples:
  # Generate an ed25519 key (embedded transport)
  xkey ssh keys generate --scope user --owner alice --name laptop

  # Import an existing key (encrypted PEM — passphrase prompted)
  xkey ssh keys import ~/.ssh/id_ed25519 --scope user --owner alice --name imported

  # Pin a host key
  xkey ssh host-keys add --scope user --owner alice \
    --host bastion.example.com --key "ssh-ed25519 AAAA..."`,
}

// sshKeysCmd groups key-level subcommands.
var sshKeysCmd = &cobra.Command{
	Use:   "keys",
	Short: "SSH key management",
}

var sshKeysGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate a new SSH key",
	RunE:  runSSHKeysGenerate,
}

var sshKeysImportCmd = &cobra.Command{
	Use:   "import [file]",
	Short: "Import an existing PEM-encoded SSH private key",
	Args:  cobra.ExactArgs(1),
	RunE:  runSSHKeysImport,
}

var sshKeysListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List SSH keys",
	RunE:    runSSHKeysList,
}

var sshKeysGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Show metadata for a single SSH key",
	RunE:  runSSHKeysGet,
}

var sshKeysDeleteCmd = &cobra.Command{
	Use:     "delete",
	Aliases: []string{"rm", "remove"},
	Short:   "Delete an SSH key",
	RunE:    runSSHKeysDelete,
}

var sshKeysExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Print the authorized_keys-format public half",
	RunE:  runSSHKeysExport,
}

// sshHostKeysCmd groups host-key pin subcommands.
var sshHostKeysCmd = &cobra.Command{
	Use:     "host-keys",
	Aliases: []string{"known-hosts"},
	Short:   "SSH host-key pin management",
}

var sshHostKeysAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add (pin) a host key",
	RunE:  runSSHHostKeysAdd,
}

var sshHostKeysListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List pinned host keys",
	RunE:    runSSHHostKeysList,
}

var sshHostKeysRemoveCmd = &cobra.Command{
	Use:     "remove",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove a pinned host key",
	RunE:    runSSHHostKeysRemove,
}

// sshAuthorizedCmd groups authorized_keys subcommands.
var sshAuthorizedCmd = &cobra.Command{
	Use:     "authorized-keys",
	Aliases: []string{"authorized"},
	Short:   "Authorized-key management",
}

var sshAuthorizedAddCmd = &cobra.Command{
	Use:   "add [line]",
	Short: "Add an authorized_keys line",
	Args:  cobra.ExactArgs(1),
	RunE:  runSSHAuthorizedAdd,
}

var sshAuthorizedListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List authorized_keys entries",
	RunE:    runSSHAuthorizedList,
}

var sshAuthorizedRemoveCmd = &cobra.Command{
	Use:     "remove",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove an authorized_keys entry",
	RunE:    runSSHAuthorizedRemove,
}

// closeSSHQuiet returns a func() that closes each closer in order and logs a
// failure at debug level. Its signature matches what sshClient,
// sshClientForEndpoint and the SSH store helpers hand back to the caller as
// the closer half of their (value, closer, error) result: there is no error
// return on that path for a close failure to travel through, so it is logged
// instead of dropped.
func closeSSHQuiet(closers ...io.Closer) func() {
	return func() {
		for _, c := range closers {
			if err := c.Close(); err != nil {
				slog.Default().Debug("ssh: close failed", "error", err)
			}
		}
	}
}

// sshClient resolves the transport and returns an sshsdk.Client along
// with its Close function. SSH follows the same local/remote switch as
// OIDC: an explicit --server, or else the configured xkmsd (see
// resolveXKMSdEndpoint) unless --local is given, makes the command
// server-backed; otherwise it runs on the local shared SSH store. A server
// call presents XKMSD_TOKEN or the stored login, and the XKMSD_TLS_*
// trust and client credential, on every transport.
func sshClient(cmd *cobra.Command) (sshsdk.Client, func(), error) {
	endpoint, remote, err := sshServerEndpoint(cmd)
	if err != nil {
		return nil, nil, err
	}
	if remote {
		return sshClientForEndpoint(endpoint)
	}
	client, _, closer, err := openLocalSSHClient(cmd)
	return client, closer, err
}

// sshClientWithHostKeys returns the SSH client and the local host-key pin
// store for a command that needs both, with their releases. On the
// local shared SSH store both run over the one backend the client opened:
// the Pebble engine refuses a second open in the same process while the
// first is still held.
func sshClientWithHostKeys(cmd *cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
	endpoint, remote, err := sshServerEndpoint(cmd)
	if err != nil {
		return nil, nil, sshConnectRelease{}, err
	}
	if !remote {
		// The embedded client and the pin store share one backend: the
		// client release frees both.
		client, stores, closer, err := openLocalSSHClient(cmd)
		if err != nil {
			return nil, nil, sshConnectRelease{}, err
		}
		return client, stores.KnownHosts, sshConnectRelease{client: closer}, nil
	}

	client, closeClient, err := sshClientForEndpointContext(commandContext(cmd), endpoint)
	if err != nil {
		return nil, nil, sshConnectRelease{}, err
	}
	hostKeys, closeHostKeys, err := xkeyHostKeyStore(cmd)
	if err != nil {
		closeClient()
		return nil, nil, sshConnectRelease{}, err
	}
	return client, hostKeys, sshConnectRelease{hostKeys: closeHostKeys, client: closeClient}, nil
}

// sshConnectRelease releases what sshClientWithHostKeys opened. The local
// host-key pin store and the client are released separately, so a caller
// done with the pin store (a remote console once it is open) lets go of it
// while it keeps the client.
type sshConnectRelease struct {
	hostKeys func()
	client   func()
}

// releaseHostKeys releases the local pin store; later calls are no-ops.
func (r *sshConnectRelease) releaseHostKeys() {
	if r.hostKeys != nil {
		r.hostKeys()
		r.hostKeys = nil
	}
}

// all releases the pin store and then the client.
func (r *sshConnectRelease) all() {
	r.releaseHostKeys()
	if r.client != nil {
		r.client()
		r.client = nil
	}
}

// sshServerEndpoint resolves the xkmsd endpoint an SSH command acts on. It
// reports false when the command runs on the local shared SSH store instead.
func sshServerEndpoint(cmd *cobra.Command) (XKMSdEndpoint, bool, error) {
	if server := strings.TrimSpace(commandFlagString(cmd, "server")); server != "" {
		if err := refuseUSBURL(cmd, server); err != nil {
			return XKMSdEndpoint{}, false, err
		}
		endpoint, err := withXKMSdToken(commandContext(cmd), XKMSdEndpoint{
			URL:         server,
			TLSCAFile:   resolveXKMSdTLSCAFile(cmd),
			TLSCertFile: strings.TrimSpace(os.Getenv(envXKMSdTLSCert)),
			TLSKeyFile:  strings.TrimSpace(os.Getenv(envXKMSdTLSKey)),
		})
		if err != nil {
			return XKMSdEndpoint{}, false, err
		}
		return endpoint, true, nil
	}

	useServer, err := sshUseServer(cmd)
	if err != nil || !useServer {
		return XKMSdEndpoint{}, false, err
	}
	endpoint, err := resolveXKMSdEndpoint(cmd)
	if err != nil {
		return XKMSdEndpoint{}, false, err
	}
	return endpoint, true, nil
}

// openLocalSSHClient builds the embedded SSH client over the local shared SSH
// store. It also returns the stores the client runs on, so a caller that
// needs one of them directly shares the client's backend instead of opening
// a second one.
func openLocalSSHClient(cmd *cobra.Command) (sshsdk.Client, *sshsdk.Stores, func(), error) {
	daos, backend, err := xkeySSHDAOs(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	stores, err := sshsdk.NewStores(daos)
	if err != nil {
		return nil, nil, nil, errors.Join(&SentinelCauseError{Sentinel: ErrSSHClientConstruct, Cause: err}, backend.Close())
	}
	keyBackends := &sshKeyBackends{cmd: cmd, barrier: backend.barrier, dataDir: backend.dataDir}
	provider, err := sshsdk.NewBackendProvider(keyBackends.keyProvider)
	if err != nil {
		return nil, nil, nil, errors.Join(&SentinelCauseError{Sentinel: ErrSSHClientConstruct, Cause: err}, backend.Close())
	}
	client, err := sshsdk.NewEmbedded(sshsdk.EmbeddedOptions{Stores: stores, BackendProvider: provider})
	if err != nil {
		return nil, nil, nil, errors.Join(&SentinelCauseError{Sentinel: ErrSSHClientConstruct, Cause: err}, backend.Close())
	}
	// The embedded client treats its stores as caller-owned, so its Close
	// leaves the backend open: close the backend after it, and after the
	// key backends that keep their keys in the same barrier.
	return client, stores, closeSSHQuiet(client, keyBackends, backend), nil
}

// sshKeyBackends gives the embedded SSH client xKey's local key backends
// (software, tpm2, pkcs11, ...): the ones the configuration names, over the
// barrier's "keys/" namespace, as openLocalKeyBackends opens them for the
// other commands. It runs over the barrier the SSH store already opened, so
// a command unseals the barrier once. The backends start at the first key
// that names one: a command that uses none touches no device.
type sshKeyBackends struct {
	cmd     *cobra.Command
	barrier xkmssdk.StorageBackend
	dataDir string // of barrier

	mu     sync.Mutex
	opened bool
	keyUse xkmssdk.QRDBNodeAuditLogger // set while opened
}

// keyProvider returns the key provider of the backend named id.
func (b *sshKeyBackends) keyProvider(_ context.Context, id string) (xkmssdk.KeyProvider, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.opened {
		if err := b.open(); err != nil {
			return nil, err
		}
		b.opened = true
	}
	backend, err := xkmssdk.GetBackend(id)
	if err != nil {
		return nil, &SSHKeyBackendError{Backend: id, Err: err}
	}
	return keyUseRecorder{sink: b.keyUse, backend: id}.provider(backend.KeyProvider()), nil
}

// open starts the key backends. Without a barrier there is no place to keep
// their keys past this process, so it refuses.
func (b *sshKeyBackends) open() error {
	if b.barrier == nil {
		return ErrSSHKeyBackendRequiresBarrier
	}
	datastore, err := xkmssdk.NewStoragePrefixBackend(b.barrier, "keys/")
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrSSHKeyStoreOpenFailed, Cause: err}
	}
	configs := map[xkmssdk.ServiceBackendType]map[string]interface{}{}
	if cfg := GetConfig(); cfg != nil {
		for name, c := range cfg.KeyBackendConfigs() {
			configs[xkmssdk.ServiceBackendType(name)] = c
		}
	}
	token, err := vaultPKCS11Token(b.cmd)
	if err != nil {
		return err
	}
	if token != nil {
		configs[xkmssdk.BackendPKCS11] = token
	}
	// The barrier the SSH store opened holds the audit store too.
	b.keyUse = audit.NewSharedKeyUseSink(b.barrier, b.dataDir, nil)
	xkmssdk.Reset()
	if err := xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{Datastore: datastore, DefaultBackend: "software", BackendConfigs: configs, KeyUseAudit: b.keyUse}); err != nil {
		return &SentinelCauseError{Sentinel: ErrSSHKeyStoreOpenFailed, Cause: err}
	}
	if token != nil {
		if err := loginPKCS11Backend(); err != nil {
			xkmssdk.Reset()
			return &SentinelCauseError{Sentinel: ErrSSHKeyStoreOpenFailed, Cause: err}
		}
	}
	return nil
}

// Close stops the key backends if they were started.
func (b *sshKeyBackends) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		xkmssdk.Reset()
		b.opened = false
	}
	return nil
}

// sshUseServer reports whether an SSH command acts on the server's SSH
// keys: an xkmsd is configured and --local was not given.
func sshUseServer(cmd *cobra.Command) (bool, error) {
	if resolveXKMSdURL() == "" {
		return false, nil
	}
	local, err := commandFlagBool(cmd, "local")
	if err != nil {
		return false, err
	}
	return !local, nil
}

// sshTargetsServer reports whether the ssh command's key store is an xkmsd
// server (the --server flag, or a configured xkmsd URL without --local)
// rather than the embedded local store; it mirrors sshServerEndpoint
// without resolving a token.
func sshTargetsServer(cmd *cobra.Command) bool {
	if strings.TrimSpace(commandFlagString(cmd, "server")) != "" {
		return true
	}
	useServer, err := sshUseServer(cmd)
	return err == nil && useServer
}

// sshClientForEndpoint constructs the SDK SSH client for an xkmsd endpoint.
// The scheme dispatch (http(s)→REST, grpc(s)→gRPC, unix→gRPC-over-UDS,
// quic→HTTP/3, mcp(s)→JSON-RPC) lives in the SDK so xkey and other consumers
// share one code path.
func sshClientForEndpoint(endpoint XKMSdEndpoint) (sshsdk.Client, func(), error) {
	return sshClientForEndpointContext(context.Background(), endpoint)
}

// sshClientForEndpointContext is sshClientForEndpoint with the client's
// connection setup bound by ctx.
func sshClientForEndpointContext(ctx context.Context, endpoint XKMSdEndpoint) (sshsdk.Client, func(), error) {
	tlsConfig, err := endpoint.TLSConfig()
	if err != nil {
		return nil, nil, err
	}
	client, err := sshsdk.NewClientForServerContext(ctx, endpoint.URL, sshsdk.ServerOptions{TLSConfig: tlsConfig, Token: endpoint.Token})
	if err != nil {
		return nil, nil, &SentinelCauseError{Sentinel: ErrSSHClientConstruct, Cause: err}
	}
	return client, closeSSHQuiet(client), nil
}

// firstNonEmpty returns the first non-empty trimmed string.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// resolveXKeySSHDataDir computes the base data directory backing the shared
// SSH store (sshstore.ResolveBackend appends its own "ssh" sub-directory).
// Uses the global resolvedHome when set (consistent with the rest of the
// xkey CLI) and falls back to $HOME/.xkey-store otherwise. Last-chance
// fallback is the current working directory so CI invocations without a
// stable $HOME still function.
func resolveXKeySSHDataDir() (string, error) {
	if resolvedHome != nil {
		dataDir := resolvedHome.DataDir()
		return dataDir, xhome.RestoreLoginStore(dataDir)
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".xkey-store"), nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", &SSHConfigError{Op: "resolve_store_root", Err: err}
	}
	return filepath.Join(cwd, ".xkey-store"), nil
}

// xkeySSHStorageEngineKind resolves the configured go-qrdb storage engine
// (file/pebble/memory) from the loaded unified config, defaulting to the
// file engine when no config has been loaded yet (e.g. a direct unit-test
// call outside the cobra PersistentPreRunE lifecycle).
func xkeySSHStorageEngineKind() xkmssdk.StorageEngineKind {
	if cfg := GetConfig(); cfg != nil && cfg.State.StorageEngine != "" {
		return xkmssdk.StorageEngineKind(cfg.State.StorageEngine)
	}
	return xkmssdk.StorageEngineFile
}

// xkeySSHBackend resolves the shared SSH storage backend for the CLI (see
// xkey/pkg/sshstore, the single construction point shared with the GUI).
//
// When the barrier has been initialized the store is opened inside it with
// the operator's barrier password (see sshBarrierPassword), so the CLI reads
// the entries the xkey app wrote; a missing or wrong password is
// ErrBarrierStoreOpenFailed, never a plain store. A tpm2 barrier that
// the TPM unseals alone asks for no password. When the barrier has never been
// initialized, this opens the plain (unencrypted) engine store and asks for no
// password either.
func xkeySSHBackend(cmd *cobra.Command) (*sshBackend, error) {
	dataDir, err := resolveXKeySSHDataDir()
	if err != nil {
		return nil, err
	}
	if !barrierRootKeyExists(dataDir) {
		backend, err := sshstore.ResolveBackend(dataDir, xkeySSHStorageEngineKind(), nil)
		if err != nil {
			return nil, err
		}
		return &sshBackend{StorageBackend: backend}, nil
	}

	barrier, err := openBarrier(barrierPasswordOf(cmd, sshBarrierPassword), dataDir, "")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrBarrierStoreOpenFailed, Cause: err}
	}
	backend, err := sshstore.ResolveBackend(dataDir, xkeySSHStorageEngineKind(), barrier)
	if err != nil {
		return nil, errors.Join(err, barrier.Close())
	}
	return &sshBackend{StorageBackend: backend, barrier: barrier, dataDir: dataDir}, nil
}

// sshBackend is the CLI's open SSH storage backend. barrier is the unsealed
// barrier it is a view of, nil for a plain store, and dataDir its directory.
type sshBackend struct {
	xkmssdk.StorageBackend
	barrier xkmssdk.StorageBackend
	dataDir string
}

// Close closes the backend and the barrier under it: closing the view alone
// leaves the barrier open.
func (b *sshBackend) Close() error {
	err := b.StorageBackend.Close()
	if b.barrier != nil {
		err = errors.Join(err, b.barrier.Close())
	}
	return err
}

// sshBarrierPasswordKey is the context key of a command's barrier password, a
// *secure.Secret that lives as long as the command.
type sshBarrierPasswordKey struct{}

// sshBarrierPassword returns the barrier password of cmd from the sources
// every barrier-backed command shares (resolveBarrierPassword). connect and
// console open the store more than once, so the password is kept in the
// command's context: it is read, or the operator is asked for it, once.
func sshBarrierPassword(cmd *cobra.Command) (string, error) {
	if cmd == nil {
		return "", ErrServeBarrierPasswordRequired
	}
	ctx := commandContext(cmd)
	if secret, ok := ctx.Value(sshBarrierPasswordKey{}).(*secure.Secret); ok {
		var password string
		err := secret.WithBytes(ctx, func(b []byte) error {
			password = string(b) //secure:unwiped openBarrierBackend and BarrierService.Unseal take the password as a string
			return nil
		})
		return password, err
	}
	password, err := resolveBarrierPassword(cmd)
	if err != nil {
		return "", err
	}
	secret, err := secure.NewSecret(ctx, []byte(password))
	if err != nil {
		return "", err
	}
	cmd.SetContext(context.WithValue(ctx, sshBarrierPasswordKey{}, secret))
	return password, nil
}

// refuseSSHStdinConflict refuses --barrier-password-stdin in a command where
// reader also takes standard input. This holds for every barrier and without
// one: a password that is read swallows the input of reader, and one that is
// not read (no barrier, or one the TPM unseals) would go to reader as input.
func refuseSSHStdinConflict(cmd *cobra.Command, reader string) error {
	fromStdin, err := commandFlagBool(cmd, barrierPasswordSource.stdinFlag)
	if err != nil || !fromStdin {
		return err
	}
	return &SSHStdinConflictError{Reader: reader}
}

// xkeySSHDAOs returns the DAO factory the CLI's SSH stores persist through,
// together with the backend xkeySSHBackend resolves under it. Nothing built
// on the factory owns the backend: the caller closes it once done, so that a
// second command in the same process can open it again.
func xkeySSHDAOs(cmd *cobra.Command) (*qrdbsdk.DAOFactory, *sshBackend, error) {
	backend, err := xkeySSHBackend(cmd)
	if err != nil {
		return nil, nil, err
	}
	kv, err := xkmssdk.NewKVStoreAdapter(backend.StorageBackend)
	if err != nil {
		return nil, nil, errors.Join(err, backend.Close())
	}
	return xkmssdk.NewStoreDAOFactory(kv), backend, nil
}

// openSSHStore builds one SSH store over the CLI's shared backend and returns
// it with the closer that releases the backend.
func openSSHStore[S any](cmd *cobra.Command, build func(*qrdbsdk.DAOFactory) (S, error)) (S, func(), error) {
	var none S
	daos, backend, err := xkeySSHDAOs(cmd)
	if err != nil {
		return none, nil, err
	}
	store, err := build(daos)
	if err != nil {
		return none, nil, errors.Join(err, backend.Close())
	}
	return store, closeSSHQuiet(backend), nil
}

// sshPassphraseProvider returns a provider appropriate to the CLI's
// attachment: on a TTY we use TerminalProvider (no echo), elsewhere
// we use StdinProvider (for piped passphrase input in CI).
func sshPassphraseProvider() secure.PassphraseProvider {
	if isStdinTTY() {
		return secure.NewTerminalProvider()
	}
	return secure.NewStdinProvider()
}

// isStdinTTY checks whether stdin is attached to a terminal. Kept as a
// small helper so the transport-selection logic stays readable.
func isStdinTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// ---------------------------------------------------------------
// Keys handlers.
// ---------------------------------------------------------------

func runSSHKeysGenerate(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	name, _ := cmd.Flags().GetString("name")
	algo, _ := cmd.Flags().GetString("type")
	bits, _ := cmd.Flags().GetInt("bits")
	comment, _ := cmd.Flags().GetString("comment")
	backend, _ := cmd.Flags().GetString("backend")

	if name == "" {
		return ErrSSHMissingKeyName
	}
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	if algo == "" {
		algo = "ed25519"
	}
	if !isValidSSHAlgorithm(algo) {
		return &DetailError{Err: ErrSSHInvalidKeyType, Detail: fmt.Sprintf(": %q", algo)}
	}

	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()

	out, err := client.Keys().Generate(context.Background(), sshsdk.GenerateRequest{
		Scope:     scope,
		Owner:     owner,
		Name:      name,
		Algorithm: algo,
		RSABits:   bits,
		Comment:   comment,
		Backend:   backend,
	})
	if err != nil {
		return err
	}
	printGeneratedKey(cmd, out)
	return nil
}

func runSSHKeysImport(cmd *cobra.Command, args []string) error {
	path := args[0]
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	name, _ := cmd.Flags().GetString("name")
	comment, _ := cmd.Flags().GetString("comment")

	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return &SSHConfigError{Op: "read_pem", Err: err}
	}
	// Off a terminal the passphrase of an encrypted key is read from
	// standard input, for a server import too.
	if sshKeyNeedsPassphrase(pemBytes) && !isStdinTTY() {
		if err := refuseSSHStdinConflict(cmd, "a key passphrase from standard input"); err != nil {
			return err
		}
	}

	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()

	provider := sshPassphraseProvider()
	out, err := client.Keys().Import(context.Background(), sshsdk.ImportRequest{
		Scope:   scope,
		Owner:   owner,
		Name:    name,
		Comment: comment,
		PEM:     pemBytes,
	}, provider)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Imported SSH key: %s/%s/%s\n", out.Scope, out.Owner, out.Name)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Fingerprint: %s\n", out.Fingerprint)
	return nil
}

// sshKeyNeedsPassphrase reports whether pemBytes is a passphrase-encrypted
// private key.
func sshKeyNeedsPassphrase(pemBytes []byte) bool {
	_, err := gossh.ParseRawPrivateKey(pemBytes)
	var missing *gossh.PassphraseMissingError
	return errors.As(err, &missing)
}

func runSSHKeysList(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")

	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()

	list, err := client.Keys().List(context.Background(), sshsdk.ListKeysRequest{
		Scope: scope,
		Owner: owner,
	})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No SSH keys found.")
		return nil
	}
	printSSHKeyList(cmd.OutOrStdout(), list)
	return nil
}

// unknownKeyPlace is what a key list shows for a key whose record does not name
// the place of the key. The configured default is not used instead: it says
// where the next key is made, not where this one is.
const unknownKeyPlace = "unknown"

// printSSHKeyList prints one line for each key, with the place its record names.
func printSSHKeyList(out io.Writer, list []*sshsdk.Key) {
	for _, k := range list {
		_, _ = fmt.Fprintf(out, "  %s/%s/%s  %s  %s  place: %s\n",
			k.Scope, k.Owner, k.Name, k.Algorithm, k.Fingerprint, firstNonEmpty(k.Backend, unknownKeyPlace))
	}
}

func runSSHKeysGet(cmd *cobra.Command, _ []string) error {
	scope, owner, name, err := readKeySelector(cmd)
	if err != nil {
		return err
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	out, err := client.Keys().Get(context.Background(), sshsdk.GetKeyRequest{
		Scope: scope, Owner: owner, Name: name,
	})
	if err != nil {
		return err
	}
	printGeneratedKey(cmd, out)
	return nil
}

func runSSHKeysDelete(cmd *cobra.Command, _ []string) error {
	scope, owner, name, err := readKeySelector(cmd)
	if err != nil {
		return err
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	if err := client.Keys().Delete(context.Background(), sshsdk.DeleteKeyRequest{
		Scope: scope, Owner: owner, Name: name,
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s/%s/%s\n", scope, owner, name)
	return nil
}

func runSSHKeysExport(cmd *cobra.Command, _ []string) error {
	scope, owner, name, err := readKeySelector(cmd)
	if err != nil {
		return err
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	out, err := client.Keys().ExportPublic(context.Background(), sshsdk.ExportRequest{
		Scope: scope, Owner: owner, Name: name,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), out.Line)
	return nil
}

// ---------------------------------------------------------------
// Host-key handlers.
// ---------------------------------------------------------------

// sshHostPublicKeyFromFlags resolves the host public key to pin from
// either the --key flag (an authorized_keys-format line) or the --file
// flag (the same line read from disk). Exactly one is required. Mirrors
// xkmsctl's sshPublicKeyFromFlags (cmd/xkmsctl/ssh.go) — a host-key pin
// is created from the full key, never a fingerprint alone.
func sshHostPublicKeyFromFlags(cmd *cobra.Command) (gossh.PublicKey, error) {
	line, _ := cmd.Flags().GetString("key")
	path, _ := cmd.Flags().GetString("file")
	if strings.TrimSpace(line) == "" {
		if strings.TrimSpace(path) == "" {
			return nil, ErrSSHMissingHostKey
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrSSHReadHostKeyFile, Cause: err}
		}
		line = string(data)
	}
	pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrSSHParseHostKey, Cause: err}
	}
	return pub, nil
}

func runSSHHostKeysAdd(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	host, _ := cmd.Flags().GetString("host")
	src, _ := cmd.Flags().GetString("source")

	if host == "" {
		return ErrSSHMissingHost
	}
	pub, err := sshHostPublicKeyFromFlags(cmd)
	if err != nil {
		return err
	}
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}

	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	line := strings.TrimRight(string(gossh.MarshalAuthorizedKey(pub)), "\n")
	if err := client.KnownHosts().Add(context.Background(), sshsdk.AddKnownHostRequest{
		Scope: scope, Owner: owner, Host: host,
		PublicKey: line, Algorithm: pub.Type(), Source: src,
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Pinned %s -> %s\n", host, gossh.FingerprintSHA256(pub))
	return nil
}

func runSSHHostKeysList(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")

	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	list, err := client.KnownHosts().List(context.Background(), sshsdk.ListKnownHostsRequest{
		Scope: scope, Owner: owner,
	})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No host-key pins found.")
		return nil
	}
	for _, p := range list {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s/%s  %s  %s  %s\n", p.Scope, p.Owner, p.Host, p.Fingerprint, p.Algorithm)
	}
	return nil
}

func runSSHHostKeysRemove(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	host, _ := cmd.Flags().GetString("host")
	if host == "" {
		return ErrSSHMissingHost
	}
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	if err := client.KnownHosts().Remove(context.Background(), sshsdk.RemoveKnownHostRequest{
		Scope: scope, Owner: owner, Host: host,
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed pin for %s\n", host)
	return nil
}

// ---------------------------------------------------------------
// Authorized-keys handlers.
// ---------------------------------------------------------------

func runSSHAuthorizedAdd(cmd *cobra.Command, args []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	name, _ := cmd.Flags().GetString("name")
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	if name == "" {
		return ErrSSHMissingKeyName
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	if err := client.AuthorizedKeys().Add(context.Background(), sshsdk.AddAuthorizedKeyRequest{
		Scope: scope, Owner: owner, Name: name, Line: args[0],
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Added authorized entry %s/%s/%s\n", scope, owner, name)
	return nil
}

func runSSHAuthorizedList(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	list, err := client.AuthorizedKeys().List(context.Background(), sshsdk.ListAuthorizedKeysRequest{
		Scope: scope, Owner: owner,
	})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No authorized entries.")
		return nil
	}
	for _, e := range list {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), e.Line)
	}
	return nil
}

func runSSHAuthorizedRemove(cmd *cobra.Command, _ []string) error {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	name, _ := cmd.Flags().GetString("name")
	if name == "" {
		return ErrSSHMissingKeyName
	}
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	client, closer, err := sshClient(cmd)
	if err != nil {
		return err
	}
	defer closer()
	if err := client.AuthorizedKeys().Remove(context.Background(), scope, owner, name); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed authorized entry %s/%s/%s\n", scope, owner, name)
	return nil
}

// ---------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------

// readKeySelector pulls scope/owner/name from persistent flags and
// applies defaults. Scope defaults to "user" and owner defaults to the
// current Unix user login.
func readKeySelector(cmd *cobra.Command) (string, string, string, error) {
	scope, _ := cmd.Flags().GetString("scope")
	owner, _ := cmd.Flags().GetString("owner")
	name, _ := cmd.Flags().GetString("name")
	if name == "" {
		return "", "", "", ErrSSHMissingKeyName
	}
	if scope == "" {
		scope = "user"
	}
	if owner == "" {
		owner = defaultOwner()
	}
	return scope, owner, name, nil
}

// defaultOwner returns a sensible default owner identifier. We prefer
// the $USER env var, then the Unix login, falling back to "default".
func defaultOwner() string {
	if v := strings.TrimSpace(os.Getenv("USER")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("LOGNAME")); v != "" {
		return v
	}
	return "default"
}

// printGeneratedKey emits metadata for a returned *sshsdk.Key.
func printGeneratedKey(cmd *cobra.Command, k *sshsdk.Key) {
	if k == nil {
		return
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Key: %s/%s/%s\n", k.Scope, k.Owner, k.Name)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Algorithm:   %s\n", k.Algorithm)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Fingerprint: %s\n", k.Fingerprint)
	if k.Comment != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Comment:     %s\n", k.Comment)
	}
	if k.PublicKey != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Public:      %s\n", k.PublicKey)
	}
}

// isValidSSHAlgorithm reports whether a is one of the supported SSH
// algorithm identifiers.
func isValidSSHAlgorithm(a string) bool {
	switch a {
	case "ed25519", "rsa", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521":
		return true
	}
	return false
}

// init wires the SSH commands onto the root command tree.
func init() {
	RootCmd.AddCommand(SSHCmd)

	// --server selects a remote xkmsd over any protocol (http(s)/grpc(s)/unix/
	// quic/mcp(s)); --tls-ca verifies the server. When unset the command falls
	// back to XKMSD_URL (REST) then the local embedded store.
	SSHCmd.PersistentFlags().String("server", "", "Remote xkmsd URL (e.g. grpcs://host:9443, quic://host:8444, unix:///path/xkms.sock)")
	SSHCmd.PersistentFlags().String("tls-ca", "", "TLS CA certificate file used to verify the server")
	SSHCmd.PersistentFlags().Bool("local", false, "use the local SSH store even when an xkmsd server is configured")
	addBarrierPasswordPersistentFlags(SSHCmd)

	SSHCmd.AddCommand(sshKeysCmd)
	sshKeysCmd.AddCommand(sshKeysGenerateCmd)
	sshKeysCmd.AddCommand(sshKeysImportCmd)
	sshKeysCmd.AddCommand(sshKeysListCmd)
	sshKeysCmd.AddCommand(sshKeysGetCmd)
	sshKeysCmd.AddCommand(sshKeysDeleteCmd)
	sshKeysCmd.AddCommand(sshKeysExportCmd)

	SSHCmd.AddCommand(sshHostKeysCmd)
	sshHostKeysCmd.AddCommand(sshHostKeysAddCmd)
	sshHostKeysCmd.AddCommand(sshHostKeysListCmd)
	sshHostKeysCmd.AddCommand(sshHostKeysRemoveCmd)

	SSHCmd.AddCommand(sshAuthorizedCmd)
	sshAuthorizedCmd.AddCommand(sshAuthorizedAddCmd)
	sshAuthorizedCmd.AddCommand(sshAuthorizedListCmd)
	sshAuthorizedCmd.AddCommand(sshAuthorizedRemoveCmd)

	// Shared selector flags across keys subcommands.
	for _, c := range []*cobra.Command{
		sshKeysGenerateCmd, sshKeysImportCmd, sshKeysListCmd,
		sshKeysGetCmd, sshKeysDeleteCmd, sshKeysExportCmd,
	} {
		c.Flags().String("scope", "", "Scope (tenant|user|service) — defaults to user")
		c.Flags().String("owner", "", "Owner identifier — defaults to $USER")
	}
	sshKeysGenerateCmd.Flags().String("name", "", "Key name (required)")
	sshKeysGenerateCmd.Flags().String("type", "ed25519", "Key algorithm (ed25519, rsa, ecdsa-p256, ecdsa-p384, ecdsa-p521)")
	sshKeysGenerateCmd.Flags().Int("bits", 0, "RSA key size (default 4096 for rsa)")
	sshKeysGenerateCmd.Flags().String("comment", "", "Free-form key comment")
	sshKeysGenerateCmd.Flags().String("backend", "", "Crypto backend to generate the key on (software, tpm2, pkcs11, cloud); empty uses the server/embedded default. Without a server it names a local xKey key backend, which needs an initialized barrier")

	sshKeysImportCmd.Flags().String("name", "", "Key name (defaults to the imported file's basename)")
	sshKeysImportCmd.Flags().String("comment", "", "Free-form key comment")

	sshKeysGetCmd.Flags().String("name", "", "Key name (required)")
	sshKeysDeleteCmd.Flags().String("name", "", "Key name (required)")
	sshKeysExportCmd.Flags().String("name", "", "Key name (required)")

	// Host-key flags.
	for _, c := range []*cobra.Command{sshHostKeysAddCmd, sshHostKeysListCmd, sshHostKeysRemoveCmd} {
		c.Flags().String("scope", "", "Scope — defaults to user")
		c.Flags().String("owner", "", "Owner identifier — defaults to $USER")
	}
	sshHostKeysAddCmd.Flags().String("host", "", "Target host (required)")
	sshHostKeysAddCmd.Flags().String("key", "", "Host key as an authorized_keys-format line (required unless --file)")
	sshHostKeysAddCmd.Flags().String("file", "", "Read the host key from a file instead of --key")
	sshHostKeysAddCmd.Flags().String("source", "", "Provenance tag (manual, cert, ...)")
	sshHostKeysRemoveCmd.Flags().String("host", "", "Target host (required)")

	// Authorized flags.
	for _, c := range []*cobra.Command{sshAuthorizedAddCmd, sshAuthorizedListCmd, sshAuthorizedRemoveCmd} {
		c.Flags().String("scope", "", "Scope — defaults to user")
		c.Flags().String("owner", "", "Owner identifier — defaults to $USER")
	}
	sshAuthorizedAddCmd.Flags().String("name", "", "Entry name (required)")
	sshAuthorizedRemoveCmd.Flags().String("name", "", "Entry name (required)")
}
