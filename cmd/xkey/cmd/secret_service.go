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

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jeremyhahn/go-enclave"
	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/secretservice"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// Secret Service command sentinel errors.
var (
	// ErrSecretServiceStartFailed is returned when the daemon cannot be
	// constructed or bound to the bus.
	ErrSecretServiceStartFailed = errors.New("secret-service: failed to start")

	// ErrSecretServiceUnlockFailed is returned when a configured
	// --barrier-password-file cannot be read at unlock time, or standard
	// input cannot be read for --barrier-password-stdin.
	ErrSecretServiceUnlockFailed = errors.New("secret-service: failed to resolve barrier password")
)

// secretServiceBus is the --bus flag for `xkey secret-service`.
var secretServiceBus string

// secretServiceCmd runs the org.freedesktop.secrets D-Bus daemon in the
// foreground, following the same start/signal/stop shape as `xkey agent
// start`. There is deliberately no separate stop/status pair (unlike
// `agent`): the daemon owns no shared enrollment state that a second process
// needs to inspect, so SIGINT/SIGTERM is the only shutdown path, same as
// `xkey extension serve`.
var secretServiceCmd = &cobra.Command{
	Use:   "secret-service",
	Short: "Run the freedesktop Secret Service daemon (org.freedesktop.secrets)",
	Long: `Run xkey as a freedesktop.org Secret Service provider, exposing the
static-password store to secret-tool, git-credential-libsecret, browsers and
any other org.freedesktop.Secret.Service client over D-Bus.

Every collection is a static-password folder and every item is a password
entry; there is exactly one lock behind all of them, the barrier itself
(see 'xkey barrier'). While the barrier is sealed, every collection reports
Locked=true and no method that would touch a secret succeeds -- they fail
with org.freedesktop.Secret.Error.IsLocked instead. A client's Service.Unlock
opens a Prompt, for which this command takes the barrier password from the
first of these that is given: --barrier-password-stdin,
--barrier-password-file, XKEY_BARRIER_PASSWORD. Without any of them it asks
for the password on the terminal, or, when standard input is not a terminal,
reads the next line of standard input.

A password given by a flag or the environment also unseals the barrier at
startup. --barrier-password-stdin reads standard input to its end then, so
nothing is left for a later Unlock, which fails: use --barrier-password-file
or XKEY_BARRIER_PASSWORD when clients lock and unlock the store.

FIPS 140 enforcement (GODEBUG=fips140=only or a GOFIPS140 build) narrows the
session encryption algorithms OpenSession offers to "plain" only: the
dh-ietf1024-sha256-aes128-cbc-pkcs7 algorithm's key derivation is not an
approved construction. This is safe because org.freedesktop.secrets is only
reachable over the local, kernel-mediated D-Bus session bus.

The barrier must already be initialized ('xkey barrier init'); this command
never initializes one.

Examples:
  # Run on the session bus, unsealing interactively on first Unlock
  xkey secret-service

  # Run with the barrier already unsealed at startup (piped password)
  echo "mypassword" | xkey secret-service --barrier-password-stdin

  # Run on the system bus (requires a matching D-Bus policy file)
  xkey secret-service --bus system`,
	RunE: runSecretService,
}

func init() {
	RootCmd.AddCommand(secretServiceCmd)

	secretServiceCmd.Flags().StringVar(&secretServiceBus, "bus", "session", "D-Bus bus to own org.freedesktop.secrets on (session or system)")
	secretServiceCmd.Flags().StringVar(&barrierDataDir, "data-dir", "", "data directory for barrier storage (default: ~/.xkey/data)")
	secretServiceCmd.Flags().StringVar(&barrierStrategy, "strategy", "", "barrier seal strategy override (default: the strategy the barrier was initialized with)")
	secretServiceCmd.Flags().StringVar(&barrierTPMDevice, "tpm-device", "", "TPM device path, swtpm socket path (*.sock) or tcp://host:port address for the tpm2 strategy (default: $TPM_DEVICE_PATH or /dev/tpmrm0)")
	addBarrierPasswordFlags(secretServiceCmd)
}

func runSecretService(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	logger := slog.Default()

	dataDir, err := resolveBarrierDataDir()
	if err != nil {
		return err
	}
	if !barrierRootKeyExists(dataDir) {
		return &BarrierError{
			Operation: "check_initialized",
			Message:   "barrier not initialized, run 'xkey barrier init' first",
		}
	}

	barrier, closer, err := createBarrier(dataDir)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := barrier.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		if closer != nil {
			if cerr := closer.Close(); cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
	}()

	store, err := staticpw.NewBackendStore(xkms.NewBarrierBackend(barrier))
	if err != nil {
		return err
	}

	config := secretservice.DefaultConfig()
	config.Bus = secretServiceBus

	daemon, err := secretservice.NewDaemon(store, barrier, config, logger)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrSecretServiceStartFailed, Cause: err}
	}
	daemon.SetUnlockFunc(secretServiceUnlockFunc(cmd))

	// Same chicken-and-egg the GUI's audit store solves the same way (see
	// pkg/gui/app.go): the barrier-backed store is not necessarily unsealed
	// yet, so the audit trail starts in go-qrdb's in-memory ring rather than blocking startup
	// on a password. It is process-lifetime only; xkmsd-backed persistent
	// audit is a separate, larger wiring this command does not attempt.
	auditStore, auditErr := audit.NewQRDBStartupStore(10000)
	if auditErr != nil {
		return &SentinelCauseError{Sentinel: ErrSecretServiceStartFailed, Cause: auditErr}
	}
	auditStore.KeepInMemory()
	daemon.SetAuditLogger(auditStore)

	// Unseal immediately when a password was supplied up front, so the
	// daemon starts unlocked instead of forcing the first client through a
	// Prompt round-trip. Starting sealed is not an error: every collection
	// simply reports Locked=true until a client unlocks it.
	// The log names the reason when a given password could not be used.
	password, pwErr := resolveSecretServicePassword(cmd)
	if pwErr != nil {
		logger.Warn("secret-service: reading the startup password failed, starting sealed", slog.String("error", pwErr.Error()))
	} else if password != "" {
		creds, credErr := xkms.CredentialsFor(cmd.Context(), []byte(password))
		if credErr != nil {
			logger.Warn("secret-service: preparing the startup credentials failed, starting sealed", slog.String("error", credErr.Error()))
		} else {
			if unsealErr := barrier.Unseal(cmd.Context(), creds); unsealErr != nil {
				logger.Warn("secret-service: startup unseal failed, starting sealed", slog.String("error", unsealErr.Error()))
			}
			if destroyErr := creds.Secret.Destroy(); destroyErr != nil {
				logger.Warn("secret-service: wiping startup credentials failed", slog.String("error", destroyErr.Error()))
			}
		}
	}

	bus := secretServiceOnBus(daemon)
	if err := bus.Start(); err != nil {
		return &SentinelCauseError{Sentinel: ErrSecretServiceStartFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Secret Service daemon started\n")
	_, _ = fmt.Fprintf(out, "  Bus:    %s\n", secretServiceBus)
	_, _ = fmt.Fprintf(out, "  Name:   %s\n", secretservice.BusName)
	_, _ = fmt.Fprintf(out, "  Sealed: %v\n", barrier.IsSealed())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
		_, _ = fmt.Fprintln(out, "\nShutting down Secret Service daemon...")
	case <-ctx.Done():
	}

	return bus.Stop()
}

// secretServiceBusHost is the part of the daemon that claims and releases
// the Secret Service name on the D-Bus session bus.
type secretServiceBusHost interface {
	Start() error
	Stop() error
}

// secretServiceOnBus returns the bus side of daemon. Tests replace it so the
// command runs to its signal wait without a session bus.
var secretServiceOnBus = func(daemon *secretservice.Daemon) secretServiceBusHost { return daemon }

// secretServiceUnlockFunc returns the secretservice.UnlockFunc this command
// registers on the daemon. Each time a client's Unlock drives a Prompt, it
// takes the password from resolveSecretServicePassword (flags, then
// XKEY_BARRIER_PASSWORD), and when that has none from readBarrierPassword: a
// prompt on a terminal, else the next line of the piped standard input.
func secretServiceUnlockFunc(cmd *cobra.Command) secretservice.UnlockFunc {
	out := cmd.OutOrStdout()
	return func(ctx context.Context) (xkms.SealCredentials, error) {
		password, err := resolveSecretServicePassword(cmd)
		if err != nil {
			return xkms.SealCredentials{}, err
		}
		if password == "" {
			password, err = readBarrierPassword(out, "Enter barrier password to unlock the secret service: ")
			if err != nil {
				return xkms.SealCredentials{}, err
			}
		}
		return xkms.CredentialsFor(ctx, []byte(password))
	}
}

// resolveSecretServicePassword resolves the barrier password in the same order
// as the device commands: --barrier-password-stdin (all of standard input),
// then --barrier-password-file (its first line), then XKEY_BARRIER_PASSWORD.
// `xkey barrier unseal` has none of these sources. There is no
// "--barrier-password" value flag (go-xkms#1209): a value on the command
// line is visible to every other process on the host via 'ps'. An empty
// result with a nil error means "no password configured", not a failure: the
// unlock function falls back to readBarrierPassword, and the daemon starts
// sealed.
func resolveSecretServicePassword(cmd *cobra.Command) (string, error) {
	fromStdin, err := cmd.Flags().GetBool(barrierPasswordSource.stdinFlag)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrPINInputFlagsMissing, Cause: err}
	}
	if fromStdin {
		secret, err := barrierPasswordSource.resolveBytesFrom(true)
		if err != nil {
			return "", &SentinelCauseError{Sentinel: ErrSecretServiceUnlockFailed, Cause: err}
		}
		defer enclave.Wipe(secret)
		return string(secret), nil
	}

	if path, _ := cmd.Flags().GetString("barrier-password-file"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", &SentinelCauseError{Sentinel: ErrSecretServiceUnlockFailed, Cause: err}
		}
		return strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0]), nil
	}

	return os.Getenv(barrierPasswordSource.envVar), nil
}
