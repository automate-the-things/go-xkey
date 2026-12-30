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
	"encoding/json"
	"errors"
	"log/slog"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// This file is the single place the CLI decides whether a secret-bearing
// store is barrier-encrypted or plain. `xkey oath`, `xkey backup`, and
// `xkey device oath-sync` all persist data the xkey GUI already keeps behind
// its barrier when one is initialized (go-xkms#134, go-xkms#148): the GUI
// (pkg/gui/app.go) and `xkey extension serve` (extension_serve.go) both wire
// oath.NewBackendStore over the same unsealed xkms.BarrierBackend, and
// nothing here invents a second encryption scheme or a separate wrapping
// key -- it only decides which backend the existing store constructors
// (oath.NewBackendStore vs oath.NewFileStore) are handed.
//
// fido2's storage selection (`--storage barrier|file|memory` in fido2.go)
// predates this file and stays an explicit opt-in rather than
// auto-detection, but createBarrierStorage shares the same low-level
// openBarrier below, so there remains exactly one function in the
// CLI that knows how to unseal the barrier.

// Barrier-backed secret store errors.
var (
	// ErrBarrierStoreOpenFailed indicates a barrier is initialized but could
	// not be opened: a missing or wrong password, an unsupported strategy,
	// or a corrupt root key. This is always a typed refusal -- a barrier
	// that exists but cannot be opened never falls back to plaintext.
	ErrBarrierStoreOpenFailed = errors.New("barrier: failed to open barrier-backed store")

	// ErrBarrierBackendUnavailable indicates the barrier unsealed but did
	// not produce a usable storage backend. This should not happen in
	// practice; it exists so a future BarrierService regression fails
	// closed instead of silently returning a nil backend.
	ErrBarrierBackendUnavailable = errors.New("barrier: backend unavailable after unseal")

	// ErrBarrierStoreTPMUnavailable indicates a tpm2-strategy barrier could
	// not be unsealed because no TPM device is available on this host.
	ErrBarrierStoreTPMUnavailable = errors.New("barrier: TPM device required for tpm2-strategy barrier")
)

// ErrBarrierPasswordStdinEmpty indicates --barrier-password-stdin was given
// but standard input carried no password.
var ErrBarrierPasswordStdinEmpty = errors.New("barrier: --barrier-password-stdin was given but standard input carried no password")

// ErrBarrierPasswordStdinRead indicates standard input could not be read for
// --barrier-password-stdin.
var ErrBarrierPasswordStdinRead = errors.New("barrier: failed to read the barrier password from standard input")

// barrierPasswordSource is the one way a barrier password enters the CLI as
// a value the process itself resolves (as opposed to the interactive
// terminal prompt every caller of resolveBarrierPassword also offers as a
// last resort). It follows the PIN convention (pin_input.go): standard input
// or the environment, never a "--barrier-password" value flag -- a value on
// the command line is visible to every other process on the host via 'ps'
// (go-xkms#1209). Every CLI command that may open a barrier-backed store
// shares this one source (oath, backup, device oath-sync, fido2, extension
// serve, secret-service, the device commands) so an operator learns it once.
var barrierPasswordSource = pinSource{
	label:      "barrier password",
	stdinFlag:  "barrier-password-stdin",
	envVar:     "XKEY_BARRIER_PASSWORD",
	stdinEmpty: ErrBarrierPasswordStdinEmpty,
	stdinRead:  ErrBarrierPasswordStdinRead,
}

// addBarrierPasswordFlags registers --barrier-password-stdin and
// --barrier-password-file on cmd. Every CLI command that may open a
// barrier-backed store shares these two flag names (oath, backup, device
// oath-sync, fido2, extension serve) so XKEY_BARRIER_PASSWORD and an
// interactive prompt -- both handled by resolveBarrierPassword -- work
// identically everywhere.
func addBarrierPasswordFlags(cmd *cobra.Command) {
	barrierPasswordSource.addFlags(cmd)
	cmd.Flags().String("barrier-password-file", "", "Read barrier password from file (first line)")
}

// addBarrierPasswordPersistentFlags declares the barrier password flags on
// cmd's persistent flag set, so every subcommand of a group inherits them.
func addBarrierPasswordPersistentFlags(cmd *cobra.Command) {
	barrierPasswordSource.addPersistentFlags(cmd)
	cmd.PersistentFlags().String("barrier-password-file", "", "Read barrier password from file (first line)")
}

// barrierPassword is where the opener of a barrier takes its password from.
// The opener calls resolve at most once, and only for a barrier that needs a
// password, so the operator is not asked for one no barrier uses.
type barrierPassword struct {
	resolve func() (string, error)

	// given reports, without reading the password, whether the operator
	// supplied one.
	given func() bool
}

// barrierPasswordOf is the barrier password of cmd (a flag or the
// environment), or the prompt, read by resolve.
func barrierPasswordOf(cmd *cobra.Command, resolve func(*cobra.Command) (string, error)) barrierPassword {
	return barrierPassword{
		resolve: func() (string, error) { return resolve(cmd) },
		given:   func() bool { return barrierPasswordGiven(cmd) },
	}
}

// barrierPasswordGiven reports whether cmd was given a barrier password by a
// flag or the environment. It does not read the password.
func barrierPasswordGiven(cmd *cobra.Command) bool {
	if os.Getenv(barrierPasswordSource.envVar) != "" {
		return true
	}
	if cmd == nil {
		return false
	}
	flags := cmd.Flags()
	return flags.Changed(barrierPasswordSource.stdinFlag) || flags.Changed("barrier-password-file")
}

// barrierNeedsPassword reports whether the password of the barrier under
// dataDir must be known before the barrier is opened. Only for a tpm2 barrier
// it need not: the TPM may unseal that one alone (unsealTPM2BarrierService
// decides). A strategy that cannot be read counts as one that needs a
// password, so the operator is asked for it first and openBarrier then reports
// the unreadable root key.
func barrierNeedsPassword(dataDir string) bool {
	strategy, err := readBarrierStrategy(dataDir)
	return err != nil || strategy != xkms.StrategyTPM2
}

// openBarrierBackend is openBarrier for a caller that already holds the
// password: fido2 (createBarrierStorage in fido2.go) takes it from the
// fido2.barrier_password / fido2.barrier_password_file viper config, which
// predates and does not use resolveBarrierPassword's environment-variable and
// interactive-prompt fallbacks. An empty password is no password.
func openBarrierBackend(password, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
	return openBarrier(barrierPassword{
		resolve: func() (string, error) { return password, nil },
		given:   func() bool { return password != "" },
	}, dataDir, tpmDevice)
}

// openBarrier unseals the xkey barrier for a one-shot or long-running
// headless CLI command and returns it as a storage.Backend. It shares the
// exact unseal mechanics the GUI and `xkey extension serve` already use: the
// strategy recorded in the barrier's own root key (readBarrierStrategy)
// selects the unseal method, and BarrierService.Unseal performs it.
//
// A tpm2 barrier is unsealed via tpmDevice, and its password is resolved only
// when it has one (unsealTPM2BarrierService). For every other barrier the
// password is resolved first.
func openBarrier(password barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
	home, err := xhome.Resolve()
	if err != nil {
		return nil, err
	}

	barrierSvc := services.NewBarrierService(home.Root, slog.Default())
	barrierSvc.SetDataDir(dataDir)

	if barrierNeedsPassword(dataDir) {
		pw, err := password.resolve()
		if err != nil {
			return nil, err
		}
		strategy, err := readBarrierStrategy(dataDir)
		if err != nil {
			return nil, err
		}
		if err := barrierSvc.Unseal(pw, string(strategy)); err != nil {
			return nil, err
		}
	} else if err := unsealTPM2BarrierService(barrierSvc, password, dataDir, tpmDevice); err != nil {
		return nil, err
	}

	backend := barrierSvc.GetBackend()
	if backend == nil {
		return nil, ErrBarrierBackendUnavailable
	}
	return backend, nil
}

// openBarrierTPM opens the TPM of the direct tpm2 unseal; tests replace it.
var openBarrierTPM = probeTPMModule

// unsealTPM2BarrierService unseals a tpm2-strategy barrier for a one-shot or
// long-running headless CLI command (oath, backup, the OIDC token store,
// ssh, fido2): TPM-policy auto-unseal first (see `xkey tpm policy
// auto-unseal`), then a direct TPM unseal. The direct unseal uses no password
// unless the barrier was made with one (tpm2BarrierHasPassword); only then,
// and only once the TPM is open, is password resolved, and an empty one is
// refused with ErrServeBarrierPasswordRequired. A password that was given but
// that the barrier did not need is reported, not dropped in silence.
//
// Both unseals need the TPM transport to stay live for as long as the returned
// barrier-backed store is used, so unlike `xkey extension serve` (which threads
// the returned closer through to an explicit shutdown defer, since it is a
// daemon expected to run for a long time and receive a graceful stop signal),
// this deliberately never closes it: every caller here is a single process
// that exits when its command finishes, and the OS reclaims the device handle
// at exit.
func unsealTPM2BarrierService(barrierSvc *services.BarrierService, password barrierPassword, dataDir, tpmDevice string) error {
	logger := slog.Default()

	unsealed, _, autoErr := tryBarrierPolicyAutoUnseal(context.Background(), logger, barrierSvc, dataDir, xkms.StrategyTPM2, tpmDevice)
	if autoErr != nil {
		logger.Warn("barrier TPM-policy auto-unseal failed, falling back to direct TPM unseal", "error", autoErr)
	} else if unsealed {
		logger.Info("barrier auto-unsealed through the TPM auto-unseal policy")
		warnUnusedBarrierPassword(logger, password)
		return nil
	}

	tpm, _ := openBarrierTPM(logger, dataDir, tpmDevice)
	if tpm == nil {
		return ErrBarrierStoreTPMUnavailable
	}
	barrierSvc.SetTPMSealerFunc(func() xkms.Sealer { return tpm })

	if tpm2BarrierHasPassword(logger, dataDir) {
		pw, err := password.resolve()
		if err != nil {
			return err
		}
		if pw == "" {
			// The TPM would count it as a failed authorisation.
			return ErrServeBarrierPasswordRequired
		}
		return barrierSvc.Unseal(pw, string(xkms.StrategyTPM2))
	}
	if err := barrierSvc.Unseal("", string(xkms.StrategyTPM2)); err != nil {
		return err
	}
	warnUnusedBarrierPassword(logger, password)
	return nil
}

// warnUnusedBarrierPassword warns the operator who gave a barrier password
// that the TPM opened the barrier without it.
func warnUnusedBarrierPassword(logger *slog.Logger, password barrierPassword) {
	if password.given() {
		logger.Warn("the given barrier password was not used: the TPM unsealed the barrier without it")
	}
}

// tpm2BarrierHasPassword reports whether the tpm2 barrier under dataDir was
// made with a password. The TPM object that holds the root key says so: with a
// password, the password authorises the unseal (userWithAuth); without one,
// only the Platform SRK policy does.
//
// The object is read instead of trying an unseal without the password: the TPM
// counts each such try as a failed authorisation, so a few commands in a row
// would lock it. A root key that cannot be read counts as one without a
// password: the unseal then reports what is wrong with it.
func tpm2BarrierHasPassword(logger *slog.Logger, dataDir string) bool {
	public, err := tpm2BarrierPublic(dataDir)
	if err != nil {
		logger.Debug("cannot read the TPM object of the barrier root key", "error", err)
		return false
	}
	return public.ObjectAttributes.UserWithAuth
}

// tpm2BarrierPublic returns the public area of the TPM object that holds the
// root key of the tpm2 barrier under dataDir.
func tpm2BarrierPublic(dataDir string) (*tpm2.TPMTPublic, error) {
	data, err := loadBarrierRootKey(dataDir)
	if err != nil {
		return nil, err
	}
	var rootKey xkms.SealedRootKey
	if err := json.Unmarshal(data, &rootKey); err != nil {
		return nil, err
	}
	var sealed xkms.SealedData
	if err := json.Unmarshal(rootKey.HardwarePayload, &sealed); err != nil {
		return nil, err
	}
	return tpm2.Unmarshal[tpm2.TPMTPublic](sealed.TPMPublic)
}

// resolveSecretStoreBackend is the CLI's single "is the barrier initialised?
// open it, or warn" decision for a command that persists secrets outside the
// GUI process. `xkey oath`, `xkey backup`, and `xkey device oath-sync` all
// call this instead of independently deciding whether to trust a barrier, so
// none of them can drift into a silent plaintext fallback.
//
// storeName names the store in the emitted warning (e.g. "OATH") so an
// operator can tell which store it is about.
//
// Returns (backend, true, nil) when a barrier is initialized and was opened:
// the caller builds its store on backend (e.g. oath.NewBackendStore) instead
// of a plain file. Returns (nil, false, nil) when no barrier is initialized
// at all: this function has already logged the one unencrypted-storage
// warning naming storeName, and the caller falls back to its historical
// plain file store. Returns (nil, false, err) when a barrier IS initialized
// but could not be opened: a typed refusal (ErrBarrierStoreOpenFailed),
// never a silent downgrade to plaintext. The barrier password is asked for only
// when the barrier needs one (openBarrier).
func resolveSecretStoreBackend(cmd *cobra.Command, dataDir, storeName string, log *slog.Logger) (xkms.StorageBackend, bool, error) {
	if !barrierRootKeyExists(dataDir) {
		log.Warn("store is unencrypted at rest; run \"xkey barrier init\" to encrypt it",
			"store", storeName)
		return nil, false, nil
	}

	backend, err := openBarrier(barrierPasswordOf(cmd, resolveBarrierPassword), dataDir, "")
	if err != nil {
		return nil, false, &SentinelCauseError{Sentinel: ErrBarrierStoreOpenFailed, Cause: err}
	}

	return backend, true, nil
}
