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
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-enclave"
	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// Device barrier errors (#42). The Noise static private key is sealed under
// the barrier when this host has one initialized. It does not need one:
// a host that never ran `xkey barrier init` pairs and connects exactly as
// xkey always did, with the key stored as legacy plaintext base64 and one
// warning logged per operation (owner ruling on #42, recorded on the issue).
// What refuses is a barrier that DOES exist but cannot be opened -- the
// operator chose to protect this key, and a locked barrier is not consent to
// fall back to plaintext.
//
// Not ble-gated: none of this touches Bluetooth, and go-xkms#1306 needs it
// from `xkey device relay` (TCP, no ble tag required) as well as `xkey
// device listen` (BLE). It used to live in a ble-tagged file only because
// every caller happened to be BLE at the time it was written.
var (
	// ErrDeviceBarrierNotInitialized indicates no barrier has ever been set
	// up on this host. Only openDeviceBarrierWithPassword's callers, which
	// already know the record they are about to read is sealed, treat this
	// as a refusal; openDeviceBarrier itself never returns it.
	ErrDeviceBarrierNotInitialized = errors.New("device: barrier not initialized; run 'xkey barrier init' first")

	// ErrDeviceBarrierPasswordRequired indicates the barrier is initialized
	// but no password was supplied to unseal it.
	ErrDeviceBarrierPasswordRequired = errors.New("device: barrier password required (--barrier-password-stdin, --barrier-password-file, or XKEY_BARRIER_PASSWORD)")

	// ErrDeviceBarrierUnsealFailed indicates the barrier could not be
	// resolved or unsealed with the supplied password.
	ErrDeviceBarrierUnsealFailed = errors.New("device: failed to unseal barrier")

	// ErrDeviceBarrierSealFailed indicates the Noise static private key
	// could not be sealed under an already-open barrier.
	ErrDeviceBarrierSealFailed = errors.New("device: failed to seal the local Noise private key")
)

// noBarrierConfiguredWarning is logged, once per operation, by every device
// command that proceeds with the legacy plaintext form of the Noise static
// private key because no barrier is initialized on this host at all (#42
// owner ruling). It is a package-level format string so every call site logs
// identical wording.
const noBarrierConfiguredWarning = "pairing key stored unencrypted: no barrier is initialized on this host; run `xkey barrier init` to protect it"

// addDeviceBarrierFlags registers the --barrier-password-stdin and
// --barrier-password-file flags shared by every device command that seals or
// unseals the Noise static private key.
func addDeviceBarrierFlags(cmd *cobra.Command) {
	addBarrierPasswordFlags(cmd)
}

// resolveDeviceBarrierPassword resolves the barrier password the same way
// FIDO2's barrier storage does (see createBarrierStorage in fido2.go):
// --barrier-password-stdin, then --barrier-password-file, then
// XKEY_BARRIER_PASSWORD. There is no "--barrier-password" value flag
// (go-xkms#1209): a value on the command line is visible to every other
// process on the host via 'ps'.
func resolveDeviceBarrierPassword(cmd *cobra.Command) (string, error) {
	fromStdin, err := cmd.Flags().GetBool(barrierPasswordSource.stdinFlag)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrPINInputFlagsMissing, Cause: err}
	}
	if fromStdin {
		secret, err := barrierPasswordSource.resolveBytesFrom(true)
		if err != nil {
			return "", err
		}
		defer enclave.Wipe(secret)
		return string(secret), nil
	}

	if path, _ := cmd.Flags().GetString("barrier-password-file"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: err}
		}
		return strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0]), nil
	}

	return os.Getenv(barrierPasswordSource.envVar), nil
}

// openDeviceBarrier opens the barrier that seals the phone pairing Noise
// static private key (#42) IF one is initialized on this host, resolving the
// data directory the way devices.yaml itself is resolved
// (resolveInvokingUserHome, which honours SUDO_USER so `sudo xkey device
// pair` and the user's own GUI session read the same files) and unsealing it
// with a password resolved from resolveDeviceBarrierPassword.
//
// Three outcomes, matching PhoneService.resolveNoiseKeyBarrier's on the GUI
// side:
//   - No barrier has ever been initialized on this host: (nil, no-op close,
//     nil). This is the owner ruling on #42 -- not a refusal. The caller is
//     responsible for logging noBarrierConfiguredWarning and falling back to
//     the legacy plaintext form (sealOrWarnLocalNoiseKey does this for the
//     write path; the read path's pairing.UnsealLocalNoiseKey already
//     accepts a nil barrier for a legacy record on its own).
//   - A barrier exists but could not be unsealed (missing/wrong password, or
//     any other resolution failure): (nil, nil, err) --
//     ErrDeviceBarrierPasswordRequired or a wrapped ErrDeviceBarrierUnsealFailed.
//     This DOES refuse: the operator chose to protect this key.
//   - A barrier exists and opened: (barrier, closeFn, nil).
//
// A barrier of the tpm2 strategy needs a password only when it was made with
// one.
//
// The returned close function seals the barrier again and closes its storage,
// and the TPM of a tpm2 barrier; call it via defer unconditionally after a nil
// error (it is a safe no-op in the first case).
func openDeviceBarrier(cmd *cobra.Command) (pairing.NoiseKeyBarrier, func(), error) {
	password, pwErr := resolveDeviceBarrierPassword(cmd)
	if pwErr != nil {
		return nil, nil, pwErr
	}
	opened, err := resolveDeviceBarrier(password, false)
	if err != nil {
		return nil, nil, err
	}
	return opened.barrier, opened.close, nil
}

// openDeviceBarrierWithPassword is openDeviceBarrier's password-only half,
// used directly by surfaces that reach the phone through openDeviceSession or
// newPairedDeviceBackendConfig (device_session.go) rather than through a
// command with its own --barrier-password flags -- OATH sync, backup,
// sharing, attest, phone enrollment, and the FIDO2 phone backend. Unlike
// openDeviceBarrier, an uninitialized barrier here IS refused
// (ErrDeviceBarrierNotInitialized): every call site already knows, from
// pairing.IsSealedNoiseKey, that the record it is about to read is sealed,
// so a barrier that was never initialized cannot be the reason -- something
// is actually inconsistent, and there is no legacy fallback to offer.
//
// It deliberately does not share fido2.go's createBarrierStorage: that helper
// resolves the data directory with plain xhome.Resolve(), which does not
// honour SUDO_USER, and would put the barrier it opens at a different path
// than the devices.yaml these commands read or write under sudo.
func openDeviceBarrierWithPassword(password string) (pairing.NoiseKeyBarrier, func(), error) {
	opened, err := resolveDeviceBarrier(password, true)
	if err != nil {
		return nil, nil, err
	}
	return opened.barrier, opened.close, nil
}

// openDeviceLinkKeyStore opens what holds the link keys of this host's
// pairings (#261): its barrier, as openDeviceBarrier opens it, and its TPM.
//
// A host without a barrier or without a TPM gets a store without it, and a
// store with neither refuses to make a key. A barrier that exists but cannot
// be opened is an error, also on a host with a TPM. A TPM that exists but
// cannot be opened is logged, and the store goes on with the barrier. A
// barrier of the tpm2 strategy and the store share one connection to the TPM.
//
// The returned close function seals the barrier, closes its storage and then
// the TPM. After a nil error it is never nil; call it after the last use of the
// store and its keys.
func openDeviceLinkKeyStore(cmd *cobra.Command) (*pairing.LinkKeyStore, func(), error) {
	home, err := resolveInvokingUserHome()
	if err != nil {
		return nil, nil, err
	}
	dataDir, err := home.EnsureDataDir()
	if err != nil {
		return nil, nil, err
	}
	password, err := resolveDeviceBarrierPassword(cmd)
	if err != nil {
		return nil, nil, err
	}
	opened, err := resolveDeviceBarrier(password, false)
	if err != nil {
		return nil, nil, err
	}

	logger := slog.Default()
	store := &pairing.LinkKeyStore{Barrier: opened.barrier, Logger: logger}
	if opened.tpm != nil {
		store.TPM = opened.tpm
		return store, opened.close, nil
	}
	tpm, tpmCloser, err := openLinkKeyTPM(logger, dataDir, "")
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logger.Warn("the TPM could not be opened; link keys need the barrier", slog.String("error", err.Error()))
		}
		return store, opened.close, nil
	}
	store.TPM = tpm
	return store, sync.OnceFunc(func() {
		opened.close()
		closeDeviceTPM(logger, tpmCloser)
	}), nil
}

// openLinkKeyTPM is openTPMModule, through which the device commands open the
// TPM, for the link keys and for a barrier of the tpm2 strategy. Only tests
// replace it, to count what is closed.
var openLinkKeyTPM = openTPMModule

// openDeviceBarrierStorage opens the storage of the barrier with the engine
// that the barrier service uses by default. Only tests replace it, to look at
// the storage after it was closed.
var openDeviceBarrierStorage = func(dir string) (xkms.StorageBackend, error) {
	return xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: dir})
}

// closeDeviceTPM closes the TPM after its last use.
func closeDeviceTPM(logger *slog.Logger, tpm io.Closer) {
	if err := tpm.Close(); err != nil {
		logger.Warn("failed to close the TPM after use", slog.String("error", err.Error()))
	}
}

// openedDeviceBarrier is what resolveDeviceBarrier opened.
type openedDeviceBarrier struct {
	barrier pairing.NoiseKeyBarrier // nil when the host has none

	// tpm is the TPM that the barrier was unsealed with, for other uses while
	// the barrier is open. It is nil when no TPM was needed.
	tpm xkms.TrustedPlatformModule

	// close releases everything that was opened, once. It is never nil.
	close func()
}

// unsealDeviceTPM2Barrier unseals a barrier of the tpm2 strategy in the order
// of unsealTPM2BarrierService: by the TPM's auto-unseal policy, else directly,
// with the password only when the barrier was made with one. Unlike that
// function it returns the TPM it used and its closer, which the caller closes
// after the barrier. After an error nothing stays open.
func unsealDeviceTPM2Barrier(barrierSvc *services.BarrierService, dataDir, password string) (xkms.TrustedPlatformModule, io.Closer, error) {
	logger := slog.Default()
	given := barrierPassword{given: func() bool { return password != "" }}

	unsealed, closer, autoErr := tryBarrierPolicyAutoUnseal(context.Background(), logger, barrierSvc, dataDir, xkms.StrategyTPM2, "")
	if unsealed {
		warnUnusedBarrierPassword(logger, given)
		host, ok := closer.(*localtpm.Host)
		if !ok {
			return nil, closer, nil
		}
		return host.TPM(), closer, nil
	}
	if autoErr != nil {
		logger.Warn("barrier TPM-policy auto-unseal failed, falling back to direct TPM unseal", slog.String("error", autoErr.Error()))
	}

	needsPassword := tpm2BarrierHasPassword(logger, dataDir)
	if needsPassword && password == "" {
		// The TPM would count it as a failed authorisation.
		return nil, nil, ErrDeviceBarrierPasswordRequired
	}
	tpm, closer, err := openLinkKeyTPM(logger, dataDir, "")
	if err != nil {
		return nil, nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed,
			Cause: &SentinelCauseError{Sentinel: ErrBarrierStoreTPMUnavailable, Cause: err}}
	}
	barrierSvc.SetTPMSealerFunc(func() xkms.Sealer { return tpm })

	used := ""
	if needsPassword {
		used = password
	}
	if err := barrierSvc.Unseal(used, string(xkms.StrategyTPM2)); err != nil {
		return nil, nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: errors.Join(err, closer.Close())}
	}
	if !needsPassword {
		warnUnusedBarrierPassword(logger, given)
	}
	return tpm, closer, nil
}

// resolveDeviceBarrier is the shared core of openDeviceBarrier and
// openDeviceBarrierWithPassword. When requireInitialized is false, a host
// with no barrier ever initialized gets a nil barrier and a no-op close rather
// than ErrDeviceBarrierNotInitialized.
func resolveDeviceBarrier(password string, requireInitialized bool) (*openedDeviceBarrier, error) {
	home, homeErr := resolveInvokingUserHome()
	if homeErr != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: homeErr}
	}
	dataDir, dataDirErr := home.EnsureDataDir()
	if dataDirErr != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: dataDirErr}
	}
	if restoreErr := xhome.RestoreLoginStore(dataDir); restoreErr != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: restoreErr}
	}

	if !barrierRootKeyExists(dataDir) {
		if requireInitialized {
			return nil, ErrDeviceBarrierNotInitialized
		}
		return &openedDeviceBarrier{close: func() {}}, nil
	}
	if password == "" && barrierNeedsPassword(dataDir) {
		return nil, ErrDeviceBarrierPasswordRequired
	}

	strategy, strategyErr := readBarrierStrategy(dataDir)
	if strategyErr != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: strategyErr}
	}

	logger := slog.Default()
	barrierSvc := services.NewBarrierService(home.Root, logger)
	barrierSvc.SetDataDir(dataDir)
	// The service has no function that closes the storage of an open barrier,
	// so the storage is opened here, with the service's own default engine. An
	// unseal looks for the root key first, and closes what it opened for that;
	// the last storage it opens is the one the barrier keeps.
	var barrierStorage xkms.StorageBackend
	barrierSvc.SetBaseBackendFactory(func(dir string) (xkms.StorageBackend, error) {
		opened, err := openDeviceBarrierStorage(dir)
		if err == nil {
			barrierStorage = opened
		}
		return opened, err
	})

	var tpm xkms.TrustedPlatformModule
	var tpmCloser io.Closer
	if strategy == xkms.StrategyTPM2 {
		var unsealErr error
		if tpm, tpmCloser, unsealErr = unsealDeviceTPM2Barrier(barrierSvc, dataDir, password); unsealErr != nil {
			return nil, unsealErr
		}
	} else if unsealErr := barrierSvc.Unseal(password, string(strategy)); unsealErr != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: unsealErr}
	}

	release := sync.OnceFunc(func() {
		if sealErr := barrierSvc.Seal(); sealErr != nil {
			logger.Warn("failed to reseal barrier after use", slog.String("error", sealErr.Error()))
		}
		if barrierStorage != nil {
			if closeErr := barrierStorage.Close(); closeErr != nil {
				logger.Warn("failed to close the barrier storage after use", slog.String("error", closeErr.Error()))
			}
		}
		if tpmCloser != nil {
			closeDeviceTPM(logger, tpmCloser)
		}
	})
	barrier := barrierSvc.GetBarrier()
	if barrier == nil {
		release()
		return nil, &DetailError{Err: ErrDeviceBarrierUnsealFailed, Detail: ": barrier unavailable after unseal"}
	}
	return &openedDeviceBarrier{barrier: barrier, tpm: tpm, close: release}, nil
}

// sealOrWarnLocalNoiseKey mirrors PhoneService.sealOrWarnLocalNoiseKey for
// the CLI: seals priv under barrier when one is open, or logs
// noBarrierConfiguredWarning and returns the legacy plaintext form when
// barrier is nil. A nil barrier reaching this function is always because no
// barrier is initialized on this host at all -- openDeviceBarrier's callers
// never reach here with a nil barrier from any other cause, since every
// other resolution failure is a non-nil error they return before calling
// this.
func sealOrWarnLocalNoiseKey(logger *slog.Logger, deviceName string, barrier pairing.NoiseKeyBarrier, priv []byte) (string, error) {
	if barrier == nil {
		logger.Warn(noBarrierConfiguredWarning, "device", deviceName)
		return base64.StdEncoding.EncodeToString(priv), nil
	}
	sealed, err := pairing.SealLocalNoiseKey(barrier, priv)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrDeviceBarrierSealFailed, Cause: err}
	}
	return sealed, nil
}

// compile-time checks: *xkms.Barrier is what openDeviceBarrier actually
// returns behind the pairing.NoiseKeyBarrier interface.
var _ pairing.NoiseKeyBarrier = (*xkms.Barrier)(nil)
