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
	"errors"
	"io"
	"log/slog"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// openTPMModule opens the TPM at the resolved device path — a hardware
// device, or a swtpm named by its .sock path or tcp://host:port — as a
// xkms.TrustedPlatformModule, tolerating an unprovisioned TPM exactly as
// the barrier strategy's probeTPMSealer does: PlatformKeyStore-backed PIN
// verification only needs the Storage Root Key, not full EK/IAK/IDevID
// provisioning. It is the one TPM-opening primitive shared by the barrier
// (probeTPMSealer) and PIN (newPINTPMProvider) code paths, so the two
// never drift into different TPM configurations.
//
// Returns (nil, nil, err) when no TPM is available; the caller decides
// whether that is fatal (the persisted PIN strategy names tpm2, so
// xkms.ResolvePINBackend must refuse rather than silently choose a different
// backend) or expected (pinselect's fresh-install auto-selection, which
// treats an unavailable TPM as "prefer the next strategy").
func openTPMModule(logger *slog.Logger, dataDir, device string) (xkms.TrustedPlatformModule, io.Closer, error) {
	opened, err := openTPMWithKeyStore(logger, dataDir, device)
	if err != nil {
		return nil, nil, err
	}
	tpm := opened.TPM()
	return tpm, opened, nil
}

// openTPMWithKeyStore is openTPMModule's primitive: it opens the TPM with
// its key store at <dataDir>/tpm (localtpm.OpenDevice, the same opener
// xkmsctl uses) and returns both, for callers -- the local TPM policy
// service -- that need the store as well as the TPM.
func openTPMWithKeyStore(logger *slog.Logger, dataDir, device string) (*localtpm.Device, error) {
	return openLocalTPMDevice(tpmDeviceParams(logger, dataDir, device))
}

// openLocalTPMDevice is localtpm.OpenDevice, through which xkey opens this
// host's TPM with its key store. Only tests replace it, to open the
// in-memory TPM simulator: no flag or setting of xkey selects the simulator.
var openLocalTPMDevice = localtpm.OpenDevice

// tpmDeviceParams are the localtpm parameters of this host's TPM: the
// device at the resolved path.
func tpmDeviceParams(logger *slog.Logger, dataDir, device string) localtpm.DeviceParams {
	return localtpm.DeviceParams{
		DataDir: dataDir,
		Device:  resolveTPMDevice(device),
		Logger:  logger,
	}
}

// newPINTPMProvider builds the pinselect.TPMProvider that `xkey pin` and
// the headless daemon use to decide whether TPM2 governs PIN verification,
// through the same rule (xkms.NewPINTPMProvider) the xKey GUI's
// guiTPMProvider uses. Unlike the GUI's shared, mutex-serialized
// TPMAccessor, this opens its own short-lived TPM connection: these entry
// points are either a one-shot CLI command or the daemon's own single
// PIN-service init, so there is no cross-service TPM contention to
// serialize.
//
// A PIN service over the TPM uses the connection for each verification, so
// the connection stays open until the caller closes the returned connections,
// after its last use of the service.
func newPINTPMProvider(logger *slog.Logger, dataDir, device string, persistedTPM2 bool) (xkms.PINTPMProvider, *pinTPMConnections) {
	opened := &pinTPMConnections{}
	return xkms.NewPINTPMProvider(func() (xkms.PINPlatformKeyStoreProvider, error) {
		tpm, closer, err := openPINTPM(logger, dataDir, device)
		if err != nil {
			return nil, err
		}
		opened.closers = append(opened.closers, closer)
		return tpm, nil
	}, persistedTPM2, logger), opened
}

// openPINTPM is openTPMModule, through which the PIN commands open the TPM.
// Only tests replace it, to count what is opened and closed.
var openPINTPM = openTPMModule

// pinTPMConnections are the TPM connections one PIN service opened.
type pinTPMConnections struct {
	closers []io.Closer
}

// Close closes every connection once.
func (c *pinTPMConnections) Close() error {
	var errs []error
	for _, closer := range c.closers {
		errs = append(errs, closer.Close())
	}
	c.closers = nil
	return errors.Join(errs...)
}

// cliPINService is the PIN service of one command, with the TPM connections
// it holds. The command closes it after its last use.
type cliPINService struct {
	*qrdbsdk.PINService
	tpm    *pinTPMConnections
	logger *slog.Logger
}

// Close releases the TPM. A failure is logged and does not change the result
// of the command, whose work is done by then.
func (s *cliPINService) Close() {
	if err := s.tpm.Close(); err != nil {
		s.logger.Warn("failed to close the PIN service's TPM connection", slog.String("error", err.Error()))
	}
}
