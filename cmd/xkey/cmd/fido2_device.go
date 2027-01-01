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

//go:build ble

package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
)

// createFIDO2PhoneKeyBackend creates a phone-backed FIDO2 key backend.
func createFIDO2PhoneKeyBackend(cfg *FIDO2Config, logger *slog.Logger) (keybackend.FIDO2KeyBackend, error) {
	logger.Info("initializing phone key backend")

	// Load phone pairing configuration
	phoneCfg, err := loadDevicesConfig()
	if err != nil {
		return nil, errors.Join(ErrFIDO2DeviceConfigRequired, err)
	}

	// Find the device to use
	var device *PairedDevice
	deviceIndex := -1
	if cfg.PhoneDevice != "" {
		// Look for specific device by name or address
		for i := range phoneCfg.Devices {
			if phoneCfg.Devices[i].Name == cfg.PhoneDevice ||
				phoneCfg.Devices[i].Address == cfg.PhoneDevice {
				device = &phoneCfg.Devices[i]
				deviceIndex = i
				break
			}
		}
		if device == nil {
			return nil, &DetailError{Err: ErrFIDO2DeviceBackendCreationFailed, Detail: fmt.Sprintf(": device '%s' not found in paired devices", cfg.PhoneDevice)}
		}
	} else if phoneCfg.DefaultDevice != "" {
		// Use default device
		for i := range phoneCfg.Devices {
			if phoneCfg.Devices[i].Name == phoneCfg.DefaultDevice {
				device = &phoneCfg.Devices[i]
				deviceIndex = i
				break
			}
		}
	}

	if device == nil {
		if len(phoneCfg.Devices) > 0 {
			device = &phoneCfg.Devices[0]
			deviceIndex = 0
		} else {
			return nil, ErrFIDO2DeviceConfigRequired
		}
	}

	savedAddress := device.Address
	logger.Info("using paired phone device",
		slog.String("name", device.Name),
		slog.String("saved_address", savedAddress),
	)

	// Every identity check this record supports, assembled in one place:
	// the pairing keys, the stored fingerprint that binds the prologue, and
	// the #129 liveness requirement. Building the configuration here instead
	// is how four other commands ended up without the fingerprint and, later,
	// without the liveness proof (Codex, #124).
	//
	// The barrier the daemon opened goes along: a password from a pipe can be
	// read only once. A sealed pairing key under another barrier opens that
	// one here, and the bridge below shares it when its OATH store is in the
	// same directory.
	var barrier *openedBarrier
	if cfg.barrier != nil {
		barrier = &openedBarrier{backend: cfg.barrier, dir: cfg.barrierStoreDir}
	}
	pairingBarrier, err := openPairingBarrier(cfg, device, barrier)
	if err != nil {
		return nil, errors.Join(ErrFIDO2DeviceBackendCreationFailed, err)
	}
	keyBarrier := barrier
	if pairingBarrier != nil {
		keyBarrier = pairingBarrier
	}
	// fail releases the pairing's barrier on every error from here on.
	fail := func(errs ...error) (keybackend.FIDO2KeyBackend, error) {
		return nil, errors.Join(ErrFIDO2DeviceBackendCreationFailed, errors.Join(errs...), pairingBarrier.Close())
	}
	backendCfg, err := newPairedDeviceBackendConfigOverBarrier(device, keyBarrier, 60*time.Second, logger)
	if err != nil {
		return fail(err)
	}
	if pairingBarrier != nil {
		if servesBridgeOATH(pairingBarrier) {
			barrier = pairingBarrier
		} else {
			// The key is out, and nothing else needs this barrier.
			if err := pairingBarrier.Close(); err != nil {
				return nil, errors.Join(ErrFIDO2DeviceBackendCreationFailed, err)
			}
			pairingBarrier = nil
		}
	}

	// FIDO2's own connection shape, layered on top rather than duplicated
	// beside it. Android rotates its BLE address (RPA), so the saved address is
	// a starting point and the backend rescans; the longer connect window is
	// this surface's, because a FIDO2 assertion is waiting on a human.
	backendCfg.DeviceAddress = savedAddress
	backendCfg.ScanTimeout = 30 * time.Second
	backendCfg.ConnectTimeout = 10 * time.Second

	backend, err := phoneLink.backend(backendCfg)
	if err != nil {
		return fail(err)
	}

	// Pre-connect to the phone to:
	// 1. Fail early if the phone is not available
	// 2. Update the saved address if Android rotated its RPA
	logger.Info("connecting to phone...")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	if err := backend.Connect(ctx); err != nil {
		return fail(&WrappedError{Msg: "phone connection failed", Err: err}, backend.Close())
	}

	// Check if the address changed (Android RPA rotation)
	connectedAddress := backend.ConnectedAddress()
	if connectedAddress != "" && connectedAddress != savedAddress {
		logger.Info("phone BLE address changed (Android RPA rotation), updating config",
			slog.String("old_address", savedAddress),
			slog.String("new_address", connectedAddress),
		)

		// Update the config with the new address
		if deviceIndex >= 0 && deviceIndex < len(phoneCfg.Devices) {
			phoneCfg.Devices[deviceIndex].Address = connectedAddress
			if err := saveDevicesConfig(phoneCfg); err != nil {
				// Non-fatal - log warning but continue
				logger.Warn("failed to save updated phone config",
					slog.String("error", err.Error()),
				)
			} else {
				logger.Info("phone config updated with new address")
			}
		}
	}

	logger.Info("phone key backend ready",
		slog.String("device_name", device.Name),
		slog.String("device_address", connectedAddress),
	)

	// Optionally wire xkmsd bridge for bidirectional key sharing. cfg.Cmd
	// (set by runFIDO2) carries this command's --barrier-password flags
	// through to buildListenBridgeConfig so the bridge's OATH/PIV/sync
	// collaborators open the same stores "xkey device listen" does
	// (go-xkms#1041).
	bridged, err := connectXKMSdBridge(backend, cfg.Cmd, device, barrier, logger)
	if err != nil {
		return fail(err, backend.Close())
	}
	if bridged != nil {
		bridged.pairingBarrier = pairingBarrier
		return bridged, nil
	}

	return backend, nil
}

// openPairingBarrier opens the barrier that device's pairing key is sealed
// under, with the barrier password the daemon is configured with, which it
// reads only when that barrier needs one. It returns nil when there is nothing
// to open: the key is not sealed, open already is that barrier, or no password
// is configured and the barrier needs one or does not exist, which
// unsealDeviceLocalKey then refuses. The caller closes the result.
func openPairingBarrier(cfg *FIDO2Config, device *PairedDevice, open *openedBarrier) (*openedBarrier, error) {
	if !pairing.IsSealedNoiseKey(device.LocalNoisePrivateKey) || open.forPairingRecords() != nil {
		return nil, nil
	}
	password := cfg.lazyBarrierPassword()
	home, err := resolveInvokingUserHome()
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: err}
	}
	dataDir := home.DataDir()
	if err := xhome.RestoreLoginStore(dataDir); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: err}
	}
	if !barrierRootKeyExists(dataDir) {
		if !password.given() {
			return nil, nil
		}
		return nil, ErrDeviceBarrierNotInitialized
	}
	backend, err := openFIDO2BarrierBackend(password, dataDir, cfg.TPMDevice)
	if errors.Is(err, ErrFIDO2BarrierPasswordRequired) {
		if !password.given() {
			return nil, nil
		}
		return nil, err
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrDeviceBarrierUnsealFailed, Cause: err}
	}
	return &openedBarrier{backend: backend, dir: dataDir}, nil
}

// servesBridgeOATH reports whether the bridge to xkmsd is on and has its OATH
// store in the directory of barrier.
func servesBridgeOATH(barrier *openedBarrier) bool {
	if !loadXKMSdBridgeConfig().Enabled {
		return false
	}
	dataDir, err := resolveDataDir("")
	return err == nil && sameDirectory(dataDir, barrier.dir)
}
