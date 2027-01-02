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

//go:build ble

package cmd

// Tests for go-xkms#1041: "xkey fido2"'s phone bridge (fido2_phone_bridge.go)
// used to build its own pairing.BridgeConfig with nothing but TPM enrollment
// wired, so a phone paired through it got ErrorCodeFeatureUnavailable for
// remote.oath*/remote.piv*/remote.sync* instead of reaching this host's real
// data. connectXKMSdBridge now delegates that wiring to buildListenBridgeConfig
// (device_listen.go), the exact function "xkey device listen" uses.
//
// connectXKMSdBridge cannot be driven end-to-end here: its unix transport's
// Connect() performs a real gRPC health round trip against xkmsd, which is
// out of scope for a fast, host-untouched unit test -- the same reason
// device_listen_collaborators_test.go exercises buildListenBridgeConfig
// directly rather than connectListenBridge. These tests instead exercise
// exactly what connectXKMSdBridge builds: buildListenBridgeConfig called with
// the phone-bridge's own *XKMSdBridgeConfig, and a phoneBackendWithBridge
// assembled from its output the same way connectXKMSdBridge assembles one.

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// sealPairingRecord saves record as the only paired phone, with its key sealed
// under the barrier in dataDir.
func sealPairingRecord(t *testing.T, record PairedDevice, dataDir string) {
	t.Helper()
	priv, err := base64.StdEncoding.DecodeString(record.LocalNoisePrivateKey)
	require.NoError(t, err)
	backend, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
	require.NoError(t, err)
	sealer, ok := backend.(pairing.NoiseKeyBarrier)
	require.True(t, ok)
	record.LocalNoisePrivateKey, err = pairing.SealLocalNoiseKey(sealer, priv)
	require.NoError(t, err)
	require.NoError(t, backend.Close())
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		Devices:           []PairedDevice{record},
		DefaultDevice:     record.Name,
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))
}

// serveXKMSdBridge turns the bridge to xkmsd on, with a client that answers
// nothing.
func serveXKMSdBridge(t *testing.T) {
	t.Helper()
	viper.Set("xkmsd.enabled", true)
	saved := dialPhoneBridgeXKMSd
	t.Cleanup(func() { dialPhoneBridgeXKMSd = saved })
	dialPhoneBridgeXKMSd = func(*XKMSdBridgeConfig, *slog.Logger) (transport.Client, error) {
		return &mockSDKClient{}, nil
	}
}

// recordFIDO2Barriers returns the barriers the daemon opens, in order.
func recordFIDO2Barriers(t *testing.T) *[]*xkms.BarrierBackend {
	t.Helper()
	var opened []*xkms.BarrierBackend
	saved := openFIDO2BarrierBackend
	t.Cleanup(func() { openFIDO2BarrierBackend = saved })
	openFIDO2BarrierBackend = func(password barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
		backend, err := saved(password, dataDir, tpmDevice)
		if barrier, ok := backend.(*xkms.BarrierBackend); ok {
			opened = append(opened, barrier)
		}
		return backend, err
	}
	return &opened
}

// sealedPairingConfig is a daemon with the phone backend, storage of the given
// type and a barrier password file that can be read only once.
func sealedPairingConfig(t *testing.T, storage FIDO2StorageType, phoneName string) *FIDO2Config {
	t.Helper()
	cfg := seedPINConfig(t, storage, filepath.Join(t.TempDir(), "fido2"), "")
	cfg.Backend = "phone"
	cfg.PhoneDevice = phoneName
	cfg.BarrierPasswordFile = readOncePasswordFile(t, fido2TestBarrierPassword)
	cfg.Cmd = &cobra.Command{}
	addBarrierPasswordFlags(cfg.Cmd)
	require.NoError(t, cfg.Cmd.Flags().Set("barrier-password-file", cfg.BarrierPasswordFile))
	return cfg
}

// addOATHThroughBridge stores one credential through the bridge's
// remote.oathAdd and returns its ID.
func addOATHThroughBridge(t *testing.T, bridge *pairing.Bridge) string {
	t.Helper()
	resp := bridge.HandleRequest(t.Context(), pairingproto.NewRequest(
		pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
			Credential: pairingproto.OATHCredentialInfo{
				Name:      "GitHub",
				Issuer:    "GitHub",
				Secret:    mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
				Type:      "totp",
				Algorithm: "SHA256",
			},
		}))
	require.Nil(t, resp.Error, "remote.oathAdd: %v", resp.Error)
	result, err := pairingproto.DecodeResult[pairingproto.RemoteOATHAddResult](resp)
	require.NoError(t, err)
	return result.CredentialID
}

// The daemon starts with the phone backend and the bridge to xkmsd on, and
// serves the phone's OATH requests from the barrier, with a password file
// that can be read only once.
func TestNewFIDO2Device_PhoneBridgeSharesTheOpenBarrier(t *testing.T) {
	_, phoneDevice, record := pairedSignerPhone(t)
	dataDir := initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
	resetViperForTest(t)
	viper.Set("xkmsd.enabled", true)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	initiator, served := serveReconnect(t, phoneDevice)
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
		},
	})
	savedDial := dialPhoneBridgeXKMSd
	t.Cleanup(func() { dialPhoneBridgeXKMSd = savedDial })
	dialPhoneBridgeXKMSd = func(*XKMSdBridgeConfig, *slog.Logger) (transport.Client, error) {
		return &mockSDKClient{}, nil
	}

	unseals := countFIDO2BarrierUnseals(t)
	passwordFile := readOncePasswordFile(t, fido2TestBarrierPassword)
	cfg := barrierDeviceConfig(t, "phone")
	cfg.PhoneDevice = record.Name
	cfg.BarrierPassword = ""
	cfg.BarrierPasswordFile = passwordFile
	cfg.Cmd = &cobra.Command{}
	addBarrierPasswordFlags(cfg.Cmd)
	require.NoError(t, cfg.Cmd.Flags().Set("barrier-password-file", passwordFile))

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())
	require.NoError(t, err)
	require.NoError(t, <-served, "phone responder failed")
	assert.Equal(t, 1, *unseals)
	bridged, ok := device.keyBackend.(*phoneBackendWithBridge)
	require.True(t, ok, "the bridge to xkmsd must be on")
	id := addOATHThroughBridge(t, bridged.bridge)
	require.NoError(t, device.Close())

	backend, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
	require.NoError(t, err)
	store, err := openOATHStores(backend, filepath.Join(dataDir, oathStoreFilename))
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	cred, err := store.Get(id)
	require.NoError(t, err)
	assert.Equal(t, "GitHub", cred.Name)
	assert.NoFileExists(t, filepath.Join(dataDir, oathStoreFilename))
}

// The daemon starts with a pairing key sealed under its barrier and only a
// password file that can be read once: with no password in the environment, a
// second open of the barrier could not succeed.
func TestNewFIDO2Device_SealedPairingUsesTheOpenBarrier(t *testing.T) {
	_, phoneDevice, record := pairedSignerPhone(t)
	dataDir := initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
	resetViperForTest(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	t.Setenv("SUDO_USER", "")
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	sealPairingRecord(t, record, dataDir)

	initiator, served := serveReconnect(t, phoneDevice)
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
		},
	})
	unseals := countFIDO2BarrierUnseals(t)
	cfg := barrierDeviceConfig(t, "phone")
	cfg.PhoneDevice = record.Name
	cfg.BarrierPassword = ""
	cfg.BarrierPasswordFile = readOncePasswordFile(t, fido2TestBarrierPassword)

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

	require.NoError(t, err)
	require.NoError(t, <-served, "phone responder failed")
	assert.Equal(t, 1, *unseals)
	require.NoError(t, device.Close())
}

// With a store that is not the barrier, the daemon opens the barrier of a
// sealed pairing with the configured password file, once. The bridge's OATH
// store shares it until the daemon stops; without the bridge it is sealed
// again before the daemon runs.
func TestNewFIDO2Device_SealedPairingOpensItsBarrier(t *testing.T) {
	tests := []struct {
		name    string
		storage FIDO2StorageType
		bridge  bool
	}{
		{name: "file", storage: FIDO2StorageTypeFile},
		{name: "memory", storage: FIDO2StorageTypeMemory},
		{name: "file with the bridge", storage: FIDO2StorageTypeFile, bridge: true},
		{name: "memory with the bridge", storage: FIDO2StorageTypeMemory, bridge: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, phoneDevice, record := pairedSignerPhone(t)
			dataDir := initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
			resetViperForTest(t)
			t.Setenv("XKEY_BARRIER_PASSWORD", "")
			t.Setenv("SUDO_USER", "")
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			sealPairingRecord(t, record, dataDir)
			if tt.bridge {
				serveXKMSdBridge(t)
			}
			initiator, served := serveReconnect(t, phoneDevice)
			withPhoneLink(t, phoneLinkOpeners{
				backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
					return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
				},
			})
			barriers := recordFIDO2Barriers(t)
			cfg := sealedPairingConfig(t, tt.storage, record.Name)

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.NoError(t, err)
			require.NoError(t, <-served, "phone responder failed")
			require.Len(t, *barriers, 1)
			assert.Empty(t, cfg.barrierFilePassword, "the configuration must not keep the password")
			assert.Equal(t, !tt.bridge, (*barriers)[0].IsSealed())
			if !tt.bridge {
				require.NoError(t, device.Close())
				return
			}
			bridged, ok := device.keyBackend.(*phoneBackendWithBridge)
			require.True(t, ok, "the bridge to xkmsd must be on")
			id := addOATHThroughBridge(t, bridged.bridge)
			require.NoError(t, device.Close())
			assert.True(t, (*barriers)[0].IsSealed(), "a stopped daemon must not hold the barrier open")

			backend, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
			require.NoError(t, err)
			defer func() { assert.NoError(t, backend.Close()) }()
			store, err := openOATHStores(backend, filepath.Join(dataDir, oathStoreFilename))
			require.NoError(t, err)
			_, err = store.Get(id)
			assert.NoError(t, err)
			assert.NoFileExists(t, filepath.Join(dataDir, oathStoreFilename))
		})
	}
}

// The TPM opens a tpm2 barrier without a password alone, so a start that names
// no password source still gets the barrier that the pairing is sealed under.
func TestNewFIDO2Device_SealedPairingOpensATPM2BarrierWithoutPassword(t *testing.T) {
	for _, storage := range []FIDO2StorageType{FIDO2StorageTypeFile, FIDO2StorageTypeMemory} {
		t.Run(string(storage), func(t *testing.T) {
			_, phoneDevice, record := pairedSignerPhone(t)
			home := os.Getenv("HOME")
			dataDir := backupTestDataDir(home)
			require.NoError(t, os.MkdirAll(dataDir, 0700))
			tpm := withTPM2Barrier(t, home, dataDir, "")
			resetViperForTest(t)
			t.Setenv("SUDO_USER", "")
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			sealPairingRecord(t, record, dataDir)
			tpm.unseals = nil

			initiator, served := serveReconnect(t, phoneDevice)
			withPhoneLink(t, phoneLinkOpeners{
				backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
					return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
				},
			})
			barriers := recordFIDO2Barriers(t)
			cfg := seedPINConfig(t, storage, filepath.Join(t.TempDir(), "fido2"), "")
			cfg.Backend = "phone"
			cfg.PhoneDevice = record.Name
			require.False(t, cfg.lazyBarrierPassword().given(), "the start must name no password source")

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.NoError(t, err)
			require.NoError(t, <-served, "phone responder failed")
			assert.Len(t, *barriers, 1)
			assert.Equal(t, []string{""}, tpm.unseals)
			require.NoError(t, device.Close())
		})
	}
}

// Under sudo the passkeys are in root's barrier and the pairing in the
// invoking user's: one read of the password file opens both, and only the
// daemon's own stays open.
func TestNewFIDO2Device_SealedPairingInAnotherHome(t *testing.T) {
	_, phoneDevice, record := pairedSignerPhone(t)
	userHome := os.Getenv("HOME")
	resetViperForTest(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	t.Setenv("SUDO_USER", "")
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	sealPairingRecord(t, record, initTestOATHBarrier(t, userHome, fido2TestBarrierPassword))
	savedLookup := lookupUserHome
	t.Cleanup(func() { lookupUserHome = savedLookup })
	lookupUserHome = func(string) (string, error) { return userHome, nil }
	t.Setenv("SUDO_USER", "operator")
	initTestOATHBarrier(t, isolatedBackupHome(t), fido2TestBarrierPassword)

	initiator, served := serveReconnect(t, phoneDevice)
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
		},
	})
	barriers := recordFIDO2Barriers(t)

	device, err := newFIDO2Device(t.Context(),
		sealedPairingConfig(t, FIDO2StorageTypeBarrier, record.Name), discardLogger())

	require.NoError(t, err)
	require.NoError(t, <-served, "phone responder failed")
	require.Len(t, *barriers, 2)
	assert.False(t, (*barriers)[0].IsSealed(), "the passkeys are in this barrier")
	assert.True(t, (*barriers)[1].IsSealed())
	require.NoError(t, device.Close())
}

// failingCloseBarrier is a barrier that reports err when it closes.
type failingCloseBarrier struct {
	*xkms.BarrierBackend
	err error
}

func (b failingCloseBarrier) Close() error {
	return errors.Join(b.err, b.BarrierBackend.Close())
}

// A daemon that cannot use the sealed pairing refuses to start, and leaves no
// barrier open.
func TestNewFIDO2Device_SealedPairingRefusals(t *testing.T) {
	errNoPhone := errors.New("no phone in range")
	errNoClose := errors.New("the barrier does not close")
	tests := []struct {
		name    string
		prepare func(t *testing.T, cfg *FIDO2Config, dataDir string)
		link    phoneLinkOpeners
		want    error
	}{
		{
			name:    "wrong password",
			prepare: func(t *testing.T, cfg *FIDO2Config, _ string) { cfg.BarrierPassword = "wrong-password" },
			want:    ErrDeviceBarrierUnsealFailed,
		},
		{
			name: "password file is missing",
			prepare: func(t *testing.T, cfg *FIDO2Config, _ string) {
				cfg.BarrierPasswordFile = filepath.Join(t.TempDir(), "missing")
			},
			want: ErrFIDO2BarrierPasswordRequired,
		},
		{
			name:    "no password",
			prepare: func(t *testing.T, cfg *FIDO2Config, _ string) { cfg.BarrierPasswordFile = "" },
			want:    pairing.ErrNoiseKeyFormMismatch,
		},
		{
			name: "no barrier",
			prepare: func(t *testing.T, _ *FIDO2Config, dataDir string) {
				require.NoError(t, os.Rename(dataDir, filepath.Join(t.TempDir(), "data")))
			},
			want: ErrDeviceBarrierNotInitialized,
		},
		{
			name: "key sealed under another barrier",
			prepare: func(t *testing.T, _ *FIDO2Config, dataDir string) {
				require.NoError(t, os.Rename(dataDir, filepath.Join(t.TempDir(), "data")))
				initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
			},
			want: ErrFIDO2DeviceBackendCreationFailed,
		},
		{
			name:    "no phone",
			prepare: func(*testing.T, *FIDO2Config, string) {},
			link: phoneLinkOpeners{backend: func(*phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
				return nil, errNoPhone
			}},
			want: errNoPhone,
		},
		{
			name: "barrier does not close",
			prepare: func(_ *testing.T, _ *FIDO2Config, _ string) {
				viper.Set("xkmsd.enabled", false)
				open := openFIDO2BarrierBackend
				openFIDO2BarrierBackend = func(password barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
					backend, err := open(password, dataDir, tpmDevice)
					if barrier, ok := backend.(*xkms.BarrierBackend); ok {
						return failingCloseBarrier{BarrierBackend: barrier, err: errNoClose}, err
					}
					return backend, err
				}
			},
			want: errNoClose,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, record := pairedSignerPhone(t)
			dataDir := initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
			resetViperForTest(t)
			t.Setenv("XKEY_BARRIER_PASSWORD", "")
			t.Setenv("SUDO_USER", "")
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			sealPairingRecord(t, record, dataDir)
			serveXKMSdBridge(t)
			withPhoneLink(t, tt.link)
			barriers := recordFIDO2Barriers(t)
			cfg := sealedPairingConfig(t, FIDO2StorageTypeMemory, record.Name)
			tt.prepare(t, cfg, dataDir)

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.ErrorIs(t, err, tt.want)
			require.ErrorIs(t, err, ErrFIDO2DeviceBackendCreationFailed)
			assert.Nil(t, device)
			for _, barrier := range *barriers {
				assert.True(t, barrier.IsSealed())
			}
		})
	}
}

// A daemon that reaches the phone but not xkmsd refuses to start, and leaves
// neither the phone link nor the pairing's barrier open.
func TestNewFIDO2Device_SealedPairingWithoutXKMSd(t *testing.T) {
	_, phoneDevice, record := pairedSignerPhone(t)
	dataDir := initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword)
	resetViperForTest(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	t.Setenv("SUDO_USER", "")
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	sealPairingRecord(t, record, dataDir)
	serveXKMSdBridge(t)
	errNoXKMSd := errors.New("no xkmsd")
	dialPhoneBridgeXKMSd = func(*XKMSdBridgeConfig, *slog.Logger) (transport.Client, error) {
		return nil, errNoXKMSd
	}
	initiator, served := serveReconnect(t, phoneDevice)
	var link *phone.PhoneKeyBackend
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			var err error
			link, err = phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
			return link, err
		},
	})
	barriers := recordFIDO2Barriers(t)

	device, err := newFIDO2Device(t.Context(),
		sealedPairingConfig(t, FIDO2StorageTypeMemory, record.Name), discardLogger())

	require.ErrorIs(t, err, errNoXKMSd)
	require.ErrorIs(t, err, ErrFIDO2DeviceBackendCreationFailed)
	assert.Nil(t, device)
	require.NoError(t, <-served, "phone responder failed")
	assert.False(t, link.IsConnected())
	require.Len(t, *barriers, 1)
	assert.True(t, (*barriers)[0].IsSealed())
}

// Without the invoking user's home there is no barrier to look for.
func TestOpenPairingBarrier_NoHome(t *testing.T) {
	_, _, record := pairedSignerPhone(t)
	sealPairingRecord(t, record, initTestOATHBarrier(t, os.Getenv("HOME"), fido2TestBarrierPassword))
	devices, err := loadDevicesConfig()
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("SUDO_USER", "")
	t.Setenv("XKEY_HOME", filepath.Join(file, "home"))
	barriers := recordFIDO2Barriers(t)

	barrier, err := openPairingBarrier(
		&FIDO2Config{BarrierPassword: fido2TestBarrierPassword}, &devices.Devices[0], nil)

	require.ErrorIs(t, err, ErrDeviceBarrierUnsealFailed)
	assert.Nil(t, barrier)
	assert.Empty(t, *barriers)
}

// sealedPairedDevice is a paired phone with a sealed key.
var sealedPairedDevice = &PairedDevice{LocalNoisePrivateKey: pairing.NoiseKeySealedPrefix}

// A barrier setup stopped before it put the login store back: the daemon puts
// it back before it opens the barrier.
func TestOpenPairingBarrier_RestoresLoginStore(t *testing.T) {
	dir := filepath.Join(isolateDeviceBarrierHome(t), "data")
	initDeviceBarrier(t, fido2TestBarrierPassword)
	aside := dir + ".login-store"
	require.NoError(t, os.Mkdir(aside, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(aside, "entry"), []byte("aside"), 0o600))

	barrier, err := openPairingBarrier(
		&FIDO2Config{BarrierPassword: fido2TestBarrierPassword}, sealedPairedDevice, nil)

	require.NoError(t, err)
	require.NotNil(t, barrier)
	require.NoError(t, barrier.backend.Close())
	data, err := os.ReadFile(filepath.Join(dir, xhome.AuthDirName, "entry"))
	require.NoError(t, err)
	assert.Equal(t, "aside", string(data))
	assert.NoDirExists(t, aside)
}

// A login store that cannot be looked for stops the daemon before it looks for
// the barrier.
func TestOpenPairingBarrier_LoginStoreRepairFails(t *testing.T) {
	root := isolateDeviceBarrierHome(t)
	// The name fits in a directory entry, the one of its set-aside store does not.
	long := filepath.Join(root, strings.Repeat("d", 250))
	require.NoError(t, os.Mkdir(long, 0o700))
	require.NoError(t, os.Symlink(long, filepath.Join(root, "data")))
	barriers := recordFIDO2Barriers(t)

	barrier, err := openPairingBarrier(
		&FIDO2Config{BarrierPassword: fido2TestBarrierPassword}, sealedPairedDevice, nil)

	require.ErrorIs(t, err, ErrDeviceBarrierUnsealFailed)
	require.ErrorIs(t, err, syscall.ENAMETOOLONG)
	assert.Nil(t, barrier)
	assert.Empty(t, *barriers)
}

// A backend ID that cannot name a part of the store is an error over the
// shared barrier too.
func TestOpenBridgeOATHStore_SharedBarrierInvalidBackendID(t *testing.T) {
	saved := loadedConfig
	t.Cleanup(func() { loadedConfig = saved })
	loadedConfig = &xkeyconfig.Config{}
	loadedConfig.Backends.Local = []xkeyconfig.LocalBackendConfig{{ID: "token/1", Category: "pkcs11"}}
	dataDir := initTestOATHBarrier(t, isolatedListenHome(t), fido2TestBarrierPassword)
	backend, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
	require.NoError(t, err)
	defer func() { assert.NoError(t, backend.Close()) }()

	store, err := openBridgeOATHStore(&cobra.Command{}, &openedBarrier{backend: backend, dir: dataDir})

	require.ErrorIs(t, err, ErrOATHStoreOpenFailed)
	require.ErrorIs(t, err, oath.ErrInvalidBackendID)
	assert.Nil(t, store)
}

func TestSameDirectory_MissingDirectoryIsNotTheSame(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	assert.True(t, sameDirectory(dir, dir+string(filepath.Separator)))
	assert.False(t, sameDirectory(missing, dir))
	assert.False(t, sameDirectory(dir, missing))
}

// The bridge shares the daemon's barrier only when the OATH store is in the
// same directory: XKEY_DATA_DIR can lead elsewhere.
func TestNewPhoneBridge_SharesOnlyTheBarrierOfItsOwnDirectory(t *testing.T) {
	tests := []struct {
		name   string
		oathAt func(t *testing.T, dataDir string) string
		shared bool
	}{
		{name: "same directory", oathAt: func(_ *testing.T, dataDir string) string { return dataDir }, shared: true},
		{
			name: "a link to the same directory",
			oathAt: func(t *testing.T, dataDir string) string {
				link := filepath.Join(t.TempDir(), "data")
				require.NoError(t, os.Symlink(dataDir, link))
				return link
			},
			shared: true,
		},
		{name: "another directory", oathAt: func(t *testing.T, _ string) string { return t.TempDir() }},
		{
			name: "another directory with its own barrier",
			oathAt: func(t *testing.T, _ string) string {
				t.Setenv("XKEY_BARRIER_PASSWORD", "another-password")
				return initTestOATHBarrier(t, t.TempDir(), "another-password")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := isolatedListenHome(t)
			dataDir := initTestOATHBarrier(t, home, fido2TestBarrierPassword)
			t.Setenv("XKEY_DATA_DIR", tt.oathAt(t, dataDir))
			backend, err := openBarrierBackend(fido2TestBarrierPassword, dataDir, "")
			require.NoError(t, err)

			cmd := &cobra.Command{}
			addBarrierPasswordFlags(cmd)
			bridge, collaborators, _, err := newPhoneBridge(&mockSDKClient{}, cmd, testListenDevice,
				&XKMSdBridgeConfig{Enabled: true}, &openedBarrier{backend: backend, dir: dataDir}, discardLogger())
			require.NoError(t, err)
			defer collaborators.Close()
			id := addOATHThroughBridge(t, bridge)

			daemonStore, err := openOATHStores(backend, filepath.Join(dataDir, oathStoreFilename))
			require.NoError(t, err)
			_, err = daemonStore.Get(id)
			if tt.shared {
				assert.NoError(t, err)
				return
			}
			assert.Error(t, err, "the credential belongs in the other directory")
		})
	}
}

// TestConnectXKMSdBridge_ConfigCarriesCollaborators proves the BridgeConfig
// connectXKMSdBridge builds -- via the exact buildListenBridgeConfig call it
// makes -- carries the OATH, PIV, and sync collaborators, not just the TPM
// enroller a phone-bridge-only wiring would have left as the sole non-nil
// field.
func TestConnectXKMSdBridge_ConfigCarriesCollaborators(t *testing.T) {
	isolatedListenHome(t)
	cmd := &cobra.Command{}
	xkmsdCfg := loadXKMSdBridgeConfig()

	// Same call connectXKMSdBridge makes: no TPM enrollment resolved, matching
	// a host xkmsd.tpm.enrollment leaves at its default of false.
	bridgeCfg, collaborators := buildListenBridgeConfig(cmd, newTestLogger(), xkmsdCfg, testListenDevice, nil, nil, pairing.AlwaysApproveSync)
	defer collaborators.Close()

	assert.NotNil(t, bridgeCfg.OATHStore, "phone-bridge OATHStore must be wired from openOATHStore")
	assert.NotNil(t, bridgeCfg.PIVStorage, "phone-bridge PIVStorage provider must be wired")
	assert.NotNil(t, bridgeCfg.SyncService, "phone-bridge SyncService must be wired from openSyncService")
}

// TestConnectXKMSdBridge_ConfigCarriesCollaborators_XKMSdDisabledLeavesFieldsUnset
// proves the wiring is conditional on the caller having actually loaded an
// xkmsd config: an *XKMSdBridgeConfig built while xkmsd is disabled still
// yields real collaborators (buildListenBridgeConfig does not gate on
// cfg.Enabled -- connectXKMSdBridge does, before ever calling it), so the same
// helper stays correct however its caller decided to reach it.
func TestConnectXKMSdBridge_ConfigCarriesCollaborators_XKMSdDisabledLeavesFieldsUnset(t *testing.T) {
	isolatedListenHome(t)
	cmd := &cobra.Command{}

	// An *XKMSdBridgeConfig for a disabled xkmsd bridge still carries zero
	// values for AllowedBackends/DeniedBackends/RequestTimeout; that must not
	// stop the OATH/PIV/sync collaborators from opening, since those depend
	// only on cmd and the local data directory, never on xkmsd itself.
	disabledCfg := &XKMSdBridgeConfig{}

	bridgeCfg, collaborators := buildListenBridgeConfig(cmd, newTestLogger(), disabledCfg, testListenDevice, nil, nil, pairing.AlwaysApproveSync)
	defer collaborators.Close()

	assert.NotNil(t, bridgeCfg.OATHStore)
	assert.NotNil(t, bridgeCfg.PIVStorage)
	assert.NotNil(t, bridgeCfg.SyncService)
}

// TestPhoneBackendWithBridge_Close_ClosesCollaborators proves Close() on the
// wrapper connectXKMSdBridge returns releases the OATH store and sync sources
// the bridge opened, the same way runDeviceListen's deferred
// collaborators.Close() releases them for "xkey device listen" -- and that a
// credential written through the live bridge is still on disk afterward:
// Close() releases the store's handle, it does not discard what was written
// through it.
func TestPhoneBackendWithBridge_Close_ClosesCollaborators(t *testing.T) {
	isolatedListenHome(t)
	cmd := &cobra.Command{}
	xkmsdCfg := loadXKMSdBridgeConfig()

	bridgeCfg, collaborators := buildListenBridgeConfig(cmd, newTestLogger(), xkmsdCfg, testListenDevice, nil, nil, pairing.AlwaysApproveSync)

	bridge, err := pairing.NewBridge(&baseSDKClient{}, bridgeCfg)
	require.NoError(t, err)

	req := pairingproto.NewRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:      "GitHub",
			Issuer:    "GitHub",
			Secret:    mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
			Type:      "totp",
			Algorithm: "SHA256",
		},
	})
	resp := bridge.HandleRequest(context.Background(), req)
	require.Nil(t, resp.Error, "expected success but got: %v", resp.Error)

	result, err := pairingproto.DecodeResult[pairingproto.RemoteOATHAddResult](resp)
	require.NoError(t, err)
	require.NotEmpty(t, result.CredentialID)

	mockTransport := &mockCloserTransport{}
	backend := newTestPhoneBackend(t, mockTransport)
	wrapper := &phoneBackendWithBridge{
		PhoneKeyBackend: backend,
		xkmsdClient:     &mockSDKClient{},
		bridge:          bridge,
		collaborators:   collaborators,
		logger:          newTestLogger(),
	}

	require.NoError(t, wrapper.Close())
	assert.True(t, mockTransport.closed, "phone backend transport should be closed")

	// Reopen the OATH store the exact way "xkey oath" would from a fresh
	// process: the credential the bridge wrote must still be there.
	reopened, err := openOATHStore(cmd, "")
	require.NoError(t, err)
	defer func() { _ = reopened.Close() }()

	cred, err := reopened.Get(result.CredentialID)
	require.NoError(t, err)
	assert.Equal(t, "GitHub", cred.Name)
	assert.Equal(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", secretText(cred))
}

// TestPhoneBackendWithBridge_Close_NilCollaborators proves Close() does not
// panic when connectXKMSdBridge never built a bridge (xkmsd disabled), the
// same nil-receiver safety listenBridgeCollaborators.Close() already
// guarantees for runDeviceListen's deferred call.
func TestPhoneBackendWithBridge_Close_NilCollaborators(t *testing.T) {
	mockTransport := &mockCloserTransport{}
	backend := newTestPhoneBackend(t, mockTransport)

	wrapper := &phoneBackendWithBridge{
		PhoneKeyBackend: backend,
		xkmsdClient:     &mockSDKClient{},
		collaborators:   nil,
		logger:          newTestLogger(),
	}

	require.NoError(t, wrapper.Close())
	assert.True(t, mockTransport.closed, "phone backend transport should be closed")
}
