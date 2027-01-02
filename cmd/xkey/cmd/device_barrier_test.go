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
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// isolateDeviceBarrierHome gives a test its own xkey home so
// openDeviceBarrier's data directory and root key path never touch a real
// one, and clears SUDO_USER so resolveInvokingUserHome takes the direct path.
func isolateDeviceBarrierHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	xhome.SetRoot(root)
	t.Cleanup(xhome.ResetRoot)
	t.Setenv("SUDO_USER", "")
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	return root
}

// initDeviceBarrier initializes a real barrier at the resolved data
// directory under password, the same way openDeviceBarrierWithPassword would
// find it -- so tests exercise the exact resolution path a device command
// uses rather than a shortcut that could drift from it.
func initDeviceBarrier(t *testing.T, password string) {
	t.Helper()
	home, err := resolveInvokingUserHome()
	require.NoError(t, err)
	dataDir, err := home.EnsureDataDir()
	require.NoError(t, err)

	svc := services.NewBarrierService(home.Root, discardLogger())
	svc.SetDataDir(dataDir)
	require.NoError(t, svc.Initialize(password, "passphrase"))
}

// deviceBarrierCommand returns a bare command carrying the
// --barrier-password[-file] flags openDeviceBarrier reads.
func deviceBarrierCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	addDeviceBarrierFlags(cmd)
	return cmd
}

// TestOpenDeviceBarrier_NotInitializedProceedsWithNilBarrier is the #42
// owner ruling: a host that never ran `xkey barrier init` is not refused --
// openDeviceBarrier reports "no barrier" with a nil error, and the caller
// (sealOrWarnLocalNoiseKey, or the unseal path's own nil-barrier handling
// for a legacy record) is what falls back to the legacy plaintext form.
func TestOpenDeviceBarrier_NotInitializedProceedsWithNilBarrier(t *testing.T) {
	isolateDeviceBarrierHome(t)

	barrier, closeBarrier, err := openDeviceBarrier(deviceBarrierCommand(t))

	require.NoError(t, err)
	assert.Nil(t, barrier)
	require.NotNil(t, closeBarrier, "the close function must always be safe to defer")
	closeBarrier()
}

func TestOpenDeviceBarrier_NoPasswordRefuses(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")

	_, _, err := openDeviceBarrier(deviceBarrierCommand(t))

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDeviceBarrierPasswordRequired)
}

func TestOpenDeviceBarrier_WrongPasswordRefuses(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")

	cmd := deviceBarrierCommand(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "not-the-password")

	_, _, err := openDeviceBarrier(cmd)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDeviceBarrierUnsealFailed)
}

func TestOpenDeviceBarrier_CorrectPasswordFlagSucceeds(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")

	cmd := deviceBarrierCommand(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "correct-horse-battery-staple")

	barrier, closeBarrier, err := openDeviceBarrier(cmd)
	require.NoError(t, err)
	require.NotNil(t, barrier)
	defer closeBarrier()

	sealed, sealErr := pairing.SealLocalNoiseKey(barrier, []byte("a 32-byte-ish private scalar!!!"))
	require.NoError(t, sealErr)
	assert.True(t, pairing.IsSealedNoiseKey(sealed))
}

func TestOpenDeviceBarrier_EnvVarPasswordSucceeds(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")
	t.Setenv("XKEY_BARRIER_PASSWORD", "correct-horse-battery-staple")

	barrier, closeBarrier, err := openDeviceBarrier(deviceBarrierCommand(t))
	require.NoError(t, err)
	require.NotNil(t, barrier)
	closeBarrier()
}

// recordDeviceBarrierStorage returns the storages that are opened for the
// device barrier, in order.
func recordDeviceBarrierStorage(t *testing.T) *[]xkms.StorageBackend {
	t.Helper()
	opened := &[]xkms.StorageBackend{}
	previous := openDeviceBarrierStorage
	openDeviceBarrierStorage = func(dir string) (xkms.StorageBackend, error) {
		storage, err := previous(dir)
		if err == nil {
			*opened = append(*opened, storage)
		}
		return storage, err
	}
	t.Cleanup(func() { openDeviceBarrierStorage = previous })
	return opened
}

// requireStoragesClosed checks that none of the storages is open.
func requireStoragesClosed(t *testing.T, storages []xkms.StorageBackend) {
	t.Helper()
	for _, storage := range storages {
		_, err := storage.Exists(t.Context(), "any")
		require.Error(t, err, "the storage is closed")
	}
}

// failLinkKeyTPM makes every opening of this host's TPM fail with cause, so
// that no test reaches a real one.
func failLinkKeyTPM(t *testing.T, cause error) {
	t.Helper()
	previous := openLocalTPMDevice
	openLocalTPMDevice = func(params localtpm.DeviceParams) (*localtpm.Device, error) {
		return nil, &localtpm.DeviceError{Device: params.Device, Err: cause}
	}
	t.Cleanup(func() { openLocalTPMDevice = previous })
}

// countLinkKeyTPM gives openDeviceLinkKeyStore a TPM whose openings and
// closings are counted.
func countLinkKeyTPM(t *testing.T) (opened *int, closed *closeCounter) {
	t.Helper()
	opened, closed = new(int), &closeCounter{}
	previous := openLinkKeyTPM
	openLinkKeyTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer, error) {
		*opened++
		return bareTPM{}, closed, nil
	}
	t.Cleanup(func() { openLinkKeyTPM = previous })
	return opened, closed
}

func TestOpenDeviceLinkKeyStore_BarrierWithoutTPM(t *testing.T) {
	for name, cause := range map[string]error{
		"no TPM":                      fs.ErrNotExist,
		"a TPM that cannot be opened": fs.ErrPermission,
	} {
		t.Run(name, func(t *testing.T) {
			isolateDeviceBarrierHome(t)
			failLinkKeyTPM(t, cause)
			initDeviceBarrier(t, "correct-horse-battery-staple")
			t.Setenv("XKEY_BARRIER_PASSWORD", "correct-horse-battery-staple")

			store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
			require.NoError(t, err)
			require.NotNil(t, closeStore)
			assert.True(t, store.TPM == nil, "the interface itself is nil")

			record, err := store.Create(pairing.DefaultLinkKeyType)
			require.NoError(t, err)
			assert.Equal(t, pairing.LinkKeyHeldByBarrier, record.HeldBy)
			key, err := store.Open(record)
			require.NoError(t, err)
			key.Destroy()

			closeStore()
			_, err = store.Open(record)
			require.Error(t, err, "the barrier is sealed again")
		})
	}
}

func TestOpenDeviceLinkKeyStore_NeitherAsksForABarrier(t *testing.T) {
	isolateDeviceBarrierHome(t)
	failLinkKeyTPM(t, fs.ErrNotExist)

	store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
	require.NoError(t, err)
	require.NotNil(t, closeStore)
	defer closeStore()
	assert.True(t, store.TPM == nil, "the interface itself is nil")
	assert.True(t, store.Barrier == nil, "the interface itself is nil")

	record, err := store.Create(pairing.DefaultLinkKeyType)
	require.ErrorIs(t, err, pairing.ErrLinkKeyBarrierRequired)
	assert.Nil(t, record)
}

// TestOpenDeviceLinkKeyStore_LockedBarrierRefuses has a TPM that could hold
// the keys: the barrier that does not open is still an error.
func TestOpenDeviceLinkKeyStore_LockedBarrierRefuses(t *testing.T) {
	for password, want := range map[string]error{
		"":                 ErrDeviceBarrierPasswordRequired,
		"not-the-password": ErrDeviceBarrierUnsealFailed,
	} {
		t.Run(want.Error(), func(t *testing.T) {
			isolateDeviceBarrierHome(t)
			initDeviceBarrier(t, "correct-horse-battery-staple")
			t.Setenv("XKEY_BARRIER_PASSWORD", password)
			opened, closed := countLinkKeyTPM(t)
			storages := recordDeviceBarrierStorage(t)

			store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
			require.ErrorIs(t, err, want)
			assert.Nil(t, store)
			assert.Nil(t, closeStore)
			assert.Equal(t, *opened, closed.closed, "no TPM stays open")
			assert.Equal(t, password != "", len(*storages) > 0, "only a password is tried on the storage")
			requireStoragesClosed(t, *storages)
		})
	}
}

func TestOpenDeviceLinkKeyStore_CloseReleasesBoth(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")
	t.Setenv("XKEY_BARRIER_PASSWORD", "correct-horse-battery-staple")
	opened, closed := countLinkKeyTPM(t)

	store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
	require.NoError(t, err)
	assert.Equal(t, bareTPM{}, store.TPM)
	require.NotNil(t, store.Barrier)
	_, err = store.Barrier.Encrypt([]byte("data"))
	require.NoError(t, err)
	assert.Equal(t, 1, *opened)
	assert.Zero(t, closed.closed, "the store may still need the TPM")

	closeStore()
	closeStore()
	assert.Equal(t, 1, closed.closed)
	_, err = store.Barrier.Encrypt([]byte("data"))
	require.Error(t, err, "the barrier is sealed again")
}

// simulatedTPM2Barrier makes the device barrier under a provisioned TPM
// simulator, with password unless it is empty, and returns the simulator. The
// auto-unseal policy finds no TPM, and the direct way finds this one.
func simulatedTPM2Barrier(t *testing.T, password string) (device *localtpm.Device, opened *int, closed *closeCounter) {
	t.Helper()
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	device, err := localtpm.OpenDevice(localtpm.DeviceParams{DataDir: t.TempDir(), UseSimulator: true, Logger: discardLogger()})
	require.NoError(t, err, "the TPM simulator must be available; build with -tags tpm_simulator")
	t.Cleanup(func() { assert.NoError(t, device.Close()) })
	tpm := device.TPM()
	require.NoError(t, tpm.Provision(nil))
	cfg := xkms.DefaultTPMConfig
	require.NoError(t, xkmstest.EnrollPlatformSRK(tpm, &cfg))

	home, err := resolveInvokingUserHome()
	require.NoError(t, err)
	dataDir, err := home.EnsureDataDir()
	require.NoError(t, err)
	svc := services.NewBarrierService(home.Root, discardLogger())
	svc.SetDataDir(dataDir)
	svc.SetTPMSealerFunc(func() xkms.Sealer { return tpm })
	require.NoError(t, svc.Initialize(password, string(xkms.StrategyTPM2)))
	require.NoError(t, svc.Seal())

	previousHost := openLocalTPMHost
	openLocalTPMHost = func(params localtpm.DeviceParams, _ func(string) (xkms.StorageBackend, error)) (*localtpm.Host, error) {
		return nil, &localtpm.DeviceError{Device: params.Device, Err: fs.ErrNotExist}
	}
	t.Cleanup(func() { openLocalTPMHost = previousHost })
	opened, closed = countLinkKeyTPM(t)
	openLinkKeyTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer, error) {
		*opened++
		return tpm, closed, nil
	}
	return device, opened, closed
}

func TestOpenDeviceLinkKeyStore_BarrierOfTheTPM(t *testing.T) {
	for name, password := range map[string]string{
		"without a password": "",
		"with a password":    "correct-horse-battery-staple",
	} {
		t.Run(name, func(t *testing.T) {
			isolateDeviceBarrierHome(t)
			device, opened, closed := simulatedTPM2Barrier(t, password)
			t.Setenv("XKEY_BARRIER_PASSWORD", password)
			storages := recordDeviceBarrierStorage(t)

			store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
			require.NoError(t, err)
			require.NotNil(t, store.Barrier)
			assert.Same(t, device.TPM(), store.TPM, "the barrier and the store share one connection")

			for keyType, heldBy := range map[pairing.LinkKeyType]pairing.LinkKeyHolder{
				pairing.DefaultLinkKeyType: pairing.LinkKeyHeldByTPM,
				pairing.LinkKeyEd25519:     pairing.LinkKeyHeldByBarrier,
			} {
				record, err := store.Create(keyType)
				require.NoError(t, err)
				assert.Equal(t, heldBy, record.HeldBy)
				key, err := store.Open(record)
				require.NoError(t, err)
				key.Destroy()
			}
			assert.Equal(t, 1, *opened)
			assert.Zero(t, closed.closed, "the store still needs the TPM")

			closeStore()
			closeStore()
			assert.Equal(t, 1, *opened)
			assert.Equal(t, 1, closed.closed)
			_, err = store.Barrier.Encrypt([]byte("data"))
			require.Error(t, err, "the barrier is sealed again")
			require.NotEmpty(t, *storages)
			for _, storage := range *storages {
				_, err = storage.Exists(t.Context(), "any")
				require.Error(t, err, "the storage is closed")
			}
		})
	}
}

// createDeviceBarrierPolicy makes the auto-unseal policy of the barrier that
// simulatedTPM2Barrier made on device with password, and lets it be found.
func createDeviceBarrierPolicy(t *testing.T, device *localtpm.Device, password string) {
	t.Helper()
	home, err := resolveInvokingUserHome()
	require.NoError(t, err)
	dataDir, err := home.EnsureDataDir()
	require.NoError(t, err)

	policies, err := localtpm.Open(localtpm.Params{
		TPM: device.TPM(), Keys: device.Keys(), DataDir: dataDir, OpenStore: openEngineStore, Logger: discardLogger(),
	})
	require.NoError(t, err)
	previousSession := tpmPolicySessionFactory
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) {
		svc := services.NewTPMPolicyService()
		svc.SetLocal(policies)
		return &tpmPolicySession{svc: svc, local: policies}, nil
	}
	t.Cleanup(func() { tpmPolicySessionFactory = previousSession })
	withTPMPolicyFlags(t, "23", "sha256", true, false)
	pipeBarrier(t, password)
	_, err = runTPMPolicyCommand(t, runTPMPolicyCreate, "boot")
	require.NoError(t, err)

	openLocalTPMHost = func(localtpm.DeviceParams, func(string) (xkms.StorageBackend, error)) (*localtpm.Host, error) {
		return &localtpm.Host{Policies: policies, Device: device}, nil
	}
}

func TestOpenDeviceLinkKeyStore_BarrierThatThePolicyUnseals(t *testing.T) {
	isolateDeviceBarrierHome(t)
	device, opened, _ := simulatedTPM2Barrier(t, "correct-horse-battery-staple")
	createDeviceBarrierPolicy(t, device, "correct-horse-battery-staple")

	// The barrier has a password and none is given: the TPM releases it.
	store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
	require.NoError(t, err)
	assert.Same(t, device.TPM(), store.TPM)
	assert.Zero(t, *opened, "the connection of the policy is the only one")
	record, err := store.Create("")
	require.NoError(t, err)
	assert.Equal(t, pairing.LinkKeyHeldByTPM, record.HeldBy)

	closeStore()
	_, err = store.Open(record)
	require.Error(t, err, "the connection to the TPM is closed")
}

func TestOpenDeviceBarrier_BarrierOfTheTPMRefusals(t *testing.T) {
	const password = "correct-horse-battery-staple"
	for name, tc := range map[string]struct {
		given   string
		openErr error
		want    []error
		opened  int
		closed  int
		stored  bool
	}{
		"no password": {want: []error{ErrDeviceBarrierPasswordRequired}},
		"wrong password": {given: "wrong", want: []error{ErrDeviceBarrierUnsealFailed, errFakeTPMAuth},
			opened: 1, closed: 1, stored: true},
		"no TPM": {given: password, openErr: fs.ErrNotExist, opened: 1,
			want: []error{ErrDeviceBarrierUnsealFailed, ErrBarrierStoreTPMUnavailable, fs.ErrNotExist}},
	} {
		t.Run(name, func(t *testing.T) {
			root := isolateDeviceBarrierHome(t)
			home, err := resolveInvokingUserHome()
			require.NoError(t, err)
			dataDir, err := home.EnsureDataDir()
			require.NoError(t, err)
			tpm := withTPM2Barrier(t, root, dataDir, password)
			opened, closed := countLinkKeyTPM(t)
			openLinkKeyTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer, error) {
				*opened++
				if tc.openErr != nil {
					return nil, nil, tc.openErr
				}
				return tpm, closed, nil
			}
			t.Setenv("XKEY_BARRIER_PASSWORD", tc.given)
			storages := recordDeviceBarrierStorage(t)

			barrier, closeBarrier, err := openDeviceBarrier(deviceBarrierCommand(t))
			for _, want := range tc.want {
				require.ErrorIs(t, err, want)
			}
			assert.Nil(t, barrier)
			assert.Nil(t, closeBarrier)
			assert.Equal(t, tc.opened, *opened)
			assert.Equal(t, tc.closed, closed.closed)
			assert.Equal(t, tc.stored, len(*storages) > 0, "the storage is opened only to unseal")
			requireStoragesClosed(t, *storages)
		})
	}
}

func TestOpenDeviceBarrier_PolicyAndDirectUnsealBothFail(t *testing.T) {
	const password = "correct-horse-battery-staple"
	isolateDeviceBarrierHome(t)
	device, opened, closed := simulatedTPM2Barrier(t, password)
	createDeviceBarrierPolicy(t, device, password)
	t.Setenv("XKEY_BARRIER_PASSWORD", password)

	previous := openDeviceBarrierStorage
	openDeviceBarrierStorage = func(dir string) (xkms.StorageBackend, error) {
		storage, err := previous(dir)
		if err != nil {
			return nil, err
		}
		return unreadableStorage{StorageBackend: storage, err: fs.ErrPermission}, nil
	}
	t.Cleanup(func() { openDeviceBarrierStorage = previous })
	storages := recordDeviceBarrierStorage(t)
	// The direct attempt opens the TPM after the policy attempt has ended.
	ofThePolicy := 0
	direct := openLinkKeyTPM
	openLinkKeyTPM = func(logger *slog.Logger, dataDir, name string) (xkms.TrustedPlatformModule, io.Closer, error) {
		ofThePolicy = len(*storages)
		requireStoragesClosed(t, *storages)
		return direct(logger, dataDir, name)
	}

	barrier, closeBarrier, err := openDeviceBarrier(deviceBarrierCommand(t))
	require.ErrorIs(t, err, ErrDeviceBarrierUnsealFailed)
	assert.Nil(t, barrier)
	assert.Nil(t, closeBarrier)
	assert.Equal(t, 1, *opened)
	assert.Equal(t, 1, closed.closed)
	assert.Positive(t, ofThePolicy, "the policy attempt opened a storage")
	assert.Greater(t, len(*storages), ofThePolicy, "the direct attempt opened another")
	requireStoragesClosed(t, *storages)
}

func TestOpenDeviceLinkKeyStore_CloseReleasesTheStorage(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")
	t.Setenv("XKEY_BARRIER_PASSWORD", "correct-horse-battery-staple")
	countLinkKeyTPM(t)
	opened := recordDeviceBarrierStorage(t)

	// The second round opens the same directory at once.
	for range 2 {
		*opened = nil
		store, closeStore, err := openDeviceLinkKeyStore(deviceBarrierCommand(t))
		require.NoError(t, err)
		_, err = store.Barrier.Encrypt([]byte("data"))
		require.NoError(t, err)
		require.NotEmpty(t, *opened)
		_, err = (*opened)[len(*opened)-1].Exists(t.Context(), "any")
		require.NoError(t, err, "the barrier still needs its storage")

		closeStore()
		closeStore()
		for _, storage := range *opened {
			_, err = storage.Exists(t.Context(), "any")
			require.Error(t, err, "the storage is closed")
		}
	}
}

func TestResolveDeviceBarrierPassword_StdinWinsOverEnv(t *testing.T) {
	t.Setenv("XKEY_BARRIER_PASSWORD", "from-env")
	stubStdin(t, []byte("from-stdin\r\n"), nil)
	cmd := deviceBarrierCommand(t)
	require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))

	password, err := resolveDeviceBarrierPassword(cmd)
	require.NoError(t, err)
	assert.Equal(t, "from-stdin", password)
}

func TestResolveDeviceBarrierPassword_EmptyStdinRefuses(t *testing.T) {
	stubStdin(t, []byte("\n"), nil)
	cmd := deviceBarrierCommand(t)
	require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))

	_, err := resolveDeviceBarrierPassword(cmd)
	require.ErrorIs(t, err, ErrBarrierPasswordStdinEmpty)
}

func TestResolveDeviceBarrierPassword_FileUsesTrimmedFirstLine(t *testing.T) {
	t.Setenv("XKEY_BARRIER_PASSWORD", "from-env")
	path := filepath.Join(t.TempDir(), "barrier-password")
	require.NoError(t, os.WriteFile(path, []byte("  from-file  \nsecond line\n"), 0o600))
	cmd := deviceBarrierCommand(t)
	require.NoError(t, cmd.Flags().Set("barrier-password-file", path))

	password, err := resolveDeviceBarrierPassword(cmd)
	require.NoError(t, err)
	assert.Equal(t, "from-file", password)
}

func TestResolveDeviceBarrierPassword_MissingFileRefuses(t *testing.T) {
	cmd := deviceBarrierCommand(t)
	require.NoError(t, cmd.Flags().Set("barrier-password-file", filepath.Join(t.TempDir(), "absent")))

	_, err := resolveDeviceBarrierPassword(cmd)
	require.ErrorIs(t, err, ErrDeviceBarrierUnsealFailed)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestResolveDeviceBarrierPassword_CommandWithoutFlagsRefuses(t *testing.T) {
	_, err := resolveDeviceBarrierPassword(&cobra.Command{Use: "bare"})
	require.ErrorIs(t, err, ErrPINInputFlagsMissing)
}

func TestOpenDeviceBarrierWithPassword_NotInitializedRefuses(t *testing.T) {
	isolateDeviceBarrierHome(t)

	_, _, err := openDeviceBarrierWithPassword("whatever")

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDeviceBarrierNotInitialized)
}

func TestOpenDeviceBarrierWithPassword_RoundTripsASealedValue(t *testing.T) {
	isolateDeviceBarrierHome(t)
	initDeviceBarrier(t, "correct-horse-battery-staple")

	barrier, closeBarrier, err := openDeviceBarrierWithPassword("correct-horse-battery-staple")
	require.NoError(t, err)
	defer closeBarrier()

	priv := []byte("a 32-byte-ish private scalar!!!")
	sealed, err := pairing.SealLocalNoiseKey(barrier, priv)
	require.NoError(t, err)

	buf, err := pairing.UnsealLocalNoiseKey(barrier, sealed)
	require.NoError(t, err)
	defer buf.Destroy()
	require.NoError(t, buf.WithBytes(func(b []byte) error {
		assert.Equal(t, priv, b)
		return nil
	}))
}

// attestDeviceCommand and listenCommand return bare commands carrying the
// same flags the real deviceAttestDeviceCmd/deviceListenCmd register in
// init(), so runDeviceAttestDevice/runDeviceListen can be driven directly
// without touching the package-level singletons another test may have
// flags set on.

func listenCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "listen"}
	cmd.Flags().String("device", "", "")
	cmd.Flags().String("name", "", "")
	cmd.Flags().Duration("timeout", 0, "")
	cmd.Flags().String("attestation-mode", "auto", "")
	cmd.Flags().String("tpm-device", "", "")
	cmd.Flags().Bool("tpm-enrollment", false, "")
	cmd.Flags().String("tpm-pcr-bank", "", "")
	cmd.Flags().Bool("allow-sync", false, "")
	addSOPINFlags(cmd)
	addDeviceBarrierFlags(cmd)
	return cmd
}
