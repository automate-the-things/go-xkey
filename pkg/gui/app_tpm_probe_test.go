package gui

import (
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	tpm2lib "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// presetTPMConfig consumes the App's one-time TPM config load so getTPM
// probes exactly cfg, independent of any TPM config on the test host.
func presetTPMConfig(app *App, cfg xkmssdk.TPMConfig) {
	app.tpmConfigOnce.Do(func() {
		app.tpmCachedConfig = cfg
	})
}

// TestApp_GetTPM_DeviceUnopenable_ReturnsNilAndRetries verifies that a
// device path that exists but cannot be opened as a TPM yields no TPM,
// releases the storage factory it created, and is not cached as unavailable:
// the path is present, so a later call re-probes it.
func TestApp_GetTPM_DeviceUnopenable_ReturnsNilAndRetries(t *testing.T) {
	cfg := xkmssdk.DefaultTPMConfig
	cfg.UseSimulator = false
	cfg.Device = t.TempDir() // a directory: os.Stat succeeds, opening it read-write fails

	for _, dataDir := range []string{"", t.TempDir()} {
		app := &App{log: lifecycleTestLogger(), newTPM: xkmssdk.NewTPM2, dataDir: dataDir}
		presetTPMConfig(app, cfg)

		assert.Nil(t, app.getTPM(), "dataDir=%q", dataDir)
		assert.Nil(t, app.tpmInstance)
		assert.Nil(t, app.tpmStorageFactory, "the storage factory must be closed and dropped on open failure")
		assert.False(t, app.tpmUnavailable, "a present device must be re-probed, not cached as unavailable")

		assert.Nil(t, app.getTPM(), "the retry fails the same way")
	}
}

// copyOf returns a pointer to a copy of *p, or nil when p is nil.
func copyOf[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// copyTPMKeyBlocks returns cfg with key blocks, algorithm parameters and
// lists of its own, so that a later write through one of cfg's pointers or
// slices does not reach the copy. A secret is sealed in memory of its own and
// has no copy, so cfg must hold none.
func copyTPMKeyBlocks(t *testing.T, cfg xkmssdk.TPMConfig) xkmssdk.TPMConfig {
	t.Helper()
	require.NotNil(t, cfg.EK)
	require.NotNil(t, cfg.SSRK)
	require.NotNil(t, cfg.PlatformSRK)
	require.NotNil(t, cfg.IAK)
	require.NotNil(t, cfg.IDevID)
	require.NotNil(t, cfg.LAK)
	for _, secret := range []*xkmssdk.SecretValue{
		cfg.LockoutAuth, cfg.EK.HierarchyAuth, cfg.EK.Password, cfg.SSRK.HierarchyAuth,
		cfg.SSRK.Password, cfg.IAK.Password, cfg.IDevID.Password, cfg.LAK.Password,
	} {
		require.Nil(t, secret)
	}
	require.Nil(t, cfg.Tracker)

	cfg.EK, cfg.SSRK, cfg.PlatformSRK = copyOf(cfg.EK), copyOf(cfg.SSRK), copyOf(cfg.PlatformSRK)
	cfg.IAK, cfg.IDevID, cfg.LAK = copyOf(cfg.IAK), copyOf(cfg.IDevID), copyOf(cfg.LAK)
	cfg.EK.RSAConfig, cfg.EK.ECCConfig = copyOf(cfg.EK.RSAConfig), copyOf(cfg.EK.ECCConfig)
	cfg.SSRK.RSAConfig, cfg.SSRK.ECCConfig = copyOf(cfg.SSRK.RSAConfig), copyOf(cfg.SSRK.ECCConfig)
	cfg.IAK.RSAConfig, cfg.IAK.ECCConfig = copyOf(cfg.IAK.RSAConfig), copyOf(cfg.IAK.ECCConfig)
	cfg.IDevID.RSAConfig, cfg.IDevID.ECCConfig = copyOf(cfg.IDevID.RSAConfig), copyOf(cfg.IDevID.ECCConfig)
	cfg.LAK.RSAConfig, cfg.LAK.ECCConfig = copyOf(cfg.LAK.RSAConfig), copyOf(cfg.LAK.ECCConfig)
	cfg.PlatformPCRs = slices.Clone(cfg.PlatformPCRs)
	cfg.GoldenPCRs = slices.Clone(cfg.GoldenPCRs)
	cfg.FileIntegrity = slices.Clone(cfg.FileIntegrity)
	return cfg
}

// TestApp_GetTPM_PinsOpenedConfiguration verifies that, on a device where the
// probe finds no EK, getTPM opens the TPM with the configuration it cached:
// go-xkms's defaults when there is no config file.
func TestApp_GetTPM_PinsOpenedConfiguration(t *testing.T) {
	loaded, err := loadTPMConfigFrom(lifecycleTestLogger(), filepath.Join(t.TempDir(), "xkey.yaml"), xkmssdk.DefaultTPMConfig)
	require.NoError(t, err)
	cfg := copyTPMKeyBlocks(t, loaded)
	cfg.Device = "/dev/null" // opens, and answers no ReadPublic
	want := copyTPMKeyBlocks(t, cfg)

	var opened []xkmssdk.TPMConfig
	tpm := &closingTPM{}
	app := &App{
		log:    lifecycleTestLogger(),
		config: DefaultGUIConfig(),
		newTPM: func(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			opened = append(opened, copyTPMKeyBlocks(t, *params.Config))
			// An unprovisioned TPM: getTPM returns it and asks it nothing.
			return tpm, xkmssdk.ErrTPMNotInitialized
		},
	}
	presetTPMConfig(app, cfg)
	t.Cleanup(func() {
		if app.tpmStorageFactory != nil {
			assert.NoError(t, app.tpmStorageFactory.Close())
		}
	})

	assert.Same(t, tpm, app.getTPM())
	require.Len(t, opened, 1)
	assert.Equal(t, want, opened[0])

	assert.Equal(t, uint32(0x81010001), opened[0].EK.Handle)
	assert.Equal(t, "RSA", opened[0].EK.KeyAlgorithm)
	assert.Equal(t, uint32(0x81020001), opened[0].IAK.Handle)
	assert.Equal(t, uint32(0x81020002), opened[0].LAK.Handle)
	assert.Equal(t, "ECDSA", opened[0].LAK.KeyAlgorithm)
}

// TestDetectEKHandle_DeviceNeverAnswers verifies that a device which opens
// but answers no ReadPublic reports no standard EK handle.
func TestDetectEKHandle_DeviceNeverAnswers(t *testing.T) {
	// /dev/null accepts every command and returns EOF to every read.
	assert.Zero(t, detectEKHandle(lifecycleTestLogger(), "/dev/null"))
}

// listenAdjacentLoopbackPorts listens on a free loopback port and the one
// above it, the command and platform ports of a TPM address, until cleanup.
func listenAdjacentLoopbackPorts(t *testing.T) (command, platform net.Listener) {
	t.Helper()
	for range 64 {
		first, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := first.Addr().(*net.TCPAddr).Port
		second, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port+1)))
		if err != nil {
			require.NoError(t, first.Close())
			continue
		}
		t.Cleanup(func() {
			assert.NoError(t, first.Close())
			assert.NoError(t, second.Close())
		})
		return first, second
	}
	t.Fatal("no two adjacent free loopback ports")
	return nil, nil
}

// tpmRCHandle is the TPM response TPM_RC_HANDLE.
var tpmRCHandle = []byte{0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x8b}

// serveKeylessTPM answers every TPM command on l with TPM_RC_HANDLE, as a
// TPM without a key at the handle answers ReadPublic.
func serveKeylessTPM(l net.Listener) {
	serveTPM(l, func([]byte) []byte { return tpmRCHandle })
}

// serveECCEKTPM answers every TPM command on l as a TPM whose only key is an
// ECC P-256 EK at 0x81010002 answers ReadPublic.
func serveECCEKTPM(l net.Listener) {
	body := tpm2lib.Marshal(tpm2lib.New2B(tpm2lib.ECCEKTemplate))
	body = append(body, 0, 0, 0, 0) // empty name and qualified name
	found := binary.BigEndian.AppendUint32([]byte{0x80, 0x01}, uint32(10+len(body)))
	found = append(found, 0, 0, 0, 0) // TPM_RC_SUCCESS
	found = append(found, body...)
	serveTPM(l, func(command []byte) []byte {
		// The handle follows the 10-byte command header.
		if len(command) >= 14 && binary.BigEndian.Uint32(command[10:]) == 0x81010002 {
			return found
		}
		return tpmRCHandle
	})
}

// serveTPM answers every TPM command on l with what answer returns for it.
func serveTPM(l net.Listener, answer func(command []byte) []byte) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			for {
				// uint32 command, uint8 locality, uint32 length, then the TPM command.
				var header [9]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				command, err := io.ReadAll(io.LimitReader(conn, int64(binary.BigEndian.Uint32(header[5:]))))
				if err != nil {
					return
				}
				response := answer(command)
				framed := binary.BigEndian.AppendUint32(nil, uint32(len(response)))
				framed = append(framed, response...)
				framed = append(framed, 0, 0, 0, 0) // transport result
				if _, err := conn.Write(framed); err != nil {
					return
				}
			}
		}()
	}
}

// newAddressTPMApp is an App configured with device whose TPM constructor
// records the config it gets and returns tpm.
func newAddressTPMApp(t *testing.T, device string, tpm xkmssdk.TrustedPlatformModule) (*App, *[]xkmssdk.TPMConfig) {
	t.Helper()
	var opened []xkmssdk.TPMConfig
	app := &App{
		log:     lifecycleTestLogger(),
		config:  DefaultGUIConfig(),
		dataDir: t.TempDir(),
		newTPM: func(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			opened = append(opened, *params.Config)
			return tpm, nil
		},
	}
	presetTPMConfig(app, xkmssdk.TPMConfig{Device: device})
	t.Cleanup(func() {
		if app.tpmStorageFactory != nil {
			assert.NoError(t, app.tpmStorageFactory.Close())
		}
	})
	return app, &opened
}

// TestApp_GetTPM_AddressReachesConstructor verifies that a TPM at a
// tcp://host:port address skips the device file check and is opened by its
// address, never through the simulator or a device path.
func TestApp_GetTPM_AddressReachesConstructor(t *testing.T) {
	command, _ := listenAdjacentLoopbackPorts(t)
	go serveKeylessTPM(command)
	address := command.Addr().String()
	tpm := &closingTPM{}
	app, opened := newAddressTPMApp(t, "tcp://"+address, tpm)

	assert.Same(t, tpm, app.getTPM())
	require.Len(t, *opened, 1)
	assert.Equal(t, address, (*opened)[0].CommandAddress)
	assert.Empty(t, (*opened)[0].Device)
	assert.False(t, (*opened)[0].UseSimulator)
	assert.False(t, app.tpmUnavailable)
}

// TestApp_GetTPM_DetectedECCEKReachesConstructor verifies that, when the
// probe finds the ECC EK, getTPM opens the TPM with that EK in place of the
// RSA one its configuration names.
func TestApp_GetTPM_DetectedECCEKReachesConstructor(t *testing.T) {
	command, _ := listenAdjacentLoopbackPorts(t)
	go serveECCEKTPM(command)

	cfg := copyTPMKeyBlocks(t, xkmssdk.DefaultTPMConfig)
	cfg.UseSimulator = false
	cfg.Device = "tcp://" + command.Addr().String()
	require.Equal(t, uint32(0x81010001), cfg.EK.Handle)
	require.NotNil(t, cfg.EK.RSAConfig)

	var opened []xkmssdk.TPMConfig
	tpm := &closingTPM{}
	app := &App{
		log:    lifecycleTestLogger(),
		config: DefaultGUIConfig(),
		newTPM: func(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			opened = append(opened, copyTPMKeyBlocks(t, *params.Config))
			// An unprovisioned TPM: getTPM returns it and asks it nothing.
			return tpm, xkmssdk.ErrTPMNotInitialized
		},
	}
	presetTPMConfig(app, cfg)
	t.Cleanup(func() {
		if app.tpmStorageFactory != nil {
			assert.NoError(t, app.tpmStorageFactory.Close())
		}
	})

	assert.Same(t, tpm, app.getTPM())
	require.Len(t, opened, 1)
	ek := opened[0].EK
	assert.Equal(t, uint32(0x81010002), ek.Handle)
	assert.Equal(t, "ECDSA", ek.KeyAlgorithm)
	assert.Equal(t, &xkmssdk.ECCConfig{Curve: "P-256"}, ek.ECCConfig)
	assert.Equal(t, uint32(0x01C0000A), ek.CertHandle)
	assert.Nil(t, ek.RSAConfig)
}

// TestApp_GetTPM_NoTPM verifies that an address nobody listens on, a
// malformed address, an address without tcp:// and a missing path all give
// no TPM: no panic, and the constructor is never reached.
func TestApp_GetTPM_NoTPM(t *testing.T) {
	for name, device := range map[string]string{
		"unreachable address":  "tcp://" + closedLoopbackAddress(t),
		"address without port": "tcp://127.0.0.1",
		"port out of range":    "tcp://127.0.0.1:65536",
		"scheme only":          "tcp://",
		"no scheme":            "127.0.0.1:2321",
		"missing path":         filepath.Join(t.TempDir(), "tpmrm0"),
	} {
		t.Run(name, func(t *testing.T) {
			app, opened := newAddressTPMApp(t, device, &closingTPM{})

			assert.NotPanics(t, func() { assert.Nil(t, app.getTPM()) })
			assert.Empty(t, *opened)
			assert.True(t, app.tpmUnavailable)
			assert.Nil(t, app.tpmStorageFactory)
		})
	}
}

// closedLoopbackAddress returns a loopback address that was just closed.
func closedLoopbackAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, l.Close())
	return l.Addr().String()
}

// TestProbeTPMAddress_SilentPeerTimesOut verifies that a peer that accepts
// the connection and never answers ends the probe at its time limit.
func TestProbeTPMAddress_SilentPeerTimesOut(t *testing.T) {
	command, _ := listenAdjacentLoopbackPorts(t) // the backlog accepts, nobody answers

	start := time.Now()
	_, err := probeTPMAddress(lifecycleTestLogger(), command.Addr().String(), 200*time.Millisecond)

	assert.ErrorIs(t, err, errTPMAddressTimeout)
	assert.Less(t, time.Since(start), tpmAddressProbeTimeout)
}

// TestSetupWizardProbe_TPMAddress verifies that the setup wizard's
// environment probe reports the TPM at a reachable address, which has no
// device file, and none at an unreachable one.
// addressTPM is an open TPM that names its device and answers nothing else.
type addressTPM struct {
	closingTPM
	device string
}

func (a *addressTPM) Device() string { return a.device }

func (a *addressTPM) FixedProperties() (*xkmssdk.PropertiesFixed, error) {
	return nil, xkmssdk.ErrTPMNotInitialized
}

func TestSetupWizardProbe_TPMAddress(t *testing.T) {
	command, _ := listenAdjacentLoopbackPorts(t)
	go serveKeylessTPM(command)

	for device, want := range map[string]bool{
		"tcp://" + command.Addr().String():  true,
		"tcp://" + closedLoopbackAddress(t): false,
	} {
		app, _ := newAddressTPMApp(t, device, &addressTPM{device: device})
		tpmSvc := services.NewTPMService()
		tpmSvc.SetDevicePath(device)
		tpmSvc.SetTPMAccessor(services.NewTPMAccessor(app.getTPM))
		wizard, err := services.NewSetupWizardService(&services.PINService{})
		require.NoError(t, err)
		wizard.SetTPMService(tpmSvc)

		probe, err := wizard.ProbeEnvironment()
		require.NoError(t, err)
		assert.Equal(t, want, probe.TPMAvailable, device)
		assert.Equal(t, want, probe.TPMDeviceExists, device)
	}
}

// TestSetTPMDevice verifies which field a device goes to, that the other one
// is cleared, and that an open TPM at an address is named by that address.
func TestSetTPMDevice(t *testing.T) {
	for device, want := range map[string]xkmssdk.TPMConfig{
		"/dev/tpmrm0":          {Device: "/dev/tpmrm0"},
		"/run/swtpm.sock":      {Device: "/run/swtpm.sock"},
		"127.0.0.1:2321":       {Device: "127.0.0.1:2321"},
		"tcp://":               {Device: "tcp://"},
		"tcp://127.0.0.1:2321": {CommandAddress: "127.0.0.1:2321"},
	} {
		cfg := xkmssdk.TPMConfig{Device: "/dev/old", CommandAddress: "old:1"}
		SetTPMDevice(&cfg, device)
		assert.Equal(t, want, cfg, device)

		NameTPMAddress(&cfg)
		assert.Equal(t, device, cfg.Device)
	}
}
