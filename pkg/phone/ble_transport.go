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

package phone

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automate-the-things/go-xkey/internal/lifecycle"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"tinygo.org/x/bluetooth"
)

// BLE Service and Characteristic UUIDs for xKey.
var (
	// XKeyServiceUUID is the primary service UUID for xKey phone communication.
	XKeyServiceUUID = bluetooth.NewUUID([16]byte{
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0,
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0,
	})

	// ControlPointUUID is the characteristic for sending commands to the phone.
	ControlPointUUID = bluetooth.NewUUID([16]byte{
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0,
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0x00, 0x01,
	})

	// ResponseUUID is the characteristic for receiving responses from the phone.
	ResponseUUID = bluetooth.NewUUID([16]byte{
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0,
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0x00, 0x02,
	})

	// StatusUUID is the characteristic for receiving status updates from the phone.
	StatusUUID = bluetooth.NewUUID([16]byte{
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0,
		0xf1, 0xd0, 0xf1, 0xd0, 0xf1, 0xd0, 0x00, 0x03,
	})
)

// Compile-time interface checks.
var (
	_ pairingproto.Transport = (*BLETransport)(nil)
	_ pairedPhoneScanner     = (*BLETransport)(nil)
	_ BLECapableTransport    = (*BLETransport)(nil)
)

// BLETransportConfig configures the BLE transport.
// bleCentral is the part of *bluetooth.Adapter the transport drives as a GATT
// client. It and the three interfaces below are interfaces for one reason:
// tinygo returns concrete Device, DeviceService and DeviceCharacteristic
// values that only a real adapter can produce, so the connect, discovery,
// notification and write paths were untestable without Bluetooth hardware,
// which CI does not have. The peripheral's advertiser seam exists for the
// same reason. tinygoCentral adapts the real adapter.
type bleCentral interface {
	Enable() error
	Scan(callback func(*bluetooth.Adapter, bluetooth.ScanResult)) error
	StopScan() error
	Connect(address bluetooth.Address) (bleDevice, error)
}

// bleDevice is the part of bluetooth.Device the transport uses.
type bleDevice interface {
	DiscoverServices(uuids []bluetooth.UUID) ([]bleService, error)
	Disconnect() error
}

// bleService is the part of bluetooth.DeviceService the transport uses.
type bleService interface {
	UUID() bluetooth.UUID
	DiscoverCharacteristics(uuids []bluetooth.UUID) ([]bleCharacteristic, error)
}

// bleCharacteristic is the part of bluetooth.DeviceCharacteristic the
// transport uses.
type bleCharacteristic interface {
	UUID() bluetooth.UUID
	WriteWithoutResponse(p []byte) (int, error)
	EnableNotifications(callback func(buf []byte)) error
}

// Compile-time checks that the tinygo types still fit the seams.
var (
	_ bleCentral        = tinygoCentral{}
	_ bleDevice         = tinygoDevice{}
	_ bleService        = tinygoService{}
	_ bleCharacteristic = (*bluetooth.DeviceCharacteristic)(nil)
)

// tinygoCentral adapts *bluetooth.Adapter to bleCentral.
type tinygoCentral struct {
	adapter *bluetooth.Adapter
}

func (c tinygoCentral) Enable() error {
	return c.adapter.Enable()
}

func (c tinygoCentral) Scan(callback func(*bluetooth.Adapter, bluetooth.ScanResult)) error {
	return c.adapter.Scan(callback)
}

func (c tinygoCentral) StopScan() error {
	return c.adapter.StopScan()
}

func (c tinygoCentral) Connect(address bluetooth.Address) (bleDevice, error) {
	device, err := c.adapter.Connect(address, bluetooth.ConnectionParams{})
	if err != nil {
		return nil, err
	}
	return tinygoDevice{device: device}, nil
}

// tinygoDevice adapts bluetooth.Device to bleDevice.
type tinygoDevice struct {
	device bluetooth.Device
}

func (d tinygoDevice) DiscoverServices(uuids []bluetooth.UUID) ([]bleService, error) {
	services, err := d.device.DiscoverServices(uuids)
	if err != nil {
		return nil, err
	}
	wrapped := make([]bleService, len(services))
	for i, svc := range services {
		wrapped[i] = tinygoService{service: svc}
	}
	return wrapped, nil
}

func (d tinygoDevice) Disconnect() error {
	return d.device.Disconnect()
}

// tinygoService adapts bluetooth.DeviceService to bleService.
type tinygoService struct {
	service bluetooth.DeviceService
}

func (s tinygoService) UUID() bluetooth.UUID {
	return s.service.UUID()
}

func (s tinygoService) DiscoverCharacteristics(uuids []bluetooth.UUID) ([]bleCharacteristic, error) {
	chars, err := s.service.DiscoverCharacteristics(uuids)
	if err != nil {
		return nil, err
	}
	wrapped := make([]bleCharacteristic, len(chars))
	for i := range chars {
		wrapped[i] = &chars[i]
	}
	return wrapped, nil
}

// runBluetoothctl runs bluetoothctl with args and returns its combined output.
func runBluetoothctl(args ...string) ([]byte, error) {
	return exec.Command("bluetoothctl", args...).CombinedOutput()
}

type BLETransportConfig struct {
	// DeviceAddress is the specific device address to connect to.
	// If empty, will scan for xKey service.
	DeviceAddress string

	// ScanTimeout is the duration to scan for devices.
	ScanTimeout time.Duration

	// ConnectTimeout is the timeout for establishing a connection.
	ConnectTimeout time.Duration

	// OperationTimeout is the timeout for individual operations.
	OperationTimeout time.Duration

	// MTU is the preferred Maximum Transmission Unit.
	MTU int

	// Logger is the structured logger for debug output.
	Logger *slog.Logger
}

// DefaultBLETransportConfig returns default configuration values.
func DefaultBLETransportConfig() *BLETransportConfig {
	return &BLETransportConfig{
		ScanTimeout:      ScanTimeout,
		ConnectTimeout:   ConnectTimeout,
		OperationTimeout: OperationTimeout,
		MTU:              DefaultMTU,
		Logger:           slog.Default(),
	}
}

// BLETransport manages BLE communication with the xKey phone app.
type BLETransport struct {
	cfg *BLETransportConfig
	log *slog.Logger

	mu      sync.RWMutex
	adapter bleCentral
	device  bleDevice
	service bleService

	controlChar  bleCharacteristic
	responseChar bleCharacteristic
	statusChar   bleCharacteristic

	// bluetoothctl runs the bluetoothctl CLI and returns its combined output;
	// sleep pauses between BlueZ operations. NewBLETransport sets them to the
	// real command and time.Sleep.
	bluetoothctl func(args ...string) ([]byte, error)
	sleep        func(time.Duration)

	fragmenter   *pairingproto.Fragmenter
	reassembler  *pairingproto.Reassembler
	responseChan chan []byte
	statusChan   chan []byte

	// done is closed exactly once, by Close, and never otherwise. Receivers
	// that block on responseChan/statusChan select on done as well so Close
	// wakes them up. responseChan and statusChan themselves are never closed:
	// notification handlers run on BlueZ goroutines and can keep delivering
	// after Close begins (see the connEpoch note above), and closing a
	// channel a concurrent goroutine might still send on is a send-after-close
	// panic waiting to happen. Leaving the channels open and gating consumers
	// on done avoids that race entirely.
	done chan struct{}

	connected        atomic.Bool
	closed           atomic.Bool
	connectedAddress atomic.Value // stores the actual connected address (string)

	// attemptAddress is the address of the newest connection attempt,
	// whether or not it reached a link. Removing the BlueZ entry of a failed
	// attempt goes by it: connectedAddress still names the previous phone
	// then, whose bond must stay. Guarded by mu.
	attemptAddress string

	// attemptUnconfirmed is set while the newest attempt goes to an address no
	// scan confirmed. Its BlueZ entry is kept whatever happens. Guarded by mu.
	attemptUnconfirmed bool

	// grantedTrust holds the addresses this transport marked trusted in
	// BlueZ that were not trusted before. Close restores them to untrusted,
	// except the one KeepTrust was called for: a connection is trusted before the app's
	// identity is checked, and a device that then fails that check (or a
	// pairing that is refused) must not stay trusted. The key is the trustKey of
	// the address, the value its spelling at the grant. Guarded by mu.
	grantedTrust map[string]string

	// connEpoch is incremented on each new connection. Notification callbacks
	// capture the epoch at registration time and discard notifications when the
	// epoch has advanced, preventing duplicate fragments from stale D-Bus signal
	// handlers that TinyGo/BlueZ fails to unregister on disconnect.
	connEpoch atomic.Uint64

	// writes counts the characteristic writes that are still running. Send
	// gives up on a blocked one, but BlueZ may carry it out later, so the next
	// connection waits for it, at most writeDrainTimeout. Guarded by writesMu.
	writesMu          sync.Mutex
	writes            lifecycle.Drain
	writeDrainTimeout time.Duration
}

// defaultWriteDrainTimeout bounds how long a new connection waits for the
// writes of the previous one. BlueZ ends them when it drops the link, which
// happened before; one that is still running after this is stuck.
const defaultWriteDrainTimeout = 3 * time.Second

// NewBLETransport creates a new BLE transport.
func NewBLETransport(cfg *BLETransportConfig) (*BLETransport, error) {
	return newBLETransport(cfg, tinygoCentral{adapter: bluetooth.DefaultAdapter}, runBluetoothctl)
}

// newBLETransport builds a transport over the given central and bluetoothctl
// runner. NewBLETransport passes the system adapter and the real CLI.
func newBLETransport(cfg *BLETransportConfig, adapter bleCentral, bluetoothctl func(args ...string) ([]byte, error)) (*BLETransport, error) {
	if cfg == nil {
		cfg = DefaultBLETransportConfig()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MTU < pairingproto.MinMTU {
		cfg.MTU = DefaultMTU
	}

	if err := adapter.Enable(); err != nil {
		return nil, ErrBLEUnavailable
	}

	return &BLETransport{
		cfg:          cfg,
		log:          cfg.Logger.With("component", "ble_transport"),
		adapter:      adapter,
		bluetoothctl: bluetoothctl,
		sleep:        time.Sleep,
		fragmenter:   pairingproto.NewFragmenter(cfg.MTU),
		reassembler:  pairingproto.NewReassembler(),
		responseChan: make(chan []byte, 16),
		statusChan:   make(chan []byte, 16),
		done:         make(chan struct{}),

		writeDrainTimeout: defaultWriteDrainTimeout,
	}, nil
}

// ScanResult represents a discovered BLE device.
type ScanResult struct {
	Address   string
	LocalName string
	RSSI      int16
}

// DisplayName returns a user-friendly name for the device.
// For xKey devices (identified by service UUID), it returns "xKey"
// with the last 4 characters of the address for disambiguation.
func (s ScanResult) DisplayName() string {
	if s.LocalName != "" {
		return s.LocalName
	}
	// No local name advertised - use xKey identifier with address suffix
	if len(s.Address) >= 5 {
		return "xKey (" + s.Address[len(s.Address)-5:] + ")"
	}
	return "xKey"
}

// Scan searches for xKey devices.
// If stopOnFirst is true, scanning stops immediately when a xKey device is found.
func (t *BLETransport) Scan(ctx context.Context) ([]ScanResult, error) {
	return t.ScanWithOptions(ctx, true) // Default: stop on first device found
}

// ScanAll searches for all xKey devices until timeout.
func (t *BLETransport) ScanAll(ctx context.Context) ([]ScanResult, error) {
	return t.ScanWithOptions(ctx, false)
}

// ScanUntil searches for all xKey devices until timeout, or until the one with
// address is found. With an empty address it does what ScanAll does.
func (t *BLETransport) ScanUntil(ctx context.Context, address string) ([]ScanResult, error) {
	return t.scan(ctx, func(device ScanResult) bool {
		return address != "" && strings.EqualFold(device.Address, address)
	})
}

// ScanWithOptions searches for xKey devices with configurable behavior.
func (t *BLETransport) ScanWithOptions(ctx context.Context, stopOnFirst bool) ([]ScanResult, error) {
	return t.scan(ctx, func(ScanResult) bool { return stopOnFirst })
}

// scan searches for xKey devices until timeout, or until stopAt reports true
// for a new device.
func (t *BLETransport) scan(ctx context.Context, stopAt func(ScanResult) bool) ([]ScanResult, error) {
	if t.adapter == nil {
		return nil, ErrBLEUnavailable
	}
	if t.closed.Load() {
		return nil, ErrBackendClosed
	}

	var devices []ScanResult
	var mu sync.Mutex
	found := make(chan struct{}, 1)
	scanErr := make(chan error, 1)

	// Use a fresh context for the scan timeout rather than inheriting the
	// parent context's deadline. This ensures each scan gets the full configured
	// scan window even during Connect() retries where the parent context may
	// have little time remaining. Parent cancellation is still forwarded.
	scanCtx, cancel := context.WithTimeout(context.Background(), t.cfg.ScanTimeout)
	defer cancel()

	// Forward parent context cancellation to the scan context
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-scanCtx.Done():
		}
	}()

	t.log.Debug("starting BLE scan", "timeout", t.cfg.ScanTimeout)

	// Start scan in goroutine because Scan() blocks until StopScan() is called
	go func() {
		err := t.adapter.Scan(func(adapter *bluetooth.Adapter, result bluetooth.ScanResult) {
			// Build list of all advertised service UUIDs for debugging
			var serviceUUIDs []string
			for _, uuid := range result.ServiceUUIDs() {
				serviceUUIDs = append(serviceUUIDs, uuid.String())
			}

			// Log ALL discovered devices for debugging
			t.log.Debug("discovered BLE device",
				"address", result.Address.String(),
				"name", result.LocalName(),
				"serviceUUIDs", serviceUUIDs,
				"expectedUUID", XKeyServiceUUID.String(),
				"hasXKeyService", result.HasServiceUUID(XKeyServiceUUID),
			)

			// NOTE: We no longer try to fix BlueZ cache during scanning.
			// Bonded devices may show cached SDP records instead of BLE services,
			// but removing them would break bonding. The phone app must be running
			// and advertising the xKey service for discovery to work.

			// Check if device advertises xKey service
			if result.HasServiceUUID(XKeyServiceUUID) {
				mu.Lock()
				// Check for duplicates (same address)
				known := slices.IndexFunc(devices, func(d ScanResult) bool {
					return d.Address == result.Address.String()
				})
				if known >= 0 {
					// The name often comes only with a later advertisement.
					if devices[known].LocalName == "" {
						devices[known].LocalName = result.LocalName()
					}
				} else {
					device := ScanResult{
						Address:   result.Address.String(),
						LocalName: result.LocalName(),
						RSSI:      result.RSSI,
					}
					devices = append(devices, device)
					t.log.Info("found xKey device",
						"address", device.Address,
						"name", device.LocalName,
					)
					// Signal that the scan can end. The send never blocks: one
					// pending signal is enough to stop the scan, and a blocked
					// callback would hold mu and leak the scan goroutine.
					if stopAt(device) {
						select {
						case found <- struct{}{}:
						default:
						}
					}
				}
				mu.Unlock()
			}
		})
		scanErr <- err
	}()

	// Wait for the device that ends the scan, context cancellation, or timeout
	select {
	case <-found:
		t.log.Debug("stopping scan - device found")
	case <-scanCtx.Done():
		t.log.Debug("scan timeout reached")
	case err := <-scanErr:
		// Scan returned early (error or adapter issue)
		if err != nil {
			t.log.Error("scan error", "error", err)
			return nil, ErrBLEUnavailable
		}
	}

	t.log.Debug("calling StopScan...")
	if err := t.adapter.StopScan(); err != nil {
		t.log.Warn("failed to stop scan", "error", err)
	}
	t.log.Debug("StopScan completed")

	// A callback may still run after the scan stopped.
	mu.Lock()
	defer mu.Unlock()
	t.log.Info("scan complete", "devicesFound", len(devices))
	return slices.Clone(devices), nil
}

// parseMACAddress parses a MAC address string into a bluetooth.Address.
func parseMACAddress(address string) (bluetooth.Address, error) {
	mac, err := bluetooth.ParseMAC(address)
	if err != nil {
		return bluetooth.Address{}, err
	}
	return bluetooth.Address{
		MACAddress: bluetooth.MACAddress{MAC: mac},
	}, nil
}

// Connect establishes a connection to a xKey device.
// The address parameter is the current advertising address (from scan).
// The bondedAddress parameter (optional) is ignored - device identity is verified via Noise handshake.
func (t *BLETransport) Connect(ctx context.Context, address string) error {
	return t.ConnectWithBondedAddress(ctx, address, "")
}

// ConnectWithBondedAddress connects to a device at the scanned address.
// The bondedAddress parameter is the saved address of the paired phone, which
// differs from address when Android has rotated its RPA. It is only logged:
// trust and recovery act on the scanned address alone.
// Device identity is verified via the Noise protocol handshake.
func (t *BLETransport) ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error {
	return t.connect(ctx, address, bondedAddress, false)
}

// ConnectUnconfirmed connects to the saved address of a phone that no scan
// found there. A failure disconnects the BlueZ entry of the address and never
// removes it, and so does a DisconnectAndRemove that follows.
func (t *BLETransport) ConnectUnconfirmed(ctx context.Context, address string) error {
	return t.connect(ctx, address, address, true)
}

// connect is ConnectWithBondedAddress, or with unconfirmed ConnectUnconfirmed.
func (t *BLETransport) connect(ctx context.Context, address, bondedAddress string, unconfirmed bool) error {
	if t.adapter == nil {
		return ErrBLEUnavailable
	}
	if t.closed.Load() {
		return ErrBackendClosed
	}
	if t.connected.Load() {
		return nil // Already connected
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Advance the connection epoch so that any stale notification handlers
	// from previous connections will discard their callbacks.
	epoch := t.connEpoch.Add(1)

	t.log.Debug("initiating BLE connection",
		"scanned_address", address,
		"bonded_address", bondedAddress,
		"conn_epoch", epoch)

	// No write of the previous connection may still be running: it could
	// reach the phone in the middle of the next handshake.
	t.attemptAddress = ""
	t.attemptUnconfirmed = unconfirmed
	if err := t.drainWrites(ctx); err != nil {
		return err
	}

	// Parse the scanned address
	addr, err := parseMACAddress(address)
	if err != nil {
		t.log.Error("failed to parse MAC address", "address", address, "error", err)
		return ErrDeviceNotFound
	}

	t.attemptAddress = address

	// The entry of the saved address is not touched when the phone advertises
	// another one: nothing ties the scanned device to it yet, and it may hold
	// the bond of the paired phone.
	if bondedAddress != "" && bondedAddress != address {
		t.log.Info("the scanned address is not the saved one (Android RPA rotation)",
			"saved_address", bondedAddress,
			"scanned_address", address)
	}

	// Trust the device BEFORE connecting to avoid pairing prompts.
	// For BLE, the pairing happens at the application level (Noise handshake).
	// The grant is provisional: Close takes it back unless the caller keeps
	// it with KeepTrust once the device proved who it is.
	if err := t.grantTrustLocked(address); err != nil {
		t.log.Warn("failed to trust BlueZ device", "address", address, "error", err)
	}
	t.sleep(100 * time.Millisecond)

	// Connect with retry logic and D-Bus error recovery
	const connectRetries = 3
	var device bleDevice
	var connectErr error

	for attempt := 1; attempt <= connectRetries; attempt++ {
		// Granting the trust takes a while, and the adapter knows no context.
		if err := endedContextError(ctx); err != nil {
			return err
		}
		t.log.Debug("connection attempt", "attempt", attempt, "address", address)

		device, connectErr = t.adapter.Connect(addr)
		if connectErr == nil {
			break // Success
		}

		// The recovery below removes BlueZ entries. An attempt whose context
		// ended is over, whatever the adapter reported, and removes nothing.
		if err := endedContextError(ctx); err != nil {
			t.log.Debug("connection attempt ended with its context",
				"address", address, "error", connectErr)
			return err
		}

		// Check if this is a BlueZ D-Bus stale object error
		isDBusError := isBlueZCacheError(connectErr)

		t.log.Warn("connection attempt failed",
			"attempt", attempt,
			"error", connectErr,
			"is_dbus_error", isDBusError)

		if isDBusError {
			// D-Bus stale object: the cached BlueZ object (often from classic BT
			// discovery) is broken. A remove + re-scan fixes this, but removing
			// also deletes a bond, so only an entry without one is removed.
			t.log.Info("BlueZ D-Bus stale object detected, clearing it for fresh discovery",
				"address", address)

			if stopErr := t.adapter.StopScan(); stopErr != nil {
				t.log.Warn("failed to stop scan", "error", stopErr)
			}
			if t.isDevicePaired(address) {
				t.log.Warn("the stale BlueZ entry holds a bond and is kept; "+
					"if connecting keeps failing, restart the bluetooth service",
					"address", address)
			}
			t.clearBlueZDevice(address)

			t.sleep(500 * time.Millisecond)

			// Return a specific error so the caller can re-scan
			return ErrDBusStaleObject
		}

		// Non D-Bus error: retry with standard cleanup
		if attempt < connectRetries {
			if stopErr := t.adapter.StopScan(); stopErr != nil {
				t.log.Warn("failed to stop scan", "error", stopErr)
			}
			t.refreshBlueZDevice(address)
			if err := endedContextError(ctx); err != nil {
				return err
			}
			if err := t.grantTrustLocked(address); err != nil {
				t.log.Warn("failed to trust BlueZ device", "address", address, "error", err)
			}
			t.sleep(300 * time.Millisecond)
		}
	}

	if connectErr != nil {
		t.log.Error("all connection attempts failed", "error", connectErr)
		if unconfirmed {
			// The caller's Disconnect finds no link and leaves BlueZ alone.
			t.clearBlueZDevice(address)
		}
		return ErrConnectionFailed
	}

	// Store the actual connected address
	t.connectedAddress.Store(address)

	t.log.Debug("connected, discovering services", "address", address)

	// Discover services with retry logic (BlueZ may cache stale data)
	const maxRetries = 3
	const retryDelay = 500 * time.Millisecond

	var xkeyService bleService
	var foundService bool

	for attempt := 1; attempt <= maxRetries; attempt++ {
		t.log.Debug("service discovery attempt", "attempt", attempt, "maxRetries", maxRetries)

		// First try direct discovery of the xKey service (more reliable on some adapters)
		if attempt == 1 {
			directServices, err := device.DiscoverServices([]bluetooth.UUID{XKeyServiceUUID})
			if err == nil && len(directServices) > 0 {
				for _, svc := range directServices {
					if svc.UUID() == XKeyServiceUUID {
						xkeyService = svc
						foundService = true
						t.log.Info("found xKey service via direct discovery")
						break
					}
				}
			}
			if foundService {
				break
			}
			t.log.Debug("direct service discovery failed, trying full discovery")
		}

		// Discover ALL services (fallback for adapters that don't support filtering)
		allServices, err := device.DiscoverServices(nil)
		if err != nil {
			t.log.Error("failed to discover services", "address", address, "error", err, "attempt", attempt)
			if attempt == maxRetries {
				if disconnectErr := device.Disconnect(); disconnectErr != nil {
					t.log.Warn("failed to disconnect after service discovery failure", "address", address, "error", disconnectErr)
				}
				return ErrServiceNotFound
			}
			t.sleep(retryDelay)
			continue
		}

		t.log.Info("discovered services", "count", len(allServices), "attempt", attempt)
		for _, svc := range allServices {
			t.log.Info("found service", "uuid", svc.UUID().String())
		}

		// Find our xKey service
		for _, svc := range allServices {
			if svc.UUID() == XKeyServiceUUID {
				xkeyService = svc
				foundService = true
				break
			}
		}

		if foundService {
			break
		}

		if attempt < maxRetries {
			t.log.Debug("xKey service not found, retrying after delay",
				"attempt", attempt,
				"retryDelay", retryDelay,
				"expected", XKeyServiceUUID.String())
			t.sleep(retryDelay)
		}
	}

	if !foundService {
		t.log.Error("no xKey service found after retries",
			"address", address,
			"expected", XKeyServiceUUID.String(),
			"maxRetries", maxRetries,
			"hint", "Try: 1) Restart xKey app on phone, 2) Toggle Bluetooth off/on, 3) Run 'bluetoothctl remove "+address+"' to clear cache")
		if disconnectErr := device.Disconnect(); disconnectErr != nil {
			t.log.Warn("failed to disconnect after missing xKey service", "address", address, "error", disconnectErr)
		}
		return ErrServiceNotFound
	}

	t.log.Debug("found xKey service, discovering characteristics", "address", address)

	// Get characteristics
	chars, err := xkeyService.DiscoverCharacteristics([]bluetooth.UUID{
		ControlPointUUID,
		ResponseUUID,
		StatusUUID,
	})
	if err != nil {
		t.log.Error("failed to discover characteristics", "address", address, "error", err)
		if disconnectErr := device.Disconnect(); disconnectErr != nil {
			t.log.Warn("failed to disconnect after characteristic discovery failure", "address", address, "error", disconnectErr)
		}
		return ErrCharacteristicNotFound
	}

	t.log.Debug("discovered characteristics", "address", address, "charCount", len(chars))

	// Find each characteristic
	var controlChar, responseChar, statusChar bleCharacteristic
	for _, char := range chars {
		switch char.UUID() {
		case ControlPointUUID:
			controlChar = char
			t.log.Debug("found ControlPoint characteristic")
		case ResponseUUID:
			responseChar = char
			t.log.Debug("found Response characteristic")
		case StatusUUID:
			statusChar = char
			t.log.Debug("found Status characteristic")
		}
	}

	if controlChar == nil || responseChar == nil {
		t.log.Error("missing required characteristics",
			"hasControl", controlChar != nil,
			"hasResponse", responseChar != nil)
		if disconnectErr := device.Disconnect(); disconnectErr != nil {
			t.log.Warn("failed to disconnect after missing characteristics", "address", address, "error", disconnectErr)
		}
		return ErrCharacteristicNotFound
	}

	t.log.Debug("enabling response notifications", "conn_epoch", epoch)

	// Subscribe to response notifications.
	// Capture the current epoch so stale handlers from previous connections
	// (which TinyGo/BlueZ leaks via persistent D-Bus signal matches) silently
	// discard their callbacks instead of feeding duplicate fragments into the
	// reassembler.
	if err := responseChar.EnableNotifications(func(data []byte) {
		if t.connEpoch.Load() != epoch {
			return // stale notification from previous connection
		}
		t.handleResponseNotification(data)
	}); err != nil {
		t.log.Error("failed to enable response notifications", "error", err)
		if disconnectErr := device.Disconnect(); disconnectErr != nil {
			t.log.Warn("failed to disconnect after response notification failure", "address", address, "error", disconnectErr)
		}
		return ErrCharacteristicNotFound
	}

	// Subscribe to status notifications if available. Best-effort: status
	// updates are a bonus feature, so a failure here does not abort the
	// connection the way a response notification failure does above.
	if statusChar != nil {
		t.log.Debug("enabling status notifications", "conn_epoch", epoch)
		if err := statusChar.EnableNotifications(func(data []byte) {
			if t.connEpoch.Load() != epoch {
				return // stale notification from previous connection
			}
			t.handleStatusNotification(data)
		}); err != nil {
			t.log.Warn("failed to enable status notifications", "address", address, "error", err)
		}
	}

	t.device = device
	t.service = xkeyService
	t.controlChar = controlChar
	t.responseChar = responseChar
	t.statusChar = statusChar
	t.connected.Store(true)

	t.log.Info("connected to xKey device", "address", address)

	// Check context cancellation
	select {
	case <-ctx.Done():
		if disconnectErr := t.disconnectLocked(false); disconnectErr != nil {
			t.log.Warn("failed to disconnect after context cancellation", "address", address, "error", disconnectErr)
		}
		return errors.Join(ErrTimeout, ctx.Err())
	default:
	}

	return nil
}

// handleResponseNotification processes incoming response fragments.
func (t *BLETransport) handleResponseNotification(data []byte) {
	if t.closed.Load() {
		return // transport closed, nothing left to deliver to
	}

	t.log.Debug("BLE notification received",
		"raw_size", len(data),
		"raw_hex", fmt.Sprintf("%x", data[:min(len(data), 32)]),
	)

	frag, err := pairingproto.DecodeFragment(data)
	if err != nil {
		t.log.Warn("invalid response fragment",
			"error", err,
			"raw_size", len(data),
			"raw_hex", fmt.Sprintf("%x", data),
		)
		return
	}

	t.log.Debug("fragment decoded",
		"flags", frag.Flags,
		"seq", frag.Sequence,
		"total", frag.Total,
		"length", frag.Length,
		"payload_size", len(frag.Payload),
	)

	complete, err := t.reassembler.AddFragment(frag)
	if err != nil {
		t.log.Warn("fragment reassembly error", "error", err)
		t.reassembler.Reset()
		return
	}

	if complete {
		message, err := t.reassembler.Assemble()
		if err != nil {
			t.log.Warn("message assembly error", "error", err)
		} else {
			t.log.Debug("message reassembled", "size", len(message))
			select {
			case t.responseChan <- message:
			default:
				t.log.Warn("response channel full, dropping message")
			}
		}
		t.reassembler.Reset()
	}
}

// handleStatusNotification processes incoming status updates.
func (t *BLETransport) handleStatusNotification(data []byte) {
	if t.closed.Load() {
		return // transport closed, nothing left to deliver to
	}
	select {
	case t.statusChan <- data:
	default:
		t.log.Warn("status channel full, dropping message")
	}
}

// Send transmits a message to the connected phone.
func (t *BLETransport) Send(ctx context.Context, message []byte) error {
	if t.adapter == nil {
		return ErrBLEUnavailable
	}
	if t.closed.Load() {
		return ErrBackendClosed
	}
	// Read before the connected check: the message belongs to the connection
	// that is up now, not to one that replaces it while this call waits.
	epoch := t.connEpoch.Load()
	if !t.connected.Load() {
		return ErrNotConnected
	}

	t.mu.RLock()
	controlChar := t.controlChar
	t.mu.RUnlock()

	t.log.Debug("Send starting", "message_len", len(message))

	// Fragment the message
	fragments, err := t.fragmenter.Fragment(message)
	if err != nil {
		t.log.Error("failed to fragment message", "error", err)
		return err
	}
	t.log.Debug("message fragmented", "fragment_count", len(fragments))

	// Send each fragment with a per-write timeout.
	// TinyGo's BLE writes go through BlueZ D-Bus and can block indefinitely
	// if the underlying BLE connection has issues (e.g., stale D-Bus state).
	const writeTimeout = 10 * time.Second

	for i, frag := range fragments {
		select {
		case <-ctx.Done():
			t.log.Error("context cancelled during send", "fragment", i)
			return ErrTimeout
		default:
		}

		t.log.Debug("writing fragment", "index", i, "size", len(frag))

		type writeResult struct {
			err error
		}
		resultCh := make(chan writeResult, 1)

		if !t.beginWrite(epoch) {
			t.log.Error("the connection ended during send", "fragment", i)
			return ErrNotConnected
		}
		go func() {
			defer t.endWrite()
			_, err := controlChar.WriteWithoutResponse(frag)
			resultCh <- writeResult{err: err}
		}()

		select {
		case res := <-resultCh:
			if res.err != nil {
				t.log.Error("failed to write fragment", "error", res.err, "index", i)
				return ErrConnectionFailed
			}
		case <-time.After(writeTimeout):
			t.log.Error("BLE write timed out", "index", i, "timeout", writeTimeout)
			return ErrConnectionFailed
		case <-ctx.Done():
			t.log.Error("context cancelled during write", "fragment", i)
			return ErrTimeout
		}

		t.log.Debug("fragment written successfully", "index", i)
	}

	t.log.Debug("Send completed", "fragments_sent", len(fragments))
	return nil
}

// beginWrite counts a characteristic write on the connection epoch as
// running, until endWrite. It reports false when that connection is over.
func (t *BLETransport) beginWrite(epoch uint64) bool {
	t.writesMu.Lock()
	defer t.writesMu.Unlock()

	if !t.connected.Load() || t.connEpoch.Load() != epoch {
		return false
	}
	t.writes.Add()
	return true
}

// endWrite retires a write beginWrite counted.
func (t *BLETransport) endWrite() {
	t.writesMu.Lock()
	defer t.writesMu.Unlock()
	t.writes.Done()
}

// drainWrites waits until no write of an earlier connection is running, for
// writeDrainTimeout or until ctx is done. It returns an error when ctx is done,
// also when no write is left. The caller must have advanced connEpoch, so that
// no further write starts.
func (t *BLETransport) drainWrites(ctx context.Context) error {
	t.writesMu.Lock()
	inFlight := t.writes.InFlight()
	t.writesMu.Unlock()
	if inFlight == 0 {
		return endedContextError(ctx)
	}

	// The wait cannot be interrupted. When ctx ends first it goes on by
	// itself, for the rest of the timeout at most.
	timeout := t.writeDrainTimeout
	drained := make(chan bool, 1)
	go func() {
		t.writesMu.Lock()
		defer t.writesMu.Unlock()
		drained <- t.writes.Wait(&t.writesMu, timeout)
	}()

	select {
	case ok := <-drained:
		if !ok {
			t.log.Error("cannot reconnect: a Bluetooth write of the previous connection is still running; "+
				"if this persists, restart the bluetooth service", "in_flight", inFlight)
			return ErrConnectionFailed
		}
	case <-ctx.Done():
		t.log.Debug("connect ended while a write of the previous connection was still running",
			"in_flight", inFlight)
	}
	return endedContextError(ctx)
}

// endedContextError returns the error of a connect whose ctx is done, and nil
// while ctx is not.
func endedContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrTimeout, err)
	}
	return nil
}

// Receive waits for a complete response message.
func (t *BLETransport) Receive(ctx context.Context) ([]byte, error) {
	if t.adapter == nil {
		return nil, ErrBLEUnavailable
	}
	if t.closed.Load() {
		return nil, ErrBackendClosed
	}
	if !t.connected.Load() {
		return nil, ErrNotConnected
	}

	t.log.Debug("Receive waiting for response...")

	select {
	case msg := <-t.responseChan:
		t.log.Debug("Receive got response", "size", len(msg))
		return msg, nil
	case <-t.done:
		t.log.Debug("Receive aborted, transport closed")
		return nil, ErrBackendClosed
	case <-ctx.Done():
		t.log.Error("Receive timeout waiting for response")
		return nil, ErrTimeout
	}
}

// SendAndReceive sends a message and waits for a response.
func (t *BLETransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := t.Send(ctx, message); err != nil {
		return nil, err
	}
	return t.Receive(ctx)
}

// Disconnect closes the BLE connection.
func (t *BLETransport) Disconnect() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.disconnectLocked(false)
}

// DisconnectAndRemove closes the BLE connection and removes the device from
// BlueZ when BlueZ reports it as neither paired nor bonded. This invalidates
// all cached D-Bus GATT handles, which helps after a write timeout leaves
// stale BlueZ state that blocks future operations with "In Progress" errors.
// Any other device is only disconnected: removing it would delete its bond.
func (t *BLETransport) DisconnectAndRemove() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.disconnectLocked(true)
}

// disconnectLocked disconnects while holding the lock.
// If forceRemove is true, a device without a bond is removed from BlueZ to
// clear all stale D-Bus GATT state (cached characteristic handles, pending
// operations); see clearBlueZDevice.
func (t *BLETransport) disconnectLocked(forceRemove bool) error {
	if !t.connected.Load() {
		// Even if not connected, force-remove cleans the stale BlueZ state
		// of the newest attempt, and only that one.
		if forceRemove {
			if address := t.attemptAddress; address != "" {
				t.clearBlueZDevice(address)
				t.sleep(500 * time.Millisecond)
			}
		}
		return nil
	}

	// Get the address before disconnecting for BlueZ cleanup
	var address string
	if addr := t.connectedAddress.Load(); addr != nil {
		address = addr.(string)
	}

	t.connected.Store(false)

	if t.device != nil {
		if err := t.device.Disconnect(); err != nil {
			t.log.Warn("disconnect error", "error", err)
		}
		t.device = nil
	}

	// Drain pending data from channels to prevent stale fragments from a
	// previous connection being consumed by the next connection's Receive().
	t.drainChannels()

	// Reset the reassembler to discard any partially received message.
	t.reassembler.Reset()

	if address != "" {
		if forceRemove {
			// Clear the cached D-Bus GATT handles. This is needed when a
			// timed-out write goroutine left a pending D-Bus operation that
			// blocks new writes with "In Progress".
			t.sleep(200 * time.Millisecond)
			t.clearBlueZDevice(address)
			t.sleep(500 * time.Millisecond)
		} else {
			// Just ensure disconnected, don't remove bonding
			t.log.Debug("ensuring BlueZ disconnect state", "address", address)
			t.sleep(200 * time.Millisecond)
			if err := t.disconnectBlueZDevice(address); err != nil {
				t.log.Warn("failed to disconnect BlueZ device", "address", address, "error", err)
			}
		}
	}

	t.log.Info("disconnected from xKey device")
	return nil
}

// drainChannels removes all pending messages from the response and status
// channels. This must be called after disconnecting to ensure that stale data
// from the old connection is not consumed by the next connection.
func (t *BLETransport) drainChannels() {
	for {
		select {
		case <-t.responseChan:
		default:
			goto drainStatus
		}
	}
drainStatus:
	for {
		select {
		case <-t.statusChan:
		default:
			return
		}
	}
}

// IsConnected returns true if currently connected.
func (t *BLETransport) IsConnected() bool {
	return t.connected.Load()
}

// ConnectedAddress returns the address of the currently connected device.
// This may differ from the saved/bonded address if Android rotated its RPA.
// Returns empty string if not connected.
func (t *BLETransport) ConnectedAddress() string {
	if addr := t.connectedAddress.Load(); addr != nil {
		return addr.(string)
	}
	return ""
}

// CleanStaleBlueZEntry is RemoveStaleBlueZEntry for a caller that does not need
// to know whether an entry was removed.
func (t *BLETransport) CleanStaleBlueZEntry(address string) {
	t.RemoveStaleBlueZEntry(address)
}

// RemoveStaleBlueZEntry removes a device from BlueZ if it has stale classic Bluetooth
// state that would interfere with BLE connections. This checks if the device is known
// to BlueZ and has characteristics of a stale classic BT cache (many SDP service UUIDs
// but no active BLE GATT connection). Such entries cause D-Bus errors when trying to
// connect via BLE and must be removed to allow fresh discovery. It reports
// whether it removed the entry: the device has to be scanned again then.
func (t *BLETransport) RemoveStaleBlueZEntry(address string) bool {
	if address == "" {
		return false
	}

	// No connect may trust the entry between its removal and the end of its
	// record in grantedTrust.
	t.mu.Lock()
	defer t.mu.Unlock()

	// Check if BlueZ knows about this device
	output, err := t.bluetoothctl("info", address)
	if err != nil {
		return false // Device not known to BlueZ, nothing to clean
	}

	outputStr := string(output)
	if contains(outputStr, "not available") {
		return false // Device not in BlueZ cache
	}

	// Check if this is a classic BT entry (has many SDP UUIDs from classic pairing)
	// Classic BT entries have UUIDs like 0000110a (A2DP), 00001112 (HSP), etc.
	// These create stale D-Bus objects that break BLE connections.
	hasClassicBT := contains(outputStr, "Audio Sink") ||
		contains(outputStr, "Handsfree") ||
		contains(outputStr, "OBEX") ||
		contains(outputStr, "0000110a-0000-1000-8000-00805f9b34fb") ||
		contains(outputStr, "00001112-0000-1000-8000-00805f9b34fb") ||
		contains(outputStr, "00001105-0000-1000-8000-00805f9b34fb")

	if !hasClassicBT {
		return false // Not a classic BT entry, leave it alone
	}

	// Check if currently connected - don't remove connected devices
	if contains(outputStr, "Connected: yes") {
		return false
	}

	// Removing an entry deletes its bond keys. Keep any entry BlueZ reports
	// as paired or bonded, and any entry whose pairing state the output does
	// not state: only an entry reported as neither paired nor bonded is stale.
	if !blueZEntryUnpaired(outputStr) {
		return false
	}

	t.log.Info("removing stale classic Bluetooth cache entry before connecting",
		"address", address)
	if err := t.removeBlueZDevice(address); err != nil {
		t.log.Warn("failed to remove stale BlueZ device", "address", address, "error", err)
		return false
	}
	t.sleep(500 * time.Millisecond)
	return true
}

// blueZEntryUnpaired reports whether bluetoothctl info output states the
// device is neither paired nor bonded. Both have to read "no": output that
// lacks either property leaves the bond unknown, and an unknown bond is kept.
func blueZEntryUnpaired(info string) bool {
	return blueZProperty(info, "Paired") == "no" && blueZProperty(info, "Bonded") == "no"
}

// blueZProperty returns the value of a property in bluetoothctl info output,
// which prints one "Name: value" line per property. Only a line that starts
// with the property name counts, so the text of a device name or alias is
// never taken for one. The value is empty when no line states the property or
// when lines contradict each other.
func blueZProperty(info, property string) string {
	value := ""
	for line := range strings.Lines(info) {
		name, stated, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || name != property {
			continue
		}
		stated = strings.TrimSpace(stated)
		if stated == "" || (value != "" && stated != value) {
			return ""
		}
		value = stated
	}
	return value
}

// Close closes the transport and releases resources.
func (t *BLETransport) Close() (err error) {
	if t.closed.Swap(true) {
		return nil // Already closed
	}

	// Wake up anything blocked in Receive (or selecting on StatusChannel)
	// before disconnecting. responseChan and statusChan are deliberately
	// never closed; see the done field comment. A zero-value transport
	// (never built by NewBLETransport) has no done channel to close.
	if t.done != nil {
		close(t.done)
	}

	if disconnectErr := t.Disconnect(); disconnectErr != nil {
		err = disconnectErr
	}
	if revokeErr := t.revokeGrantedTrust(); revokeErr != nil {
		err = errors.Join(err, revokeErr)
	}

	return err
}

// StatusChannel returns the channel for status updates. The channel is never
// closed, including by Close: callers that range over or select on it must
// also select on a cancellation signal of their own (or poll IsConnected) to
// notice that the transport has closed.
func (t *BLETransport) StatusChannel() <-chan []byte {
	return t.statusChan
}

// SetMTU updates the MTU for fragmentation.
func (t *BLETransport) SetMTU(mtu int) {
	if mtu >= pairingproto.MinMTU {
		t.fragmenter.SetMTU(mtu)
	}
}

// MTU returns the current MTU.
func (t *BLETransport) MTU() int {
	return t.fragmenter.MTU()
}

// isBlueZCacheError checks if the error is a BlueZ D-Bus cache conflict.
// This happens when a device was previously paired (e.g., via blueman-manager)
// and the cached D-Bus object is in a stale state.
func isBlueZCacheError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	// BlueZ returns this error when trying to access properties on a stale device object
	return contains(errStr, "org.freedesktop.DBus.Properties") &&
		contains(errStr, "doesn't exist")
}

// isDevicePaired checks if a device is paired/bonded in BlueZ.
func (t *BLETransport) isDevicePaired(address string) bool {
	output, err := t.bluetoothctl("info", address)
	if err != nil {
		return false
	}
	info := string(output)
	return blueZProperty(info, "Paired") == "yes" || blueZProperty(info, "Bonded") == "yes"
}

// disconnectBlueZDevice disconnects a device without removing bonding info.
func (t *BLETransport) disconnectBlueZDevice(address string) error {
	output, err := t.bluetoothctl("disconnect", address)
	if err != nil {
		// Disconnect can fail if not connected - that's ok
		if !contains(string(output), "not connected") {
			return &MessageError{Msg: fmt.Sprintf("bluetoothctl disconnect failed: %v, output: %s", err, output)}
		}
	}
	return nil
}

// removeBlueZDevice removes a device from the BlueZ cache using bluetoothctl.
// WARNING: This removes bonding info too! Go through clearBlueZDevice, which
// keeps every entry that may hold a bond.
// The trust this transport granted goes with the entry, so its record does too:
// the trust of an entry that appears later is not this transport's to take
// back. Caller holds t.mu.
func (t *BLETransport) removeBlueZDevice(address string) error {
	output, err := t.bluetoothctl("remove", address)
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("bluetoothctl remove failed: %v, output: %s", err, output)}
	}
	delete(t.grantedTrust, trustKey(address))
	return nil
}

// clearBlueZDevice clears the BlueZ state of a device without losing a bond.
// The entry is removed only when BlueZ reports it as neither paired nor
// bonded. Any other entry, also one whose pairing state cannot be read, is
// disconnected and kept, and so is the entry of an unconfirmed attempt. Caller
// holds t.mu.
func (t *BLETransport) clearBlueZDevice(address string) {
	if !t.attemptUnconfirmed {
		output, err := t.bluetoothctl("info", address)
		if err == nil && blueZEntryUnpaired(string(output)) {
			t.log.Info("removing BlueZ device without a bond", "address", address)
			if err := t.removeBlueZDevice(address); err != nil {
				t.log.Warn("failed to remove BlueZ device", "address", address, "error", err)
			}
			return
		}
	}
	t.log.Debug("keeping the BlueZ device", "address", address, "unconfirmed", t.attemptUnconfirmed)
	if err := t.disconnectBlueZDevice(address); err != nil {
		t.log.Warn("failed to disconnect BlueZ device", "address", address, "error", err)
	}
}

// refreshBlueZDevice refreshes a device's D-Bus state without removing a
// bond, and gives BlueZ time to settle. Caller holds t.mu.
func (t *BLETransport) refreshBlueZDevice(address string) {
	t.clearBlueZDevice(address)
	t.sleep(300 * time.Millisecond)
}

// trustBlueZDevice trusts a device in BlueZ, which is required for BLE connections.
func (t *BLETransport) trustBlueZDevice(address string) error {
	output, err := t.bluetoothctl("trust", address)
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("bluetoothctl trust failed: %v, output: %s", err, output)}
	}
	return nil
}

// trustKey is the spelling of address that grantedTrust is keyed by. A saved
// address and a scanned one may differ in case and mean the same device.
func trustKey(address string) string {
	return strings.ToUpper(address)
}

// grantTrustLocked marks address trusted in BlueZ so the bond survives
// reconnects. Only a device BlueZ reports as not trusted is trusted, and it is
// recorded in grantedTrust: the grant stays provisional until KeepTrust, and
// Close restores the device to untrusted otherwise. A device whose trust
// cannot be read keeps the trust it has, because Close could not tell whether
// to take the grant back. An address already recorded is trusted again
// without reading its state, and stays recorded until its entry is removed.
// Caller holds t.mu.
func (t *BLETransport) grantTrustLocked(address string) error {
	if _, granted := t.grantedTrust[trustKey(address)]; !granted {
		info, err := t.bluetoothctl("info", address)
		if err != nil {
			t.log.Debug("trust state of BlueZ device unreadable, leaving it unchanged", "address", address, "error", err)
			return nil
		}
		if trusted := blueZProperty(string(info), "Trusted"); trusted != "no" {
			t.log.Debug("BlueZ device is not reported as untrusted, leaving its trust unchanged",
				"address", address, "trusted", trusted)
			return nil
		}
	}
	if err := t.trustBlueZDevice(address); err != nil {
		return err
	}
	if t.grantedTrust == nil {
		t.grantedTrust = make(map[string]string)
	}
	t.grantedTrust[trustKey(address)] = address
	return nil
}

// KeepTrust makes the trust granted to the device of the newest link
// permanent, also after that link was closed. Call it once the device proved
// who it is (pairing saved, or a session handshake with a paired device
// succeeded). Trust granted to any other address during earlier attempts
// stays provisional: nothing was proved there, and Close revokes it.
func (t *BLETransport) KeepTrust() {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.grantedTrust, trustKey(t.ConnectedAddress()))
}

// revokeGrantedTrust untrusts every device whose trust this transport
// granted and nobody kept. A device BlueZ no longer knows has no trust
// flag left to clear.
func (t *BLETransport) revokeGrantedTrust() error {
	t.mu.Lock()
	granted := t.grantedTrust
	t.grantedTrust = nil
	t.mu.Unlock()

	var errs []error
	for _, address := range granted {
		output, err := t.bluetoothctl("untrust", address)
		if err != nil && !contains(string(output), "not available") {
			errs = append(errs, &MessageError{Msg: fmt.Sprintf("bluetoothctl untrust failed: %v, output: %s", err, output)})
		}
	}
	return errors.Join(errs...)
}

// contains checks if s contains substr (simple helper to avoid strings import).
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsAt(s, substr))
}

func containsAt(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
