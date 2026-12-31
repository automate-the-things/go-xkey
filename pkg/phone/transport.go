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

package phone

import (
	"context"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// BLECapableTransport extends pairingproto.Transport with BLE-specific operations.
// Transports that support BLE scanning, bonded address handling, and
// BlueZ D-Bus management implement this interface. The PhoneKeyBackend
// uses type assertions to detect BLE-capable transports and execute
// BLE-specific connection logic (scan, connect with bonded address,
// stale cache cleanup).
//
// A transport whose CleanStaleBlueZEntry returns a bool, whether an entry was
// removed, is accepted as well. A transport that is no UnconfirmedConnector is
// never asked to connect to a saved address that no scan confirmed.
type BLECapableTransport interface {
	pairingproto.Transport

	// Scan searches for xKey BLE devices and returns discovered devices.
	Scan(ctx context.Context) ([]ScanResult, error)

	// ConnectWithBondedAddress connects to a device at the scanned address.
	// The bondedAddress parameter is the saved address, which differs when
	// Android has rotated its Resolvable Private Address (RPA). The BlueZ
	// entry of that address is left alone.
	ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error

	// Disconnect closes the BLE connection without closing the transport.
	Disconnect() error

	// ConnectedAddress returns the BLE address of the currently connected device.
	// This may differ from the configured/bonded address if Android rotated its RPA.
	// Returns empty string if not connected.
	ConnectedAddress() string

	// CleanStaleBlueZEntry removes stale BlueZ D-Bus cache entries for the
	// given address to prevent D-Bus errors during BLE connections. The device
	// is scanned again afterwards, unless the transport is also a
	// StaleEntryRemover and reports that it removed nothing.
	CleanStaleBlueZEntry(address string)

	// DisconnectAndRemove disconnects the device, and removes it from BlueZ
	// only when BlueZ reports it as neither paired nor bonded. The removal
	// clears all stale D-Bus GATT state (cached characteristic handles,
	// pending operations). Any other device keeps its entry and its bond.
	DisconnectAndRemove() error
}

// StaleEntryRemover is implemented by a BLECapableTransport that can tell
// whether its cleanup removed anything. It saves the second scan when nothing
// was removed.
type StaleEntryRemover interface {
	// RemoveStaleBlueZEntry does what CleanStaleBlueZEntry does, and reports
	// whether an entry was removed.
	RemoveStaleBlueZEntry(address string) bool
}

// UnconfirmedConnector is implemented by a BLECapableTransport that can
// connect to the saved address when no scan found the phone there. Nothing
// says then that the BlueZ entry of the address is the cause of a failure, so
// the entry has to survive one. ConnectWithBondedAddress does not promise that,
// so without this interface the attempt is skipped: the phone is scanned again,
// and the connect ends with ErrDeviceNotFound when no scan finds it.
type UnconfirmedConnector interface {
	// ConnectUnconfirmed does what ConnectWithBondedAddress does for the saved
	// address, but its recovery only disconnects the BlueZ entry and never
	// removes it.
	ConnectUnconfirmed(ctx context.Context, address string) error
}

// boolCleanupTransport has the methods of BLECapableTransport, with the
// earlier form of CleanStaleBlueZEntry.
type boolCleanupTransport interface {
	pairingproto.Transport
	Scan(ctx context.Context) ([]ScanResult, error)
	ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error
	Disconnect() error
	ConnectedAddress() string
	// CleanStaleBlueZEntry reports whether an entry was removed.
	CleanStaleBlueZEntry(address string) bool
	DisconnectAndRemove() error
}

// boolCleanupAdapter makes a boolCleanupTransport a BLECapableTransport and a
// StaleEntryRemover.
type boolCleanupAdapter struct {
	boolCleanupTransport
}

var (
	_ BLECapableTransport = boolCleanupAdapter{}
	_ StaleEntryRemover   = boolCleanupAdapter{}
)

func (a boolCleanupAdapter) CleanStaleBlueZEntry(address string) {
	a.RemoveStaleBlueZEntry(address)
}

func (a boolCleanupAdapter) RemoveStaleBlueZEntry(address string) bool {
	return a.boolCleanupTransport.CleanStaleBlueZEntry(address)
}

// asBLECapable returns transport as a BLECapableTransport, whichever form of
// CleanStaleBlueZEntry it has. ok is false for a transport without BLE steps.
func asBLECapable(transport pairingproto.Transport) (bleTransport BLECapableTransport, ok bool) {
	if earlier, isEarlier := transport.(boolCleanupTransport); isEarlier {
		return boolCleanupAdapter{earlier}, true
	}
	bleTransport, ok = transport.(BLECapableTransport)
	return bleTransport, ok
}

// optionalBLE returns the value to ask for the optional interfaces of
// bleTransport: the transport itself, not the adapter around it.
func optionalBLE(bleTransport BLECapableTransport) any {
	if adapter, ok := bleTransport.(boolCleanupAdapter); ok {
		return adapter.boolCleanupTransport
	}
	return bleTransport
}
