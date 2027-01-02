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
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errFakeConnect is a generic (non-D-Bus) connection failure used to exercise
// the force-remove-and-rescan retry branch of connectBLE.
var errFakeConnect = errors.New("fake: connect failed")

// connectAttempt records the arguments of one ConnectWithBondedAddress call.
type connectAttempt struct {
	address string
	bonded  string
}

// fakeBLETransport implements BLECapableTransport on top of an in-memory pipe.
// Scan results, per-attempt connect errors, and BlueZ bookkeeping calls are
// scriptable/recordable so the connectBLE retry state machine can be driven
// deterministically without a Bluetooth adapter.
type fakeBLETransport struct {
	inner *mockPipeTransport

	mu              sync.Mutex
	scanResults     []ScanResult
	scanQueue       [][]ScanResult // results of the first scans, before scanResults
	scanErr         error
	scanCalls       int
	connectErrs     []error // consumed one per connect attempt; nil means success
	connectAttempts []connectAttempt
	cleanCalls      []string
	staleEntry      bool // every cleanup finds an entry to remove
	removeCalls     int
	disconnectCalls int
	connectedAddr   string
	keptTrust       bool
}

func (f *fakeBLETransport) KeepTrust() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keptTrust = true
}

func (f *fakeBLETransport) trustKept() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keptTrust
}

func (f *fakeBLETransport) Send(ctx context.Context, message []byte) error {
	return f.inner.Send(ctx, message)
}

func (f *fakeBLETransport) Receive(ctx context.Context) ([]byte, error) {
	return f.inner.Receive(ctx)
}

func (f *fakeBLETransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	return f.inner.SendAndReceive(ctx, message)
}

func (f *fakeBLETransport) IsConnected() bool { return f.inner.IsConnected() }

func (f *fakeBLETransport) Close() error { return f.inner.Close() }

func (f *fakeBLETransport) Scan(_ context.Context) ([]ScanResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scanCalls++
	if f.scanErr != nil {
		return nil, f.scanErr
	}
	if len(f.scanQueue) > 0 {
		results := f.scanQueue[0]
		f.scanQueue = f.scanQueue[1:]
		return results, nil
	}
	return f.scanResults, nil
}

func (f *fakeBLETransport) ConnectWithBondedAddress(_ context.Context, address, bondedAddress string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connectAttempts = append(f.connectAttempts, connectAttempt{address: address, bonded: bondedAddress})
	if len(f.connectErrs) > 0 {
		err := f.connectErrs[0]
		f.connectErrs = f.connectErrs[1:]
		if err != nil {
			return err
		}
	}
	f.connectedAddr = address
	return nil
}

func (f *fakeBLETransport) Disconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnectCalls++
	f.connectedAddr = ""
	return nil
}

func (f *fakeBLETransport) ConnectedAddress() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connectedAddr
}

func (f *fakeBLETransport) CleanStaleBlueZEntry(address string) { f.RemoveStaleBlueZEntry(address) }

func (f *fakeBLETransport) RemoveStaleBlueZEntry(address string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanCalls = append(f.cleanCalls, address)
	return f.staleEntry
}

func (f *fakeBLETransport) DisconnectAndRemove() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	f.connectedAddr = ""
	return nil
}

func (f *fakeBLETransport) snapshot() (scans int, attempts []connectAttempt, cleans []string, removes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scanCalls, append([]connectAttempt(nil), f.connectAttempts...), append([]string(nil), f.cleanCalls...), f.removeCalls
}

// recordedConnectionEvent is one captured audit connection event.
type recordedConnectionEvent struct {
	op         audit.OperationType
	deviceID   string
	deviceName string
	details    map[string]any
}

// recordingAuditLogger captures connection events. Only LogConnectionEvent is
// implemented; any other call panics through the nil embedded interface, which
// deliberately fails the test if the backend starts emitting unexpected audit
// categories from the connection path.
type recordingAuditLogger struct {
	audit.Logger

	mu     sync.Mutex
	events []recordedConnectionEvent
}

func (l *recordingAuditLogger) LogConnectionEvent(op audit.OperationType, deviceID, deviceName string, details map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, recordedConnectionEvent{op: op, deviceID: deviceID, deviceName: deviceName, details: details})
	return nil
}

func (l *recordingAuditLogger) recorded() []recordedConnectionEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]recordedConnectionEvent(nil), l.events...)
}

// runRetryResponder services successive handshake attempts on the responder
// side of the pipe. The first failFirst attempts are answered with an invalid
// identity-ack status so the initiator's handshake fails and connectBLE
// retries; later attempts complete a full Noise XX handshake.
func runRetryResponder(t *testing.T, transport *mockPipeTransport, failFirst int, stop <-chan struct{}) {
	t.Helper()

	attempt := 0
	for {
		var identityMsg []byte
		select {
		case identityMsg = <-transport.recvCh:
		case <-stop:
			return
		}

		attempt++
		if len(identityMsg) != pairingproto.IdentityMsgSize || identityMsg[0] != pairingproto.IdentityMsgVersion {
			t.Errorf("responder: malformed identity message: %v", identityMsg)
			return
		}

		if attempt <= failFirst {
			// 0xEE is neither IdentityAckKnown nor IdentityAckUnknown.
			transport.sendCh <- []byte{0xEE}
			continue
		}

		transport.sendCh <- []byte{pairingproto.IdentityAckUnknown}

		session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: false})
		if err != nil {
			t.Errorf("responder: new session: %v", err)
			return
		}
		if err := session.InitHandshake(); err != nil {
			t.Errorf("responder: init handshake: %v", err)
			return
		}

		msg1 := <-transport.recvCh
		msg2, complete, err := session.HandshakeMessage(msg1)
		if err != nil || complete {
			t.Errorf("responder: msg1 processing failed: err=%v complete=%v", err, complete)
			return
		}
		transport.sendCh <- msg2

		msg3 := <-transport.recvCh
		if _, complete, err = session.HandshakeMessage(msg3); err != nil || !complete {
			t.Errorf("responder: msg3 processing failed: err=%v complete=%v", err, complete)
			return
		}
	}
}

// newBLEConnectFixture wires a PhoneKeyBackend to a fakeBLETransport and starts
// a responder that fails the first failFirst handshakes.
func newBLEConnectFixture(t *testing.T, cfg *PhoneKeyBackendConfig, fake *fakeBLETransport, failFirst int) *PhoneKeyBackend {
	t.Helper()
	return newBLEConnectFixtureOver(t, cfg, fake, fake, failFirst)
}

// newBLEConnectFixtureOver is newBLEConnectFixture for a backend that gets
// transport, a wrapper around fake.
func newBLEConnectFixtureOver(t *testing.T, cfg *PhoneKeyBackendConfig, transport pairingproto.Transport, fake *fakeBLETransport, failFirst int) *PhoneKeyBackend {
	t.Helper()

	initiator, responder := newPipeTransports()
	fake.inner = initiator

	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	backend, err := NewPhoneKeyBackendWithTransport(cfg, transport)
	require.NoError(t, err)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRetryResponder(t, responder, failFirst, stop)
	}()
	t.Cleanup(func() {
		close(stop)
		_ = backend.Close()
		<-done
	})

	return backend
}

// nearbyPhone is one phone that fakeNearbyPhones finds.
type nearbyPhone struct {
	address string
	name    string
	key     *bootstrap.NoiseStaticKey
	silent  bool // accepts the connection and answers nothing
	attests bool // answers one request after the handshake
}

// fakeNearbyPhones is a fakeBLETransport with a phone at each address. Every
// connection gets its own pipe, and a responder with the key of that phone.
type fakeNearbyPhones struct {
	*fakeBLETransport
	t      *testing.T
	phones []nearbyPhone
	stop   chan struct{}
	wg     sync.WaitGroup
	stops  []string // the addresses at which the scans were to end
}

// ScanUntil finds the phones in their order, up to the one at address.
func (f *fakeNearbyPhones) ScanUntil(ctx context.Context, address string) ([]ScanResult, error) {
	f.mu.Lock()
	f.stops = append(f.stops, address)
	f.mu.Unlock()
	results, err := f.Scan(ctx)
	for i, result := range results {
		if result.Address == address {
			return results[:i+1], err
		}
	}
	return results, err
}

func (f *fakeNearbyPhones) ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error {
	if err := f.fakeBLETransport.ConnectWithBondedAddress(ctx, address, bondedAddress); err != nil {
		return err
	}
	for _, phone := range f.phones {
		if phone.address != address {
			continue
		}
		desktopSide, phoneSide := newPipeTransports()
		f.inner = desktopSide
		if !phone.silent {
			f.wg.Go(func() { f.answer(phone, phoneSide) })
		}
		return nil
	}
	return errFakeConnect
}

// Receive ends with ctx, as the receive of the BLE transport does.
func (f *fakeNearbyPhones) Receive(ctx context.Context) ([]byte, error) {
	select {
	case message := <-f.inner.recvCh:
		return message, nil
	case <-ctx.Done():
		return nil, ErrTimeout
	}
}

func (f *fakeNearbyPhones) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := f.Send(ctx, message); err != nil {
		return nil, err
	}
	return f.Receive(ctx)
}

// answer runs the phone's side of one connection. A desktop that refuses the
// phone ends the handshake, and the responder then waits for the end of the test.
func (f *fakeNearbyPhones) answer(phone nearbyPhone, pipe *mockPipeTransport) {
	receive := func() []byte {
		select {
		case message := <-pipe.recvCh:
			return message
		case <-f.stop:
			return nil
		}
	}
	if receive() == nil { // the identity message
		return
	}
	pipe.sendCh <- []byte{pairingproto.IdentityAckUnknown}
	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{LocalStaticKey: phone.key})
	if !assert.NoError(f.t, err) || !assert.NoError(f.t, session.InitHandshake()) {
		return
	}
	msg1 := receive()
	if msg1 == nil {
		return
	}
	msg2, _, err := session.HandshakeMessage(msg1)
	if !assert.NoError(f.t, err) {
		return
	}
	pipe.sendCh <- msg2
	msg3 := receive()
	if msg3 == nil {
		return
	}
	if _, _, err = session.HandshakeMessage(msg3); !assert.NoError(f.t, err) {
		return
	}
	if phone.attests {
		newMockPhoneResponder(f.t, pipe, session).handleOne()
	}
}

// addresses returns the addresses of the connections, in their order.
func (f *fakeNearbyPhones) addresses() []string {
	_, attempts, _, _ := f.snapshot()
	addresses := make([]string, 0, len(attempts))
	for _, attempt := range attempts {
		addresses = append(addresses, attempt.address)
	}
	return addresses
}

// scanStops returns the addresses at which the scans were to end.
func (f *fakeNearbyPhones) scanStops() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.stops...)
}

// newNearbyPhones returns a transport that finds phones in the given order.
func newNearbyPhones(t *testing.T, phones ...nearbyPhone) *fakeNearbyPhones {
	t.Helper()
	fake := &fakeNearbyPhones{fakeBLETransport: &fakeBLETransport{}, t: t, phones: phones, stop: make(chan struct{})}
	fake.inner, _ = newPipeTransports()
	for _, phone := range phones {
		fake.scanResults = append(fake.scanResults, ScanResult{Address: phone.address, LocalName: phone.name})
	}
	t.Cleanup(func() {
		close(fake.stop)
		fake.wg.Wait()
	})
	return fake
}

// newNearbyBackend returns a backend over fake with the record of a pairing
// with the phone that has key.
func newNearbyBackend(t *testing.T, fake *fakeNearbyPhones, key *bootstrap.NoiseStaticKey, cfg PhoneKeyBackendConfig) *PhoneKeyBackend {
	t.Helper()
	cfg.ExpectedRemoteStatic = key.PublicBytes()
	cfg.Logger = slog.New(slog.DiscardHandler)
	backend, err := NewPhoneKeyBackendWithTransport(&cfg, fake)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	return backend
}

// newPhoneKey returns the static key of a phone.
func newPhoneKey(t *testing.T) *bootstrap.NoiseStaticKey {
	t.Helper()
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	return key
}

// nearbyContext returns the context of a connect that is not expected to end it.
func nearbyContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

const (
	pairedPhoneAddr = "11:22:33:44:55:66"
	wrongPhoneAddr  = "AA:BB:CC:DD:EE:01"
	otherPhoneAddr  = "AA:BB:CC:DD:EE:02"
)

func TestPhoneKeyBackend_ConnectBLE_ScanThenHandshakeSucceeds(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF", LocalName: "xKey"}}}
	auditLog := &recordingAuditLogger{}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
		DeviceAddress:   "11:22:33:44:55:66",
		DeviceName:      "pixel",
		AuditLogger:     auditLog,
		MTU:             DefaultMTU,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))
	assert.True(t, backend.IsConnected())

	scans, attempts, cleans, removes := fake.snapshot()
	assert.Equal(t, 1, scans, "exactly one scan for a first-try success")
	assert.Equal(t, 0, removes, "no BlueZ force-remove on success")
	assert.Empty(t, cleans, "nothing ties the entry of the saved address to the phone the scan found")
	require.Len(t, attempts, 1)
	assert.Equal(t, "AA:BB:CC:DD:EE:FF", attempts[0].address, "must connect to the scanned RPA")
	assert.Equal(t, "11:22:33:44:55:66", attempts[0].bonded, "bonded address must be passed for IRK resolution")

	// ConnectedAddress must surface the rotated address, not the configured one.
	assert.Equal(t, "AA:BB:CC:DD:EE:FF", backend.ConnectedAddress())

	// No expected static key, so the phone proved nothing: the BlueZ trust
	// granted to connect stays provisional and the transport's Close revokes it.
	assert.False(t, fake.trustKept(), "an unverified phone must not keep the BlueZ trust")

	events := auditLog.recorded()
	require.Len(t, events, 1)
	assert.Equal(t, audit.OpConnectionEstablished, events[0].op)
	assert.Equal(t, "AA:BB:CC:DD:EE:FF", events[0].deviceID)
	assert.Equal(t, "pixel", events[0].deviceName)
	assert.Equal(t, "ble", events[0].details["transport"])
	assert.Equal(t, DefaultMTU, events[0].details["mtu"])

	// A second Connect is a no-op and must not re-scan.
	require.NoError(t, backend.Connect(ctx))
	scans2, attempts2, _, _ := fake.snapshot()
	assert.Equal(t, scans, scans2)
	assert.Len(t, attempts2, 1)
}

// TestPhoneKeyBackend_ConnectBLE_CleanupFollowsTheScan proves the BlueZ entry
// of the saved address is cleaned only when the scan found the phone there, at
// most once, and that a removed entry costs a scan and no attempt.
func TestPhoneKeyBackend_ConnectBLE_CleanupFollowsTheScan(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const saved, rotated = "11:22:33:44:55:66", "AA:BB:CC:DD:EE:FF"
	at := func(address string) []ScanResult { return []ScanResult{{Address: address}} }
	tests := []struct {
		name         string
		fake         *fakeBLETransport
		wantScans    int
		wantCleans   []string
		wantConnects []string
	}{
		{
			name:         "rotated address",
			fake:         &fakeBLETransport{scanResults: at(rotated), staleEntry: true},
			wantScans:    1,
			wantConnects: []string{rotated},
		},
		{
			name:         "saved address without a stale entry",
			fake:         &fakeBLETransport{scanResults: at(saved)},
			wantScans:    1,
			wantCleans:   []string{saved},
			wantConnects: []string{saved},
		},
		{
			name:         "saved address with a stale entry",
			fake:         &fakeBLETransport{scanResults: at(saved), staleEntry: true},
			wantScans:    2,
			wantCleans:   []string{saved},
			wantConnects: []string{saved},
		},
		{
			name:         "the second scan finds another address",
			fake:         &fakeBLETransport{scanQueue: [][]ScanResult{at(saved)}, scanResults: at(rotated), staleEntry: true},
			wantScans:    2,
			wantCleans:   []string{saved},
			wantConnects: []string{rotated},
		},
		{
			name: "three attempts remain after the cleanup",
			fake: &fakeBLETransport{
				scanResults: at(saved),
				staleEntry:  true,
				connectErrs: []error{errFakeConnect, errFakeConnect},
			},
			wantScans:    4,
			wantCleans:   []string{saved},
			wantConnects: []string{saved, saved, saved},
		},
		{
			name:         "failed scan",
			fake:         &fakeBLETransport{scanErr: errors.New("fake: scan failed"), staleEntry: true},
			wantScans:    1,
			wantConnects: []string{saved},
		},
		{
			name:         "scan without a result",
			fake:         &fakeBLETransport{staleEntry: true},
			wantScans:    1,
			wantConnects: []string{saved},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
				TrustNewDevices: true,
				DeviceAddress:   saved,
			}, tc.fake, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			require.NoError(t, backend.Connect(ctx))
			scans, attempts, cleans, _ := tc.fake.snapshot()
			assert.Equal(t, tc.wantScans, scans, "scans")
			assert.Equal(t, tc.wantCleans, cleans, "cleaned addresses")
			var connects []string
			for _, attempt := range attempts {
				connects = append(connects, attempt.address)
			}
			assert.Equal(t, tc.wantConnects, connects, "connected addresses")
		})
	}
}

func TestPhoneKeyBackend_ConnectBLE_RetriesAfterHandshakeFailure(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))
	assert.True(t, backend.IsConnected())

	scans, attempts, cleans, removes := fake.snapshot()
	assert.Equal(t, 2, scans, "a failed handshake must trigger a fresh scan")
	assert.Len(t, attempts, 2)
	assert.Equal(t, 1, removes, "the device must be force-removed from BlueZ after a failed handshake")
	assert.Empty(t, cleans, "no pre-emptive clean when no bonded address is configured")
}

func TestPhoneKeyBackend_ConnectBLE_HandshakeFailsOnEveryAttempt(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 3)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := backend.Connect(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoiseHandshakeFailed)
	assert.False(t, backend.IsConnected())

	scans, attempts, _, removes := fake.snapshot()
	assert.Equal(t, 3, scans, "connectBLE allows exactly 3 attempts")
	assert.Len(t, attempts, 3)
	assert.Equal(t, 3, removes)
}

func TestPhoneKeyBackend_ConnectBLE_StaleDBusObjectRescansAndFails(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{
		scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}},
		connectErrs: []error{ErrDBusStaleObject, ErrDBusStaleObject, ErrDBusStaleObject},
	}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := backend.Connect(ctx)
	assert.ErrorIs(t, err, ErrDBusStaleObject)
	assert.False(t, backend.IsConnected())

	scans, attempts, _, removes := fake.snapshot()
	assert.Equal(t, 3, scans)
	assert.Len(t, attempts, 3)
	assert.Equal(t, 0, removes,
		"stale-object errors already removed the device; connectBLE must not force-remove again")
}

func TestPhoneKeyBackend_ConnectBLE_GenericConnectErrorForcesRemoveThenSucceeds(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{
		scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}},
		connectErrs: []error{errFakeConnect},
	}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))

	scans, attempts, _, removes := fake.snapshot()
	assert.Equal(t, 2, scans)
	assert.Len(t, attempts, 2)
	assert.Equal(t, 1, removes, "a generic connect failure must force-remove before retrying")
}

func TestPhoneKeyBackend_ConnectBLE_GenericConnectErrorOnLastAttemptReturnsError(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{
		scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}},
		connectErrs: []error{errFakeConnect, errFakeConnect, errFakeConnect},
	}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := backend.Connect(ctx)
	assert.ErrorIs(t, err, errFakeConnect)

	_, _, _, removes := fake.snapshot()
	assert.Equal(t, 2, removes, "the final attempt returns without an extra force-remove")
}

func TestPhoneKeyBackend_ConnectBLE_ScanFailureFallsBackToSavedAddress(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanErr: ErrAdapterDisabled}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
		DeviceAddress:   "11:22:33:44:55:66",
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))

	_, attempts, _, _ := fake.snapshot()
	require.Len(t, attempts, 1)
	assert.Equal(t, "11:22:33:44:55:66", attempts[0].address,
		"a failing scan must fall back to the saved address rather than aborting")
}

func TestPhoneKeyBackend_ConnectBLE_ScanFailureWithoutSavedAddressFails(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanErr: ErrAdapterDisabled}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := backend.Connect(ctx)
	assert.ErrorIs(t, err, ErrAdapterDisabled)

	scans, attempts, _, _ := fake.snapshot()
	assert.Equal(t, 3, scans)
	assert.Empty(t, attempts, "no connection may be attempted when no address is known")
}

func TestPhoneKeyBackend_ConnectBLE_NoDevicesFoundWithoutSavedAddress(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: nil}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := backend.Connect(ctx)
	assert.ErrorIs(t, err, ErrDeviceNotFound)

	_, attempts, _, _ := fake.snapshot()
	assert.Empty(t, attempts)
}

func TestPhoneKeyBackend_ConnectBLE_NoDevicesFoundFallsBackToSavedAddress(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: []ScanResult{}}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
		DeviceAddress:   "11:22:33:44:55:66",
	}, fake, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))

	_, attempts, _, _ := fake.snapshot()
	require.Len(t, attempts, 1)
	assert.Equal(t, "11:22:33:44:55:66", attempts[0].address)
}

func TestPhoneKeyBackend_Connect_ClosedBackend(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := &fakeBLETransport{scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
	backend := newBLEConnectFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
	}, fake, 0)

	require.NoError(t, backend.Close())

	err := backend.Connect(context.Background())
	assert.ErrorIs(t, err, ErrBackendClosed)

	scans, attempts, _, _ := fake.snapshot()
	assert.Zero(t, scans, "a closed backend must not touch the radio")
	assert.Empty(t, attempts)
}

// TestConnectBLE_WrongPhoneFoundFirst proves that the connect goes on to the
// paired phone, and that the phone that failed the identity check is tried
// once and keeps its BlueZ entry.
func TestConnectBLE_WrongPhoneFoundFirst(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, key: newPhoneKey(t)},
		nearbyPhone{address: pairedPhoneAddr, key: paired})
	backend := newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{})

	require.NoError(t, backend.Connect(nearbyContext(t)))
	assert.Equal(t, []string{wrongPhoneAddr, pairedPhoneAddr}, fake.addresses())
	assert.Equal(t, pairedPhoneAddr, backend.ConnectedAddress())
	scans, _, cleans, removes := fake.snapshot()
	assert.Equal(t, 1, scans, "scans")
	assert.Empty(t, cleans, "cleaned addresses")
	assert.Zero(t, removes, "removals")
}

// TestConnectBLE_OrderOfPhones proves the order: the saved address, then the
// saved name, then the others as the scan found them.
func TestConnectBLE_OrderOfPhones(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const savedAddr, namedAddr = "AA:BB:CC:DD:EE:03", "AA:BB:CC:DD:EE:04"
	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, name: "Other", key: newPhoneKey(t)},
		nearbyPhone{address: pairedPhoneAddr, key: paired},
		nearbyPhone{address: namedAddr, name: "Pixel", key: newPhoneKey(t)},
		nearbyPhone{address: savedAddr, name: "Other", key: newPhoneKey(t)})
	backend := newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{DeviceAddress: savedAddr, DeviceName: "Pixel"})

	require.NoError(t, backend.Connect(nearbyContext(t)))
	assert.Equal(t, []string{savedAddr, namedAddr, wrongPhoneAddr, pairedPhoneAddr}, fake.addresses())
	assert.Equal(t, savedAddr, fake.scanStops()[0], "the scan ends at the saved address")
	_, _, _, removes := fake.snapshot()
	assert.Zero(t, removes, "removals")
}

// TestConnectBLE_SavedAddressRefused proves that a scan that ended at the saved
// address is followed by one over the whole time when that phone is another one.
func TestConnectBLE_SavedAddressRefused(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, key: newPhoneKey(t)},
		nearbyPhone{address: pairedPhoneAddr, key: paired})
	backend := newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{DeviceAddress: wrongPhoneAddr})

	require.NoError(t, backend.Connect(nearbyContext(t)))
	assert.Equal(t, []string{wrongPhoneAddr, pairedPhoneAddr}, fake.addresses())
	assert.Equal(t, []string{wrongPhoneAddr, ""}, fake.scanStops())
}

// TestConnectBLE_NoPairedPhone proves the error when every phone found failed
// the identity check, and that none of them is tried again.
func TestConnectBLE_NoPairedPhone(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, key: newPhoneKey(t)},
		nearbyPhone{address: otherPhoneAddr, key: newPhoneKey(t)})
	backend := newNearbyBackend(t, fake, newPhoneKey(t), PhoneKeyBackendConfig{DeviceAddress: wrongPhoneAddr})

	err := backend.Connect(nearbyContext(t))
	require.ErrorIs(t, err, ErrUntrustedDevice)
	require.ErrorIs(t, err, ErrStaticKeyMismatch)
	require.NotErrorIs(t, err, ErrDeviceNotFound)
	require.ErrorContains(t, err, "phones were found, but none is the paired one")
	assert.Equal(t, []string{wrongPhoneAddr, otherPhoneAddr}, fake.addresses())
	assert.Empty(t, backend.ConnectedAddress())
	_, _, _, removes := fake.snapshot()
	assert.Zero(t, removes, "removals")
}

// TestConnectBLE_NoPhoneFound proves that a scan without a result stays
// ErrDeviceNotFound with a pairing record.
func TestConnectBLE_NoPhoneFound(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	fake := newNearbyPhones(t)
	backend := newNearbyBackend(t, fake, newPhoneKey(t), PhoneKeyBackendConfig{})

	err := backend.Connect(nearbyContext(t))
	require.ErrorIs(t, err, ErrDeviceNotFound)
	require.NotErrorIs(t, err, ErrUntrustedDevice)
	assert.Empty(t, fake.addresses())
}

// TestConnectBLE_ManyPhones proves that the number of connections is limited,
// for phones that are not the paired one and for connections that fail.
func TestConnectBLE_ManyPhones(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const phoneCount, limit = 20, 8
	for _, tt := range []struct {
		name    string
		failing bool
		want    error
	}{
		{name: "other phones", want: ErrUntrustedDevice},
		{name: "failing connections", failing: true, want: errFakeConnect},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key := newPhoneKey(t)
			phones := make([]nearbyPhone, phoneCount)
			for i := range phones {
				phones[i] = nearbyPhone{address: fmt.Sprintf("AA:BB:CC:DD:EE:%02X", i), key: key}
			}
			fake := newNearbyPhones(t, phones...)
			if tt.failing {
				fake.phones = nil
			}
			backend := newNearbyBackend(t, fake, newPhoneKey(t), PhoneKeyBackendConfig{})

			require.ErrorIs(t, backend.Connect(nearbyContext(t)), tt.want)
			assert.Len(t, fake.addresses(), limit)
		})
	}
}

// TestConnectBLE_SilentPhone proves that a phone that answers nothing does not
// use up the time of the paired one.
func TestConnectBLE_SilentPhone(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, silent: true},
		nearbyPhone{address: pairedPhoneAddr, key: paired})
	backend := newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{ConnectTimeout: 2 * time.Second})

	require.NoError(t, backend.Connect(nearbyContext(t)))
	assert.Equal(t, []string{wrongPhoneAddr, pairedPhoneAddr}, fake.addresses())
}

// TestConnectBLE_EndedContextWithPhonesLeft proves that an ended context ends
// the connect, and no other phone is tried.
func TestConnectBLE_EndedContextWithPhonesLeft(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, silent: true},
		nearbyPhone{address: pairedPhoneAddr, key: paired})
	backend := newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{ConnectTimeout: time.Minute})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	require.ErrorIs(t, backend.Connect(ctx), context.DeadlineExceeded)
	assert.Equal(t, []string{wrongPhoneAddr}, fake.addresses())
}

// TestConnectBLE_RefusedLiveAttestation proves that a phone that fails the
// required live attestation is not the paired one, and that its address is not
// reported before the check has passed.
func TestConnectBLE_RefusedLiveAttestation(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	errRefused := errors.New("fake: attestation refused")
	paired := newPhoneKey(t)
	fake := newNearbyPhones(t,
		nearbyPhone{address: wrongPhoneAddr, key: paired, attests: true},
		nearbyPhone{address: pairedPhoneAddr, key: paired, attests: true})
	var backend *PhoneKeyBackend
	var early []string
	backend = newNearbyBackend(t, fake, paired, PhoneKeyBackendConfig{
		RequireLiveAttestation: true,
		LiveAttest: func(ctx context.Context, exchange pairingproto.RPCExchange, _ []byte) error {
			early = append(early, backend.ConnectedAddress())
			if _, err := exchange(ctx, &pairingproto.Request{ID: 1, Method: pairingproto.MethodPing}); err != nil {
				return err
			}
			if fake.ConnectedAddress() == wrongPhoneAddr {
				return errRefused
			}
			return nil
		},
	})

	require.NoError(t, backend.Connect(nearbyContext(t)))
	assert.Equal(t, []string{wrongPhoneAddr, pairedPhoneAddr}, fake.addresses())
	assert.Equal(t, []string{"", ""}, early, "addresses reported before the check passed")
	assert.Equal(t, pairedPhoneAddr, backend.ConnectedAddress())
}
