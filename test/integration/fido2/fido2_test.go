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

//go:build integration && linux

// Package fido2 provides E2E integration tests for the xkey fido2 CLI command.
// These tests start the xkey fido2 daemon as a subprocess and interact with it
// through the OS (fido2-token) and CLI commands (xkey touch, xkey pin).
package fido2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// =============================================================================
// Help and Usage Tests
// =============================================================================

// TestFIDO2_HelpOutput verifies that `xkey fido2 --help` prints usage
// information including key terms like "fido2", "UHID", and "storage".
func TestFIDO2_HelpOutput(t *testing.T) {
	h := NewFIDO2TestHelper(t)

	result := h.RunFido2("--help")
	require.True(t, result.Success(), "fido2 --help should succeed: %s", result.Combined())

	assert.True(t, result.OutputContains("fido2"),
		"Help output should mention fido2")
	assert.True(t, result.OutputContains("UHID"),
		"Help output should mention UHID")
	assert.True(t, result.OutputContains("storage"),
		"Help output should mention storage")
}

// =============================================================================
// Daemon Lifecycle Tests
// =============================================================================

// TestFIDO2_DaemonStartStop verifies that the fido2 daemon starts, creates a
// virtual HID device discoverable by fido2-token, and cleanly stops.
func TestFIDO2_DaemonStartStop(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	h := NewFIDO2TestHelper(t)
	cmd := h.StartDaemon()

	// Wait for the virtual HID device to appear in the OS.
	devPath, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Virtual FIDO2 device should appear")
	t.Logf("Device appeared at: %s", devPath)

	// Verify fido2-token -L lists the device.
	listResult := h.RunFido2Token("-L")
	require.True(t, listResult.Success(), "fido2-token -L should succeed")
	assert.True(t, listResult.OutputContains(devPath),
		"fido2-token -L should list the virtual device")

	// Stop the daemon.
	h.StopDaemon(cmd)

	// Verify the daemon's IPC socket is removed after shutdown. In
	// privileged containers with shared /dev and no udevd, the UHID
	// device node may persist indefinitely after UHID_DESTROY, so we
	// verify daemon lifecycle through the IPC socket instead.
	var socketGone bool
	for i := 0; i < 20; i++ {
		time.Sleep(100 * time.Millisecond)
		if _, err := os.Stat(h.socketPath); os.IsNotExist(err) {
			socketGone = true
			break
		}
	}
	assert.True(t, socketGone,
		"IPC socket should be removed after daemon stop")
}

// TestFIDO2_DeviceInfo verifies that fido2-token -I returns valid device
// information from the running daemon.
func TestFIDO2_DeviceInfo(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	h := NewFIDO2TestHelper(t)
	h.StartDaemon()

	devPath, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Virtual FIDO2 device should appear")

	infoResult := h.RunFido2Token("-I", devPath)
	require.True(t, infoResult.Success(),
		"fido2-token -I should succeed: %s", infoResult.Combined())

	// The output should contain version or protocol identifiers.
	combined := infoResult.Combined()
	assert.Condition(t, func() bool {
		return containsAny(combined, "FIDO_2_0", "FIDO_2_1", "fido2")
	}, "Device info should mention a FIDO2 version or identifier")

	t.Logf("Device info:\n%s", combined)
}

// =============================================================================
// Device Product Name Tests
// =============================================================================

// TestFIDO2_DeviceProductName verifies that the xKey virtual FIDO2 device's
// product name appears correctly in `fido2-token -L` output. This validates
// that the libfido2 HID_NAME fallback is working and that the daemon
// correctly propagates the --name flag to the UHID device descriptor.
func TestFIDO2_DeviceProductName(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	const expectedName = "xKey Test Authenticator"

	h := NewFIDO2TestHelper(t)
	h.StartDaemon("--name", expectedName)

	// Wait for the device to appear with the expected product name.
	dev, err := h.WaitForDeviceWithName(expectedName, 15*time.Second)
	require.NoError(t, err,
		"Virtual FIDO2 device with name %q should appear in fido2-token -L output",
		expectedName)

	t.Logf("Device appeared at %s with display name: %q", dev.Path, dev.DisplayName)

	// Parse the full listing and verify our device is present with correct name.
	listResult := h.RunFido2Token("-L")
	require.True(t, listResult.Success(), "fido2-token -L should succeed")

	devices := parseFido2TokenListWithInfo(listResult.Stdout)
	require.NotEmpty(t, devices, "fido2-token -L should list at least one device")

	// Find our device in the listing and verify the display name.
	var found bool
	for _, d := range devices {
		if d.Path == dev.Path {
			found = true
			assert.Contains(t, d.DisplayName, expectedName,
				"Device display name should contain the configured product name")
			assert.NotEmpty(t, d.VendorID,
				"Parsed device should have a vendor ID")
			assert.NotEmpty(t, d.ProductID,
				"Parsed device should have a product ID")
			break
		}
	}
	assert.True(t, found,
		"Device at %s should be present in parsed fido2-token -L output", dev.Path)
}

// =============================================================================
// Storage Option Tests
// =============================================================================

// TestFIDO2_StorageOptions verifies the daemon starts successfully with
// different storage configurations.
func TestFIDO2_StorageOptions(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	tests := []struct {
		name        string
		args        []string
		useOverride bool // true to use StartDaemonWithOverrides instead of StartDaemon
	}{
		{
			name:        "memory",
			args:        []string{"--storage", "memory"},
			useOverride: true,
		},
		{
			name: "file",
			args: []string{"--storage", "file"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := NewFIDO2TestHelper(t)

			var daemonCmd *exec.Cmd
			if tc.useOverride {
				daemonCmd = h.StartDaemonWithOverrides(tc.args...)
			} else {
				daemonCmd = h.StartDaemon(tc.args...)
			}

			devPath, err := h.WaitForDevice(15 * time.Second)
			require.NoError(t, err, "Device should appear with %s storage", tc.name)
			t.Logf("Device appeared at %s with %s storage", devPath, tc.name)

			h.StopDaemon(daemonCmd)
		})
	}
}

// =============================================================================
// Custom Flag Tests
// =============================================================================

// TestFIDO2_CustomFlags verifies the daemon starts with various custom flag
// combinations and that flag values are applied correctly.
func TestFIDO2_CustomFlags(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	tests := []struct {
		name         string
		args         []string
		expectedName string // if non-empty, verify this name appears in fido2-token -L
	}{
		{
			name:         "custom_name",
			args:         []string{"--name", "CustomDevice"},
			expectedName: "CustomDevice",
		},
		{
			name: "custom_serial",
			args: []string{"--serial", "ABC123"},
		},
		{
			name: "software_backend",
			args: []string{"--backend", "software"},
		},
		{
			name: "attestation_none",
			args: []string{"--attestation", "none"},
		},
		{
			name: "attestation_packed",
			args: []string{"--attestation", "packed"},
		},
		{
			name: "custom_timeout",
			args: []string{"--timeout", "60s"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := NewFIDO2TestHelper(t)
			daemonCmd := h.StartDaemon(tc.args...)

			if tc.expectedName != "" {
				// Verify the custom name appears in fido2-token -L output.
				dev, err := h.WaitForDeviceWithName(tc.expectedName, 15*time.Second)
				require.NoError(t, err,
					"Device with name %q should appear with flags: %v",
					tc.expectedName, tc.args)
				assert.Contains(t, dev.DisplayName, tc.expectedName,
					"fido2-token -L display name should contain the custom name")
				t.Logf("Device appeared at %s with display name %q",
					dev.Path, dev.DisplayName)
			} else {
				devPath, err := h.WaitForDevice(15 * time.Second)
				require.NoError(t, err,
					"Device should appear with flags: %v", tc.args)
				t.Logf("Device appeared at %s with flags %v", devPath, tc.args)
			}

			h.StopDaemon(daemonCmd)
		})
	}
}

// =============================================================================
// PIN Tests
// =============================================================================

// TestFIDO2_PINEnabled verifies that starting the daemon with --set-pin
// correctly enables PIN support, visible in device info output.
func TestFIDO2_PINEnabled(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	h := NewFIDO2TestHelper(t)
	h.StartDaemon("--set-pin", "123456")

	devPath, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Device should appear with PIN enabled")

	infoResult := h.RunFido2Token("-I", devPath)
	require.True(t, infoResult.Success(),
		"fido2-token -I should succeed: %s", infoResult.Combined())

	combined := infoResult.Combined()
	assert.Condition(t, func() bool {
		return containsAny(combined, "clientPin", "pin")
	}, "Device info should indicate PIN support when PIN is set")

	t.Logf("PIN-enabled device info:\n%s", combined)
}

// =============================================================================
// Invalid Argument Tests
// =============================================================================

// TestFIDO2_InvalidArgs verifies that invalid arguments cause the command to
// fail with a non-zero exit code.
func TestFIDO2_InvalidArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "invalid_storage",
			args: []string{"--storage", "invalid"},
		},
		{
			name: "invalid_backend",
			args: []string{"--backend", "invalid"},
		},
		{
			name: "invalid_attestation",
			args: []string{"--attestation", "invalid"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := NewFIDO2TestHelper(t)
			result := h.RunFido2(tc.args...)
			assert.False(t, result.Success(),
				"fido2 with %v should fail", tc.args)
			t.Logf("Expected failure output: %s", result.Combined())
		})
	}
}

// =============================================================================
// Clean Shutdown Tests
// =============================================================================

// TestFIDO2_CleanShutdown verifies the daemon exits cleanly when sent SIGTERM.
func TestFIDO2_CleanShutdown(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	h := NewFIDO2TestHelper(t)
	cmd := h.StartDaemon()

	_, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Device should appear")

	// Send SIGTERM directly to the process.
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM),
		"Sending SIGTERM should not error")

	// Wait for the process to exit.
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case waitErr := <-done:
		// Process exited. A nil error or signal-based exit is acceptable.
		if waitErr != nil {
			t.Logf("Process exited with: %v (expected for signal termination)", waitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Daemon did not exit within 10s after SIGTERM")
	}
}

// =============================================================================
// Storage Persistence Tests
// =============================================================================

// TestFIDO2_StoragePersistence verifies that file storage survives daemon
// restarts. The daemon is started with file storage, stopped, and restarted
// with the same storage path.
func TestFIDO2_StoragePersistence(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	h := NewFIDO2TestHelper(t)

	// Phase 1: Start daemon with file storage.
	cmd1 := h.StartDaemon()

	devPath1, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Device should appear in phase 1")
	t.Logf("Phase 1: Device at %s", devPath1)

	h.StopDaemon(cmd1)

	// Verify storage files were created.
	entries, err := os.ReadDir(h.storagePath)
	require.NoError(t, err, "Should be able to read storage directory")
	t.Logf("Storage directory contains %d entries", len(entries))

	// Allow time for device cleanup.
	time.Sleep(500 * time.Millisecond)

	// Phase 2: Restart with the same storage path.
	cmd2 := h.StartDaemon()

	devPath2, err := h.WaitForDevice(15 * time.Second)
	require.NoError(t, err, "Device should appear in phase 2 after restart")
	t.Logf("Phase 2: Device at %s (restarted with existing storage)", devPath2)

	h.StopDaemon(cmd2)
}

// =============================================================================
// Credential Operations (CTAPHID to the daemon's device)
// =============================================================================

const (
	testRPID   = "e2e.example.com"
	testRPName = "xkey E2E"
)

// TestFIDO2_RegisterAndSign registers a credential with a running daemon
// through its virtual HID device, signs with that credential through the same
// device, and verifies the signature with the public key the registration
// returned.
func TestFIDO2_RegisterAndSign(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	client := NewFIDO2TestHelper(t).StartDaemonClient()

	cred := registerCredential(t, client, false)
	assertion, err := getAssertion(client, testRPID, cred.CredentialID, nil)
	require.NoError(t, err, "GetAssertion should succeed")
	requireValidAssertion(t, cred, assertion)
}

// TestFIDO2_MakeCredential verifies that the daemon creates distinct
// credentials, each bound to the relying party and with a usable public key.
func TestFIDO2_MakeCredential(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	client := NewFIDO2TestHelper(t).StartDaemonClient()

	first := registerCredential(t, client, false)
	second := registerCredential(t, client, false)
	assert.NotEqual(t, first.CredentialID, second.CredentialID,
		"Each registration should return its own credential ID")
	assert.NotEqual(t, first.PublicKeyCOSE, second.PublicKeyCOSE,
		"Each registration should return its own public key")
}

// TestFIDO2_GetAssertion verifies that the daemon signs with a discoverable
// credential when the request names none.
func TestFIDO2_GetAssertion(t *testing.T) {
	requireUHID(t)
	requireFido2Token(t)

	client := NewFIDO2TestHelper(t).StartDaemonClient()

	cred := registerCredential(t, client, true)
	assertion, err := getAssertion(client, testRPID, nil, nil)
	require.NoError(t, err, "GetAssertion should find the discoverable credential")
	require.NoError(t, checkAssertionIdentity(cred, assertion))
	requireValidAssertion(t, cred, assertion)
}

// registerCredential makes a credential for testRPID and checks that the
// authenticator data names the relying party and carries a decodable key.
func registerCredential(t *testing.T, sender cborSender, resident bool) *MakeCredentialResult {
	t.Helper()

	cred, err := makeCredential(sender, testRPID, testRPName, "e2e", "E2E User", []byte("e2e-user"), resident)
	require.NoError(t, err, "MakeCredential should succeed")
	require.NotEmpty(t, cred.CredentialID, "Registration should return a credential ID")

	rpIDHash := sha256.Sum256([]byte(testRPID))
	require.Equal(t, rpIDHash[:], cred.AuthData[:32], "Registration should be bound to the relying party")
	require.NotZero(t, cred.AuthData[32]&0x40, "Registration should carry attested credential data")
	require.NotZero(t, cred.AuthData[32]&0x01, "Registration should record the touch")

	_, _, err = authenticator.DecodeCOSEPublicKey(cred.PublicKeyCOSE)
	require.NoError(t, err, "Registration should return a valid public key")
	return cred
}

// requireValidAssertion checks the assertion signature with the public key of
// cred, and that the check fails for a changed signature, client data hash or
// authenticator data.
func requireValidAssertion(t *testing.T, cred *MakeCredentialResult, assertion *GetAssertionResult) {
	t.Helper()

	rpIDHash := sha256.Sum256([]byte(testRPID))
	require.GreaterOrEqual(t, len(assertion.AuthData), 37, "Assertion authenticator data is too short")
	require.Equal(t, rpIDHash[:], assertion.AuthData[:32], "Assertion should be bound to the relying party")
	require.NotZero(t, assertion.AuthData[32]&0x01, "Assertion should record the touch")

	tests := []struct {
		name                                string
		authData, clientDataHash, signature []byte
		want                                bool
	}{
		{"unchanged", assertion.AuthData, assertion.ClientDataHash, assertion.Signature, true},
		{"changed signature", assertion.AuthData, assertion.ClientDataHash, flipLastBit(assertion.Signature), false},
		{"changed client data hash", assertion.AuthData, flipLastBit(assertion.ClientDataHash), assertion.Signature, false},
		{"changed authenticator data", flipLastBit(assertion.AuthData), assertion.ClientDataHash, assertion.Signature, false},
	}
	for _, tc := range tests {
		valid, err := VerifySignature(cred.PublicKeyCOSE, tc.authData, tc.clientDataHash, tc.signature)
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.want, valid, "Signature check with %s", tc.name)
	}
}

// flipLastBit returns a copy of b with its last bit changed.
func flipLastBit(b []byte) []byte {
	c := append([]byte(nil), b...)
	c[len(c)-1] ^= 1
	return c
}

// =============================================================================
// CTAPHID client tests (no device needed)
// =============================================================================

// fakeHIDConn is a hidConn without a device: respond receives each written
// report without its report number, and queues input reports.
type fakeHIDConn struct {
	respond  func(packet []byte)
	reports  chan []byte
	deadline time.Time
}

func (f *fakeHIDConn) Write(report []byte) (int, error) {
	if len(report) != ctapHIDReportSize+1 || report[0] != 0 {
		return 0, &MessageError{Msg: "report is not a report number 0 and 64 bytes"}
	}
	f.respond(append([]byte(nil), report[1:]...))
	return len(report), nil
}

func (f *fakeHIDConn) Read(b []byte) (int, error) {
	select {
	case report := <-f.reports:
		return copy(b, report), nil
	case <-time.After(time.Until(f.deadline)):
		return 0, os.ErrDeadlineExceeded
	}
}

func (f *fakeHIDConn) SetReadDeadline(t time.Time) error {
	f.deadline = t
	return nil
}

func (f *fakeHIDConn) Close() error { return nil }

// TestCTAPHIDClient_RegisterAndSign runs the registration and signing helpers
// of the daemon tests against an authenticator in this process, so the client
// is tested on a host without /dev/uhid. It uses the daemon's user presence
// handler, but does not cover the daemon.
func TestCTAPHIDClient_RegisterAndSign(t *testing.T) {
	presenceHandler := presence.NewSocketHandler(notify.NewMultiNotifier(), slog.New(slog.DiscardHandler))
	auth, err := authenticator.NewAuthenticator(&authenticator.Config{
		EnableResidentKey:   true,
		Storage:             authenticator.NewMemoryStorage(),
		UserPresenceHandler: presenceHandler,
		UserPresenceTimeout: 5 * time.Second,
		KeyBackend:          createTestSoftwareBackend(t),
		AttestationFormat:   "none",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	handler := authenticator.NewCTAPHIDHandler(auth)
	t.Cleanup(func() { handler.Close() })
	// The handler blocks while it waits for a touch, so it runs beside the
	// client, as the daemon does.
	packets := make(chan []byte, 256)
	t.Cleanup(func() { close(packets) })
	go func() {
		for packet := range packets {
			handler.HandleMessage(packet)
		}
	}()
	conn := &fakeHIDConn{
		reports: make(chan []byte, 256),
		respond: func(packet []byte) { packets <- packet },
	}
	handler.SetResponseHandler(func(packet []byte) {
		conn.reports <- append([]byte(nil), packet...)
	})

	touches := 0
	client, err := newCTAPHIDClient(conn, func() (bool, error) {
		approved := presenceHandler.Approve()
		if approved {
			touches++
		}
		return approved, nil
	})
	require.NoError(t, err)
	require.NotEqual(t, broadcastCID, client.cid, "INIT should allocate a channel")

	cred := registerCredential(t, client, false)
	assertion, err := getAssertion(client, testRPID, cred.CredentialID, nil)
	require.NoError(t, err)
	requireValidAssertion(t, cred, assertion)

	discoverable := registerCredential(t, client, true)
	assertion, err = getAssertion(client, testRPID, nil, nil)
	require.NoError(t, err)
	require.NoError(t, checkAssertionIdentity(discoverable, assertion))
	requireValidAssertion(t, discoverable, assertion)

	require.Equal(t, 4, touches, "Each ceremony should take one touch")
}

// TestCTAPHIDClient_Framing verifies packet counts, headers and payload order
// around the packet boundaries, and that the reader reassembles each message.
func TestCTAPHIDClient_Framing(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	for _, tc := range []struct{ size, packets int }{
		{0, 1}, {57, 1}, {58, 2}, {116, 2}, {117, 3}, {ctapHIDMaxPayload, 129},
	} {
		payload := make([]byte, tc.size)
		for i := range payload {
			payload[i] = byte(i % 251)
		}

		packets, err := frameCTAPHIDMessage(cid, ctapHIDCBOR, payload)
		require.NoError(t, err)
		require.Len(t, packets, tc.packets, "payload of %d bytes", tc.size)

		conn := &fakeHIDConn{reports: make(chan []byte, len(packets)), deadline: time.Now().Add(5 * time.Second)}
		for i, packet := range packets {
			require.Len(t, packet, ctapHIDReportSize)
			require.Equal(t, cid[:], packet[:4])
			if i == 0 {
				require.Equal(t, byte(ctapHIDCBOR), packet[4])
			} else {
				require.Equal(t, byte(i-1), packet[4])
			}
			conn.reports <- packet
		}

		got, err := (&ctapHIDClient{conn: conn, cid: cid}).readMessage(ctapHIDCBOR)
		require.NoError(t, err)
		require.True(t, bytes.Equal(payload, got), "payload of %d bytes should survive framing", tc.size)
	}

	_, err := frameCTAPHIDMessage(cid, ctapHIDCBOR, make([]byte, ctapHIDMaxPayload+1))
	require.Error(t, err, "A payload over the CTAPHID limit should be refused")
}

// TestCTAPHIDClient_ReadMessage verifies which packets the reader skips and
// which it reports as errors.
func TestCTAPHIDClient_ReadMessage(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	packet := func(channel [4]byte, header ...byte) []byte {
		p := make([]byte, ctapHIDReportSize)
		copy(p, channel[:])
		copy(p[4:], header)
		return p
	}
	answer := packet(cid, ctapHIDCBOR, 0, 2, 0xAA, 0xBB)

	tests := []struct {
		name    string
		reports [][]byte
		wantErr string
	}{
		{"other channel", [][]byte{packet([4]byte{9, 9, 9, 9}, ctapHIDCBOR, 0, 1, 0xFF), answer}, ""},
		{"keepalive", [][]byte{packet(cid, ctapHIDKeepalive, 0, 1, 2), answer}, ""},
		{"stray continuation", [][]byte{packet(cid, 0), answer}, ""},
		{"error", [][]byte{packet(cid, ctapHIDError, 0, 1, 0x06)}, "CTAPHID error 0x06"},
		{"wrong command", [][]byte{packet(cid, ctapHIDMsg, 0, 1)}, "want 0x90"},
		{"lost continuation", [][]byte{packet(cid, ctapHIDCBOR, 0, 200), packet(cid, 1)}, "want 0"},
		{"no response", nil, os.ErrDeadlineExceeded.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := &fakeHIDConn{reports: make(chan []byte, 2), deadline: time.Now().Add(100 * time.Millisecond)}
			for _, report := range tc.reports {
				conn.reports <- report
			}
			got, err := (&ctapHIDClient{conn: conn, cid: cid}).readMessage(ctapHIDCBOR)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []byte{0xAA, 0xBB}, got)
		})
	}
}

// TestCTAPHIDClient_Touch verifies that the client repeats a touch that found
// no pending request, stops after an approval, and reports a failed touch.
func TestCTAPHIDClient_Touch(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	keepalive := make([]byte, ctapHIDReportSize)
	copy(keepalive, append(cid[:], ctapHIDKeepalive, 0, 1, ctapHIDKeepaliveTouch))
	answer := make([]byte, ctapHIDReportSize)
	copy(answer, append(cid[:], ctapHIDCBOR, 0, 1, 0xAA))

	newConn := func() *fakeHIDConn {
		conn := &fakeHIDConn{reports: make(chan []byte, 4), deadline: time.Now().Add(5 * time.Second)}
		for _, report := range [][]byte{keepalive, keepalive, keepalive, answer} {
			conn.reports <- report
		}
		return conn
	}

	calls := 0
	client := &ctapHIDClient{conn: newConn(), cid: cid, touch: func() (bool, error) {
		calls++
		return calls == 2, nil
	}}
	got, err := client.readMessage(ctapHIDCBOR)
	require.NoError(t, err)
	require.Equal(t, []byte{0xAA}, got)
	require.Equal(t, 2, calls)

	client = &ctapHIDClient{conn: newConn(), cid: cid, touch: func() (bool, error) {
		return false, os.ErrPermission
	}}
	_, err = client.readMessage(ctapHIDCBOR)
	require.ErrorIs(t, err, os.ErrPermission)
}

// captureSender records the request it is given and answers none.
type captureSender struct {
	cmd  byte
	data []byte
}

func (c *captureSender) SendCBOR(cmd byte, data []byte) ([]byte, error) {
	c.cmd, c.data = cmd, data
	return nil, io.EOF
}

// TestCeremonyRequests_CanonicalCBOR compares the requests of both ceremony
// helpers with fixed CTAP2 canonical encodings.
func TestCeremonyRequests_CanonicalCBOR(t *testing.T) {
	fromHex := func(parts ...string) []byte {
		b, err := hex.DecodeString(strings.Join(parts, ""))
		require.NoError(t, err)
		return b
	}
	credID := []byte{1, 2}

	var sender captureSender
	_, err := makeCredential(&sender, "a.example", "A", "u", "U", []byte{3, 4}, true)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, byte(cmdMakeCredential), sender.cmd)
	require.Greater(t, len(sender.data), 36)
	// The helper picks a random client data hash, which is copied from the
	// request; every other byte is fixed.
	hash := hex.EncodeToString(sender.data[4:36])
	require.Equal(t, fromHex(
		"a5",
		"015820", hash,
		"02a2", "626964", "69612e6578616d706c65", "646e616d65", "6141",
		"03a3", "626964", "420304", "646e616d65", "6175", "6b646973706c61794e616d65", "6155",
		"0481a2", "63616c67", "26", "6474797065", "6a7075626c69632d6b6579",
		"07a1", "62726b", "f5",
	), sender.data)

	clientDataHash := bytes.Repeat([]byte{0x5A}, 32)
	_, err = getAssertion(&sender, "a.example", credID, clientDataHash)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, byte(cmdGetAssertion), sender.cmd)
	require.Equal(t, fromHex(
		"a3",
		"01", "69612e6578616d706c65",
		"025820", strings.Repeat("5a", 32),
		"0381a2", "626964", "420102", "6474797065", "6a7075626c69632d6b6579",
	), sender.data)
}

// replySender answers every request with the same response.
type replySender []byte

func (r replySender) SendCBOR(byte, []byte) ([]byte, error) { return r, nil }

// TestGetAssertion_Identity verifies that the IDs of a response are decoded and
// that an assertion for another or an unnamed credential or user is refused.
func TestGetAssertion_Identity(t *testing.T) {
	cred := &MakeCredentialResult{CredentialID: []byte("credential"), UserID: []byte("user")}
	entity := func(id any) map[string]any { return map[string]any{"id": id} }

	tests := []struct {
		name             string
		credential, user any
		decodeErr        string
		identityErr      string
	}{
		{"registered", entity(cred.CredentialID), entity(cred.UserID), "", ""},
		{"other credential", entity([]byte("other")), entity(cred.UserID), "", "assertion names credential"},
		{"other user", entity(cred.CredentialID), entity([]byte("other")), "", "assertion names user"},
		{"no credential", nil, entity(cred.UserID), "", "assertion names credential"},
		{"no user", entity(cred.CredentialID), nil, "", "assertion names user"},
		{"credential is not a map", "credential", entity(cred.UserID), "credential descriptor is not a map", ""},
		{"user ID is not bytes", entity(cred.CredentialID), entity("user"), "user entity has no id", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			response := map[int]any{2: []byte("authData"), 3: []byte("signature")}
			if tc.credential != nil {
				response[1] = tc.credential
			}
			if tc.user != nil {
				response[4] = tc.user
			}
			data, err := marshalCTAP2(response)
			require.NoError(t, err)

			assertion, err := getAssertion(replySender(append([]byte{statusOK}, data...)), testRPID, nil, nil)
			if tc.decodeErr != "" {
				require.ErrorContains(t, err, tc.decodeErr)
				return
			}
			require.NoError(t, err)
			err = checkAssertionIdentity(cred, assertion)
			if tc.identityErr != "" {
				require.ErrorContains(t, err, tc.identityErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestCTAPHIDClient_RequiresTouch verifies that a ceremony which succeeds
// without an approved touch of its own is an error, and that a refused ceremony
// and a command that needs no touch are returned as they are.
func TestCTAPHIDClient_RequiresTouch(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	packet := func(cmd, value byte) []byte {
		p := make([]byte, ctapHIDReportSize)
		copy(p, append(cid[:], cmd, 0, 1, value))
		return p
	}

	const noTouch = "without an approved touch"
	tests := []struct {
		name     string
		cmd      byte
		asks     bool
		approves bool
		status   byte
		wantErr  string
	}{
		{"registration not asking", cmdMakeCredential, false, true, statusOK, noTouch},
		{"assertion not asking", cmdGetAssertion, false, true, statusOK, noTouch},
		{"registration not approved", cmdMakeCredential, true, false, statusOK, noTouch},
		{"assertion not approved", cmdGetAssertion, true, false, statusOK, noTouch},
		{"registration approved", cmdMakeCredential, true, true, statusOK, ""},
		{"assertion approved", cmdGetAssertion, true, true, statusOK, ""},
		{"assertion refused", cmdGetAssertion, false, true, statusNoCredentials, ""},
		{"no ceremony", cmdGetInfo, false, true, statusOK, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			asks, approves := true, true
			status := byte(statusOK)
			conn := &fakeHIDConn{reports: make(chan []byte, 2)}
			conn.respond = func([]byte) {
				if asks {
					conn.reports <- packet(ctapHIDKeepalive, ctapHIDKeepaliveTouch)
				}
				conn.reports <- packet(ctapHIDCBOR, status)
			}
			client := &ctapHIDClient{conn: conn, cid: cid, touch: func() (bool, error) {
				return approves, nil
			}}

			// The touch of an earlier ceremony must not count for the next.
			_, err := client.SendCBOR(cmdMakeCredential, nil)
			require.NoError(t, err)

			asks, approves, status = tc.asks, tc.approves, tc.status
			resp, err := client.SendCBOR(tc.cmd, nil)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []byte{tc.status}, resp)
		})
	}
}

// TestOpenHIDRaw_RefusesOtherNodes verifies that a node the kernel does not
// report as the daemon's device is never returned to a caller.
func TestOpenHIDRaw_RefusesOtherNodes(t *testing.T) {
	_, err := openHIDRaw(os.DevNull, "xkey-e2e", 0, hidRawName)
	require.ErrorContains(t, err, "failed to read HID device name")

	_, err = openHIDRaw(filepath.Join(t.TempDir(), "missing"), "xkey-e2e", 0, hidRawName)
	require.ErrorIs(t, err, os.ErrNotExist)
}

// TestOpenCTAPHIDClient_RefusesOtherName verifies that nothing is written to a
// node whose name lookup works and returns another name. A FIFO stands in for
// the node: what the client writes to it stays there for the test to read.
func TestOpenCTAPHIDClient_RefusesOtherName(t *testing.T) {
	// The device refuses the channel at once, so a client that gets as far as
	// writing its request does not wait for an answer.
	refusal := make([]byte, ctapHIDReportSize)
	copy(refusal, append(broadcastCID[:], ctapHIDError, 0, 1, 0x06))

	open := func(t *testing.T, name string) (left []byte, err error) {
		path := filepath.Join(t.TempDir(), "hidraw")
		require.NoError(t, unix.Mkfifo(path, 0o600))
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		defer func() { _ = unix.Close(fd) }()
		_, err = unix.Write(fd, refusal)
		require.NoError(t, err)

		lookups := 0
		client, openErr := openCTAPHIDClient(path, "xkey-e2e", 0, func(f *os.File) (string, error) {
			lookups++
			require.Equal(t, path, f.Name())
			return name, nil
		}, nil)
		require.Nil(t, client)
		require.Equal(t, 1, lookups)

		buf := make([]byte, 4*ctapHIDReportSize)
		n, err := unix.Read(fd, buf)
		require.NoError(t, err)
		return buf[:n], openErr
	}

	// Device discovery matches on a substring, so it could pick this name.
	left, err := open(t, "xkey-e2e-backup")
	require.ErrorContains(t, err, `is device "xkey-e2e-backup", not the daemon's device "xkey-e2e"`)
	require.Equal(t, refusal, left, "Only the device's own report should be in the node")

	// With the daemon's name the client takes that report and writes INIT, so
	// the check above sees a write when there is one.
	left, err = open(t, "xkey-e2e")
	require.ErrorContains(t, err, "CTAPHID error 0x06")
	require.Len(t, left, ctapHIDReportSize+1)
	require.Equal(t, byte(ctapHIDInit), left[5])
}

// =============================================================================
// Helpers
// =============================================================================

// containsAny returns true if s contains any of the substrings (case-insensitive).
func containsAny(s string, substrs ...string) bool {
	lower := strings.ToLower(s)
	for _, sub := range substrs {
		if strings.Contains(lower, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// StartDaemonWithOverrides starts the daemon with the given args replacing
// the default storage flags entirely. This allows tests like "memory" storage
// to override the default "file" storage set by StartDaemon.
func (h *FIDO2TestHelper) StartDaemonWithOverrides(extraArgs ...string) *exec.Cmd {
	h.t.Helper()

	baseArgs := []string{
		"fido2",
		"--socket", h.socketPath,
		"--notify", "none",
		"--require-touch=false",
	}
	baseArgs = append(baseArgs, extraArgs...)

	cmd := exec.Command(h.binaryPath, baseArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		h.t.Fatalf("Failed to start fido2 daemon: %v", err)
	}

	// Wait for the IPC socket to appear.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(h.socketPath); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if _, err := os.Stat(h.socketPath); os.IsNotExist(err) {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		h.t.Fatalf("Daemon socket did not appear within 15s at %s", h.socketPath)
	}

	h.t.Cleanup(func() {
		h.StopDaemon(cmd)
	})

	return cmd
}
