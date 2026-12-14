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

package services

// shared_test_helpers_test.go contains test helpers that were previously
// defined in test files that have been broken by the SealService SDK
// migration (sealMockTPM -> sealMockClient). These helpers are needed
// by still-working test files.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// freeLoopbackPort returns a loopback TCP port that is free at the moment of
// the call. It is released before returning, so a caller that must occupy
// the port itself (e.g. to provoke a "port already in use" error from
// another component) needs to bind it again right away.
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("release reserved loopback port: %v", err)
	}
	return port
}

// Default PIN values for tests that need to pass mandatory validation.
const (
	testSOPin   = "123456"
	testUserPin = "654321"
)

// wizardMockPINBackend implements qrdbsdk.PINBackend for setup wizard tests.
type wizardMockPINBackend struct {
	strategy    qrdbsdk.PINStrategyID
	soPINSet    bool
	userPINSet  bool
	initialized bool
	soPIN       string
	userPIN     string

	setSOPINErr   error
	setUserPINErr error
	verifySOErr   error
	verifyUserErr error

	// Call counters let tests assert that a strategy-inapplicable operation
	// (e.g. SO PIN management against a tpm2 backend) was never attempted,
	// rather than merely tolerating its (design-mandated) failure.
	setSOPINCalls    int
	changeSOPINCalls int
	verifySOPINCalls int

	lockoutStatus *qrdbsdk.PINLockoutStatus
}

func (m *wizardMockPINBackend) Strategy() qrdbsdk.PINStrategyID             { return m.strategy }
func (m *wizardMockPINBackend) SOPINSet() bool                              { return m.soPINSet }
func (m *wizardMockPINBackend) UserPINSet() bool                            { return m.userPINSet }
func (m *wizardMockPINBackend) IsInitialized() bool                         { return m.initialized }
func (m *wizardMockPINBackend) GetLockoutStatus() *qrdbsdk.PINLockoutStatus { return m.lockoutStatus }

func (m *wizardMockPINBackend) SetSOPIN(_, newSOPIN string) error {
	m.setSOPINCalls++
	if m.setSOPINErr != nil {
		return m.setSOPINErr
	}
	m.soPIN = newSOPIN
	m.soPINSet = true
	m.initialized = true
	return nil
}

func (m *wizardMockPINBackend) SetUserPIN(_, newUserPIN string) error {
	if m.setUserPINErr != nil {
		return m.setUserPINErr
	}
	m.userPIN = newUserPIN
	m.userPINSet = true
	return nil
}

func (m *wizardMockPINBackend) ChangeSOPIN(_, _ string) error {
	m.changeSOPINCalls++
	return nil
}

func (m *wizardMockPINBackend) ChangeUserPIN(_, _ string) error { return nil }

func (m *wizardMockPINBackend) VerifySOPIN(p string) error {
	m.verifySOPINCalls++
	if m.verifySOErr != nil {
		return m.verifySOErr
	}
	if m.soPIN != "" && p != m.soPIN {
		return errors.New("SO PIN mismatch")
	}
	return nil
}

func (m *wizardMockPINBackend) VerifyUserPIN(_ string) error { return m.verifyUserErr }
func (m *wizardMockPINBackend) ResetLockout(_ string) error  { return nil }

// newWizardPINService creates a PINService backed by the given PINBackend.
func newWizardPINService(backend qrdbsdk.PINBackend) *PINService {
	svc := NewPINService()
	svc.SetContext(context.Background())
	if backend != nil {
		pinSvc := qrdbsdk.NewPINService(backend, slog.Default())
		svc.SetPINService(pinSvc)
	}
	return svc
}

// lastEventOfType returns the most recent event matching the given type,
// or nil if no matching event is found.
func lastEventOfType(log *[]*events.Event, eventType events.EventType) *events.Event {
	if log == nil {
		return nil
	}
	for i := len(*log) - 1; i >= 0; i-- {
		if (*log)[i].Type == eventType {
			return (*log)[i]
		}
	}
	return nil
}

// containsSubstring returns true if any string in the slice contains substr.
func containsSubstring(items []string, substr string) bool {
	for _, item := range items {
		if strings.Contains(item, substr) {
			return true
		}
	}
	return false
}

// testConfigData returns a GUIConfigData suitable for auto-unseal tests.
func testConfigData() *GUIConfigData {
	return &GUIConfigData{
		Theme:        "system",
		WindowWidth:  1024,
		WindowHeight: 768,
	}
}

// newTestConfigPair creates a config getter and saver backed by the given initial config.
func newTestConfigPair(initial *GUIConfigData) (func() *GUIConfigData, func(*GUIConfigData) error) {
	cfg := initial
	return func() *GUIConfigData { return cfg },
		func(data *GUIConfigData) error { cfg = data; return nil }
}

// testSetupWizard bundles a SetupWizardService with accessor helpers.
type testSetupWizard struct {
	svc        *SetupWizardService
	configFunc func() *GUIConfigData
	eventLog   *[]*events.Event
}

// newTestSetupWizard creates a SetupWizardService wired with in-memory config
// helpers. Use tw.configFunc() to read persisted config state.
//
// The underlying SetupWizardService is built via struct literal rather than
// NewSetupWizardService: most callers of this helper do not exercise
// PIN-specific behavior and wire their own PINService with SetPINService
// when they do (see wireSOPIN in setup_wizard_factory_reset_test.go), so
// this stays a same-package, white-box construction rather than forcing
// every caller to supply one.
func newTestSetupWizard(cfg *GUIConfigData) *testSetupWizard {
	svc := &SetupWizardService{}
	svc.SetContext(context.Background())

	configFunc, configSave := newTestConfigPair(cfg)
	svc.SetConfigFunc(configFunc)
	svc.SetConfigSaveFunc(configSave)

	var eventLog []*events.Event
	svc.SetEventEmitter(func(e events.Event) {
		eventLog = append(eventLog, &e)
	})

	return &testSetupWizard{
		svc:        svc,
		configFunc: configFunc,
		eventLog:   &eventLog,
	}
}

// testConfigDataWithAutoUnseal returns a GUIConfigData with LUKS auto-unseal
// configured under the built-in platform policy.
func testConfigDataWithAutoUnseal(blobID string) *GUIConfigData {
	cfg := testConfigData()
	cfg.AutoUnsealEnabled = true
	cfg.AutoUnsealBlobID = blobID
	cfg.AutoUnsealTPMPolicy = xkms.TPMPolicyPlatform
	return cfg
}
