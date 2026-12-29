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

// setup_wizard_completion_test.go checks that the three setup flows report
// completion (the event, result.SetupComplete and the saved SetupComplete)
// only when every step succeeded (#53).

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/luks"
)

var errFakeDiskFull = errors.New("disk full")

// eventCount returns how many events of the type were sent.
func (h *provisioningHarness) eventCount(typ events.EventType) int {
	n := 0
	for _, e := range h.events {
		if e.Type == typ {
			n++
		}
	}
	return n
}

// recordSaves replaces the GUI config save. Every config offered is
// recorded; the save fails when fail returns true for its 1-based number.
func (h *provisioningHarness) recordSaves(fail func(n int) bool) *[]GUIConfigData {
	var offered []GUIConfigData
	h.svc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		offered = append(offered, *c)
		if fail(len(offered)) {
			return errFakeDiskFull
		}
		h.cfg = c
		return nil
	})
	return &offered
}

func neverFail(int) bool  { return false }
func alwaysFail(int) bool { return true }

// newOnboardingHarness returns a harness on which SO provisioning is done.
func newOnboardingHarness(t *testing.T) *provisioningHarness {
	t.Helper()
	h := newProvisioningHarness(t, nil)
	h.markSOProvisioned(t)
	return h
}

// markSOProvisioned leaves the state of a finished SO provisioning.
func (h *provisioningHarness) markSOProvisioned(t *testing.T) {
	t.Helper()
	h.pin.soPIN = testSOPin
	h.pin.soPINSet = true
	require.NoError(t, config.Save(config.DefaultConfig()))
	require.NoError(t, config.WritePolicyHMAC(
		config.DefaultPolicy(), testSOPin, config.PolicyHMACPath(h.configDir)))
}

// breakUnifiedSave points the unified config at a directory that is a
// dangling symlink: the config loads as defaults and cannot be saved, for
// every user including root.
func breakUnifiedSave(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	link := filepath.Join(dir, "xkey")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing", "target"), link))
	config.SetConfigDir(link) // isolateHome's cleanup restores it

	cfg, err := config.Load()
	require.NoError(t, err, "the unified config must still load")
	require.Error(t, config.Save(cfg), "the unified config must not be saveable")
}

func onboardingChoices() *UserOnboardingChoices {
	return &UserOnboardingChoices{SOPIN: testSOPin, UserPIN: testUserPin}
}

func assertOnboardingNotComplete(t *testing.T, h *provisioningHarness, res *SetupResult) {
	t.Helper()
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.Zero(t, h.eventCount(events.EventUserOnboarded))
	assert.True(t, containsSubstring(res.Errors, "setup not marked complete"), "errors: %v", res.Errors)
	assert.True(t, containsSubstring(res.Errors, "run onboarding again"), "errors: %v", res.Errors)
}

func TestSetupCompletion_SOProvisioning_Success(t *testing.T) {
	h := newProvisioningHarness(t, nil)

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.Success, "errors: %v", res.Errors)
	assert.False(t, res.SetupComplete, "user onboarding is still required")
	assert.Equal(t, 1, h.eventCount(events.EventSOProvisioningCompleted))
}

func TestSetupCompletion_SOProvisioning_ConfigSaveFails(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	breakUnifiedSave(t)

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.True(t, containsSubstring(res.Errors, "config save failed"), "errors: %v", res.Errors)
	assert.Zero(t, h.eventCount(events.EventSOProvisioningCompleted))
}

// assertNotProvisioned checks that a failed SO provisioning run leaves the
// machine at the provisioning step.
func assertNotProvisioned(t *testing.T, h *provisioningHarness, res *SetupResult) {
	t.Helper()
	assert.False(t, res.Success)
	assert.NoFileExists(t, config.PolicyHMACPath(h.configDir))
	assert.Zero(t, h.eventCount(events.EventSOProvisioningCompleted))
	state, err := h.svc.GetStartupState()
	require.NoError(t, err)
	assert.Equal(t, "so_provisioning", state.EnterpriseWizardMode)
}

// The policy could not be stored: the machine stays at provisioning, the
// result says what is already done, and a second run finishes the work.
func TestSetupCompletion_SOProvisioning_RunAgain(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
		breakConfig   func(t *testing.T, h *provisioningHarness)
	}{
		{"load fails", "config load failed", func(t *testing.T, _ *provisioningHarness) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "xkey.yaml"), []byte("policy: [unclosed"), 0o600))
			config.SetConfigDir(dir)
		}},
		{"save fails", "config save failed", func(t *testing.T, _ *provisioningHarness) {
			breakUnifiedSave(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			pinSvc := scNewPINServiceWithManager(t)
			h.svc.SetPINService(pinSvc)
			goodDir := config.ConfigDir()
			tc.breakConfig(t, h)

			res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
			require.NoError(t, err)
			assertNotProvisioned(t, h, res)
			assert.True(t, containsSubstring(res.Errors, tc.wantErr), "errors: %v", res.Errors)
			assert.True(t, containsSubstring(res.Errors, "run provisioning again"), "errors: %v", res.Errors)
			assert.True(t, containsSubstring(res.Warnings, "SO PIN is already set"), "warnings: %v", res.Warnings)
			assert.True(t, containsSubstring(res.Warnings, "encrypted storage is already created"), "warnings: %v", res.Warnings)

			config.SetConfigDir(goodDir)
			choices := provisioningChoices("passphrase")
			choices.OrganizationName = "Example Org"
			res, err = h.svc.ApplySOProvisioning(choices)
			require.NoError(t, err)
			assert.True(t, res.Success, "errors: %v", res.Errors)
			assert.Equal(t, 1, h.eventCount(events.EventSOProvisioningCompleted))
			assert.FileExists(t, config.PolicyHMACPath(h.configDir))
			unified, err := config.Load()
			require.NoError(t, err)
			assert.Equal(t, "Example Org", unified.Policy.OrganizationName)
			state, err := h.svc.GetStartupState()
			require.NoError(t, err)
			assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
		})
	}
}

// Without a PIN and a barrier the result does not claim that they are done.
func TestSetupCompletion_SOProvisioning_ConfigSaveFailsNothingDone(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.svc.SetPINService(nil)
	h.svc.SetBarrierService(nil)
	breakUnifiedSave(t)

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assertNotProvisioned(t, h, res)
	assert.False(t, containsSubstring(res.Warnings, "already"), "warnings: %v", res.Warnings)
}

// A second run with another SO PIN than the one that is set stops before it
// writes anything.
func TestSetupCompletion_SOProvisioning_RunAgainOtherSOPIN(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	pinSvc := scNewPINServiceWithManager(t)
	require.NoError(t, pinSvc.SetSOPIN("", testSOPin))
	h.svc.SetPINService(pinSvc)

	choices := provisioningChoices("passphrase")
	choices.SOPin = testSOPin + "9"
	res, err := h.svc.ApplySOProvisioning(choices)
	require.NoError(t, err)
	assertNotProvisioned(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "enter the SO PIN that is already set"), "errors: %v", res.Errors)
	assert.Empty(t, dirEntries(t, h.barrierDir))
	assert.NoError(t, pinSvc.VerifySOPIN(testSOPin), "the SO PIN set first must stay")
}

// lateSOPIN gives the harness a PIN service whose backend is made with the
// data directory, as on a new desktop. It returns the backend; open is the
// data directory step that connects it.
func (h *provisioningHarness) lateSOPIN(t *testing.T) (ready *PINService, open func() error) {
	t.Helper()
	ready = scNewPINServiceWithManager(t)
	store, err := ready.getPINService()
	require.NoError(t, err)
	return ready, h.closedPINService(store)
}

// closedPINService gives the wizard a PIN service that has no backend yet.
func (h *provisioningHarness) closedPINService(store *qrdbsdk.PINService) (open func() error) {
	pinSvc := NewPINService()
	h.svc.SetPINService(pinSvc)
	return func() error { pinSvc.SetPINService(store); return nil }
}

// The PIN backend is made with the data directory: one run sets the SO PIN.
func TestSetupCompletion_SOProvisioning_LatePINBackend(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	ready, open := h.lateSOPIN(t)
	h.svc.SetInitDataDirFunc(open)

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.Success, "errors: %v", res.Errors)
	assert.NoError(t, ready.VerifySOPIN(testSOPin))
	assert.Equal(t, 1, h.eventCount(events.EventSOProvisioningCompleted))
	state, err := h.svc.GetStartupState()
	require.NoError(t, err)
	assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
	assert.True(t, state.SOPINSet)
}

// A step of provisioning failed: the next start asks for provisioning again,
// and the same choices finish it there.
func TestSetupCompletion_SOProvisioning_StepFailsRunAgain(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
		// fail makes one step of the first run fail.
		fail func(t *testing.T, h *provisioningHarness, open func() error)
		// opened says whether the first run may open the data directory.
		opened bool
	}{
		{"barrier", "barrier passphrase initialization failed", func(_ *testing.T, h *provisioningHarness, open func() error) {
			h.svc.barrierSvc.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) {
				return nil, errFakeDiskFull
			})
			h.svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return open() })
		}, false},
		{"data directory", "data directory initialization failed", func(_ *testing.T, h *provisioningHarness, _ func() error) {
			h.svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return errFakeDiskFull })
		}, true},
		{"PIN backend", "SO PIN setup failed", func(_ *testing.T, h *provisioningHarness, _ func() error) {
			h.svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return nil })
		}, true},
		{"policy HMAC", "policy HMAC write failed", func(t *testing.T, h *provisioningHarness, open func() error) {
			h.svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return open() })
			file := filepath.Join(t.TempDir(), "file")
			require.NoError(t, os.WriteFile(file, nil, 0o600))
			h.svc.SetConfigDir(filepath.Join(file, "xkey"))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			ready, open := h.lateSOPIN(t)
			tc.fail(t, h, open)

			res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
			require.NoError(t, err)
			assertNotProvisioned(t, h, res)
			assert.True(t, containsSubstring(res.Errors, tc.wantErr), "errors: %v", res.Errors)
			assert.True(t, containsSubstring(res.Errors, "run provisioning again"), "errors: %v", res.Errors)
			assert.Equal(t, tc.opened, h.dataDirCalls > 0, "the stores open only behind an open barrier")

			h.svc.SetConfigDir(h.configDir)
			h.restart(t, nil)
			store, err := ready.getPINService()
			require.NoError(t, err)
			h.svc.SetInitDataDirFunc(h.closedPINService(store))
			res, err = h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
			require.NoError(t, err)
			assert.True(t, res.Success, "errors: %v", res.Errors)
			assert.NoError(t, ready.VerifySOPIN(testSOPin))
			assert.Equal(t, 1, h.eventCount(events.EventSOProvisioningCompleted))
			state, err := h.svc.GetStartupState()
			require.NoError(t, err)
			assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
		})
	}
}

// The SO PIN of an earlier run is found only when the backend opens: another
// SO PIN stops the run before the policy is written.
func TestSetupCompletion_SOProvisioning_LatePINBackendOtherSOPIN(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	ready, open := h.lateSOPIN(t)
	require.NoError(t, ready.SetSOPIN("", testSOPin))
	h.svc.SetInitDataDirFunc(open)

	choices := provisioningChoices("passphrase")
	choices.SOPin = testSOPin + "9"
	res, err := h.svc.ApplySOProvisioning(choices)
	require.NoError(t, err)
	assertNotProvisioned(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "enter the SO PIN that is already set"), "errors: %v", res.Errors)

	res, err = h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.Success, "errors: %v", res.Errors)
}

func TestSetupCompletion_Onboarding_Success(t *testing.T) {
	h := newOnboardingHarness(t)
	saves := h.recordSaves(neverFail)

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assert.True(t, res.Success, "errors: %v", res.Errors)
	assert.True(t, res.SetupComplete)
	assert.Empty(t, res.Errors)
	assert.Equal(t, 1, h.eventCount(events.EventUserOnboarded))
	require.Len(t, *saves, 1)
	assert.True(t, h.cfg.SetupComplete)

	unified, err := config.Load()
	require.NoError(t, err)
	assert.True(t, unified.State.SetupComplete)
}

func TestSetupCompletion_Onboarding_GUIConfigSaveFails(t *testing.T) {
	h := newOnboardingHarness(t)
	saves := h.recordSaves(alwaysFail)

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "GUI config save failed"), "errors: %v", res.Errors)
	assert.Len(t, *saves, 1)

	unified, err := config.Load()
	require.NoError(t, err)
	assert.False(t, unified.State.SetupComplete, "the second save must not record completion")
	assert.True(t, unified.State.BarrierInitialized, "the barrier was initialized")
}

func TestSetupCompletion_Onboarding_UnifiedConfigSaveFails(t *testing.T) {
	h := newOnboardingHarness(t)
	saves := h.recordSaves(neverFail)
	breakUnifiedSave(t)

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "unified config save failed"), "errors: %v", res.Errors)

	require.Len(t, *saves, 1)
	last := (*saves)[0]
	assert.False(t, last.SetupComplete, "the GUI config saved last must not record completion")
	assert.True(t, last.BarrierInitialized, "the barrier was initialized")
	assert.Equal(t, "passphrase", last.BarrierStrategy)
}

// The GUI config could not be saved and the unified config, which already
// records completion, cannot be taken back: the result says so.
func TestSetupCompletion_Onboarding_ResetSaveFails(t *testing.T) {
	h := newOnboardingHarness(t)
	h.svc.SetConfigSaveFunc(func(*GUIConfigData) error {
		breakUnifiedSave(t)
		return errFakeDiskFull
	})

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "GUI config save failed"), "errors: %v", res.Errors)
	assert.True(t, containsSubstring(res.Errors, "unified config could not be reset"), "errors: %v", res.Errors)
	assert.False(t, h.cfg.SetupComplete)
}

// The next start reads completion from the GUI config, so that write is the
// last one: when it starts, the unified config already records completion.
func TestSetupCompletion_Onboarding_GUIConfigWrittenLast(t *testing.T) {
	h := newOnboardingHarness(t)
	var unifiedComplete []bool // as each GUI config save finds it
	h.svc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		unified, err := config.Load()
		require.NoError(t, err)
		unifiedComplete = append(unifiedComplete, unified.State.SetupComplete)
		h.cfg = c
		return nil
	})

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Equal(t, []bool{true}, unifiedComplete, "the unified config must be saved before the GUI config")
}

// A save that stored the config and failed only to audit it is a stored save.
func TestSetupCompletion_SavedWithoutAuditRecord(t *testing.T) {
	errAudit := errors.New("audit log closed")
	for name, run := range map[string]func(h *provisioningHarness) (*SetupResult, error){
		"onboarding": func(h *provisioningHarness) (*SetupResult, error) {
			return h.svc.ApplyUserOnboarding(onboardingChoices())
		},
		"setup": func(h *provisioningHarness) (*SetupResult, error) {
			return h.svc.ApplySetup(provisioningChoices("passphrase"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOnboardingHarness(t)
			saves := 0
			h.svc.SetConfigSaveFunc(func(c *GUIConfigData) error {
				saves++
				h.cfg = c
				return errAudit
			})

			res, err := run(h)
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.Empty(t, res.Errors)
			assert.True(t, containsSubstring(res.Warnings, "audit record could not be written"), "warnings: %v", res.Warnings)
			assert.Equal(t, 1, saves)
			assert.True(t, h.cfg.SetupComplete)
			assert.Equal(t, 1, h.eventCount(events.EventUserOnboarded)+h.eventCount(events.EventSetupCompleted))
		})
	}
}

// A step before the saves failed: neither save may record completion.
func TestSetupCompletion_Onboarding_UserPINFails(t *testing.T) {
	h := newOnboardingHarness(t)
	h.svc.SetPINService(newTestPINService(&mockPINBackend{
		setUserPINErr: errors.New("pin validation failed"),
	}))
	saves := h.recordSaves(neverFail)

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "User PIN setup failed"), "errors: %v", res.Errors)
	assert.Empty(t, *saves)
	assert.False(t, h.cfg.SetupComplete)
	assert.Empty(t, dirEntries(t, h.barrierDir), "no storage may be created with a refused PIN")

	unified, err := config.Load()
	require.NoError(t, err)
	assert.False(t, unified.State.SetupComplete)
}

// An earlier run set the User PIN and created no encrypted storage. A second
// run with another PIN is refused and must not create that storage either.
func TestSetupCompletion_Onboarding_RefusedPINCreatesNoStorage(t *testing.T) {
	h := newOnboardingHarness(t)
	pinSvc := scNewPINServiceWithManager(t)
	require.NoError(t, pinSvc.SetSOPIN("", testSOPin))
	require.NoError(t, pinSvc.SetUserPIN(testSOPin, testUserPin))
	h.svc.SetPINService(pinSvc)

	choices := onboardingChoices()
	choices.UserPIN = testUserPin + "9"
	res, err := h.svc.ApplyUserOnboarding(choices)
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.Empty(t, dirEntries(t, h.barrierDir))

	res, err = h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
}

// A finished installation refuses another run before anything changes.
func TestSetupCompletion_Onboarding_AlreadyComplete(t *testing.T) {
	h := newOnboardingHarness(t)
	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	require.True(t, res.SetupComplete, "errors: %v", res.Errors)

	saves := h.recordSaves(neverFail)
	storage := dirEntries(t, h.barrierDir)
	choices := onboardingChoices()
	choices.UserPIN = testUserPin + "9"
	h.pin.userPIN = "" // a call that got this far would set it again
	res, err = h.svc.ApplyUserOnboarding(choices)
	require.ErrorIs(t, err, ErrSetupAlreadyComplete)
	assert.Nil(t, res)
	assert.Empty(t, *saves)
	assert.Empty(t, h.pin.userPIN)
	assert.True(t, h.cfg.SetupComplete)
	assert.Equal(t, storage, dirEntries(t, h.barrierDir))
	assert.Equal(t, 1, h.eventCount(events.EventUserOnboarded))
	unified, err := config.Load()
	require.NoError(t, err)
	assert.True(t, unified.State.SetupComplete)
}

// A run that failed after it set the User PIN can be run again with the same
// PIN, and not with another one.
func TestSetupCompletion_Onboarding_RunAgain(t *testing.T) {
	for _, tc := range []struct {
		name, userPIN string
		completes     bool
	}{
		{"same PIN", testUserPin, true},
		{"other PIN", testUserPin + "9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOnboardingHarness(t)
			pinSvc := scNewPINServiceWithManager(t)
			require.NoError(t, pinSvc.SetSOPIN("", testSOPin))
			h.svc.SetPINService(pinSvc)
			h.recordSaves(func(n int) bool { return n == 1 })

			res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
			require.NoError(t, err)
			assertOnboardingNotComplete(t, h, res)

			res, err = h.svc.ApplyUserOnboarding(&UserOnboardingChoices{
				SOPIN: testSOPin, UserPIN: tc.userPIN, BarrierPassword: testUserPin,
			})
			require.NoError(t, err)
			if !tc.completes {
				assertOnboardingNotComplete(t, h, res)
				assert.True(t, containsSubstring(res.Errors, "User PIN setup failed"), "errors: %v", res.Errors)
				assert.False(t, h.cfg.SetupComplete)
				assert.NoError(t, pinSvc.VerifyUserPIN(testUserPin), "the PIN set first must stay")
				assert.Error(t, pinSvc.VerifyUserPIN(tc.userPIN), "the other PIN must not be set")
				return
			}
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.True(t, h.cfg.SetupComplete)
			assert.Equal(t, 1, h.eventCount(events.EventUserOnboarded))
		})
	}
}

// The data directory opens behind the open barrier and before anything records
// completion. When it does not open, the next start can run onboarding again.
func TestSetupCompletion_Onboarding_DataDirFails(t *testing.T) {
	h := newOnboardingHarness(t)
	saves := h.recordSaves(neverFail)
	h.svc.SetInitDataDirFunc(func() error {
		assert.True(t, h.svc.barrierSvc.IsUnsealed(), "the stores open only behind an open barrier")
		assert.Empty(t, *saves)
		return errFakeDiskFull
	})

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assertOnboardingNotComplete(t, h, res)
	assert.True(t, containsSubstring(res.Errors, "data directory initialization failed"), "errors: %v", res.Errors)
	assert.Empty(t, *saves)
	unified, err := config.Load()
	require.NoError(t, err)
	assert.False(t, unified.State.SetupComplete)

	h.restart(t, nil)
	h.svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return nil })
	res, err = h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Equal(t, 1, h.dataDirCalls)
	assert.Equal(t, 1, h.eventCount(events.EventUserOnboarded))
}

func TestSetupCompletion_ApplySetup_Success(t *testing.T) {
	h := newProvisioningHarness(t, nil)

	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Empty(t, res.Errors)
	assert.True(t, h.cfg.SetupComplete)
	assert.Equal(t, 1, h.eventCount(events.EventSetupCompleted))
}

func TestSetupCompletion_ApplySetup_ConfigSaveFails(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.recordSaves(alwaysFail)

	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.True(t, containsSubstring(res.Errors, "setup not marked complete"), "errors: %v", res.Errors)
	assert.Zero(t, h.eventCount(events.EventSetupCompleted))
}

// A step before the save failed: the save records what the barrier did and
// no completed setup.
func TestSetupCompletion_ApplySetup_DataDirFails(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.svc.SetInitDataDirFunc(func() error { return errFakeDiskFull })

	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.Zero(t, h.eventCount(events.EventSetupCompleted))
	assert.False(t, h.cfg.SetupComplete)
	assert.True(t, h.cfg.BarrierInitialized, "the barrier was initialized")
}

// The encrypted volume could not be created. The barrier then falls back from
// hardware to a passphrase, which must not hide that failure.
func TestSetupCompletion_ApplySetup_StorageFailsBarrierFallsBack(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.svc.SetStorageService(NewStorageService())

	choices := provisioningChoices("pkcs11")
	choices.StorageType = "luks"
	choices.EnableStorage = true
	choices.StorageSizeGB = 1
	choices.StoragePass = "short" // refused before anything is written
	res, err := h.svc.ApplySetup(choices)
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.True(t, containsSubstring(res.Errors, "storage creation failed"), "errors: %v", res.Errors)
	assert.Zero(t, h.eventCount(events.EventSetupCompleted))
	assert.False(t, h.cfg.SetupComplete)
	assert.True(t, h.cfg.BarrierInitialized, "the fallback succeeded")
	assert.Equal(t, "passphrase", h.cfg.BarrierStrategy)
}

// The same without a barrier service.
func TestSetupCompletion_ApplySetup_DataDirFailsNoBarrier(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.svc.SetBarrierService(nil)
	h.svc.SetInitDataDirFunc(func() error { return errFakeDiskFull })

	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.SetupComplete)
	assert.Zero(t, h.eventCount(events.EventSetupCompleted))
	assert.False(t, h.cfg.SetupComplete)
	assert.False(t, h.cfg.BarrierInitialized)
}

// After a failed run the encrypted storage exists. A second run with a new
// PIN, as quick setup generates one, must not store that PIN beside storage
// it cannot open. The PIN of the first run then completes setup.
func TestSetupCompletion_ApplySetup_RunAgain(t *testing.T) {
	const newPIN = testUserPin + "9"
	for _, tc := range []struct {
		name string
		// firstRun makes the first run fail and returns the repair.
		firstRun func(t *testing.T, h *provisioningHarness, pinSvc *PINService) (repair func())
		// pinSet reports whether the first run stored its User PIN.
		pinSet bool
	}{
		{"config save failed", func(_ *testing.T, h *provisioningHarness, _ *PINService) func() {
			h.recordSaves(func(n int) bool { return n == 1 })
			return func() {}
		}, true},
		// The PIN service is ready only when the data directory is.
		{"data directory failed", func(t *testing.T, h *provisioningHarness, pinSvc *PINService) func() {
			ready, err := pinSvc.getPINService()
			require.NoError(t, err)
			pinSvc.SetPINService(nil)
			h.svc.SetInitDataDirFunc(func() error { return errFakeDiskFull })
			return func() {
				h.svc.SetInitDataDirFunc(func() error { pinSvc.SetPINService(ready); return nil })
			}
		}, false},
		// The PIN service was ready and the PIN was not stored.
		{"no PIN stored", func(t *testing.T, h *provisioningHarness, pinSvc *PINService) func() {
			ready, err := pinSvc.getPINService()
			require.NoError(t, err)
			pinSvc.SetPINService(nil)
			h.recordSaves(func(n int) bool { return n == 1 })
			return func() { pinSvc.SetPINService(ready) }
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			pinSvc := scNewPINServiceWithManager(t)
			h.svc.SetPINService(pinSvc)
			store, err := pinSvc.getPINService()
			require.NoError(t, err)
			repair := tc.firstRun(t, h, pinSvc)
			run := func(userPIN string) *SetupResult {
				choices := provisioningChoices("passphrase")
				choices.UserPin = userPIN
				choices.UseUserPinAsMaster = true
				res, err := h.svc.ApplySetup(choices)
				require.NoError(t, err)
				return res
			}

			require.False(t, run(testUserPin).SetupComplete)
			repair()

			res := run(newPIN)
			assert.False(t, res.SetupComplete)
			assert.False(t, h.cfg.SetupComplete)
			assert.Zero(t, h.eventCount(events.EventSetupCompleted))
			assert.True(t, containsSubstring(res.Errors, "User PIN or master password of the earlier run"), "errors: %v", res.Errors)
			// The refused run leaves the data directory closed, so the PIN
			// store may not be wired yet: ask the store itself.
			stored := NewPINService()
			stored.SetPINService(store)
			status, err := stored.GetPINStatus()
			require.NoError(t, err)
			assert.Equal(t, tc.pinSet, status.UserPINSet, "the refused run must not store a PIN")
			assert.Error(t, stored.VerifyUserPIN(newPIN))

			res = run(testUserPin)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.NoError(t, pinSvc.VerifyUserPIN(testUserPin), "one PIN opens the app and the storage")
			assert.Equal(t, 1, h.eventCount(events.EventSetupCompleted))
		})
	}
}

// openStoreOnce makes the data directory step open one store, as the app
// does: the first call keeps the barrier backend, a later one changes nothing.
func (h *provisioningHarness) openStoreOnce() (store func() xkms.StorageBackend) {
	var backend xkms.StorageBackend
	h.svc.SetInitDataDirFunc(func() error {
		h.dataDirCalls++
		if h.dataDirCalls == 1 {
			backend = h.svc.barrierSvc.GetBackend()
		}
		return nil
	})
	return func() xkms.StorageBackend { return backend }
}

func TestSetupCompletion_ApplySetup_RunAgainKeepsBarrier(t *testing.T) {
	for _, sealedBetween := range []bool{false, true} {
		t.Run(fmt.Sprintf("sealed between runs %t", sealedBetween), func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			store := h.openStoreOnce()
			h.recordSaves(func(n int) bool { return n == 1 })

			res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			require.False(t, res.SetupComplete)
			require.NoError(t, store().Put(t.Context(), "item", []byte("value")))
			live := h.svc.barrierSvc.GetBarrier()
			if sealedBetween {
				require.NoError(t, h.svc.barrierSvc.Seal())
			}

			wrong := provisioningChoices("passphrase")
			wrong.BarrierPassword = "another-pass-123"
			res, err = h.svc.ApplySetup(wrong)
			require.NoError(t, err)
			assert.False(t, res.SetupComplete)
			assert.False(t, h.cfg.SetupComplete)

			res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.Same(t, live, h.svc.barrierSvc.GetBarrier())
			got, err := store().Get(t.Context(), "item")
			require.NoError(t, err)
			assert.Equal(t, []byte("value"), got)

			require.NoError(t, h.svc.barrierSvc.Seal())
			_, err = store().Get(t.Context(), "item")
			assert.Error(t, err, "a store of the first run must close with the lock")
		})
	}
}

// A run that chooses a volume after a run without one would build a second
// barrier on it.
func TestSetupCompletion_ApplySetup_VolumeAfterBarrier(t *testing.T) {
	h, elev := newVolumeHarness(t)
	h.recordSaves(func(n int) bool { return n == 1 })
	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.False(t, res.SetupComplete)
	live := h.svc.barrierSvc.GetBarrier()

	_, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.ErrorIs(t, err, errSetupStorageInUse)
	assert.False(t, elev.mounted, "no volume may be created")
	assert.Same(t, live, h.svc.barrierSvc.GetBarrier())

	res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
}

// A run that cannot open the barrier opens no store: a store opened now would
// have no encrypted backend until the next restart.
func TestSetupCompletion_ApplySetup_NoStoreWithoutBarrier(t *testing.T) {
	t.Run("barrier of an earlier run stays sealed", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		h.recordSaves(func(n int) bool { return n == 1 })
		res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
		require.NoError(t, err)
		require.False(t, res.SetupComplete)

		h.restart(t, &volumeElevator{t: t})
		h.dataDirCalls = 0
		store := h.openStoreOnce()
		wrong := provisioningChoices("passphrase")
		wrong.BarrierPassword = "another-pass-123"
		res, err = h.svc.ApplySetup(wrong)
		require.NoError(t, err)
		assert.False(t, res.SetupComplete)
		assert.True(t, containsSubstring(res.Errors, "User PIN or master password of the earlier run"), "errors: %v", res.Errors)
		assert.Zero(t, h.dataDirCalls)

		res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
		require.NoError(t, err)
		assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
		assert.Equal(t, 1, h.dataDirCalls)
		assert.NotNil(t, store(), "the store opens on the barrier")
	})
	t.Run("barrier cannot be made", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		store := h.openStoreOnce()
		// No barrier is there, and none can be written.
		h.svc.barrierSvc.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, errFakeDiskFull })
		res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
		require.NoError(t, err)
		assert.False(t, res.SetupComplete)
		assert.Zero(t, h.dataDirCalls)

		h.svc.barrierSvc.SetBaseBackendFactory(nil)
		res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
		require.NoError(t, err)
		assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
		assert.NotNil(t, store())
	})
}

func TestSetupCompletion_ApplySetup_UnknownBarrierState(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	h.recordSaves(func(n int) bool { return n == 1 })
	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.False(t, res.SetupComplete)

	h.restart(t, &volumeElevator{t: t})
	pinSvc := scNewPINServiceWithManager(t)
	h.svc.SetPINService(pinSvc)
	h.dataDirCalls = 0
	h.svc.barrierSvc.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, errFakeDiskFull })
	res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.True(t, containsSubstring(res.Errors, errFakeDiskFull.Error()), "errors: %v", res.Errors)
	status, err := pinSvc.GetPINStatus()
	require.NoError(t, err)
	assert.False(t, status.SOPINSet)
	assert.False(t, status.UserPINSet)
	assert.Zero(t, h.dataDirCalls)
	assert.False(t, h.cfg.SetupComplete)

	h.svc.barrierSvc.SetBaseBackendFactory(nil)
	res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.NoError(t, pinSvc.VerifyUserPIN(testUserPin))
}

// The barrier of an earlier run on the volume is found after a restart, when
// the barrier service does not yet point at the volume.
func TestSetupCompletion_ApplySetup_BarrierOnVolumeFoundFirst(t *testing.T) {
	h, elev := newVolumeHarness(t)
	h.recordSaves(func(n int) bool { return n == 1 })
	res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.NoError(t, err)
	require.False(t, res.SetupComplete)

	h.restart(t, elev)
	exists, err := h.svc.findBarrier(volumeChoices(testVolumePass))
	require.NoError(t, err)
	assert.True(t, exists)
}

// resolveBarrierDir gives the wizard a barrier service that asks resolve for
// its directory, as the application does.
func (h *provisioningHarness) resolveBarrierDir(t *testing.T, resolve func() (string, error)) {
	t.Helper()
	barrierSvc := NewBarrierService(h.barrierDir, slog.Default(), resolve)
	barrierSvc.SetContext(t.Context())
	h.svc.SetBarrierService(barrierSvc)
}

// The barrier of an earlier run is looked for in the directory that the
// application finds, and nothing is written while that is not known.
func TestSetupCompletion_ApplySetup_BarrierInResolvedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var resolveErr error
	resolve := func() (string, error) { return dir, resolveErr }
	h := newProvisioningHarness(t, nil)
	h.resolveBarrierDir(t, resolve)
	h.recordSaves(func(n int) bool { return n == 1 })
	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.False(t, res.SetupComplete)

	h.restart(t, &volumeElevator{t: t})
	h.resolveBarrierDir(t, resolve)
	exists, err := h.svc.findBarrier(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Equal(t, "passphrase", h.svc.barrierSvc.persistedStrategy())

	pinSvc := scNewPINServiceWithManager(t)
	h.svc.SetPINService(pinSvc)
	resolveErr = errFakeDiskFull
	res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.True(t, containsSubstring(res.Errors, errFakeDiskFull.Error()), "errors: %v", res.Errors)
	status, err := pinSvc.GetPINStatus()
	require.NoError(t, err)
	assert.False(t, status.SOPINSet)
	assert.False(t, status.UserPINSet)
}

// The data directory of the application lies on the new volume.
func TestSetupCompletion_ApplySetup_ResolvedDirectoryOnVolume(t *testing.T) {
	h, _ := newVolumeHarness(t)
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	h.resolveBarrierDir(t, func() (string, error) {
		dir := filepath.Join(vol.MountPoint, "data")
		return dir, os.MkdirAll(dir, 0700)
	})
	res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
}

func TestSetupCompletion_ApplySetup_RunAgainOtherUserPIN(t *testing.T) {
	const otherPIN = testUserPin + "9"
	for _, tc := range []struct {
		name string
		// between changes the state after the first run.
		between func(t *testing.T, h *provisioningHarness)
		soPIN   string
	}{
		{"same session", func(*testing.T, *provisioningHarness) {}, testSOPin},
		{"after a restart", func(t *testing.T, h *provisioningHarness) {
			h.restart(t, &volumeElevator{t: t})
		}, testSOPin},
		{"other SO PIN as well", func(*testing.T, *provisioningHarness) {}, testSOPin + "9"},
		{"no barrier left", func(t *testing.T, h *provisioningHarness) {
			h.restart(t, &volumeElevator{t: t})
			h.svc.barrierSvc.SetDataDir(filepath.Join(t.TempDir(), "barrier"))
		}, testSOPin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			pinSvc := scNewPINServiceWithManager(t)
			h.svc.SetPINService(pinSvc)
			h.recordSaves(func(n int) bool { return n == 1 })
			res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			require.False(t, res.SetupComplete)
			tc.between(t, h)
			h.svc.SetPINService(pinSvc)

			other := provisioningChoices("passphrase")
			other.UserPin, other.SOPin = otherPIN, tc.soPIN
			res, err = h.svc.ApplySetup(other)
			require.NoError(t, err)
			assert.False(t, res.Success)
			assert.False(t, res.SetupComplete)
			assert.False(t, h.cfg.SetupComplete)
			assert.Zero(t, h.eventCount(events.EventSetupCompleted))
			assert.True(t, containsSubstring(res.Errors, "another User PIN is already set"), "errors: %v", res.Errors)

			res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.False(t, containsSubstring(res.Warnings, "User PIN setup"), "warnings: %v", res.Warnings)
			assert.NoError(t, pinSvc.VerifyUserPIN(testUserPin))
		})
	}
}

// The first run falls back from the TPM to a passphrase barrier; the TPM is
// usable again when setup runs the next time.
func TestSetupCompletion_ApplySetup_RunAgainAfterFallback(t *testing.T) {
	// A software barrier that this process has open is kept as well when the
	// second run asks for hardware, and the operator is told.
	t.Run("hardware chosen on the second run", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		h.recordSaves(func(n int) bool { return n == 1 })
		res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
		require.NoError(t, err)
		require.False(t, res.SetupComplete)

		res, err = h.svc.ApplySetup(provisioningChoices("tpm2"))
		require.NoError(t, err)
		assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
		assert.Equal(t, "passphrase", h.cfg.BarrierStrategy)
		assert.True(t, containsSubstring(res.Warnings, "downgraded"), "warnings: %v", res.Warnings)
	})
	// Without a record of the fallback setup goes on in this process.
	t.Run("fallback not recorded", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		require.NoError(t, os.MkdirAll(h.svc.barrierSvc.fallbackMarkPath(), 0700))
		res, err := h.svc.ApplySetup(provisioningChoices("tpm2"))
		require.NoError(t, err)
		assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	})
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %t", restart), func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			h.recordSaves(func(n int) bool { return n == 1 })
			res, err := h.svc.ApplySetup(provisioningChoices("tpm2"))
			require.NoError(t, err)
			require.False(t, res.SetupComplete)
			require.True(t, containsSubstring(res.Warnings, "downgraded"), "warnings: %v", res.Warnings)

			if restart {
				h.restart(t, &volumeElevator{t: t})
			}
			h.svc.barrierSvc.SetTPMSealerFunc(func() xkms.Sealer { return &mockSealer{canSeal: true} })
			res, err = h.svc.ApplySetup(provisioningChoices("tpm2"))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.Equal(t, "passphrase", h.cfg.BarrierStrategy)
			assert.Equal(t, "software", h.cfg.SealerBackend)
			assert.True(t, containsSubstring(res.Warnings, "downgraded"), "warnings: %v", res.Warnings)
		})
	}
}

// volumeElevator stands in for the elevated xkey command. It keeps one
// volume: "luks2 seal" writes the container, "luks2 unseal" opens it with
// the passphrase it was made with.
type volumeElevator struct {
	t          *testing.T
	path       string
	passphrase string
	mounted    bool
	// opened counts how often a volume was opened; noIdentity hides it.
	opened     int
	noIdentity bool
	// foreign is set while another file system is mounted at the mount point.
	foreign bool
	// sealClosed makes "luks2 seal" leave the new volume locked, and sealErr
	// is what it returns.
	sealClosed bool
	sealErr    error
	lockErr    error
	calls      []string
}

// mountAt stands in for the mount table of the kernel.
func (e *volumeElevator) mountAt(string) (*setupMount, error) {
	switch {
	case e.foreign:
		return &setupMount{}, nil
	case e.mounted && e.noIdentity:
		return &setupMount{mapper: luks.MapperName}, nil
	case e.mounted:
		return &setupMount{mapper: luks.MapperName, volume: fmt.Sprintf("volume/%d", e.opened)}, nil
	}
	return nil, nil
}

func (e *volumeElevator) IsAvailable() bool { return true }

func (e *volumeElevator) Run(args []string, stdin []byte) ([]byte, error) {
	e.calls = append(e.calls, args[1])
	pass, _, _ := strings.Cut(string(stdin), "\n")
	switch args[1] {
	case "seal":
		require.NoError(e.t, os.MkdirAll(filepath.Dir(e.path), 0o700))
		require.NoError(e.t, os.WriteFile(e.path, []byte("container of the first run"), 0o600))
		e.passphrase = pass
		e.mounted = !e.sealClosed
		e.opened++
		return nil, e.sealErr
	case "unseal":
		if e.foreign {
			return nil, nil // Like xkey: mounted already, password not read.
		}
		if pass != e.passphrase {
			return nil, errors.New("wrong passphrase")
		}
		e.mounted = true
		e.opened++
	case "lock":
		if e.lockErr != nil {
			return nil, e.lockErr
		}
		e.mounted = false
	}
	return nil, nil
}

const testVolumePass = "volume-passphrase"

// newVolumeHarness returns a harness with LUKS storage on a fake elevator.
func newVolumeHarness(t *testing.T) (*provisioningHarness, *volumeElevator) {
	t.Helper()
	asUnprivileged(t)
	h := newProvisioningHarness(t, nil)
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	elev := &volumeElevator{t: t, path: vol.LUKSPath}
	storageSvc := NewStorageService()
	storageSvc.SetElevator(elev)
	h.svc.SetStorageService(storageSvc)

	orig := setupMountAt
	setupMountAt = elev.mountAt
	t.Cleanup(func() { setupMountAt = orig })
	return h, elev
}

func volumeChoices(pass string) *SetupChoices {
	choices := provisioningChoices("passphrase")
	choices.StorageType = "luks"
	choices.EnableStorage = true
	choices.StorageSizeGB = 1
	choices.StoragePass = pass
	return choices
}

// A run failed after it had created the volume. The next run uses that
// volume when the password opens it, and never writes a new one.
func TestSetupCompletion_ApplySetup_RunAgainWithVolume(t *testing.T) {
	for _, tc := range []struct {
		name string
		// between is what happened to the volume between the two runs.
		between func(h *provisioningHarness, e *volumeElevator)
		// refused and opened are the calls of the run with a wrong password
		// and of the run with the right one.
		refused, opened []string
	}{
		{"still open", func(*provisioningHarness, *volumeElevator) {}, nil, nil},
		{"locked", func(_ *provisioningHarness, e *volumeElevator) { e.mounted = false },
			[]string{"unseal"}, []string{"unseal"}},
		{"open after a restart", func(h *provisioningHarness, _ *volumeElevator) {
			h.svc.storagePassKey, h.svc.storagePassTag = nil, nil
		}, []string{"lock", "unseal"}, []string{"unseal"}},
		{"open without identity", func(_ *provisioningHarness, e *volumeElevator) { e.noIdentity = true },
			[]string{"lock", "unseal"}, []string{"unseal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			h.recordSaves(func(n int) bool { return n == 1 })
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.NoError(t, err)
			require.False(t, res.Success)
			require.Equal(t, []string{"seal"}, elev.calls)
			before, err := os.ReadFile(elev.path)
			require.NoError(t, err)
			tc.between(h, elev)

			elev.calls = nil
			res, err = h.svc.ApplySetup(volumeChoices(testVolumePass + "x"))
			require.ErrorIs(t, err, errSetupStoragePassword)
			assert.Nil(t, res)
			assert.Equal(t, tc.refused, elev.calls)
			assert.False(t, h.cfg.SetupComplete)
			assert.Zero(t, h.eventCount(events.EventSetupCompleted))

			elev.calls = nil
			res, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.Equal(t, tc.opened, elev.calls)
			assert.True(t, elev.mounted)
			assert.Equal(t, 1, h.eventCount(events.EventSetupCompleted))

			after, err := os.ReadFile(elev.path)
			require.NoError(t, err)
			assert.Equal(t, before, after, "the volume must not be written again")
		})
	}
}

// The state of the volume is unknown or it cannot be closed for the check:
// setup stops before it writes anything.
func TestSetupCompletion_ApplySetup_VolumeUnusable(t *testing.T) {
	for _, tc := range []struct {
		name, wantErr string
		breakVolume   func(t *testing.T, e *volumeElevator)
	}{
		{"mount state unknown", "whether the encrypted storage is open", func(*testing.T, *volumeElevator) {
			setupMountAt = func(string) (*setupMount, error) { return nil, errFakeDiskFull }
		}},
		{"in use", "password could not be checked", func(_ *testing.T, e *volumeElevator) {
			e.mounted, e.lockErr = true, errFakeDiskFull
		}},
		{"lookup fails", "could not look for encrypted storage", func(t *testing.T, e *volumeElevator) {
			require.NoError(t, os.MkdirAll(filepath.Dir(e.path), 0o700))
			require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing"), e.path))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			tc.breakVolume(t, elev)
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, res)
			assert.NotContains(t, elev.calls, "seal")
			h.assertNothingWritten(t)
		})
	}
}

// A mount that the mapper of the volume does not back is refused, whatever
// else is mounted at the path.
func TestSetupVolumeMounted_NoMapping(t *testing.T) {
	vol := luks.NewVolumeWithPaths(filepath.Join(t.TempDir(), "none.luks"), "/")
	vol.MapperName = "xkey-test-no-such-mapping"
	mount, err := setupVolumeMounted(vol)
	require.ErrorIs(t, err, errSetupStorageOtherMount)
	assert.Nil(t, mount)

	vol.MountPoint = t.TempDir()
	mount, err = setupVolumeMounted(vol)
	require.NoError(t, err)
	assert.Nil(t, mount)
}

// Another file system is mounted at the home, with or without the volume of
// an earlier run in it. Setup stops before it writes anything, and goes on
// once that file system is gone.
func TestSetupCompletion_ApplySetup_OtherMountAtHome(t *testing.T) {
	for _, withVolume := range []bool{false, true} {
		t.Run(fmt.Sprintf("volume=%t", withVolume), func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			if withVolume {
				_, err := elev.Run([]string{"luks2", "seal"}, []byte(testVolumePass+"\n"))
				require.NoError(t, err)
				elev.mounted, elev.calls = false, nil
			}
			elev.foreign = true
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass + "x"))
			require.ErrorIs(t, err, errSetupStorageOtherMount)
			assert.Nil(t, res)
			assert.Empty(t, elev.calls)
			assert.Nil(t, h.svc.storagePassTag, "a password that was not checked must not be kept")
			h.assertNothingWritten(t)

			elev.foreign = false
			res, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
		})
	}
}

// The command that opens the volume reports success, but the volume is not
// what is mounted afterwards.
func TestSetupCompletion_ApplySetup_NotOpenAfterUnseal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		after   *setupMount
		wantErr error
	}{
		{"other mount", &setupMount{mapper: "other"}, errSetupStorageOtherMount},
		{"no mount", nil, errSetupStorageNotOpen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			_, err := elev.Run([]string{"luks2", "seal"}, []byte(testVolumePass+"\n"))
			require.NoError(t, err)
			elev.mounted = false
			setupMountAt = func(string) (*setupMount, error) {
				if !elev.mounted {
					return nil, nil
				}
				return tc.after, nil
			}
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.ErrorIs(t, err, tc.wantErr)
			assert.Nil(t, res)
			assert.Nil(t, h.svc.storagePassTag)
			h.assertNothingWritten(t)
		})
	}
}

// restart gives the harness the wizard of a new process.
func (h *provisioningHarness) restart(t *testing.T, elev *volumeElevator) {
	t.Helper()
	old := h.svc
	svc := &SetupWizardService{}
	svc.SetContext(t.Context())
	svc.SetConfigFunc(old.configFunc)
	svc.SetConfigSaveFunc(old.configSave)
	svc.SetEventEmitter(old.eventEmitter)
	svc.SetInitDataDirFunc(old.initDataDirFunc)
	svc.SetConfigDir(old.configDir)
	svc.SetPINService(newWizardPINService(h.pin))
	svc.SetTPMService(old.tpmSvc)
	barrierSvc := NewBarrierService(h.barrierDir, slog.Default())
	barrierSvc.SetContext(t.Context())
	svc.SetBarrierService(barrierSvc)
	storageSvc := NewStorageService()
	storageSvc.SetElevator(elev)
	svc.SetStorageService(storageSvc)
	h.svc = svc
}

// A run stopped after it had created the volume. The run after a restart
// chooses built-in encryption: it writes nothing while the volume is locked,
// and goes on when the volume is open.
func TestSetupCompletion_ApplySetup_BarrierChoiceWithVolume(t *testing.T) {
	h, elev := newVolumeHarness(t)
	created := volumeChoices(testVolumePass)
	elev.sealClosed = true
	_, err := h.svc.ApplySetup(created)
	require.ErrorIs(t, err, errSetupStorageNotOpen)
	require.Equal(t, []string{"seal"}, elev.calls)

	elev.calls = nil
	h.restart(t, elev)
	barrier := provisioningChoices("passphrase")
	res, err := h.svc.ApplySetup(barrier)
	require.ErrorIs(t, err, errSetupStoragePassword)
	assert.Nil(t, res)
	assert.False(t, elev.mounted)
	h.assertNothingWritten(t)

	storageSvc := h.svc.storageSvc
	h.svc.SetStorageService(nil)
	_, err = h.svc.ApplySetup(barrier)
	require.ErrorIs(t, err, errSetupStorageNotOpen)
	h.assertNothingWritten(t)
	h.svc.SetStorageService(storageSvc)

	elev.mounted, elev.calls = true, nil
	res, err = h.svc.ApplySetup(barrier)
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Empty(t, elev.calls, "an open volume stays open")
	assert.Nil(t, h.svc.storagePassTag)
}

// A home on a file system of its own takes built-in encryption, unless a
// volume lies in it.
func TestSetupCompletion_ApplySetup_BarrierChoiceOnOtherMount(t *testing.T) {
	h, elev := newVolumeHarness(t)
	elev.foreign = true
	writeTestFile(t, elev.path, "container of an earlier run")
	_, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.ErrorIs(t, err, errSetupStorageOtherMount)
	h.assertNothingWritten(t)

	require.NoError(t, os.Remove(elev.path))
	h.restart(t, elev)
	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Empty(t, elev.calls)
}

// Creating the volume left a container that is not open: setup stops before
// it writes a PIN or a barrier, and the next run opens that container.
func TestSetupCompletion_ApplySetup_CreateLeavesVolumeClosed(t *testing.T) {
	for _, sealErr := range []error{nil, errFakeDiskFull} {
		t.Run(fmt.Sprintf("error=%v", sealErr), func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			elev.sealClosed, elev.sealErr = true, sealErr
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
			if sealErr == nil {
				require.ErrorIs(t, err, errSetupStorageNotOpen)
			} else {
				require.ErrorIs(t, err, sealErr)
			}
			assert.Nil(t, res)
			assert.Nil(t, h.svc.storagePassTag)
			h.assertNothingWritten(t)

			elev.calls = nil
			h.restart(t, elev)
			res, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.Equal(t, []string{"unseal"}, elev.calls)
		})
	}
}

// A wrong password for the volume of an earlier run stops setup before the
// TPM is touched. A new volume is made only after the TPM is set up.
func TestSetupCompletion_ApplySetup_VolumeCheckedBeforeTPM(t *testing.T) {
	h, elev := newVolumeHarness(t)
	tpm, pks := newProvisioningTPM()
	h.svc.SetTPMService(newProvisioningTPMService(t, tpm, true))

	// The first run creates the volume and stops because it is not open.
	elev.sealClosed = true
	pks.onInit = func() { assert.Empty(t, elev.calls, "the TPM comes before a new volume") }
	_, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.ErrorIs(t, err, errSetupStorageNotOpen)
	require.Len(t, tpm.installCalls, 1)
	require.Len(t, pks.initCalls, 1)
	require.Equal(t, []string{"seal"}, elev.calls)

	h.restart(t, elev)
	pks.onInit = nil
	tpm.installCalls, pks.initCalls = nil, nil
	res, err := h.svc.ApplySetup(volumeChoices(testVolumePass + "x"))
	require.ErrorIs(t, err, errSetupStoragePassword)
	assert.Nil(t, res)
	assert.Empty(t, tpm.installCalls)
	assert.Empty(t, pks.initCalls)
	h.assertNothingWritten(t)

	res, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Len(t, tpm.installCalls, 1)
	assert.Len(t, pks.initCalls, 1)
}

// lockedVolume leaves encrypted storage that an earlier run made and that is
// locked now.
func lockedVolume(t *testing.T, h *provisioningHarness, elev *volumeElevator) {
	t.Helper()
	elev.sealClosed = true
	_, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
	require.ErrorIs(t, err, errSetupStorageNotOpen)
	h.restart(t, elev)
	elev.calls = nil
}

// SO provisioning opens existing encrypted storage before it writes.
func TestSetupCompletion_SOProvisioning_LockedVolume(t *testing.T) {
	h, elev := newVolumeHarness(t)
	lockedVolume(t, h, elev)
	tpm, _ := newProvisioningTPM()
	h.svc.SetTPMService(newProvisioningTPMService(t, tpm, true))

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.ErrorIs(t, err, errSetupStoragePassword)
	assert.Nil(t, res)
	assert.Empty(t, tpm.installCalls)
	h.assertNothingWritten(t)
	assert.NoFileExists(t, config.PolicyHMACPath(h.configDir))

	res, err = h.svc.ApplySOProvisioning(volumeChoices(testVolumePass))
	require.NoError(t, err)
	assert.True(t, res.Success, "errors: %v", res.Errors)
	assert.True(t, elev.mounted)
	assert.FileExists(t, config.PolicyHMACPath(h.configDir))
}

// User onboarding has no storage password to ask for: it stops before it
// writes and goes on when the storage is open.
func TestSetupCompletion_Onboarding_LockedVolume(t *testing.T) {
	h, elev := newVolumeHarness(t)
	lockedVolume(t, h, elev)
	h.markSOProvisioned(t)

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.ErrorIs(t, err, errSetupStorageLocked)
	assert.Nil(t, res)
	assert.Empty(t, h.pin.userPIN)
	assert.False(t, h.svc.barrierSvc.holdsBarrier())
	assert.Empty(t, elev.calls, "no request for administrator rights")

	elev.foreign = true
	_, err = h.svc.ApplyUserOnboarding(onboardingChoices())
	require.ErrorIs(t, err, errSetupStorageOtherMount)
	assert.Empty(t, h.pin.userPIN)
	elev.foreign = false

	elev.mounted = true
	res, err = h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.Equal(t, testUserPin, h.pin.userPIN)
}

// Between two runs of one session the volume was locked and another one was
// mounted in its place. The password of the volume that is there now counts.
func TestSetupCompletion_ApplySetup_OtherVolumeSamePlace(t *testing.T) {
	const otherPass = "other-volume-passphrase"
	for _, tc := range []struct {
		name string
		// seen runs setup while the first volume is locked.
		seen bool
	}{{"unnoticed", false}, {"locked run between", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h, elev := newVolumeHarness(t)
			h.recordSaves(func(n int) bool { return n == 1 })
			res, err := h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.NoError(t, err)
			require.False(t, res.Success)
			require.NotNil(t, h.svc.storagePassTag)

			elev.mounted = false
			if tc.seen {
				_, err = h.svc.ApplySetup(volumeChoices(otherPass))
				require.ErrorIs(t, err, errSetupStoragePassword)
				assert.Nil(t, h.svc.storagePassTag, "a locked volume leaves no password behind")
			}
			elev.mounted, elev.passphrase = true, otherPass
			elev.opened++

			_, err = h.svc.ApplySetup(volumeChoices(testVolumePass))
			require.ErrorIs(t, err, errSetupStoragePassword)
			res, err = h.svc.ApplySetup(volumeChoices(otherPass))
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
		})
	}
}

// writeTestFile writes a file and the directories above it.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestReadSetupMount(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	home := filepath.Join(dir, "my home")
	require.NoError(t, os.Mkdir(home, 0o700))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(home, link))
	loop := filepath.Join(dir, "loop")
	require.NoError(t, os.Symlink(loop, loop))
	table := filepath.Join(dir, "mountinfo")
	sys := filepath.Join(dir, "sys")
	writeTestFile(t, filepath.Join(sys, "253:0", "dm", "name"), "xkey\n")
	require.NoError(t, os.MkdirAll(filepath.Join(sys, "253:9", "dm", "name"), 0o700))
	writeTestFile(t, filepath.Join(sys, "253:1", "dm", "name"), "xkey\n")
	writeTestFile(t, filepath.Join(sys, "253:1", "dm", "uuid"), "CRYPT-LUKS2-1\n")
	writeTestFile(t, filepath.Join(sys, "253:1", "diskseq"), "7\n")

	line := func(id, dev, at string) string {
		return id + " 1 " + dev + " / " + strings.ReplaceAll(at, " ", `\040`) + " rw - ext4 /dev/x rw\n"
	}
	other := line("20", "8:1", dir)
	volume := line("30", "253:0", home)
	usb := line("31", "8:17", home)
	for _, tc := range []struct {
		name, table, path string
		want              *setupMount
		wantErr           bool
	}{
		{name: "nothing mounted", table: other, path: home},
		{name: "no such directory", table: other, path: filepath.Join(dir, "missing")},
		{name: "volume", table: other + volume, path: home, want: &setupMount{mapper: "xkey"}},
		{name: "volume with identity", table: line("33", "253:1", home), path: home,
			want: &setupMount{mapper: "xkey", volume: "33/CRYPT-LUKS2-1/7"}},
		{name: "through a link", table: volume, path: link, want: &setupMount{mapper: "xkey"}},
		{name: "plain device", table: usb, path: home, want: &setupMount{}},
		{name: "volume covered", table: volume + usb, path: home, want: &setupMount{}},
		{name: "name unreadable", table: line("32", "253:9", home), path: home, wantErr: true},
		{name: "path unreadable", table: other, path: loop, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(table, []byte(tc.table), 0o600))
			got, err := readSetupMount(table, sys, tc.path)
			assert.Equal(t, tc.wantErr, err != nil, "error: %v", err)
			assert.Equal(t, tc.want, got)
		})
	}

	_, err = readSetupMount(filepath.Join(dir, "missing"), sys, home)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
