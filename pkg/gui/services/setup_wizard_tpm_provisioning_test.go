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

// setup_wizard_tpm_provisioning_test.go covers the TPM provisioning stage of
// ApplySetup and ApplySOProvisioning: when a TPM is present and provisioning
// fails, setup stops with a *SetupTPMProvisionError before it writes any
// xkey state (#76).

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errFakeInstall and errFakePKS are the causes the provisioning fakes return.
var (
	errFakeInstall = errors.New("fake tpm: install failed")
	errFakePKS     = errors.New("fake tpm: platform SRK creation failed")
)

// provisioningPKS records InitializePlatformKeyStore calls. Every other
// method comes from fakePlatformKeyStorer (pin_strategy_test.go).
type provisioningPKS struct {
	*fakePlatformKeyStorer
	initErr   error
	initCalls [][2]string
	onInit    func()
}

func (p *provisioningPKS) Initialize(soPIN, userPIN string) error {
	p.initCalls = append(p.initCalls, [2]string{soPIN, userPIN})
	if p.onInit != nil {
		p.onInit()
	}
	return p.initErr
}

// provisioningTPM is a TrustedPlatformModule stand-in that records Install
// calls. Only Install and PlatformKeyStore are implemented; the embedded nil
// interface panics on any other call, which provisioning never makes.
type provisioningTPM struct {
	xkms.TrustedPlatformModule
	installErr   error
	installCalls []string
	onInstall    func()
	pks          xkms.PlatformKeyStorer
}

func (f *provisioningTPM) Install(auth xkms.Password, _ *xkms.InstallOptions) error {
	a := ""
	if auth != nil {
		a = string(auth.Bytes())
	}
	f.installCalls = append(f.installCalls, a)
	if f.onInstall != nil {
		f.onInstall()
	}
	return f.installErr
}

func (f *provisioningTPM) PlatformKeyStore() xkms.PlatformKeyStorer {
	if f.pks == nil {
		return nil
	}
	return f.pks
}

// newProvisioningTPM returns a working fake TPM with a key store.
func newProvisioningTPM() (*provisioningTPM, *provisioningPKS) {
	pks := &provisioningPKS{fakePlatformKeyStorer: &fakePlatformKeyStorer{}}
	return &provisioningTPM{pks: pks}, pks
}

// tpmPath returns a device path in a temp dir, present or absent, so no
// test depends on the host's /dev/tpmrm0.
func tpmPath(t *testing.T, present bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tpmrm0")
	if present {
		require.NoError(t, os.WriteFile(p, nil, 0o600))
	}
	return p
}

// newProvisioningTPMService wires tpm (nil: a TPM that will not open) behind
// a device node that is present or absent.
func newProvisioningTPMService(t *testing.T, tpm xkms.TrustedPlatformModule, devicePresent bool) *TPMService {
	t.Helper()
	svc := NewTPMService()
	svc.SetContext(context.Background())
	svc.SetDevicePath(tpmPath(t, devicePresent))
	if tpm != nil {
		svc.SetTPMAccessor(NewTPMAccessor(func() xkms.TrustedPlatformModule { return tpm }))
	}
	return svc
}

// provisioningHarness is a setup wizard whose every write is observable.
type provisioningHarness struct {
	svc          *SetupWizardService
	pin          *wizardMockPINBackend
	barrierDir   string
	configDir    string
	cfg          *GUIConfigData
	saves        int
	dataDirCalls int
	events       []events.Event
}

func newProvisioningHarness(t *testing.T, tpmSvc *TPMService) *provisioningHarness {
	t.Helper()
	home := isolateHome(t)
	h := &provisioningHarness{
		pin:        &wizardMockPINBackend{strategy: qrdbsdk.PINStrategySoftware},
		barrierDir: filepath.Join(t.TempDir(), "barrier"),
		configDir:  filepath.Join(home, ".config", "xkey"),
		cfg:        &GUIConfigData{},
	}
	svc := &SetupWizardService{}
	svc.SetContext(context.Background())
	svc.SetConfigFunc(func() *GUIConfigData { return h.cfg })
	svc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		h.saves++
		h.cfg = c
		return nil
	})
	svc.SetEventEmitter(func(e events.Event) { h.events = append(h.events, e) })
	svc.SetInitDataDirFunc(func() error { h.dataDirCalls++; return nil })
	svc.SetConfigDir(h.configDir)
	svc.SetPINService(newWizardPINService(h.pin))
	barrierSvc := NewBarrierService(h.barrierDir, slog.Default())
	barrierSvc.SetContext(context.Background())
	svc.SetBarrierService(barrierSvc)
	if tpmSvc != nil {
		svc.SetTPMService(tpmSvc)
	}
	h.svc = svc
	return h
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func (h *provisioningHarness) hasEvent(typ events.EventType) bool {
	for _, e := range h.events {
		if e.Type == typ {
			return true
		}
	}
	return false
}

// assertNothingWritten checks that setup wrote no xkey state.
func (h *provisioningHarness) assertNothingWritten(t *testing.T) {
	t.Helper()
	assert.Zero(t, h.pin.setSOPINCalls, "no SO PIN may be set")
	assert.False(t, h.pin.userPINSet, "no User PIN may be set")
	assert.Empty(t, dirEntries(t, h.barrierDir), "no barrier may be created")
	assert.Zero(t, h.dataDirCalls, "the data directory may not be initialized")
	assert.Zero(t, h.saves, "the GUI config may not be saved")
	assert.Empty(t, dirEntries(t, h.configDir), "no config, policy or HMAC file may be written")
	assert.NoFileExists(t, config.PolicyHMACPath(h.configDir))
	assert.False(t, h.hasEvent(events.EventSetupCompleted))
	assert.False(t, h.hasEvent(events.EventSOProvisioningCompleted))
}

// setupFlow runs one of the two wizard flows that provision a TPM.
type setupFlow struct {
	name string
	run  func(h *provisioningHarness, choices *SetupChoices) (*SetupResult, error)
	// completed reports that the flow finished its work.
	completed func(t *testing.T, h *provisioningHarness, res *SetupResult)
}

var setupFlows = []setupFlow{
	{
		name: "personal",
		run: func(h *provisioningHarness, c *SetupChoices) (*SetupResult, error) {
			return h.svc.ApplySetup(c)
		},
		completed: func(t *testing.T, h *provisioningHarness, res *SetupResult) {
			t.Helper()
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			assert.True(t, h.cfg.SetupComplete)
			assert.True(t, h.cfg.BarrierInitialized)
			assert.True(t, h.hasEvent(events.EventSetupCompleted))
		},
	},
	{
		name: "enterprise",
		run: func(h *provisioningHarness, c *SetupChoices) (*SetupResult, error) {
			return h.svc.ApplySOProvisioning(c)
		},
		completed: func(t *testing.T, h *provisioningHarness, res *SetupResult) {
			t.Helper()
			assert.True(t, res.Success, "errors: %v", res.Errors)
			assert.FileExists(t, config.PolicyHMACPath(h.configDir))
			assert.True(t, h.hasEvent(events.EventSOProvisioningCompleted))
		},
	},
}

func provisioningChoices(sealer string) *SetupChoices {
	return &SetupChoices{
		Mode:            "standalone",
		SOPin:           testSOPin,
		UserPin:         testUserPin,
		StorageType:     "barrier",
		BarrierPassword: "barrier-pass-123",
		SealerBackend:   sealer,
	}
}

// TestSetupTPMProvisioning_FailureStopsSetup covers a TPM that is present
// and fails to provision, in both flows: setup stops with the typed error,
// writes nothing, and completes once the TPM is repaired.
func TestSetupTPMProvisioning_FailureStopsSetup(t *testing.T) {
	cases := []struct {
		name      string
		sealer    string
		breakTPM  func(tpm *provisioningTPM, pks *provisioningPKS) xkms.TrustedPlatformModule
		step      string
		cause     func(t *testing.T, err error)
		pksCalled bool
	}{
		{
			name: "install fails",
			breakTPM: func(tpm *provisioningTPM, _ *provisioningPKS) xkms.TrustedPlatformModule {
				tpm.installErr = errFakeInstall
				return tpm
			},
			step:  SetupTPMStepInstall,
			cause: func(t *testing.T, err error) { assert.ErrorIs(t, err, errFakeInstall) },
		},
		{
			name:   "key store fails after install",
			sealer: "tpm2",
			breakTPM: func(_ *provisioningTPM, pks *provisioningPKS) xkms.TrustedPlatformModule {
				pks.initErr = errFakePKS
				return nil // keep the TPM itself
			},
			step:      SetupTPMStepPlatformKeyStore,
			cause:     func(t *testing.T, err error) { assert.ErrorIs(t, err, errFakePKS) },
			pksCalled: true,
		},
		{
			name: "no key store",
			breakTPM: func(tpm *provisioningTPM, _ *provisioningPKS) xkms.TrustedPlatformModule {
				return &provisioningTPM{} // installs, but has no key store
			},
			step: SetupTPMStepPlatformKeyStore,
			cause: func(t *testing.T, err error) {
				var msg *MessageError
				require.ErrorAs(t, err, &msg)
				assert.Contains(t, msg.Msg, "platform key store not configured")
			},
		},
		{
			name: "device node but the TPM will not open",
			breakTPM: func(*provisioningTPM, *provisioningPKS) xkms.TrustedPlatformModule {
				return nil
			},
			step:  SetupTPMStepInstall,
			cause: func(t *testing.T, err error) { assert.ErrorIs(t, err, ErrTPMNotAvailable) },
		},
	}

	for _, flow := range setupFlows {
		for _, tc := range cases {
			t.Run(flow.name+"/"+tc.name, func(t *testing.T) {
				good, goodPKS := newProvisioningTPM()
				var active xkms.TrustedPlatformModule = good
				opens := true
				switch b := tc.breakTPM(good, goodPKS); {
				case b != nil:
					active = b
				case tc.name == "device node but the TPM will not open":
					opens = false
				}
				tpmSvc := NewTPMService()
				tpmSvc.SetContext(context.Background())
				tpmSvc.SetDevicePath(tpmPath(t, true))
				tpmSvc.SetTPMAccessor(NewTPMAccessor(func() xkms.TrustedPlatformModule {
					if !opens {
						return nil
					}
					return active
				}))
				h := newProvisioningHarness(t, tpmSvc)

				res, err := flow.run(h, provisioningChoices(tc.sealer))
				require.Error(t, err)
				assert.Nil(t, res)
				assert.ErrorIs(t, err, ErrSetupTPMProvisioningFailed)
				tc.cause(t, err)
				var provErr *SetupTPMProvisionError
				require.ErrorAs(t, err, &provErr)
				assert.Equal(t, tc.step, provErr.Step)
				assert.Contains(t, err.Error(), tc.step)
				assert.Contains(t, err.Error(), "same SO PIN")
				assert.Contains(t, err.Error(), "Passphrase")
				assert.NotContains(t, err.Error(), testSOPin)
				assert.NotContains(t, err.Error(), testUserPin)
				if tc.step == SetupTPMStepInstall {
					assert.Empty(t, goodPKS.initCalls, "the key store must not run after Install failed")
				}
				assert.Equal(t, tc.pksCalled, len(goodPKS.initCalls) == 1)
				h.assertNothingWritten(t)

				// Repair the TPM and run setup again: it completes.
				repaired, _ := newProvisioningTPM()
				active, opens = repaired, true
				res, err = flow.run(h, provisioningChoices(tc.sealer))
				if tc.sealer == "tpm2" {
					// The fake has no sealer, so a tpm2 barrier cannot form;
					// provisioning itself must pass.
					require.False(t, errors.Is(err, ErrSetupTPMProvisioningFailed), "err: %v", err)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, res)
				flow.completed(t, h, res)
				assert.Len(t, repaired.installCalls, 1)
			})
		}
	}
}

// TestSetupTPMProvisioning_NoTPM covers a host without a TPM: setup goes on
// with one warning, unless tpm2 or RequireTPM was asked for.
func TestSetupTPMProvisioning_NoTPM(t *testing.T) {
	for _, flow := range setupFlows {
		t.Run(flow.name+"/proceeds with a warning", func(t *testing.T) {
			h := newProvisioningHarness(t, newProvisioningTPMService(t, nil, false))
			res, err := flow.run(h, provisioningChoices(""))
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.True(t, containsSubstring(res.Warnings, "no TPM found"), "warnings: %v", res.Warnings)
			assert.False(t, containsSubstring(res.Warnings, "TPM not in use"))
			flow.completed(t, h, res)
		})
		for name, choices := range map[string]*SetupChoices{
			"tpm2 requested": provisioningChoices("tpm2"),
			"RequireTPM": func() *SetupChoices {
				c := provisioningChoices("passphrase")
				c.RequireTPM = true
				return c
			}(),
		} {
			t.Run(flow.name+"/stops when "+name, func(t *testing.T) {
				h := newProvisioningHarness(t, newProvisioningTPMService(t, nil, false))
				res, err := flow.run(h, choices)
				assert.Nil(t, res)
				assert.ErrorIs(t, err, ErrSetupTPMProvisioningFailed)
				assert.ErrorIs(t, err, ErrTPMNotAvailable)
				h.assertNothingWritten(t)
			})
		}
	}
}

// TestSetupTPMProvisioning_ExplicitPassphrase covers a failing TPM when the
// user chose the passphrase barrier: setup completes with one warning. An
// empty choice, or RequireTPM, still stops.
func TestSetupTPMProvisioning_ExplicitPassphrase(t *testing.T) {
	for _, flow := range setupFlows {
		for _, sealer := range []string{"passphrase", "software"} {
			t.Run(flow.name+"/"+sealer+" completes", func(t *testing.T) {
				tpm, _ := newProvisioningTPM()
				tpm.installErr = errFakeInstall
				h := newProvisioningHarness(t, newProvisioningTPMService(t, tpm, true))
				res, err := flow.run(h, provisioningChoices(sealer))
				require.NoError(t, err)
				require.NotNil(t, res)
				flow.completed(t, h, res)
				n := 0
				for _, w := range res.Warnings {
					if strings.Contains(w, "TPM not in use") {
						n++
						assert.Contains(t, w, SetupTPMStepInstall)
					}
				}
				assert.Equal(t, 1, n, "warnings: %v", res.Warnings)
				if flow.name == "personal" {
					assert.Equal(t, "passphrase", h.cfg.BarrierStrategy)
					assert.Equal(t, string(xkms.BackendTypeSoftware), h.cfg.SealerBackend)
				}
			})
		}
		t.Run(flow.name+"/empty backend stops", func(t *testing.T) {
			tpm, _ := newProvisioningTPM()
			tpm.installErr = errFakeInstall
			h := newProvisioningHarness(t, newProvisioningTPMService(t, tpm, true))
			res, err := flow.run(h, provisioningChoices(""))
			assert.Nil(t, res)
			assert.ErrorIs(t, err, ErrSetupTPMProvisioningFailed)
			h.assertNothingWritten(t)
		})
		t.Run(flow.name+"/RequireTPM stops", func(t *testing.T) {
			tpm, _ := newProvisioningTPM()
			tpm.installErr = errFakeInstall
			h := newProvisioningHarness(t, newProvisioningTPMService(t, tpm, true))
			c := provisioningChoices("passphrase")
			c.RequireTPM = true
			res, err := flow.run(h, c)
			assert.Nil(t, res)
			assert.ErrorIs(t, err, errFakeInstall)
			h.assertNothingWritten(t)
		})
	}
}

// TestSetupTPMProvisioning_Success checks the arguments each flow passes and
// that provisioning runs before the PINs and the barrier.
func TestSetupTPMProvisioning_Success(t *testing.T) {
	cases := []struct {
		name        string
		flow        setupFlow
		hierarchy   bool
		installAuth string
		pksArgs     [2]string
	}{
		{"personal/no hierarchy auth", setupFlows[0], false, "", [2]string{"", testUserPin}},
		{"personal/hierarchy auth", setupFlows[0], true, testSOPin, [2]string{testSOPin, testUserPin}},
		{"enterprise", setupFlows[1], false, testSOPin, [2]string{testSOPin, ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tpm, pks := newProvisioningTPM()
			h := newProvisioningHarness(t, newProvisioningTPMService(t, tpm, true))
			before := func() {
				assert.Zero(t, h.pin.setSOPINCalls, "provisioning must run before the PINs")
				assert.False(t, h.pin.userPINSet)
				assert.Empty(t, dirEntries(t, h.barrierDir), "provisioning must run before the barrier")
				assert.Zero(t, h.dataDirCalls)
			}
			tpm.onInstall, pks.onInit = before, before
			c := provisioningChoices("")
			c.SetHierarchyAuth = tc.hierarchy
			res, err := tc.flow.run(h, c)
			require.NoError(t, err)
			require.NotNil(t, res)
			tc.flow.completed(t, h, res)
			assert.Equal(t, []string{tc.installAuth}, tpm.installCalls)
			assert.Equal(t, [][2]string{tc.pksArgs}, pks.initCalls)
			assert.False(t, containsSubstring(res.Warnings, "TPM"), "warnings: %v", res.Warnings)
			if tc.flow.name == "personal" {
				assert.Equal(t, "passphrase", h.cfg.BarrierStrategy)
				assert.Equal(t, string(xkms.BackendTypeSoftware), h.cfg.SealerBackend)
			}
		})
	}
}

// TestBarrierStrategyForSealer maps the seal feature's "software" sealer to
// the barrier's "passphrase" strategy and leaves every other ID alone.
func TestBarrierStrategyForSealer(t *testing.T) {
	assert.Equal(t, "passphrase", barrierStrategyForSealer("software"))
	for _, id := range []string{"", "passphrase", "tpm2", "pkcs11"} {
		assert.Equal(t, id, barrierStrategyForSealer(id))
	}
}
