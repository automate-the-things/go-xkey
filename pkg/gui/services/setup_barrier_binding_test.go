package services

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const testOwnBarrierPassword = "barrier-pass-123"

// requireBinding checks the record of the barrier the wizard has open.
func requireBinding(t *testing.T, h *provisioningHarness, want BarrierPINBinding) {
	t.Helper()
	require.True(t, h.svc.barrierSvc.IsUnsealed(), "the record is read from an open barrier")
	got, err := h.svc.barrierSvc.pinBinding()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// makeEarlierBarrier leaves a sealed passphrase barrier, as an earlier run
// does, with the given record; BarrierPINBindingAbsent leaves none.
func makeEarlierBarrier(t *testing.T, h *provisioningHarness, password string, record BarrierPINBinding) {
	t.Helper()
	earlier := NewBarrierService(h.barrierDir, slog.Default())
	earlier.SetContext(t.Context())
	require.NoError(t, earlier.Initialize(password, string(xkms.StrategyPassphrase)))
	if record != BarrierPINBindingAbsent {
		require.NoError(t, earlier.writePINBinding(record))
	}
	require.NoError(t, earlier.Seal())
}

func TestApplySetup_UserPINAsBarrierPassword_RecordsBound(t *testing.T) {
	for name, edit := range map[string]func(c *SetupChoices){
		"no barrier password":              func(c *SetupChoices) { c.BarrierPassword = "" },
		"user PIN as master":               func(c *SetupChoices) { c.UseUserPinAsMaster = true },
		"the user PIN as barrier password": func(c *SetupChoices) { c.BarrierPassword = c.UserPin },
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			choices := provisioningChoices("passphrase")
			edit(choices)

			res, err := h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			requireBinding(t, h, BarrierPINBindingUserPIN)
			require.NoError(t, h.svc.barrierSvc.Unseal(testUserPin, ""), "the user PIN must open the barrier")
		})
	}
}

func TestApplySetup_OwnBarrierPassword_RecordsIndependent(t *testing.T) {
	h := newProvisioningHarness(t, nil)

	res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.True(t, res.SetupComplete, "errors: %v", res.Errors)
	requireBinding(t, h, BarrierPINBindingOwnPassword)
	require.Error(t, h.svc.barrierSvc.Unseal(testUserPin, ""), "the user PIN must not open the barrier")
}

func TestApplySetup_HardwareFallbackToPassphrase_RecordsTheFlag(t *testing.T) {
	for name, tc := range map[string]struct {
		password string
		want     BarrierPINBinding
	}{
		"user PIN":     {password: "", want: BarrierPINBindingUserPIN},
		"own password": {password: testOwnBarrierPassword, want: BarrierPINBindingOwnPassword},
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			choices := provisioningChoices("pkcs11")
			choices.BarrierPassword = tc.password

			res, err := h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			require.Equal(t, "passphrase", h.cfg.BarrierStrategy)
			requireBinding(t, h, tc.want)
		})
	}
}

func TestApplySetup_BarrierNotOpened_RecordsNothing(t *testing.T) {
	for name, record := range map[string]BarrierPINBinding{
		"no record":      BarrierPINBindingAbsent,
		"earlier record": BarrierPINBindingOwnPassword,
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			makeEarlierBarrier(t, h, testOwnBarrierPassword, record)
			choices := provisioningChoices("passphrase")
			choices.BarrierPassword = ""

			res, err := h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.False(t, res.SetupComplete)
			assert.False(t, containsSubstring(res.Errors, "barrier password record"), "errors: %v", res.Errors)

			require.NoError(t, h.svc.barrierSvc.Unseal(testOwnBarrierPassword, "passphrase"))
			requireBinding(t, h, record)
		})
	}
}

// A barrier that this process has open under another password is not taken
// for one that the user PIN opens: the setup fails and the record stays.
func TestSetup_BarrierOpenUnderAnotherPassword_RecordStays(t *testing.T) {
	for path, run := range map[string]struct {
		harness func(*testing.T) *provisioningHarness
		apply   func(*provisioningHarness) (*SetupResult, error)
	}{
		"ApplySetup": {
			func(t *testing.T) *provisioningHarness { return newProvisioningHarness(t, nil) },
			func(h *provisioningHarness) (*SetupResult, error) {
				choices := provisioningChoices("passphrase")
				choices.BarrierPassword = ""
				return h.svc.ApplySetup(choices)
			},
		},
		"ApplyUserOnboarding": {
			newOnboardingHarness,
			func(h *provisioningHarness) (*SetupResult, error) {
				return h.svc.ApplyUserOnboarding(onboardingChoices())
			},
		},
	} {
		for name, record := range map[string]BarrierPINBinding{
			"no record":      BarrierPINBindingAbsent,
			"earlier record": BarrierPINBindingOwnPassword,
		} {
			t.Run(path+", "+name, func(t *testing.T) {
				h := run.harness(t)
				makeEarlierBarrier(t, h, testOwnBarrierPassword, record)
				require.NoError(t, h.svc.barrierSvc.Unseal(testOwnBarrierPassword, "passphrase"))

				res, err := run.apply(h)
				require.NoError(t, err)
				assert.False(t, res.SetupComplete)
				requireBinding(t, h, record)
				require.NoError(t, h.svc.barrierSvc.Seal())

				require.Error(t, NewBarrierService(h.barrierDir, slog.Default()).Unseal(testUserPin, "passphrase"))
				fresh := NewBarrierService(h.barrierDir, slog.Default())
				require.NoError(t, fresh.Unseal(testOwnBarrierPassword, "passphrase"))
				requirePINBinding(t, fresh, record)
				require.NoError(t, fresh.Seal())
			})
		}
	}
}

func TestApplySetup_RerunOverExistingBarrier_Record(t *testing.T) {
	for name, tc := range map[string]struct {
		opens    string // the password of the barrier that is there
		password string // the BarrierPassword of this run
		record   BarrierPINBinding
		want     BarrierPINBinding
	}{
		"user PIN, no record":         {opens: testUserPin, record: BarrierPINBindingAbsent, want: BarrierPINBindingUserPIN},
		"user PIN, other record":      {opens: testUserPin, record: BarrierPINBindingOwnPassword, want: BarrierPINBindingUserPIN},
		"own password, no record":     {opens: testOwnBarrierPassword, password: testOwnBarrierPassword, record: BarrierPINBindingAbsent, want: BarrierPINBindingOwnPassword},
		"own password, other record":  {opens: testOwnBarrierPassword, password: testOwnBarrierPassword, record: BarrierPINBindingUserPIN, want: BarrierPINBindingOwnPassword},
		"own password, record agrees": {opens: testOwnBarrierPassword, password: testOwnBarrierPassword, record: BarrierPINBindingOwnPassword, want: BarrierPINBindingOwnPassword},
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			makeEarlierBarrier(t, h, tc.opens, tc.record)
			choices := provisioningChoices("passphrase")
			choices.BarrierPassword = tc.password

			res, err := h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			requireBinding(t, h, tc.want)
		})
	}

	// The barrier this process has open stays a passphrase barrier when the
	// second run asks for hardware.
	t.Run("hardware asked for over an open passphrase barrier", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		makeEarlierBarrier(t, h, testUserPin, BarrierPINBindingAbsent)
		require.NoError(t, h.svc.barrierSvc.Unseal(testUserPin, "passphrase"))
		choices := provisioningChoices("tpm2")
		choices.BarrierPassword = ""

		res, err := h.svc.ApplySetup(choices)
		require.NoError(t, err)
		require.True(t, res.SetupComplete, "errors: %v", res.Errors)
		requireBinding(t, h, BarrierPINBindingUserPIN)
	})
}

func TestApplySetup_HardwareBarrier_Record(t *testing.T) {
	// The second run asks for a passphrase and opens the hardware barrier.
	for _, second := range []string{"tpm2", "passphrase"} {
		t.Run("second run asks for "+second, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			h.svc.barrierSvc.SetTPMSealerFunc(func() xkms.Sealer { return &mockSealer{canSeal: true} })
			h.recordSaves(func(n int) bool { return n == 1 })
			choices := provisioningChoices("tpm2")
			choices.BarrierPassword = ""

			res, err := h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.False(t, res.SetupComplete, "the first config save fails")
			require.Equal(t, string(xkms.StrategyTPM2), h.svc.barrierSvc.persistedStrategy())
			requireBinding(t, h, BarrierPINBindingAbsent)

			choices = provisioningChoices(second)
			choices.BarrierPassword = ""
			res, err = h.svc.ApplySetup(choices)
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			require.Equal(t, "tpm2", h.cfg.BarrierStrategy)
			requireBinding(t, h, BarrierPINBindingAbsent)
		})
	}
}

func TestApplySOProvisioning_RecordsIndependent(t *testing.T) {
	h := newProvisioningHarness(t, nil)

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	requireBinding(t, h, BarrierPINBindingOwnPassword)
}

// SO provisioning over the barrier of an earlier run keeps the record of a
// barrier that the user PIN opens.
func TestApplySOProvisioning_RerunOverExistingBarrier_Record(t *testing.T) {
	for name, tc := range map[string]struct {
		opens  string
		record BarrierPINBinding
		want   BarrierPINBinding
	}{
		"user PIN record stays": {testUserPin, BarrierPINBindingUserPIN, BarrierPINBindingUserPIN},
		"no record":             {testOwnBarrierPassword, BarrierPINBindingAbsent, BarrierPINBindingOwnPassword},
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			makeEarlierBarrier(t, h, tc.opens, tc.record)
			choices := provisioningChoices("passphrase")
			choices.BarrierPassword = tc.opens

			res, err := h.svc.ApplySOProvisioning(choices)
			require.NoError(t, err)
			require.True(t, res.Success, "errors: %v", res.Errors)
			requireBinding(t, h, tc.want)
		})
	}
}

func TestApplySOProvisioning_RecordNotReadable_LeftWithWarning(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	makeEarlierBarrier(t, h, testUserPin, BarrierPINBindingUserPIN)
	fault := h.breakRecord(recordFault{getKey: barrierPINBindingKey})
	choices := provisioningChoices("passphrase")
	choices.BarrierPassword = testUserPin

	res, err := h.svc.ApplySOProvisioning(choices)
	require.NoError(t, err)
	require.NotZero(t, fault.hits, "the fault must be reached")
	require.True(t, res.Success, "errors: %v", res.Errors)
	assert.True(t, containsSubstring(res.Warnings, "barrier password record could not be read"), "warnings: %v", res.Warnings)

	*fault = recordFault{}
	requireBinding(t, h, BarrierPINBindingUserPIN)
}

func TestApplyUserOnboarding_UserPINOpensBarrier_RecordsBound(t *testing.T) {
	t.Run("new barrier", func(t *testing.T) {
		h := newOnboardingHarness(t)

		res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
		require.NoError(t, err)
		require.True(t, res.SetupComplete, "errors: %v", res.Errors)
		requireBinding(t, h, BarrierPINBindingUserPIN)
	})
	t.Run("barrier of an earlier run", func(t *testing.T) {
		h := newOnboardingHarness(t)
		makeEarlierBarrier(t, h, testUserPin, BarrierPINBindingOwnPassword)

		res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
		require.NoError(t, err)
		require.True(t, res.SetupComplete, "errors: %v", res.Errors)
		requireBinding(t, h, BarrierPINBindingUserPIN)
	})
}

func TestApplyUserOnboarding_OwnBarrierPassword_RecordsIndependent(t *testing.T) {
	t.Run("new barrier", func(t *testing.T) {
		h := newOnboardingHarness(t)
		choices := onboardingChoices()
		choices.BarrierPassword = testOwnBarrierPassword

		res, err := h.svc.ApplyUserOnboarding(choices)
		require.NoError(t, err)
		require.True(t, res.SetupComplete, "errors: %v", res.Errors)
		requireBinding(t, h, BarrierPINBindingOwnPassword)
	})
	t.Run("barrier of an earlier run", func(t *testing.T) {
		h := newOnboardingHarness(t)
		makeEarlierBarrier(t, h, testOwnBarrierPassword, BarrierPINBindingUserPIN)
		choices := onboardingChoices()
		choices.BarrierPassword = testOwnBarrierPassword

		res, err := h.svc.ApplyUserOnboarding(choices)
		require.NoError(t, err)
		require.True(t, res.SetupComplete, "errors: %v", res.Errors)
		requireBinding(t, h, BarrierPINBindingOwnPassword)
	})
}

func TestSkipSetup_RecordsNothing(t *testing.T) {
	t.Run("no barrier", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)

		require.NoError(t, h.svc.SkipSetup())
		require.True(t, h.cfg.SetupComplete)
		assert.Nil(t, h.svc.barrierSvc.GetBackend(), "skipping creates no barrier")
		assert.Empty(t, dirEntries(t, h.barrierDir))
	})
	t.Run("open barrier", func(t *testing.T) {
		h := newProvisioningHarness(t, nil)
		require.NoError(t, h.svc.barrierSvc.Initialize(testUserPin, "passphrase"))

		require.NoError(t, h.svc.SkipSetup())
		require.True(t, h.cfg.SetupComplete)
		requireBinding(t, h, BarrierPINBindingAbsent)
	})
}

// recordFaultStore is the barrier's storage with one failing operation.
type recordFaultStore struct {
	xkms.StorageBackend
	fault *recordFault
}

// recordFault names the keys that fail while it is on.
type recordFault struct {
	putKey, getKey string
	hits           int
}

func (s *recordFaultStore) Put(ctx context.Context, key string, value []byte) error {
	if s.fault.putKey != "" && key == s.fault.putKey {
		s.fault.hits++
		return errFakeDiskFull
	}
	return s.StorageBackend.Put(ctx, key, value)
}

func (s *recordFaultStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.fault.getKey != "" && key == s.fault.getKey {
		s.fault.hits++
		return nil, errFakeDiskFull
	}
	return s.StorageBackend.Get(ctx, key)
}

// breakRecord puts a failing store under the wizard's barrier.
func (h *provisioningHarness) breakRecord(fault recordFault) *recordFault {
	h.svc.barrierSvc.SetBaseBackendFactory(func(dir string) (xkms.StorageBackend, error) {
		base, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: dir})
		if err != nil {
			return nil, err
		}
		return &recordFaultStore{StorageBackend: base, fault: &fault}, nil
	})
	return &fault
}

// A stored strategy that cannot be read gives the cause, with and without an
// open barrier.
func TestBarrierService_StoredStrategy_UnreadableGivesCause(t *testing.T) {
	for name, open := range map[string]bool{"open barrier": true, "no barrier yet": false} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			makeEarlierBarrier(t, h, testOwnBarrierPassword, BarrierPINBindingAbsent)
			fault := h.breakRecord(recordFault{})
			svc := h.svc.barrierSvc
			if open {
				require.NoError(t, svc.Unseal(testOwnBarrierPassword, "passphrase"))
			}
			strategy, err := svc.storedStrategy()
			require.NoError(t, err)
			require.Equal(t, string(xkms.StrategyPassphrase), strategy)

			fault.getKey = barrierRootKeyPath
			_, err = svc.storedStrategy()
			var unavailable *ErrBarrierStrategyUnavailable
			require.ErrorAs(t, err, &unavailable)
			require.NotEmpty(t, unavailable.Strategy)
			require.ErrorIs(t, err, errFakeDiskFull)
			require.Empty(t, svc.persistedStrategy())
		})
	}
}

func TestApplySetup_RecordWriteFails(t *testing.T) {
	for name, broken := range map[string]recordFault{
		"record not written":     {putKey: barrierPINBindingKey},
		"strategy not read back": {getKey: barrierRootKeyPath},
	} {
		t.Run(name, func(t *testing.T) {
			h := newProvisioningHarness(t, nil)
			fault := h.breakRecord(broken)

			res, err := h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			require.NotZero(t, fault.hits, "the fault must be reached")
			assert.False(t, res.Success)
			assert.False(t, res.SetupComplete)
			assert.False(t, h.cfg.SetupComplete)
			assert.True(t, h.cfg.BarrierInitialized, "the barrier is there for the next run")
			assert.True(t, containsSubstring(res.Errors, "barrier password record could not be written"), "errors: %v", res.Errors)
			assert.True(t, containsSubstring(res.Errors, errFakeDiskFull.Error()), "the cause must be named: %v", res.Errors)

			*fault = recordFault{}
			requireBinding(t, h, BarrierPINBindingAbsent)
			res, err = h.svc.ApplySetup(provisioningChoices("passphrase"))
			require.NoError(t, err)
			require.True(t, res.SetupComplete, "errors: %v", res.Errors)
			requireBinding(t, h, BarrierPINBindingOwnPassword)
		})
	}
}

func TestApplySOProvisioning_RecordWriteFails(t *testing.T) {
	h := newProvisioningHarness(t, nil)
	fault := h.breakRecord(recordFault{putKey: barrierPINBindingKey})

	res, err := h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.NotZero(t, fault.hits, "the fault must be reached")
	assert.False(t, res.Success)
	assert.True(t, containsSubstring(res.Errors, "barrier password record could not be written"), "errors: %v", res.Errors)

	*fault = recordFault{}
	res, err = h.svc.ApplySOProvisioning(provisioningChoices("passphrase"))
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	requireBinding(t, h, BarrierPINBindingOwnPassword)
}

func TestApplyUserOnboarding_RecordWriteFails(t *testing.T) {
	h := newOnboardingHarness(t)
	fault := h.breakRecord(recordFault{putKey: barrierPINBindingKey})

	res, err := h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	require.NotZero(t, fault.hits, "the fault must be reached")
	assert.False(t, res.Success)
	assert.False(t, res.SetupComplete)
	assert.False(t, h.cfg.SetupComplete)
	assert.True(t, containsSubstring(res.Errors, "barrier password record could not be written"), "errors: %v", res.Errors)

	*fault = recordFault{}
	res, err = h.svc.ApplyUserOnboarding(onboardingChoices())
	require.NoError(t, err)
	require.True(t, res.SetupComplete, "errors: %v", res.Errors)
	requireBinding(t, h, BarrierPINBindingUserPIN)
}
