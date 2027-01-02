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

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// newTestBarrierService creates a BarrierService backed by a temporary directory.
func newTestBarrierService(t *testing.T) *BarrierService {
	t.Helper()
	return NewBarrierService(t.TempDir(), slog.Default())
}

// newBarrierWithTrail returns an open barrier whose audit trail is kept behind
// it, and that trail.
func newBarrierWithTrail(t *testing.T) (*BarrierService, *audit.QRDBStore) {
	t.Helper()
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("password", "passphrase"))
	backend, err := xkms.NewStoragePrefixBackend(svc.GetBackend(), "audit/")
	require.NoError(t, err)
	sink, err := audit.OpenBarrierSink(t.Context(), backend, 100)
	require.NoError(t, err)
	trail, err := audit.NewQRDBStore(sink)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, trail.Close()) })
	svc.SetAuditLogger(trail)
	return svc, trail
}

// sealEvents opens the barrier again and returns the barrier_sealed events
// that its audit trail holds.
func sealEvents(t *testing.T, svc *BarrierService, trail *audit.QRDBStore) []audit.Entry {
	t.Helper()
	require.NoError(t, svc.Unseal("password", "passphrase"))
	require.NoError(t, trail.VerifyChain(t.Context()))
	entries, err := trail.Query(audit.QueryFilter{})
	require.NoError(t, err)
	var events []audit.Entry
	for _, e := range entries {
		if e.Operation == audit.OpBarrierSealed {
			events = append(events, e)
		}
	}
	return events
}

func TestBarrierService_Seal_StoresItsEventBehindTheBarrier(t *testing.T) {
	svc, trail := newBarrierWithTrail(t)

	require.NoError(t, svc.Seal())
	require.False(t, svc.IsUnsealed())

	events := sealEvents(t, svc, trail)
	require.Len(t, events, 1)
	assert.True(t, events[0].Success)
}

func TestBarrierService_Seal_ClosesWhenTheEventIsNotStored(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("password", "passphrase"))
	errSink := errors.New("test sink fault")
	svc.SetAuditLogger(newFailingAuditStore(t, errSink))

	err := svc.Seal()

	var writeErr *audit.ErrAuditWriteFailed
	require.ErrorAs(t, err, &writeErr)
	assert.Equal(t, audit.OpBarrierSealed, writeErr.Operation)
	require.ErrorIs(t, err, errSink)
	assert.False(t, svc.IsUnsealed())
}

// An error of the close itself is returned, and a second event with Success
// false follows the first one.
func TestBarrierService_Seal_RecordsAnErrorOfTheClose(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("password", "passphrase"))
	logger := &fcpMockAuditLogger{}
	svc.SetAuditLogger(logger)
	errClose := errors.New("test close fault")
	svc.barrier.OnSealing(func(context.Context) error { return errClose })

	require.ErrorIs(t, svc.Seal(), errClose)

	require.Len(t, logger.entries, 2)
	for i, success := range []bool{true, false} {
		assert.Equal(t, audit.OpBarrierSealed, logger.entries[i].Operation)
		assert.Equal(t, success, logger.entries[i].Success)
	}
	assert.Contains(t, logger.entries[1].Error, errClose.Error())
}

// With the trail behind the barrier, the second event cannot be stored. The
// error of the close is returned beside the error of that event.
func TestBarrierService_Seal_KeepsTheErrorOfTheCloseWithoutItsEvent(t *testing.T) {
	svc, _ := newBarrierWithTrail(t)
	errClose := errors.New("test close fault")
	svc.barrier.OnSealing(func(context.Context) error { return errClose })

	err := svc.Seal()

	require.ErrorIs(t, err, errClose)
	var writeErr *audit.ErrAuditWriteFailed
	require.ErrorAs(t, err, &writeErr)
	assert.False(t, svc.IsUnsealed())
}

// Start-up work runs only on a barrier no store is bound to yet: once a
// start-up pass has bound stores, a second pass is refused without running
// its work, and never tears down the barrier those stores hold.
func TestBarrierService_CompleteAutoUnsealRefusesBoundBarrier(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("bind-test-password", "passphrase"))
	backend := svc.GetBackend()
	require.NoError(t, CompleteAutoUnseal(svc, func() error { return nil }))

	ran := false
	err := CompleteAutoUnseal(svc, func() error {
		ran = true
		return errors.New("start failed")
	})
	require.ErrorIs(t, err, ErrBarrierAlreadyBound)
	assert.False(t, ran, "a refused pass must not run its work")
	assert.True(t, svc.IsUnsealed(), "a refused pass must not seal the barrier")
	assert.Same(t, backend, svc.GetBackend(), "a refused pass must keep the bound backend")
}

// The post-unseal hook binds the stores, so start-up work is refused after a
// hooked Initialize.
func TestBarrierService_CompleteAutoUnsealRefusesHookBoundBarrier(t *testing.T) {
	svc := newTestBarrierService(t)
	svc.SetPostUnsealHook(func() error { return nil })
	require.NoError(t, svc.Initialize("bind-test-password", "passphrase"))

	err := CompleteAutoUnseal(svc, func() error { return nil })
	require.ErrorIs(t, err, ErrBarrierAlreadyBound)
	assert.True(t, svc.IsUnsealed())
}

// A failed start-up pass on an unbound barrier seals and drops it, as a
// failed post-unseal hook does, so the next Unseal rebuilds the barrier and
// the start-up work can run again.
func TestBarrierService_CompleteAutoUnsealFailureDropsUnboundBarrier(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("bind-test-password", "passphrase"))

	startErr := errors.New("audit store did not start")
	err := CompleteAutoUnseal(svc, func() error { return startErr })
	require.ErrorIs(t, err, ErrBarrierPostUnsealFailed)
	require.ErrorIs(t, err, startErr)
	assert.Nil(t, svc.GetBarrier(), "a failed pass drops the barrier")

	require.NoError(t, svc.Unseal("bind-test-password", "passphrase"))
	require.NoError(t, CompleteAutoUnseal(svc, func() error { return nil }))
}

// Start-up work needs an unsealed barrier.
func TestBarrierService_CompleteAutoUnsealNeedsUnsealedBarrier(t *testing.T) {
	svc := newTestBarrierService(t)
	require.ErrorIs(t, CompleteAutoUnseal(svc, func() error { return nil }), ErrBarrierNotInitialized)

	require.NoError(t, svc.Initialize("bind-test-password", "passphrase"))
	require.NoError(t, svc.Seal())
	require.ErrorIs(t, CompleteAutoUnseal(svc, func() error { return nil }), ErrBarrierSealed)
}

// The seal-state hook fires once per successful transition, after the state
// has changed, so a listener reading IsSealed sees the new state.
func TestBarrierService_SealStateHookFollowsTransitions(t *testing.T) {
	svc := newTestBarrierService(t)
	var seen []bool
	svc.SetSealStateHook(func() { seen = append(seen, svc.IsSealed()) })

	require.NoError(t, svc.Initialize("hook-test-password", "passphrase"))
	require.NoError(t, svc.Seal())
	require.NoError(t, svc.Unseal("hook-test-password", ""))

	assert.Equal(t, []bool{false, true, false}, seen)
}

// A failed transition leaves the state unchanged and must not notify.
func TestBarrierService_SealStateHookSkipsFailures(t *testing.T) {
	svc := newTestBarrierService(t)
	calls := 0
	svc.SetSealStateHook(func() { calls++ })

	require.ErrorIs(t, svc.Seal(), ErrBarrierNotInitialized)
	assert.False(t, svc.IsSealed(), "no barrier held, so not sealed")

	require.NoError(t, svc.Initialize("hook-test-password", "passphrase"))
	require.NoError(t, svc.Seal())
	calls = 0
	require.Error(t, svc.Unseal("wrong-password", ""))
	assert.Zero(t, calls)
	assert.True(t, svc.IsSealed())
}

// mockSealer is a minimal types.Sealer that always reports CanSeal as true.
// It stores the data in the SealedData ciphertext field so Unseal can return it.
type mockSealer struct {
	canSeal bool
}

func (m *mockSealer) Seal(_ context.Context, data []byte, _ *xkms.SealOptions) (*xkms.SealedData, error) {
	return &xkms.SealedData{
		Backend:    xkms.BackendTypeTPM2,
		Ciphertext: data,
		TPMPublic:  []byte("pub"),
		TPMPrivate: []byte("priv"),
	}, nil
}

func (m *mockSealer) Unseal(_ context.Context, sealed *xkms.SealedData, _ *xkms.UnsealOptions) ([]byte, error) {
	return sealed.Ciphertext, nil
}

func (m *mockSealer) CanSeal() bool {
	return m.canSeal
}

// ---------------------------------------------------------------------------
// ProbeStrategies
// ---------------------------------------------------------------------------

func TestBarrierService_ProbeStrategies(t *testing.T) {
	svc := newTestBarrierService(t)

	strategies := svc.ProbeStrategies()

	require.Len(t, strategies, 1, "without TPM sealer, only software strategy expected")
	assert.Equal(t, string(xkms.StrategyPassphrase), strategies[0].ID)
	assert.True(t, strategies[0].Available, "software strategy must always be available")
	assert.False(t, strategies[0].HardwareBacked, "software strategy must not be hardware-backed")
	assert.NotEmpty(t, strategies[0].Label)
}

func TestBarrierService_ProbeStrategies_WithTPM(t *testing.T) {
	svc := newTestBarrierService(t)
	svc.SetTPMSealerFunc(func() xkms.Sealer {
		return &mockSealer{canSeal: true}
	})

	strategies := svc.ProbeStrategies()

	require.Len(t, strategies, 2, "with TPM sealer, both software and TPM2 expected")

	// First entry is software.
	assert.Equal(t, string(xkms.StrategyPassphrase), strategies[0].ID)
	assert.True(t, strategies[0].Available)
	assert.False(t, strategies[0].HardwareBacked)

	// Second entry is TPM2.
	assert.Equal(t, string(xkms.StrategyTPM2), strategies[1].ID)
	assert.True(t, strategies[1].Available)
	assert.True(t, strategies[1].HardwareBacked)
}

// ---------------------------------------------------------------------------
// BestStrategy
// ---------------------------------------------------------------------------

func TestBarrierService_BestStrategy(t *testing.T) {
	svc := newTestBarrierService(t)

	best, err := svc.BestStrategy()
	require.NoError(t, err)
	require.NotNil(t, best)
	assert.Equal(t, string(xkms.StrategyPassphrase), best.ID,
		"without TPM, best strategy should be software")
	assert.False(t, best.HardwareBacked)
}

func TestBarrierService_BestStrategy_TPMCanSealFalse_FallsToSoftware(t *testing.T) {
	svc := newTestBarrierService(t)
	// Sealer exists but CanSeal returns false (e.g., SRK not provisioned).
	svc.SetTPMSealerFunc(func() xkms.Sealer {
		return &mockSealer{canSeal: false}
	})

	best, err := svc.BestStrategy()
	require.NoError(t, err)
	require.NotNil(t, best)

	// TPM2 should NOT be selected when CanSeal is false.
	assert.Equal(t, string(xkms.StrategyPassphrase), best.ID,
		"TPM with CanSeal=false should fall back to software")
	assert.False(t, best.HardwareBacked)
}

func TestBarrierService_ProbeStrategies_TPMCanSealFalse(t *testing.T) {
	svc := newTestBarrierService(t)
	svc.SetTPMSealerFunc(func() xkms.Sealer {
		return &mockSealer{canSeal: false}
	})

	strategies := svc.ProbeStrategies()
	require.Len(t, strategies, 2)

	// TPM2 should be listed but marked as unavailable.
	assert.Equal(t, string(xkms.StrategyTPM2), strategies[1].ID)
	assert.False(t, strategies[1].Available,
		"TPM with CanSeal=false should be marked unavailable")
}

func TestBarrierService_BestStrategy_PrefersTPM(t *testing.T) {
	svc := newTestBarrierService(t)
	svc.SetTPMSealerFunc(func() xkms.Sealer {
		return &mockSealer{canSeal: true}
	})

	best, err := svc.BestStrategy()
	require.NoError(t, err)
	require.NotNil(t, best)

	// DefaultPreferenceOrder lists TPM2 before software.
	assert.Equal(t, string(xkms.StrategyTPM2), best.ID,
		"with TPM sealer, best strategy should be TPM2")
	assert.True(t, best.HardwareBacked)
}

// ---------------------------------------------------------------------------
// Initialize
// ---------------------------------------------------------------------------

func TestBarrierService_Initialize_SoftwareStrategy(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("test-password-123", "passphrase")
	require.NoError(t, err)
	assert.True(t, svc.IsUnsealed(), "barrier should be unsealed after initialization")
}

func TestBarrierService_Initialize_NoPassword_Error(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("", "passphrase")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBarrierPasswordRequired,
		"software strategy requires a password")
}

func TestBarrierService_Initialize_AlreadyInit_Error(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("first-password", "passphrase")
	require.NoError(t, err)

	err = svc.Initialize("second-password", "passphrase")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBarrierAlreadyInit,
		"initializing twice should return ErrBarrierAlreadyInit")
}

// ---------------------------------------------------------------------------
// Unseal
// ---------------------------------------------------------------------------

func TestBarrierService_UnsealAfterInitialize(t *testing.T) {
	svc := newTestBarrierService(t)

	password := "my-barrier-password"

	// Initialize.
	err := svc.Initialize(password, "passphrase")
	require.NoError(t, err)
	assert.True(t, svc.IsUnsealed())

	// Seal.
	err = svc.Seal()
	require.NoError(t, err)
	assert.False(t, svc.IsUnsealed(), "barrier should be sealed after Seal()")

	// Unseal with same password.
	err = svc.Unseal(password, "passphrase")
	require.NoError(t, err)
	assert.True(t, svc.IsUnsealed(), "barrier should be unsealed after Unseal()")
}

func TestBarrierService_UnsealWhileOpenKeepsBarrier(t *testing.T) {
	const password = "barrier-credential"
	svc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, svc.Initialize(password, "passphrase"))
	live, store := svc.GetBarrier(), svc.GetBackend()
	require.NoError(t, store.Put(t.Context(), "item", []byte("value")))

	require.Error(t, svc.Unseal("wrong-credential", "passphrase"))
	assert.True(t, svc.IsUnsealed(), "a wrong credential must not seal the open barrier")

	// The stores are bound once, by the first pass that has the hook.
	hooks := 0
	svc.SetPostUnsealHook(func() error { hooks++; return nil })
	require.NoError(t, svc.Unseal(password, "passphrase"))
	require.NoError(t, svc.Unseal(password, "passphrase"))
	assert.Equal(t, 1, hooks)
	assert.Same(t, live, svc.GetBarrier())

	require.NoError(t, svc.Seal())
	_, err := store.Get(t.Context(), "item")
	assert.Error(t, err)
}

func TestBarrierService_UnsealUnknownRootKeyState(t *testing.T) {
	svc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, svc.Initialize("barrier-credential", "passphrase"))
	require.NoError(t, svc.Seal())

	next := NewBarrierService(svc.configDir, slog.Default())
	errBackend := errors.New("backend cannot be opened")
	next.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, errBackend })
	require.ErrorIs(t, next.Unseal("barrier-credential", "passphrase"), errBackend)

	// A path below a file cannot be looked at.
	file := filepath.Join(svc.storageDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	found, err := next.probeRootKey(filepath.Join(file, "barrier"))
	require.Error(t, err)
	assert.False(t, found)
}

// A barrier that this process holds counts as held while its storage cannot be
// asked, and its strategy and fallback mark are looked for in the directory
// that the application finds.
func TestBarrierService_HeldBarrierInResolvedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	var resolveErr error
	resolve := func() (string, error) { return dir, resolveErr }
	svc := NewBarrierService(t.TempDir(), slog.Default(), resolve)
	assert.False(t, svc.holdsBarrier())
	require.NoError(t, svc.Initialize("barrier-credential", "passphrase"))
	assert.True(t, svc.holdsBarrier())
	assert.False(t, svc.madeByFallback())
	require.NoError(t, svc.markFallback())
	assert.FileExists(t, dir+".fallback")
	require.NoError(t, svc.Seal())

	next := NewBarrierService(t.TempDir(), slog.Default(), resolve)
	assert.False(t, next.holdsBarrier())
	assert.Equal(t, "passphrase", next.persistedStrategy())
	assert.True(t, next.madeByFallback())

	resolveErr = errors.New("data directory unusable")
	assert.True(t, svc.holdsBarrier(), "an unknown state is not a missing barrier")
	assert.Empty(t, next.persistedStrategy())
	assert.False(t, next.madeByFallback())
	assert.Error(t, next.markFallback())
}

func TestBarrierService_PersistedStrategy(t *testing.T) {
	svc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, svc.Initialize("barrier-credential", "passphrase"))
	assert.Equal(t, "passphrase", svc.persistedStrategy())

	next := NewBarrierService(svc.configDir, slog.Default())
	assert.Equal(t, "passphrase", next.persistedStrategy())
	next.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, errors.New("no backend") })
	assert.Empty(t, next.persistedStrategy())
}

func TestBarrierService_Unseal_TransparentInit(t *testing.T) {
	svc := newTestBarrierService(t)

	// With the new behavior, Unseal on an uninitialized barrier
	// transparently calls Initialize, creating the barrier on the fly.
	err := svc.Unseal("some-password", "passphrase")
	require.NoError(t, err, "unseal should transparently initialize the barrier")
	assert.True(t, svc.IsUnsealed(), "barrier should be unsealed after transparent init")
}

// ---------------------------------------------------------------------------
// Seal and Status
// ---------------------------------------------------------------------------

func TestBarrierService_SealAndStatus(t *testing.T) {
	svc := newTestBarrierService(t)

	// Before initialization, status should show sealed.
	status := svc.Status()
	require.NotNil(t, status)
	assert.True(t, status.Sealed, "uninitialized barrier should report sealed")

	// Initialize.
	err := svc.Initialize("status-test-pw", "passphrase")
	require.NoError(t, err)

	// After initialization, status should show unsealed.
	status = svc.Status()
	require.NotNil(t, status)
	assert.False(t, status.Sealed, "barrier should be unsealed after Initialize")

	// Seal.
	err = svc.Seal()
	require.NoError(t, err)

	// After seal, status should show sealed.
	status = svc.Status()
	require.NotNil(t, status)
	assert.True(t, status.Sealed, "barrier should be sealed after Seal()")
}

func TestBarrierService_Seal_NotInitialized(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Seal()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBarrierNotInitialized,
		"seal without initialize should return ErrBarrierNotInitialized")
}

// ---------------------------------------------------------------------------
// GetBackend
// ---------------------------------------------------------------------------

func TestBarrierService_GetBackend_Nil(t *testing.T) {
	svc := newTestBarrierService(t)

	backend := svc.GetBackend()
	assert.Nil(t, backend, "GetBackend should return nil before initialization")
}

func TestBarrierService_GetBackend_AfterInit(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("backend-test-pw", "passphrase")
	require.NoError(t, err)

	backend := svc.GetBackend()
	assert.NotNil(t, backend, "GetBackend should return non-nil after initialization")
}

// ---------------------------------------------------------------------------
// SetContext
// ---------------------------------------------------------------------------

func TestBarrierService_SetContext(t *testing.T) {
	svc := newTestBarrierService(t)

	// Verify SetContext with a real context does not panic.
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)

	// Verify SetContext with a cancellable context does not panic.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

// ---------------------------------------------------------------------------
// GetSealInfo
// ---------------------------------------------------------------------------

func TestBarrierService_GetSealInfo_NotInitialized(t *testing.T) {
	svc := newTestBarrierService(t)

	info := svc.GetSealInfo()
	require.NotNil(t, info)
	assert.False(t, info.Initialized, "barrier should not be initialized")
	assert.False(t, info.Sealed, "uninitialized barrier should not report sealed")
	assert.Empty(t, info.Strategy, "uninitialized barrier should have no strategy")
	assert.NotEmpty(t, info.DataDir, "data directory should always be populated")
	assert.Equal(t, barrierRootKeyPath, info.RootKeyEntry)
}

func TestBarrierService_GetSealInfo_AfterInitialize(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("seal-info-password", "passphrase")
	require.NoError(t, err)

	info := svc.GetSealInfo()
	require.NotNil(t, info)
	assert.True(t, info.Initialized, "barrier should be initialized after Initialize()")
	assert.False(t, info.Sealed, "barrier should be unsealed after Initialize()")
	assert.Equal(t, string(xkms.StrategyPassphrase), info.Strategy)
	assert.NotEmpty(t, info.StrategyLabel)
	assert.False(t, info.HardwareBacked, "software strategy should not be hardware-backed")
	assert.Equal(t, "barrier/root_key", info.RootKeyEntry)
}

func TestBarrierService_GetSealInfo_AfterSeal(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("seal-info-sealed-pw", "passphrase")
	require.NoError(t, err)

	err = svc.Seal()
	require.NoError(t, err)

	info := svc.GetSealInfo()
	require.NotNil(t, info)
	assert.True(t, info.Initialized, "barrier should remain initialized after Seal()")
	assert.True(t, info.Sealed, "barrier should be sealed after Seal()")
	assert.NotEmpty(t, info.Strategy)
}

func TestBarrierService_GetSealInfo_SoftwareStrategyLabel(t *testing.T) {
	svc := newTestBarrierService(t)

	err := svc.Initialize("label-test-pw", "passphrase")
	require.NoError(t, err)

	info := svc.GetSealInfo()
	require.NotNil(t, info)
	assert.Equal(t, "Passphrase (AES-256-GCM)", info.StrategyLabel,
		"software strategy should have the expected human-readable label")
}

func TestBarrierService_GetSealInfo_FallbackStrategy_WhenBarrierNil(t *testing.T) {
	// Initialize a barrier, then create a fresh service pointing at the same
	// directory to simulate an app restart where the barrier object is nil
	// but the root key exists on disk.
	tmpDir := t.TempDir()
	svc1 := NewBarrierService(tmpDir, slog.Default())
	err := svc1.Initialize("fallback-test-pw", "passphrase")
	require.NoError(t, err)

	// Create a new service pointing at the same config dir (barrier == nil).
	svc2 := NewBarrierService(tmpDir, slog.Default())

	info := svc2.GetSealInfo()
	require.NotNil(t, info)
	assert.True(t, info.Initialized, "root key exists on disk, should be initialized")
	assert.True(t, info.Sealed, "barrier object is nil, should report sealed")
	assert.NotEmpty(t, info.Strategy, "should fall back to best strategy")
	assert.NotEmpty(t, info.StrategyLabel, "should have a strategy label")
}

// ---------------------------------------------------------------------------
// checkInitialized
// ---------------------------------------------------------------------------

func TestBarrierService_CheckInitialized_WithDataDir(t *testing.T) {
	// Initialize in the storageDir (dataDir), then verify checkInitialized
	// returns it.
	configDir := t.TempDir()
	dataDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	svc.SetDataDir(dataDir)

	err := svc.Initialize("primary-path-pw", "passphrase")
	require.NoError(t, err)

	// Create a fresh service with the same config to probe.
	probe := NewBarrierService(configDir, slog.Default())
	probe.SetDataDir(dataDir)

	found := probe.checkInitialized()
	assert.Equal(t, dataDir, found,
		"checkInitialized should return dataDir when root key is present")
	assert.True(t, probe.IsInitialized())
}

func TestBarrierService_CheckInitialized_NoDataDir(t *testing.T) {
	// When dataDir is not set, storageDir() is configDir/barrier/.
	configDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	err := svc.Initialize("no-datadir-pw", "passphrase")
	require.NoError(t, err)

	probe := NewBarrierService(configDir, slog.Default())

	found := probe.checkInitialized()
	expected := filepath.Join(configDir, barrierSubdir)
	assert.Equal(t, expected, found,
		"checkInitialized should return configDir/barrier/ when dataDir is empty")
	assert.True(t, probe.IsInitialized())
}

func TestBarrierService_CheckInitialized_DataDirChangeIsNotFound(t *testing.T) {
	// A root key written to configDir/barrier/ (no dataDir) is NOT found by
	// a service later given a dataDir pointing elsewhere: there is no
	// cross-directory probing, deliberately (go-xkms compat cleanup PR5).
	configDir := t.TempDir()
	dataDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	err := svc.Initialize("moved-datadir-pw", "passphrase")
	require.NoError(t, err)

	probe := NewBarrierService(configDir, slog.Default())
	probe.SetDataDir(dataDir)

	found := probe.checkInitialized()
	assert.Empty(t, found,
		"checkInitialized must not probe configDir/barrier/ once dataDir is set")
	assert.False(t, probe.IsInitialized())
}

func TestBarrierService_CheckInitialized_NotInitialized(t *testing.T) {
	// No root key at storageDir().
	configDir := t.TempDir()
	dataDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	svc.SetDataDir(dataDir)

	found := svc.checkInitialized()
	assert.Empty(t, found,
		"checkInitialized should return empty when no root key exists")
	assert.False(t, svc.IsInitialized())
}

func TestBarrierService_CheckInitialized_NotInitialized_NoDataDir(t *testing.T) {
	// No root key, no dataDir set.
	configDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())

	found := svc.checkInitialized()
	assert.Empty(t, found,
		"checkInitialized should return empty when configDir/barrier/ has no root key")
	assert.False(t, svc.IsInitialized())
}

// While the data directory cannot be resolved the barrier works in no other
// directory, also when the default one holds a root key. It works as soon as
// the directory is usable.
func TestBarrierService_DataDirFunc_UnusableDirectory(t *testing.T) {
	const password = "resolved-dir-pw"
	configDir, dataDir := t.TempDir(), t.TempDir()
	require.NoError(t, NewBarrierService(configDir, slog.Default()).Initialize("default-dir-pw", "passphrase"))
	unusable := errors.New("data directory unusable")
	resolveErr := unusable
	svc := NewBarrierService(configDir, slog.Default(), func() (string, error) {
		if resolveErr != nil {
			return "", resolveErr
		}
		return dataDir, nil
	})

	dir, err := svc.findRootKey()
	assert.ErrorIs(t, err, unusable)
	assert.Empty(t, dir)
	assert.False(t, svc.IsInitialized())
	assert.ErrorIs(t, svc.Unseal("default-dir-pw", "passphrase"), unusable)
	assert.ErrorIs(t, svc.Initialize(password, "passphrase"), unusable)
	assert.False(t, svc.IsUnsealed())
	info := svc.GetSealInfo()
	assert.False(t, info.Initialized)
	assert.Empty(t, info.DataDir, "the default directory is not named")

	resolveErr = nil
	require.NoError(t, svc.Initialize(password, "passphrase"))
	assert.True(t, svc.IsInitialized())
	assert.Equal(t, dataDir, svc.GetSealInfo().DataDir)

	svc.SetDataDir(filepath.Join(configDir, barrierSubdir))
	assert.Equal(t, dataDir, svc.GetSealInfo().DataDir, "the frontend cannot replace the function")
	resolveErr = unusable
	assert.ErrorIs(t, svc.GetSealInfo().ProbeErr, unusable)
	assert.True(t, svc.IsInitialized(), "the barrier is open")
	require.NoError(t, svc.Seal())
	assert.False(t, svc.IsInitialized())
}

// ---------------------------------------------------------------------------
// probeRootKey
// ---------------------------------------------------------------------------

func TestBarrierService_ProbeRootKey_NonexistentDir(t *testing.T) {
	svc := NewBarrierService(t.TempDir(), slog.Default())

	found, err := svc.probeRootKey("/nonexistent/path/that/does/not/exist")
	require.NoError(t, err)
	assert.False(t, found, "probeRootKey should return false for nonexistent directory")
}

func TestBarrierService_ProbeRootKey_EmptyDir(t *testing.T) {
	svc := NewBarrierService(t.TempDir(), slog.Default())
	emptyDir := t.TempDir()

	found, err := svc.probeRootKey(emptyDir)
	require.NoError(t, err)
	assert.False(t, found, "probeRootKey should return false for empty directory")
}

func TestBarrierService_ProbeRootKey_WithRootKey(t *testing.T) {
	configDir := t.TempDir()

	// Initialize to create the root key.
	svc := NewBarrierService(configDir, slog.Default())
	err := svc.Initialize("probe-key-pw", "passphrase")
	require.NoError(t, err)

	// Probe the configDir/barrier/ path.
	probe := NewBarrierService(configDir, slog.Default())
	found, err := probe.probeRootKey(filepath.Join(configDir, barrierSubdir))
	require.NoError(t, err)
	assert.True(t, found, "probeRootKey should return true when root key exists")
}

// ---------------------------------------------------------------------------
// GetSealInfo
// ---------------------------------------------------------------------------

// unaskableBackend is a storage that opens and cannot be asked for a key.
type unaskableBackend struct {
	xkms.StorageBackend
	err error
}

func (u unaskableBackend) Exists(context.Context, string) (bool, error) { return false, u.err }

func (u unaskableBackend) Close() error { return nil }

// A storage that cannot be opened or asked is no proof that there is no root
// key: the error is returned, no new barrier is made, and a pairing key is not
// written in plain text.
func TestBarrierService_RootKeyStateUnknown(t *testing.T) {
	const password = "unknown-state-pw"
	fault := errors.New("storage fault")
	for name, factory := range map[string]BaseBackendFactory{
		"not opened": func(string) (xkms.StorageBackend, error) { return nil, fault },
		"not asked":  func(string) (xkms.StorageBackend, error) { return unaskableBackend{err: fault}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			made := NewBarrierService(dir, slog.Default())
			require.NoError(t, made.Initialize(password, "passphrase"))
			svc := NewBarrierService(dir, slog.Default())
			svc.SetBaseBackendFactory(factory)

			found, err := svc.findRootKey()
			assert.ErrorIs(t, err, fault)
			assert.Empty(t, found)
			assert.False(t, svc.IsInitialized())
			info := svc.GetSealInfo()
			assert.ErrorIs(t, info.ProbeErr, fault)
			assert.False(t, info.Initialized)
			assert.True(t, info.Sealed, "an unknown barrier is not shown as open")
			assert.ErrorIs(t, svc.Unseal(password, "passphrase"), fault)

			phone := NewPhoneService()
			phone.SetBarrierService(svc)
			key, err := phone.sealOrWarnLocalNoiseKey("phone", []byte("key"))
			assert.ErrorIs(t, err, ErrPhoneBarrierRequired)
			assert.Empty(t, key)

			svc.SetBaseBackendFactory(nil)
			assert.NoError(t, svc.GetSealInfo().ProbeErr)
			require.NoError(t, svc.Unseal(password, "passphrase"), "the root key is as it was")

			svc.SetBaseBackendFactory(factory)
			assert.True(t, svc.IsInitialized(), "an open barrier has a root key")
			lock := NewAppLockService(nil, svc)
			require.NoError(t, lock.Lock())
			assert.False(t, svc.IsUnsealed(), "the app lock seals the barrier")
		})
	}
}

// A Pebble directory that is held open has none of the file engine's files, but
// can hold the root key: the refused open is an error, and no pairing key is
// written in plain text.
func TestBarrierService_RootKeyState_PebbleDirectoryHeldOpen(t *testing.T) {
	const password = "held-open-pw"
	dir := t.TempDir()
	openPebble := func(path string) (xkms.StorageBackend, error) {
		return xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: "pebble", Path: path})
	}
	var where string
	var holder xkms.StorageBackend
	made := NewBarrierService(dir, slog.Default())
	made.SetBaseBackendFactory(func(path string) (xkms.StorageBackend, error) {
		base, err := openPebble(path)
		if err == nil {
			where, holder = path, base
		}
		return base, err
	})
	require.NoError(t, made.Initialize(password, "passphrase"))
	require.NoError(t, made.Seal())
	assert.True(t, made.IsInitialized(), "the holder knows its sealed barrier")
	assert.False(t, made.rootKeyAbsent())
	assert.NoError(t, made.rootKeyStateError())
	info := made.GetSealInfo()
	assert.NoError(t, info.ProbeErr)
	assert.True(t, info.Initialized)
	assert.True(t, info.Sealed)
	require.NoError(t, made.Unseal(password, "passphrase"))

	svc := NewBarrierService(dir, slog.Default())
	svc.SetBaseBackendFactory(openPebble)
	require.True(t, holdsNoEngineData(where), "precondition: no file of the file engine")
	assert.Error(t, svc.GetSealInfo().ProbeErr)
	assert.False(t, svc.rootKeyAbsent())
	assert.Error(t, svc.rootKeyStateError())
	phone := NewPhoneService()
	phone.SetBarrierService(svc)
	key, err := phone.sealOrWarnLocalNoiseKey("phone", []byte("key"))
	assert.ErrorIs(t, err, ErrPhoneBarrierRequired)
	assert.Empty(t, key)

	require.NoError(t, made.Seal())
	require.NoError(t, holder.Close())
	assert.NoError(t, svc.GetSealInfo().ProbeErr)
	assert.True(t, svc.IsInitialized())
}

// Files of plain storage are no barrier in an unknown state; traces of the
// storage engine without its format file are.
func TestBarrierService_RootKeyState_DirectoryWithoutTheFormatFile(t *testing.T) {
	for name, tc := range map[string]struct {
		file    string
		unknown bool
	}{
		"plain storage":            {file: "passwords.json"},
		"plain directories":        {file: "barrier/notes"},
		"record directory":         {file: "a7/00/record", unknown: true},
		"file of the engine":       {file: ".qrdb-file-names", unknown: true},
		"root key, its plain name": {file: barrierRootKeyPath, unknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			const pin = "user-pin"
			dir := t.TempDir()
			path := filepath.Join(dir, filepath.FromSlash(tc.file))
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte("data"), 0o600))
			svc := NewBarrierService(t.TempDir(), slog.Default())
			svc.SetDataDir(dir)
			appLock := NewAppLockService(validPINService(), svc)
			appLock.SetDataDir(t.TempDir())
			appLock.LockForStartup()

			for range 2 { // the refused open leaves its lock file
				assert.Equal(t, tc.unknown, svc.GetSealInfo().ProbeErr != nil)
				assert.Equal(t, !tc.unknown, svc.rootKeyAbsent())
			}
			err := appLock.Unlock(pin)
			assert.Equal(t, tc.unknown, appLock.IsLocked())
			if tc.unknown {
				assert.ErrorIs(t, err, ErrAppLockBarrierUnknown)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// A directory that cannot be listed can hold a barrier.
func TestBarrierService_RootKeyState_DirectoryNotListed(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	svc := NewBarrierService(t.TempDir(), slog.Default())
	svc.SetDataDir(notADir)
	assert.Error(t, svc.rootKeyStateError())
}

func TestBarrierService_GetSealInfo_NotInitializedWithDataDir(t *testing.T) {
	// No root key anywhere. dataDir is set but empty.
	configDir := t.TempDir()
	dataDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	svc.SetDataDir(dataDir)

	info := svc.GetSealInfo()
	require.NotNil(t, info)
	assert.False(t, info.Initialized,
		"should not be initialized when no root key exists in either path")
	assert.False(t, info.Sealed)
	assert.Empty(t, info.Strategy)

	// DataDir should default to the primary (dataDir) path.
	assert.Equal(t, dataDir, info.DataDir,
		"DataDir should default to primary path when not initialized")
}

// ---------------------------------------------------------------------------
// Unseal
// ---------------------------------------------------------------------------

func TestBarrierService_Unseal_TransparentInitWhenNoRootKey(t *testing.T) {
	// No root key at storageDir(). With the new behavior, Unseal
	// transparently calls Initialize to create the barrier.
	configDir := t.TempDir()
	dataDir := t.TempDir()

	svc := NewBarrierService(configDir, slog.Default())
	svc.SetDataDir(dataDir)

	err := svc.Unseal("no-root-key-pw", "passphrase")
	require.NoError(t, err, "unseal should transparently initialize when no root key exists")
	assert.True(t, svc.IsUnsealed(), "barrier should be unsealed after transparent init")
}

// ---------------------------------------------------------------------------
// ChangePassword
// ---------------------------------------------------------------------------

func TestBarrierService_ChangePassword_Success(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.ChangePassword("oldpass", "newpass"))
}

func TestBarrierService_Unseal_EmptyPassword_RejectedNotWrongPassword(t *testing.T) {
	// Documents the empty-password semantics across the CredentialsFor
	// migration (go-qrdb #41): an empty password against a real, passphrase-
	// sealed barrier must still fail to unseal — it must never be silently
	// treated as "no credentials requested" and succeed, and it must never
	// unseal the barrier. go-quicraft's SoftwareStrategy already rejected a
	// zero-length secret before this migration (len(creds.Secret) == 0) and
	// continues to reject the zero Credentials value the same way, so this
	// pins the observable behavior rather than the underlying sentinel.
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("realpassword", "passphrase"))
	require.NoError(t, svc.Seal())

	svc2 := NewBarrierService(svc.configDir, slog.Default())
	err := svc2.Unseal("", "passphrase")
	require.Error(t, err, "empty password must not unseal a passphrase-protected barrier")
	assert.False(t, svc2.IsUnsealed())
}

// passwordSealer is a mockSealer that enforces the authorization value a
// blob was sealed with, as the TPM does.
type passwordSealer struct {
	mockSealer
	auth []byte
}

func (p *passwordSealer) Seal(ctx context.Context, data []byte, opts *xkms.SealOptions) (*xkms.SealedData, error) {
	p.auth = nil
	if opts != nil && opts.Password != nil {
		p.auth = opts.Password.Bytes()
	}
	return p.mockSealer.Seal(ctx, data, opts)
}

func (p *passwordSealer) Unseal(ctx context.Context, sealed *xkms.SealedData, opts *xkms.UnsealOptions) ([]byte, error) {
	var auth []byte
	if opts != nil && opts.Password != nil {
		auth = opts.Password.Bytes()
	}
	if !bytes.Equal(auth, p.auth) {
		return nil, errors.New("authorization value mismatch")
	}
	return p.mockSealer.Unseal(ctx, sealed, opts)
}

// The unseal dialog's automatic path calls Unseal with an empty password and
// the strategy ID. It offers that path for the strategies listed here.
func TestBarrierService_Unseal_EmptyPassword_AutomaticStrategies(t *testing.T) {
	for _, strategyID := range []string{string(xkms.StrategyTPM2)} {
		t.Run(strategyID, func(t *testing.T) {
			restarted := func(svc *BarrierService, sealer xkms.Sealer) *BarrierService {
				next := NewBarrierService(svc.configDir, slog.Default())
				next.SetTPMSealerFunc(func() xkms.Sealer { return sealer })
				return next
			}

			t.Run("sealed without a password", func(t *testing.T) {
				sealer := &passwordSealer{mockSealer: mockSealer{canSeal: true}}
				svc := restarted(newTestBarrierService(t), sealer)
				require.NoError(t, svc.Initialize("", strategyID))
				require.NoError(t, svc.Seal())
				require.NoError(t, svc.Unseal("", strategyID), "unseal in place")
				assert.True(t, svc.IsUnsealed())
				require.NoError(t, svc.Seal())

				svc = restarted(svc, sealer)
				require.NoError(t, svc.Unseal("", strategyID), "unseal after a restart")
				assert.True(t, svc.IsUnsealed())
			})

			t.Run("sealed with a password", func(t *testing.T) {
				sealer := &passwordSealer{mockSealer: mockSealer{canSeal: true}}
				svc := restarted(newTestBarrierService(t), sealer)
				require.NoError(t, svc.Initialize("barrier-password", strategyID))
				require.NoError(t, svc.Seal())

				svc = restarted(svc, sealer)
				require.Error(t, svc.Unseal("", strategyID))
				assert.False(t, svc.IsUnsealed())
				require.NoError(t, svc.Unseal("barrier-password", strategyID), "the password path stays usable")
				assert.True(t, svc.IsUnsealed())
			})
		})
	}
}

func TestBarrierService_ChangePassword_NotInitialized(t *testing.T) {
	svc := newTestBarrierService(t)
	err := svc.ChangePassword("oldpass", "newpass")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBarrierNotInitialized)
}

func TestBarrierService_ChangePassword_RoundTrip(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.ChangePassword("oldpass", "newpass"))
	require.NoError(t, svc.Seal())

	// Must unseal from scratch - new BarrierService uses same configDir
	svc2 := NewBarrierService(svc.configDir, slog.Default())
	err := svc2.Unseal("newpass", "passphrase")
	require.NoError(t, err)
	assert.True(t, svc2.IsUnsealed())
}

// recordFaultBackend is a barrier storage on which the next faults writes of
// the binding record fail. With stores set, a failing write still keeps its
// value, as a file engine does when the directory sync after the rename fails.
// With noDelete set, the record cannot be deleted.
type recordFaultBackend struct {
	failingBackend
	faults   int
	stores   bool
	noDelete bool
}

func (b *recordFaultBackend) Delete(ctx context.Context, key string) error {
	if b.noDelete && strings.HasSuffix(key, barrierPINBindingKey) {
		return errTestStorage
	}
	return b.failingBackend.Delete(ctx, key)
}

func (b *recordFaultBackend) Put(ctx context.Context, key string, value []byte) error {
	if b.faults == 0 || !strings.HasSuffix(key, barrierPINBindingKey) {
		return b.StorageBackend.Put(ctx, key, value)
	}
	b.faults--
	if b.stores {
		return errors.Join(errTestStorage, b.StorageBackend.Put(ctx, key, value))
	}
	return errTestStorage
}

// newRecordFaultBarrier returns an open barrier with binding recorded, unless
// it is absent, over a storage that does not fail yet.
func newRecordFaultBarrier(t *testing.T, password string, binding BarrierPINBinding) (*BarrierService, *recordFaultBackend) {
	t.Helper()
	storage := &recordFaultBackend{}
	svc := newTestBarrierService(t)
	svc.SetBaseBackendFactory(func(path string) (xkms.StorageBackend, error) {
		base, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: path})
		storage.StorageBackend = base
		return storage, err
	})
	require.NoError(t, svc.Initialize(password, "passphrase"))
	if binding != BarrierPINBindingAbsent {
		require.NoError(t, svc.writePINBinding(binding))
	}
	return svc, storage
}

func requirePINBinding(t *testing.T, svc *BarrierService, want BarrierPINBinding) {
	t.Helper()
	got, err := svc.pinBinding()
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// requireOnlyOpensWith seals the barrier and checks that a fresh service over
// the same directory opens it with password and not with refused.
func requireOnlyOpensWith(t *testing.T, svc *BarrierService, password, refused string) {
	t.Helper()
	require.NoError(t, svc.Seal())
	fresh := NewBarrierService(svc.configDir, slog.Default())
	require.NoError(t, fresh.Unseal(password, "passphrase"))
	require.NoError(t, fresh.Seal())
	require.Error(t, NewBarrierService(svc.configDir, slog.Default()).Unseal(refused, "passphrase"))
}

// On a barrier bound to the user PIN, a current password that does not open
// it stops the change; the barrier and the record stay as they were.
func TestBarrierService_ChangePassword_BoundBarrier_CurrentNotVerifying_Stops(t *testing.T) {
	for name, current := range map[string]string{"wrong": "wrongpass", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			svc := newTestBarrierService(t)
			require.NoError(t, svc.Initialize("oldpass", "passphrase"))
			require.NoError(t, svc.writePINBinding(BarrierPINBindingUserPIN))

			require.ErrorIs(t, svc.ChangePassword(current, "newpass"), ErrBarrierCredentialNotVerified)
			requirePINBinding(t, svc, BarrierPINBindingUserPIN)
			requireOnlyOpensWith(t, svc, "oldpass", "newpass")
		})
	}
}

// A record that cannot be read stops the change, also with the right current
// password.
func TestBarrierService_ChangePassword_UnreadableRecord_Stops(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.GetBackend().Put(context.Background(), barrierPINBindingKey, []byte("{}")))

	require.ErrorIs(t, svc.ChangePassword("oldpass", "newpass"), ErrBarrierBindingUnreadable)
	value, err := svc.GetBackend().Get(context.Background(), barrierPINBindingKey)
	require.NoError(t, err)
	assert.Equal(t, "{}", string(value), "the record must stay as it was")
	requireOnlyOpensWith(t, svc, "oldpass", "newpass")
}

// A barrier with a password of its own changes it, and a wrong current
// password is refused without the error of a bound barrier.
func TestBarrierService_ChangePassword_IndependentRecord_Changes(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.writePINBinding(BarrierPINBindingOwnPassword))

	err := svc.ChangePassword("wrongpass", "newpass")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrBarrierCredentialNotVerified)
	require.NoError(t, svc.ChangePassword("oldpass", "newpass"))
	requirePINBinding(t, svc, BarrierPINBindingOwnPassword)
	requireOnlyOpensWith(t, svc, "newpass", "oldpass")
}

// A bound barrier that gets another password is no longer bound.
func TestBarrierService_ChangePassword_BoundBarrier_Success_Record(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.writePINBinding(BarrierPINBindingUserPIN))

	require.NoError(t, svc.ChangePassword("oldpass", "newpass"))
	requirePINBinding(t, svc, BarrierPINBindingOwnPassword)
	requireOnlyOpensWith(t, svc, "newpass", "oldpass")
}

// Without a record only a change that succeeds writes one.
func TestBarrierService_ChangePassword_AbsentRecord_Success_Record(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))

	err := svc.ChangePassword("wrongpass", "newpass")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrBarrierCredentialNotVerified)
	requirePINBinding(t, svc, BarrierPINBindingAbsent)

	require.NoError(t, svc.ChangePassword("oldpass", "newpass"))
	requirePINBinding(t, svc, BarrierPINBindingOwnPassword)
	requireOnlyOpensWith(t, svc, "newpass", "oldpass")
}

// A change whose record cannot be written fails and leaves the password and
// the record as they were, also when the failed write kept its value.
func TestBarrierService_ChangePassword_RecordWriteFails_Undone(t *testing.T) {
	for name, binding := range map[string]BarrierPINBinding{
		"bound":     BarrierPINBindingUserPIN,
		"no record": BarrierPINBindingAbsent,
	} {
		for fault, stores := range map[string]bool{"value lost": false, "value kept": true} {
			t.Run(name+", "+fault, func(t *testing.T) {
				svc, storage := newRecordFaultBarrier(t, "oldpass", binding)
				storage.faults, storage.stores = 1, stores

				require.ErrorIs(t, svc.ChangePassword("oldpass", "newpass"), errTestStorage)
				require.Zero(t, storage.faults, "the record write must have been tried")
				requirePINBinding(t, svc, binding)
				requireOnlyOpensWith(t, svc, "oldpass", "newpass")
			})
		}
	}
}

// logLinesWith returns the lines of logged that contain text.
func logLinesWith(logged, text string) []string {
	var lines []string
	for line := range strings.Lines(logged) {
		if strings.Contains(line, text) {
			lines = append(lines, line)
		}
	}
	return lines
}

// When the record cannot be put back after the undo, the change fails with
// ErrBarrierRecordStale and one log line names the record.
func TestBarrierService_ChangePassword_RecordRestoreFails_ReportsStaleRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		binding BarrierPINBinding
		fail    func(*recordFaultBackend)
	}{
		"bound": {BarrierPINBindingUserPIN, func(b *recordFaultBackend) { b.faults = 2 }},
		"no record": {BarrierPINBindingAbsent, func(b *recordFaultBackend) {
			b.faults, b.noDelete = 1, true
		}},
	} {
		t.Run(name, func(t *testing.T) {
			svc, storage := newRecordFaultBarrier(t, "oldpass", tc.binding)
			storage.stores = true
			tc.fail(storage)
			var logged strings.Builder
			svc.log = slog.New(slog.NewTextHandler(&logged, nil))

			err := svc.ChangePassword("oldpass", "newpass")
			require.ErrorIs(t, err, ErrBarrierRecordStale)
			require.ErrorIs(t, err, errTestStorage)
			require.NotErrorIs(t, err, ErrBarrierResealFailed)
			require.Zero(t, storage.faults, "every record write must have been tried")
			require.Len(t, logLinesWith(logged.String(), "record="+barrierPINBindingKey), 1)
			requireOnlyOpensWith(t, svc, "oldpass", "newpass")
		})
	}
}

// When the undo fails too, the error says so and the barrier stays on the new
// password. The record is tried once more; when that fails as well, it is
// reported as stale.
func TestBarrierService_ChangePassword_RecordWriteFails_UndoFails(t *testing.T) {
	for name, tc := range map[string]struct {
		faults int
		record BarrierPINBinding
		stale  int
	}{
		"second record write works": {1, BarrierPINBindingOwnPassword, 0},
		"second record write fails": {2, BarrierPINBindingUserPIN, 1},
	} {
		t.Run(name, func(t *testing.T) {
			svc, storage := newRecordFaultBarrier(t, "oldpass", BarrierPINBindingUserPIN)
			storage.faults = tc.faults
			storage.failOn(opUpdate, 2, 2)
			var logged strings.Builder
			svc.log = slog.New(slog.NewTextHandler(&logged, nil))

			err := svc.ChangePassword("oldpass", "newpass")
			require.ErrorIs(t, err, errTestStorage)
			require.ErrorIs(t, err, ErrBarrierResealFailed)
			require.Equal(t, tc.stale == 1, errors.Is(err, ErrBarrierRecordStale))
			require.Zero(t, storage.faults, "every record write must have been tried")
			require.Len(t, logLinesWith(logged.String(), "record="+barrierPINBindingKey), tc.stale)
			requirePINBinding(t, svc, tc.record)
			requireOnlyOpensWith(t, svc, "newpass", "oldpass")
		})
	}
}

// The audit event of an undo is marked as one, whether the undo works or not,
// and the events of the change itself are not.
func TestBarrierService_ChangePassword_UndoAuditedAsUndo(t *testing.T) {
	for name, undone := range map[string]bool{"undo works": true, "undo fails": false} {
		t.Run(name, func(t *testing.T) {
			svc, storage := newRecordFaultBarrier(t, "oldpass", BarrierPINBindingUserPIN)
			storage.faults = 1
			if !undone {
				storage.failOn(opUpdate, 2, 2)
			}
			auditLog := &recordingAuditLogger{}
			svc.SetAuditLogger(auditLog)

			require.Error(t, svc.ChangePassword("oldpass", "newpass"))
			require.Len(t, auditLog.entries, 3)
			for i, want := range []struct {
				success bool
				details map[string]any
			}{
				{true, nil},
				{undone, map[string]any{"undo": true}},
				{false, nil},
			} {
				entry := auditLog.entries[i]
				require.Equal(t, audit.OpBarrierPasswordChanged, entry.Operation)
				require.Equal(t, want.success, entry.Success)
				require.Equal(t, want.details, entry.Details)
			}
		})
	}
}

// On a barrier bound to the user PIN, the same password again is refused
// before the barrier or the record is written.
func TestBarrierService_ChangePassword_BoundBarrier_Unchanged_Refused(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("oldpass", "passphrase"))
	require.NoError(t, svc.writePINBinding(BarrierPINBindingUserPIN))
	before, err := svc.barrier.ExportSealedBlob(t.Context())
	require.NoError(t, err)
	auditLog := &recordingAuditLogger{}
	svc.SetAuditLogger(auditLog)

	require.ErrorIs(t, svc.ChangePassword("oldpass", "oldpass"), ErrBarrierPasswordUnchanged)
	after, err := svc.barrier.ExportSealedBlob(t.Context())
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Len(t, auditLog.entries, 1)
	require.False(t, auditLog.entries[0].Success)
	requirePINBinding(t, svc, BarrierPINBindingUserPIN)
	requireOnlyOpensWith(t, svc, "oldpass", "newpass")
}

// A barrier that no password wraps refuses the change and gets no record.
func TestBarrierService_ChangePassword_HardwareBarrier_Refused(t *testing.T) {
	sealer := &passwordSealer{mockSealer: mockSealer{canSeal: true}}
	svc := newTestBarrierService(t)
	svc.SetTPMSealerFunc(func() xkms.Sealer { return sealer })
	require.NoError(t, svc.Initialize("", string(xkms.StrategyTPM2)))

	require.Error(t, svc.ChangePassword("", ""))
	require.Error(t, svc.ChangePassword("oldpass", "newpass"))
	requirePINBinding(t, svc, BarrierPINBindingAbsent)
	require.NoError(t, svc.Seal())
	require.NoError(t, svc.Unseal("", string(xkms.StrategyTPM2)))
}

// A new barrier has no binding record, and "no record" cannot be written as
// if it were one.
func TestBarrierService_PINBinding_AbsentOnNewBarrier(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("binding-test-pw", "passphrase"))

	binding, err := svc.pinBinding()
	require.NoError(t, err)
	assert.Equal(t, BarrierPINBindingAbsent, binding)

	require.ErrorIs(t, svc.writePINBinding(BarrierPINBindingAbsent), xkms.ErrStorageInvalidData)
	_, err = svc.GetBackend().Get(context.Background(), barrierPINBindingKey)
	require.ErrorIs(t, err, xkms.ErrStorageNotFound, "a refused write must leave no record")
}

// A service that holds no barrier has no record and nowhere to write one.
func TestBarrierService_PINBinding_NoBarrierIsAbsent(t *testing.T) {
	svc := newTestBarrierService(t)

	binding, err := svc.pinBinding()
	require.NoError(t, err)
	assert.Equal(t, BarrierPINBindingAbsent, binding)
	require.ErrorIs(t, svc.writePINBinding(BarrierPINBindingUserPIN), ErrBarrierNotInitialized)
}

// Each flag survives a seal and an unseal, and a second service over the same
// directory reads it too, through the method and the package function.
func TestBarrierService_PINBinding_RoundTripsBothFlags(t *testing.T) {
	const password = "binding-test-pw"
	for name, want := range map[string]BarrierPINBinding{
		"user PIN":     BarrierPINBindingUserPIN,
		"own password": BarrierPINBindingOwnPassword,
	} {
		t.Run(name, func(t *testing.T) {
			svc := newTestBarrierService(t)
			require.NoError(t, svc.Initialize(password, "passphrase"))
			require.NoError(t, svc.writePINBinding(want))
			require.NoError(t, svc.Seal())
			require.NoError(t, svc.Unseal(password, "passphrase"))
			got, err := svc.pinBinding()
			require.NoError(t, err)
			assert.Equal(t, want, got)

			// One service at a time holds the barrier open.
			require.NoError(t, svc.Seal())
			second := NewBarrierService(svc.configDir, slog.Default())
			require.NoError(t, second.Unseal(password, "passphrase"))
			got, err = second.pinBinding()
			require.NoError(t, err)
			assert.Equal(t, want, got)
			got, err = ReadBarrierPINBinding(context.Background(), second.GetBackend())
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

// A value that is not exactly one of the two records is unreadable, never
// absent.
func TestBarrierService_PINBinding_UnreadableValues(t *testing.T) {
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize("binding-test-pw", "passphrase"))

	for name, value := range map[string]string{
		"empty value":     "",
		"another version": `{"version":2,"binding":"user-pin"}`,
		"unknown binding": `{"version":1,"binding":"so-pin"}`,
		"extra field":     `{"version":1,"binding":"user-pin","note":"x"}`,
		"trailing bytes":  `{"version":1,"binding":"user-pin"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, svc.GetBackend().Put(context.Background(), barrierPINBindingKey, []byte(value)))
			_, err := svc.pinBinding()
			require.ErrorIs(t, err, ErrBarrierBindingUnreadable)
		})
	}
}

// The record of a sealed barrier is unreadable, whether or not there is one,
// and it cannot be written.
func TestBarrierService_PINBinding_SealedBarrierIsUnreadable(t *testing.T) {
	const password = "binding-test-pw"
	svc := newTestBarrierService(t)
	require.NoError(t, svc.Initialize(password, "passphrase"))

	require.NoError(t, svc.Seal())
	_, err := svc.pinBinding()
	require.ErrorIs(t, err, ErrBarrierBindingUnreadable, "sealed, with no record")

	require.NoError(t, svc.Unseal(password, "passphrase"))
	require.NoError(t, svc.writePINBinding(BarrierPINBindingUserPIN))
	require.NoError(t, svc.Seal())
	_, err = svc.pinBinding()
	require.ErrorIs(t, err, ErrBarrierBindingUnreadable, "sealed, with a record")
	require.Error(t, svc.writePINBinding(BarrierPINBindingOwnPassword))

	require.NoError(t, svc.Unseal(password, "passphrase"))
	got, err := svc.pinBinding()
	require.NoError(t, err)
	assert.Equal(t, BarrierPINBindingUserPIN, got, "the refused write must not change the record")
}

// The record is the fixed encoding of the flag, the same bytes on barriers
// with different passwords: it holds no credential.
func TestBarrierService_PINBinding_RecordHoldsOnlyTheFlag(t *testing.T) {
	records := map[BarrierPINBinding]string{
		BarrierPINBindingUserPIN:     `{"version":1,"binding":"user-pin"}`,
		BarrierPINBindingOwnPassword: `{"version":1,"binding":"own-password"}`,
	}
	for _, password := range []string{"first-binding-pw", "second-binding-pw"} {
		svc := newTestBarrierService(t)
		require.NoError(t, svc.Initialize(password, "passphrase"))
		for binding, want := range records {
			require.NoError(t, svc.writePINBinding(binding))
			value, err := svc.GetBackend().Get(context.Background(), "barrier/pin_binding")
			require.NoError(t, err)
			assert.Equal(t, want, string(value))
		}
	}
}
