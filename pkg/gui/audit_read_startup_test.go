package gui

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireStartupRefusesAuditReads checks, one subtest for each, that the four
// audit reads of app refuse because startup left no authorizer.
func requireStartupRefusesAuditReads(t *testing.T, app *App) {
	t.Helper()
	t.Run("AuditService.GetEntries", func(t *testing.T) {
		entries, err := app.auditService.GetEntries(nil)
		requireAuditReadDenied(t, err, "no authorizer")
		assert.Empty(t, entries)
	})
	t.Run("AuditService.ExportEntries", func(t *testing.T) {
		data, err := app.auditService.ExportEntries("json", nil)
		requireAuditReadDenied(t, err, "no authorizer")
		assert.Empty(t, data)
	})
	t.Run("AdminService.GetAuditLogs", func(t *testing.T) {
		logs, err := app.adminService.GetAuditLogs(nil)
		requireAuditReadDenied(t, err, "no authorizer")
		assert.Empty(t, logs)
	})
	t.Run("AdminService.ExportAuditLogs", func(t *testing.T) {
		data, err := app.adminService.ExportAuditLogs("json")
		requireAuditReadDenied(t, err, "no authorizer")
		assert.Empty(t, data)
	})
}

// TestApp_StartupReturningUser_SealedBarrierRefusesAuditReads verifies that
// the audit reads refuse while the barrier waits for the user's password.
func TestApp_StartupReturningUser_SealedBarrierRefusesAuditReads(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
	})
	sealBarrierOnDisk(t, app)

	app.startupReturningUser(t.Context())

	require.True(t, app.barrierService.GetSealInfo().Initialized, "the barrier must be initialised")
	require.True(t, app.barrierService.IsSealed(), "the barrier must still be sealed")
	require.False(t, app.dataDirInit, "a sealed barrier defers the data directory")

	requireStartupRefusesAuditReads(t, app)
}

// TestApp_StartupReturningUser_ConfigRepairRefusesAuditReads verifies that
// neither repair of the barrier config opens the audit reads.
func TestApp_StartupReturningUser_ConfigRepairRefusesAuditReads(t *testing.T) {
	tests := []struct {
		name            string
		rootKey         bool
		initializedFlag bool
		wantLog         string
	}{
		{
			name:            "root key on disk, config says not initialised",
			rootKey:         true,
			initializedFlag: false,
			wantLog:         "repairing barrier config from disk state",
		},
		{
			name:            "storage type barrier without a root key",
			rootKey:         false,
			initializedFlag: true,
			wantLog:         "barrier root key missing",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newReturningUserApp(t, func(cfg *GUIConfig) {
				cfg.StorageType = "barrier"
				cfg.BarrierInitialized = tt.initializedFlag
				cfg.BarrierStrategy = "passphrase"
			})
			if tt.rootKey {
				sealBarrierOnDisk(t, app)
			}
			logs := captureLog(app)

			app.startupReturningUser(t.Context())

			require.True(t, logs.Contains(tt.wantLog), "the repair branch must have run")
			require.Equal(t, tt.rootKey, app.barrierService.GetSealInfo().Initialized)
			require.Equal(t, tt.rootKey, app.config.BarrierInitialized, "the config must match the disk")
			require.Equal(t, tt.rootKey, persistedConfig(t).BarrierInitialized, "the repair must be saved")
			require.False(t, app.dataDirInit, "the data directory must stay closed")

			requireStartupRefusesAuditReads(t, app)
		})
	}
}
