package services

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// The HMAC file alone makes an installation an enterprise one. Provisioning
// that could not save its policy leaves none behind and reports no completion;
// the next attempt, with the cause gone, seals the policy it saved.
func TestSetupWizard_ApplySOProvisioning_NoSealWithoutSavedPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		breakConfig func(t *testing.T, dir string)
		want        string
	}{
		"config cannot be loaded": {
			breakConfig: func(t *testing.T, dir string) {
				require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing.yaml"), filepath.Join(dir, "xkey.yaml")))
			},
			want: "config load failed",
		},
		"config cannot be saved": {
			breakConfig: func(t *testing.T, dir string) {
				require.NoError(t, os.Chmod(dir, 0o500))
			},
			want: "config save failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			dir := t.TempDir()
			config.SetConfigDir(dir)
			t.Cleanup(config.ResetConfigDir)
			t.Cleanup(func() { require.NoError(t, os.Chmod(dir, 0o700)) })
			tc.breakConfig(t, dir)

			tw := newTestSetupWizard(&GUIConfigData{})
			sealDir := t.TempDir()
			tw.svc.SetConfigDir(sealDir)
			tw.svc.SetPINService(newWizardPINService(&wizardMockPINBackend{strategy: qrdbsdk.PINStrategySoftware}))
			completed := 0
			tw.svc.SetEventEmitter(func(evt events.Event) {
				if evt.Type == events.EventSOProvisioningCompleted {
					completed++
				}
			})
			choices := &SetupChoices{Mode: "standalone", SOPin: testSOPin, OrganizationName: "Example"}

			result, err := tw.svc.ApplySOProvisioning(choices)

			require.NoError(t, err)
			assert.False(t, result.Success)
			assert.True(t, containsSubstring(result.Errors, tc.want), "errors: %v", result.Errors)
			assert.False(t, config.IsEnterpriseMode(sealDir))
			assert.Zero(t, completed)

			require.NoError(t, os.Chmod(dir, 0o700))
			require.NoError(t, os.RemoveAll(filepath.Join(dir, "xkey.yaml")))
			_, err = tw.svc.ApplySOProvisioning(choices)
			require.NoError(t, err)
			assert.True(t, config.IsEnterpriseMode(sealDir))
			assert.Equal(t, 1, completed)
			saved, err := config.Load()
			require.NoError(t, err)
			assert.Equal(t, "Example", saved.Policy.OrganizationName)
		})
	}
}

// Onboarding whose PIN service cannot be opened returns the reason, and does
// not check the SO PIN.
func TestSetupWizard_ApplyUserOnboarding_PreparerError(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	require.NoError(t, config.WritePolicyHMAC(config.DefaultPolicy(), testSOPin, config.PolicyHMACPath(dir)))
	backend := &wizardMockPINBackend{strategy: qrdbsdk.PINStrategySoftware}
	tw := newTestSetupWizard(&GUIConfigData{})
	tw.svc.SetConfigDir(dir)
	tw.svc.SetPINService(newWizardPINService(backend))
	SetOnboardingPreparer(tw.svc, func() error { return errNotPrepared })

	result, err := tw.svc.ApplyUserOnboarding(&UserOnboardingChoices{SOPIN: testSOPin, UserPIN: testUserPin})

	require.ErrorIs(t, err, errNotPrepared)
	assert.Nil(t, result)
	assert.Zero(t, backend.verifySOPINCalls)
}
