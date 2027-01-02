package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminService_ListBackends_FollowsPhoneBackendSwitch checks the admin
// list against the phone service itself: a paired phone is listed from the
// moment it is made a key backend until that is taken back.
func TestAdminService_ListBackends_FollowsPhoneBackendSwitch(t *testing.T) {
	covSetupHomeWithDevicesConfig(t, &phoneConfig{
		Devices: []phoneConfigDevice{
			{Name: "Pixel 9", Address: "AA:BB:CC:DD:EE:01"},
			{Name: "Galaxy S24", Address: "11:22:33:44:55:66"},
		},
	})
	phones := NewPhoneService()
	admin := NewAdminService()
	admin.SetPhoneStatusProvider(phones)

	listedPhones := func() []string {
		t.Helper()
		backends, err := admin.ListBackends()
		require.NoError(t, err)
		ids := []string{}
		for _, b := range backends {
			if b.Type == "phone" {
				ids = append(ids, b.ID)
			}
		}
		return ids
	}

	assert.Empty(t, listedPhones())

	require.NoError(t, phones.SetDeviceAsBackend("Galaxy S24", true))
	assert.Equal(t, []string{"phone-11:22:33:44:55:66"}, listedPhones())

	require.NoError(t, phones.SetDeviceAsBackend("Galaxy S24", false))
	assert.Empty(t, listedPhones())
}
