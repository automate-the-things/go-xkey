package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// The start-up ring is not the sealed barrier sink and keeps no hash chain:
// the store says so rather than reporting a verified chain.
func TestQRDBStore_StartupRingIsNotSealed(t *testing.T) {
	store := startupStore(t)
	require.False(t, store.SealedAtRest())
	err := store.VerifyChain(context.Background())
	require.True(t, errors.Is(err, ErrChainUnsupported), "VerifyChain = %v, want ErrChainUnsupported", err)
}

// LogTPMOperation records the tpm2 backend and the error text; a user
// presence event carries its source in the details.
func TestQRDBStore_LogTPMAndPresenceEvents(t *testing.T) {
	store := startupStore(t)

	require.NoError(t, store.LogTPMOperation(OperationType("tpm.seal"), false, errors.New("pcr mismatch"), nil))
	got, err := store.Query(QueryFilter{Operation: OperationType("tpm.seal")})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tpm2", got[0].Backend)
	require.False(t, got[0].Success)
	require.Equal(t, "pcr mismatch", got[0].Error)

	require.NoError(t, store.LogUserPresenceEvent(OperationType("presence.touch"), "usb", true, nil))
	got, err = store.Query(QueryFilter{Operation: OperationType("presence.touch")})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.True(t, got[0].Success)
	require.Equal(t, "usb", got[0].Details["source"])
}
