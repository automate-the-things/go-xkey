// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build tpm_simulator

package standalone

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestOpen_OffersEveryConfiguredBackend(t *testing.T) {
	params := testParams(t, xkms.NewStorageMemory())
	params.BackendConfigs["tpm2"] = map[string]interface{}{"use_simulator": true}

	store := mustOpen(t, params)
	for _, name := range []string{testBackend, "tpm2"} {
		backend, err := store.Backend(name)
		require.NoError(t, err, name)
		assert.NotNil(t, backend.KeyProvider(), name)

		generateKey(t, store.Client(), name)
		signature, err := sign(store.Client(), name)
		require.NoError(t, err, name)
		requireVerifies(t, store.Client(), name, signature)
	}
}

// unstartable is a backend that never starts. The SDK starts the backends in
// the order of their names, so the TPM backend has started before it.
const unstartable = "unstartable"

var errUnstartable = errors.New("this backend never starts")

// registerUnstartable adds the backend to the SDK, which keeps it until the
// process ends. Its setting "on_start" is called when it is asked to start.
var registerUnstartable = sync.OnceValue(func() error {
	return xkms.RegisterExternalBackend(xkms.ExternalBackend{
		Type: unstartable,
		Factory: func(config map[string]interface{}) (xkms.KeyProvider, error) {
			if onStart, ok := config["on_start"].(func()); ok {
				onStart()
			}
			return nil, errUnstartable
		},
	})
})

// waitsForSimulator reports whether a goroutine is blocked on the lock that the
// running simulator holds. The simulator has no call that only asks, so this
// reads the stacks: a goroutine that has not reached the lock, or that has got
// it, does not count.
func waitsForSimulator() bool {
	stacks := make([]byte, 1<<20)
	n := runtime.Stack(stacks, true)
	for n == len(stacks) {
		stacks = make([]byte, 2*len(stacks))
		n = runtime.Stack(stacks, true)
	}
	for _, stack := range strings.Split(string(stacks[:n]), "\n\n") {
		state, frames, _ := strings.Cut(stack, "\n")
		if strings.Contains(state, "[sync.Mutex.Lock") &&
			strings.Contains(frames, "github.com/google/go-tpm-tools/simulator.Get(") {
			return true
		}
	}
	return false
}

func TestOpen_FailureAfterTheTPMStartedGivesTheTPMBack(t *testing.T) {
	require.NoError(t, registerUnstartable())
	datastore := xkms.NewStorageMemory()

	// One simulator runs at a time: a second one waits until the first is
	// closed. So this one starts only when Open has given its TPM back.
	given := make(chan error, 1)
	waitForTPM := func() {
		sim, err := xkms.OpenSimulator()
		if err == nil {
			err = sim.Close()
		}
		given <- err
	}

	var started, inUse bool
	bad := testParams(t, datastore)
	bad.DefaultBackend = unstartable
	bad.BackendConfigs["tpm2"] = map[string]interface{}{"use_simulator": true}
	bad.BackendConfigs[unstartable] = map[string]interface{}{"on_start": func() {
		// The TPM backend writes its storage keys when it starts.
		keys, err := datastore.List(context.Background(), "tpm2/")
		started = err == nil && len(keys) > 0

		// Open cannot give the TPM back before this function returns, so a
		// probe that waits for the TPM now proves that it is in use.
		go waitForTPM()
		limit := time.After(30 * time.Second)
		for !inUse {
			select {
			case err := <-given:
				given <- err
				return
			case <-limit:
				return
			case <-time.After(5 * time.Millisecond):
				inUse = waitsForSimulator()
			}
		}
	}}

	store, err := Open(bad)
	require.ErrorIs(t, err, ErrOpenFailed)
	require.ErrorIs(t, err, errUnstartable)
	assert.Nil(t, store)
	require.True(t, started, "the TPM backend started before the failure")
	require.True(t, inUse, "the TPM was in use at the failure")

	// Without this wait, a TPM that is not given back stops the next Open for
	// ever.
	select {
	case err := <-given:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		require.FailNow(t, "the failed Open did not give the TPM back")
	}

	good := testParams(t, datastore)
	good.BackendConfigs["tpm2"] = map[string]interface{}{"use_simulator": true}
	next := mustOpen(t, good)
	generateKey(t, next.Client(), "tpm2")
	signature, err := sign(next.Client(), "tpm2")
	require.NoError(t, err)
	requireVerifies(t, next.Client(), "tpm2", signature)
}
