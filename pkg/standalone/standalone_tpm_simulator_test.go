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
	"testing"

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
