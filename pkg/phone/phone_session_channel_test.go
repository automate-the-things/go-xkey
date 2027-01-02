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

package phone

import (
	"context"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leaseChannel takes the channel of live the way a request does, and gives
// the lease back.
func leaseChannel(t *testing.T, backend *PhoneKeyBackend, live *liveSession) pairing.Channel {
	t.Helper()
	channel, release, ok := backend.acquireSession(live)
	require.True(t, ok, "a connected backend refused its own session")
	release()
	return channel
}

// TestPhoneKeyBackend_OneChannelForEachSession proves every use of a session
// gets the same channel, the next use after a reconnect gets the new one, and
// a request that still holds the old session gets neither.
func TestPhoneKeyBackend_OneChannelForEachSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
	old := backend.currentSession()
	first := leaseChannel(t, backend, old)
	assert.Same(t, first, leaseChannel(t, backend, old))
	assert.Equal(t, first.LocalKey(), backend.LocalStaticPublicKey())
	assert.Equal(t, phoneKey.PublicBytes(), backend.RemoteStaticPublicKey())

	link.down.Store(true)
	sessions := serveReconnect(t, phoneSide, phoneKey)
	_, err := backend.GetDeviceInfo(context.Background())
	require.NoError(t, err)
	require.NotNil(t, waitFor(t, sessions, "the phone"))

	live := backend.currentSession()
	require.NotSame(t, old, live)
	second := leaseChannel(t, backend, live)
	assert.NotSame(t, first, second, "the new session must have a channel of its own")
	assert.Same(t, second, leaseChannel(t, backend, live))

	_, _, ok := backend.acquireSession(old)
	assert.False(t, ok, "the old session must not get the channel of the new one")
}
