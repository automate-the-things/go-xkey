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

package stdio

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestProtectPipes_UntilItIsStopped sends SIGPIPE to the process and checks when
// the protection had asked for it.
func TestProtectPipes_UntilItIsStopped(t *testing.T) {
	seen := make(chan os.Signal, 2)
	signal.Notify(seen, syscall.SIGPIPE)
	defer signal.Stop(seen)
	// Signals are delivered one after the other, so when the second one is
	// here, the first one has reached every channel.
	raise := func() {
		for range 2 {
			require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGPIPE))
			select {
			case <-seen:
			case <-time.After(10 * time.Second):
				t.Fatal("no signal")
			}
		}
	}

	raise()
	require.Empty(t, pipeCh, "before the protection")
	ProtectPipes()
	defer StopProtectingPipes()
	raise()
	require.Len(t, pipeCh, 1, "during the protection")
	// The second signal can reach seen before pipeCh, so the channel is emptied
	// only after the stop, which waits for a delivery that is still running.
	StopProtectingPipes()
	<-pipeCh
	raise()
	require.Empty(t, pipeCh, "after the protection")
}
