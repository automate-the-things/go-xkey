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

package cmd

import (
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestStartFIDO2PipeProtection_OnlyForTheDaemon sends SIGPIPE to the process and
// checks which command lines had asked for it.
func TestStartFIDO2PipeProtection_OnlyForTheDaemon(t *testing.T) {
	seen := make(chan os.Signal, 2)
	signal.Notify(seen, syscall.SIGPIPE)
	defer signal.Stop(seen)
	for _, tt := range []struct {
		args string
		want int
	}{
		{args: "fido2 --storage memory", want: 1},
		{args: "--log-level debug fido2", want: 1},
		{args: "version", want: 0},
		{args: "--log-file fido2 version", want: 0},
		{args: "no-such-command", want: 0},
		{args: "", want: 0},
	} {
		StartFIDO2PipeProtection(strings.Fields(tt.args))
		// Signals are delivered one after the other, so when the second one
		// is here, the first one has reached every channel.
		for range 2 {
			require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGPIPE))
			select {
			case <-seen:
			case <-time.After(10 * time.Second):
				t.Fatal("no signal")
			}
		}
		StopFIDO2PipeProtection()
		require.Len(t, fido2PipeCh, tt.want, "%q", tt.args)
		if tt.want > 0 {
			<-fido2PipeCh
		}
	}
}
