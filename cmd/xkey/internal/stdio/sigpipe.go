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
)

// pipeCh receives SIGPIPE while the pipes are protected. Nothing reads it: that
// SIGPIPE has a channel is what makes a write to a pipe without a reader return
// its error. signal.Ignore would do that too, but child processes inherit an
// ignored signal.
var pipeCh = make(chan os.Signal, 1)

// ProtectPipes makes a write to a standard output or standard error whose reader
// is gone return an error instead of ending the process with SIGPIPE, until
// StopProtectingPipes.
func ProtectPipes() {
	signal.Notify(pipeCh, syscall.SIGPIPE)
}

// StopProtectingPipes ends the protection of ProtectPipes. Without one it has no
// effect.
func StopProtectingPipes() {
	signal.Stop(pipeCh)
}
