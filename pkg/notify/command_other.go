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

//go:build !linux

package notify

import "os/exec"

// runCommand runs cmd, which must come from exec.CommandContext, and waits for
// it. When its context is cancelled first, only the command's own process is
// killed, and a program that it started can go on. Killing the whole process
// group is safe only while its first process is known not to be waited for,
// and x/sys/unix offers the call that tells (waitid) on Linux only.
func runCommand(cmd *exec.Cmd) error {
	return cmd.Run()
}
