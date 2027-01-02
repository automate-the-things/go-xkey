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

package notify

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// commandGroup is a command that runs in a process group of its own, so that
// the programs it starts can be stopped together with it.
//
// The kernel keeps the group's number for this group until the first process
// is waited for. After that the number may belong to another group. So mu
// orders the kill against ended, which is set while the first process has
// ended but is not waited for yet.
type commandGroup struct {
	cmd *exec.Cmd

	mu    sync.Mutex
	ended bool
}

// runCommand runs cmd, which must come from exec.CommandContext, and waits for
// it. When its context is cancelled first, the command and every program in
// its process group are killed. A command that ends by itself leaves what it
// started in the background alone.
func runCommand(cmd *exec.Cmd) error {
	g := &commandGroup{cmd: cmd}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = g.kill

	if err := cmd.Start(); err != nil {
		return err
	}
	g.awaitEnd()
	return cmd.Wait()
}

// kill kills the group. Once the first process has ended it goes through
// os.Process, which signals no process that was waited for.
func (g *commandGroup) kill() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return g.cmd.Process.Kill()
	}
	return syscall.Kill(-g.cmd.Process.Pid, syscall.SIGKILL)
}

// awaitEnd returns when the first process has ended, and leaves it to be
// waited for (WNOWAIT). When the kernel cannot tell, kill reaches the first
// process only.
func (g *commandGroup) awaitEnd() {
	for {
		err := unix.Waitid(unix.P_PID, g.cmd.Process.Pid, nil, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	g.mu.Lock()
	g.ended = true
	g.mu.Unlock()
}
