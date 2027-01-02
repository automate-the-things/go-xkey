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

//go:build darwin

package cmd

import (
	"time"

	"golang.org/x/sys/unix"
)

// processZombie is SZOMB of <sys/proc.h>: the process has exited.
const processZombie = 5

// readSystemProcess returns what the kernel tells of process pid.
func readSystemProcess(pid int) (processInfo, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return processInfo{}, &SentinelCauseError{Sentinel: errProcessNotIdentified, Cause: err}
	}
	process := processInfo{
		started: time.Unix(info.Proc.P_starttime.Unix()),
		ended:   info.Proc.P_stat == processZombie,
	}
	if process.ended {
		return process, nil
	}
	data, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return processInfo{}, &SentinelCauseError{Sentinel: errProcessNotIdentified, Cause: err}
	}
	process.program, process.args, err = parseProcessArguments(data)
	if err != nil {
		return processInfo{}, err
	}
	return process, nil
}
