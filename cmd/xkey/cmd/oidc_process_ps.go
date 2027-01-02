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

//go:build !darwin && !windows

package cmd

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// psTimeout bounds the wait for ps.
const psTimeout = 2 * time.Second

// psLine matches what ps writes of one process: its state, its start time and
// its command line.
var psLine = regexp.MustCompile(`^\s*(\S+)\s+(\S+ \S+ +\d+ \d+:\d+:\d+ \d+) (.*)`)

// readSystemProcess returns what ps tells of process pid. Its path is fixed, so
// that PATH cannot name another program.
func readSystemProcess(pid int) (processInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), psTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-ww", "-o", "stat=", "-o", "lstart=", "-o", "args=", "-p", strconv.Itoa(pid))
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC0"}
	out, err := cmd.Output()
	if err != nil {
		return processInfo{}, &SentinelCauseError{Sentinel: errProcessNotIdentified, Cause: err}
	}
	return parsePSLine(strings.TrimSuffix(string(out), "\n"))
}

// parsePSLine reads the line ps writes for readSystemProcess.
func parsePSLine(line string) (processInfo, error) {
	fields := psLine.FindStringSubmatch(line)
	if fields == nil {
		return processInfo{}, errProcessNotIdentified
	}
	started, err := time.Parse(time.ANSIC, fields[2])
	if err != nil {
		return processInfo{}, &SentinelCauseError{Sentinel: errProcessNotIdentified, Cause: err}
	}
	process := processInfo{started: started, ended: strings.HasPrefix(fields[1], "Z")}
	if process.ended {
		return process, nil
	}
	// Brackets stand for a command line that is still empty.
	if name, ok := strings.CutPrefix(fields[3], "["); ok && strings.HasSuffix(name, "]") {
		process.program = strings.TrimSuffix(name, "]")
		return process, nil
	}
	process.args, err = splitWorkerCommandLine(fields[3])
	if err != nil {
		return processInfo{}, err
	}
	process.program = process.args[0]
	return process, nil
}
