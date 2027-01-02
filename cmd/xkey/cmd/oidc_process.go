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

package cmd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// errProcessNotIdentified says that the system does not show which program a
// process runs, or not with which arguments.
var errProcessNotIdentified = errors.New("oidc: the process cannot be identified")

// processInfo is what the system tells of a process.
type processInfo struct {
	program string    // the path of the program it runs
	args    []string  // with the name of the program first, empty just after the start
	started time.Time // zero when /proc told the rest, as that needs no check by time
	ended   bool      // it has exited and only waits for its parent
}

// hasProc reports whether this system shows its processes in /proc.
func hasProc() bool {
	_, err := os.Readlink("/proc/self/exe")
	return err == nil
}

// readProcess returns the program and the arguments of process pid. They come
// from /proc, and on a system without it from readSystemProcess.
func readProcess(pid int) (processInfo, error) {
	proc := "/proc/" + strconv.Itoa(pid)
	program, err := os.Readlink(proc + "/exe")
	if err != nil {
		if hasProc() {
			return processInfo{}, err
		}
		return readSystemProcess(pid)
	}
	data, err := readCommandLine(proc)
	if err != nil {
		return readSystemProcess(pid)
	}
	// An upgrade replaces the file under a running worker, and Linux then
	// marks its path.
	process := processInfo{program: strings.TrimSuffix(program, " (deleted)")}
	if len(data) > 0 {
		process.args = strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
	}
	return process, nil
}

// parseProcessArguments reads the value of the sysctl kern.procargs2 of macOS:
// the number of arguments, the path of the program, zero bytes up to the next
// boundary, and the arguments. The environment follows and is not read.
func parseProcessArguments(data []byte) (program string, args []string, err error) {
	if len(data) < 4 {
		return "", nil, errProcessNotIdentified
	}
	count := binary.NativeEndian.Uint32(data)
	path, rest, found := bytes.Cut(data[4:], []byte{0})
	if !found || len(path) == 0 {
		return "", nil, errProcessNotIdentified
	}
	rest = bytes.TrimLeft(rest, "\x00")
	for range count {
		arg, next, found := bytes.Cut(rest, []byte{0})
		if !found {
			return "", nil, errProcessNotIdentified
		}
		args, rest = append(args, string(arg)), next
	}
	return string(path), args, nil
}

// workerFlags are the flags with a value that a login, or `oidc aws`, gives its
// background worker before those in lastWorkerFlags.
var workerFlags = []string{
	"--auto-refresh", "--client-id", "--credentials-file", "--issuer", "--log-file", "--output", "--profile",
	"--provider", "--provider-name", "--provider-registration", "--region", "--session-id", "--session-store",
	"--token-endpoint", "--token-store",
}

// lastWorkerFlags are the flags that come after every one that tells which
// worker it is.
var lastWorkerFlags = []string{"--barrier-password-file", "--exec", "--token-encoding"}

// splitWorkerCommandLine finds the arguments of a background worker in line,
// where spaces join them. A value can hold spaces too, so a line that can be
// read in more than one way is refused. The arguments end before the first of
// lastWorkerFlags.
func splitWorkerCommandLine(line string) ([]string, error) {
	program, rest, _ := strings.Cut(line, " oidc ")
	kind, rest, _ := strings.Cut(rest, " ")
	first, rest, _ := strings.Cut(rest, " ")
	if (kind != loginWorker && kind != awsWorker) || first != "--background-worker" {
		return nil, errProcessNotIdentified
	}
	// The name of another program can stand before the one of this program.
	if strings.Contains(program, " ") {
		if info, err := os.Stat(program); err != nil || !filepath.IsAbs(program) || !info.Mode().IsRegular() {
			return nil, errProcessNotIdentified
		}
	}
	args := []string{program, "oidc", kind, first}
	if rest == "" {
		return args, nil
	}
	words := strings.Split(rest, " ")
	isFlag := func(word string) bool {
		return slices.Contains(workerFlags, word) || slices.Contains(lastWorkerFlags, word)
	}
	seen := map[string]bool{}
	last := false
	for i := 0; i < len(words); {
		flag := words[i]
		if !isFlag(flag) || seen[flag] {
			return nil, errProcessNotIdentified
		}
		seen[flag] = true
		end := i + 1
		for end < len(words) && !isFlag(words[end]) {
			end++
		}
		value := strings.Join(words[i+1:end], " ")
		i = end
		if slices.Contains(lastWorkerFlags, flag) {
			last = true
			continue
		}
		// After a command of --exec, this can be one of the command's own.
		if last {
			return nil, errProcessNotIdentified
		}
		// ps writes these in place of a character it does not show.
		if (flag == "--provider-name" || flag == "--region" || flag == "--token-store") && strings.ContainsAny(value, "?\\") {
			return nil, errProcessNotIdentified
		}
		args = append(args, flag, value)
	}
	return args, nil
}
