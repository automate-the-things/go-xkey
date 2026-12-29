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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/cmd/xkey/internal/stdio"
)

// sigpipeChildEnv marks the subprocess of the test below.
const sigpipeChildEnv = "XKEY_TEST_SIGPIPE_CHILD"

// TestFido2Device_ClosedStderrRefusesTheTouch runs the daemon's signal and
// presence handlers in a subprocess that logs to standard error, closes the
// reader of that pipe while a request waits, and touches. The touch is refused
// with the write error and the process still answers afterwards.
func TestFido2Device_ClosedStderrRefusesTheTouch(t *testing.T) {
	if os.Getenv(sigpipeChildEnv) != "" {
		touchWithClosedStderr(t)
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(os.Environ(), sigpipeChildEnv+"=1")
	stdin, err := child.StdinPipe()
	require.NoError(t, err)
	stdout, err := child.StdoutPipe()
	require.NoError(t, err)
	logReader, logWriter, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = logReader.Close() }()
	child.Stderr = logWriter
	require.NoError(t, child.Start())
	require.NoError(t, logWriter.Close())

	// next returns the child's next answer; the lines of the test framework
	// have no prefix and are skipped.
	lines := bufio.NewScanner(stdout)
	next := func() string {
		for lines.Scan() {
			if _, answer, ok := strings.Cut(lines.Text(), "child: "); ok {
				return answer
			}
		}
		return "no answer: the process ended"
	}

	require.Equal(t, "request pending", next())
	require.NoError(t, logReader.Close())
	_, err = io.WriteString(stdin, "touch\n")
	require.NoError(t, err)
	answer := next()
	if !strings.HasPrefix(answer, "touch") {
		t.Fatalf("%s: %v", answer, child.Wait())
	}
	require.Equal(t, "touch refused=true, waiter refused=true", answer)

	_, err = io.WriteString(stdin, "ping\n")
	require.NoError(t, err)
	require.Equal(t, "still running", next())
	require.NoError(t, stdin.Close())
	_, err = io.Copy(io.Discard, stdout)
	require.NoError(t, err)
	require.NoError(t, child.Wait())
}

// touchWithClosedStderr is the subprocess: it waits for its parent before the
// touch and again after it.
func touchWithClosedStderr(t *testing.T) {
	stdio.ProtectPipes()
	defer stdio.StopProtectingPipes()
	device, notifier := daemonWithLog(t, os.Stderr)
	parent := bufio.NewScanner(os.Stdin)

	done := requestPresence(t, device, notifier)
	fmt.Println("child: request pending")
	require.True(t, parent.Scan())

	resp, err := device.HandleTouch()
	touchRefused := resp == nil && errors.Is(err, syscall.EPIPE)
	waiterRefused := errors.Is(awaitPresence(t, done), syscall.EPIPE)
	fmt.Printf("child: touch refused=%v, waiter refused=%v\n", touchRefused, waiterRefused)

	require.True(t, parent.Scan())
	fmt.Println("child: still running")
}
