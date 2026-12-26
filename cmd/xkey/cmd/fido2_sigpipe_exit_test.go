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

//go:build tpm_simulator && linux

package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/cmd/xkey/internal/stdio"
)

// TestRunFIDO2_RejectedSRKPINWithClosedStderrKeepsItsExitStatus runs the fido2
// command in a subprocess with a Platform SRK PIN that the simulator rejects and
// a standard error that nobody reads. The process must end with the documented
// exit status, which stops systemd from restarting it, and not with SIGPIPE.
func TestRunFIDO2_RejectedSRKPINWithClosedStderrKeepsItsExitStatus(t *testing.T) {
	if os.Getenv(sigpipeChildEnv) != "" {
		childExitCode = rejectedSRKPINWithClosedStderr(t)
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(os.Environ(), sigpipeChildEnv+"=1")
	out, err := child.Output()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", out)
	require.Equal(t, ExitCodePlatformSRKAuthRejected, exit.ExitCode(), "%v\n%s", err, out)
}

// rejectedSRKPINWithClosedStderr is the subprocess. It returns the exit code
// that main would end with, after it printed the error as main does.
func rejectedSRKPINWithClosedStderr(t *testing.T) int {
	isolateFIDO2Run(t)
	sim := installTPMForSRK(t)
	_, err := runSRKEnroll(t, "", "--pin-file", writeSRKPINFile(t, testSRKUserPIN))
	require.NoError(t, err)
	openFreshSRKTPM(t, sim)
	viper.Set("fido2.backend", "tpm2")
	viper.Set("fido2.pin_file", writeSRKPINFile(t, "test-wrong-pin"))
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	r, w, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, syscall.Dup3(int(w.Fd()), syscall.Stderr, 0))
	require.NoError(t, w.Close())
	require.NoError(t, r.Close())

	// Not stopped: main exits next, but here the test framework still writes to
	// the closed standard error.
	stdio.ProtectPipes()
	err = runFIDO2(fido2Cmd, nil)
	require.ErrorIs(t, err, ErrFIDO2TPMPlatformSRKAuthRejected)
	_, printErr := fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	require.ErrorIs(t, printErr, syscall.EPIPE)
	return ExitCode(err)
}
