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

//go:build integration && linux

package xkey

// CLI coverage for the address form of a TPM device: `xkey tpm --device
// tcp://host:port` reaches a swtpm over its TCP command port (and the
// platform port one above it), as a remote vTPM is reached. The suite starts
// its own swtpm on free loopback ports, accepts them only once it has seen
// that swtpm itself holds the listening sockets, and ends swtpm in cleanup.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// tcpSwtpmPolicyPCR is the PCR the policy selects: an application PCR a
// locality-0 caller may extend.
const tcpSwtpmPolicyPCR = "23"

// TestTPMCLI_TCPAddress drives `xkey tpm policy` against a swtpm named by
// tcp://127.0.0.1:<port>: the policy is created and listed through the TCP
// transport, and the same address without the scheme is refused as a
// missing device path, so the scheme is what selects TCP.
func TestTPMCLI_TCPAddress(t *testing.T) {
	binary := getOrBuildBinary(t)
	address := startTCPSwtpm(t)
	provisionTCPSwtpm(t, address)
	device := "tcp://" + address

	home := t.TempDir()
	env := []string{"HOME=" + home, "XKEY_HOME=" + home, "XKEY_DATA_DIR=" + filepath.Join(home, "data"), "XKMSD_URL="}

	out, code := runXKeyWithEnv(t, binary, env, "tpm", "--device", device, "policy", "create", "tcp-policy", "--pcrs", tcpSwtpmPolicyPCR)
	if code != 0 {
		t.Fatalf("xkey tpm policy create over %s: exit %d\n%s", device, code, out)
	}
	if !strings.Contains(out, "opening TPM 2.0 TCP connection") {
		t.Errorf("xkey did not open the TPM over TCP:\n%s", out)
	}

	out, code = runXKeyWithEnv(t, binary, env, "tpm", "--device", device, "policy", "list")
	if code != 0 {
		t.Fatalf("xkey tpm policy list over %s: exit %d\n%s", device, code, out)
	}
	if !strings.Contains(out, "tcp-policy") {
		t.Errorf("policy list over %s does not show the policy created over it:\n%s", device, out)
	}

	out, code = runXKeyWithEnv(t, binary, env, "tpm", "--device", address, "policy", "list")
	if code == 0 {
		t.Fatalf("xkey opened %q, an address without tcp://, as a TPM:\n%s", address, out)
	}
	if !strings.Contains(out, "not found") {
		t.Errorf("an address without tcp:// should be refused as a missing device path:\n%s", out)
	}
}

// runXKeyWithEnv runs the xkey binary with env added to the test's
// environment and returns its combined output and exit code.
// TestTPMTCPAddress_EarlyExit requires that a process that ends before it
// listens is reported at once, and that its exit can be waited for again, as
// startTCPSwtpm does before it picks new ports.
func TestTPMTCPAddress_EarlyExit(t *testing.T) {
	cmd := exec.Command("false")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := waitInBackground(cmd)
	// The exit is in the channel before the wait starts, so the wait is
	// what takes it.
	for deadline := time.Now().Add(10 * time.Second); len(exited) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the process did not end")
		}
	}

	start := time.Now()
	err := waitForSwtpmPorts(cmd.Process.Pid, freeAdjacentLoopbackPorts(t), exited)
	if err == nil || !strings.Contains(err.Error(), "exited before it listened: exit status 1") {
		t.Errorf("an early exit is not reported as one: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("an early exit was reported only after %v", elapsed)
	}

	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("a second read of the exit blocks")
	}
}

func runXKeyWithEnv(t *testing.T, binary string, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return out.String(), 0
	case errors.As(err, &exitErr):
		return out.String(), exitErr.ExitCode()
	default:
		t.Fatalf("run xkey %v: %v", args, err)
		return "", -1
	}
}

// startTCPSwtpm starts a swtpm serving its command port and, one above it,
// its platform port on 127.0.0.1, and returns the command address. A port
// is free when picked, and the address is returned only once the listening
// sockets on both ports are seen to be swtpm's own: a port another process
// took in between makes swtpm fail to bind, and a new pair is picked, so the
// test never talks to another process. (swtpm takes its command port only
// as a number: --server fd= is read as one connection, not a listener.)
// swtpm is ended in cleanup.
func startTCPSwtpm(t *testing.T) string {
	t.Helper()
	stateDir := t.TempDir()
	if out, err := exec.Command("swtpm_setup", "--tpm2", "--tpmstate", stateDir, "--overwrite",
		"--pcr-banks", "sha256,sha384").CombinedOutput(); err != nil {
		t.Fatalf("swtpm_setup: %v\n%s", err, out)
	}

	logPath := filepath.Join(stateDir, "swtpm.log")
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		port := freeAdjacentLoopbackPorts(t)
		cmd := exec.Command("swtpm", "socket", "--tpm2",
			"--tpmstate", "dir="+stateDir,
			"--server", "type=tcp,port="+strconv.Itoa(port)+",bindaddr=127.0.0.1",
			"--ctrl", "type=tcp,port="+strconv.Itoa(port+1)+",bindaddr=127.0.0.1",
			"--flags", "startup-clear,not-need-init",
			"--log", "level=1,file="+logPath,
		)
		var swtpmOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &swtpmOut, &swtpmOut
		if err := cmd.Start(); err != nil {
			t.Fatalf("start swtpm: %v", err)
		}
		exited := waitInBackground(cmd)

		lastErr = waitForSwtpmPorts(cmd.Process.Pid, port, exited)
		if lastErr != nil {
			// Another process took a port between the pick and the bind:
			// this swtpm cannot serve it, so pick again.
			_ = cmd.Process.Kill()
			<-exited
			t.Logf("swtpm on ports %d,%d: %v\n%s", port, port+1, lastErr, swtpmOut.String())
			continue
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-exited
			if t.Failed() {
				t.Logf("swtpm output:\n%s", swtpmOut.String())
				if logContents, err := os.ReadFile(logPath); err == nil {
					t.Logf("swtpm log:\n%s", logContents)
				}
			}
		})
		return "127.0.0.1:" + strconv.Itoa(port)
	}
	t.Fatalf("swtpm never served two adjacent loopback ports: %v", lastErr)
	return ""
}

// freeAdjacentLoopbackPorts returns a loopback TCP port the kernel picked
// that, with the port one above it (the platform port the TCP TPM transport
// dials), was free a moment ago.
// waitInBackground waits for the started cmd and returns a channel that
// gives its exit error once and is then closed, so any number of reads
// return after the process has ended.
func waitInBackground(cmd *exec.Cmd) <-chan error {
	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
		close(exited)
	}()
	return exited
}

func freeAdjacentLoopbackPorts(t *testing.T) int {
	t.Helper()
	loopback := net.IPv4(127, 0, 0, 1)
	for attempt := 0; attempt < 64; attempt++ {
		first, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback})
		if err != nil {
			t.Fatalf("listen on a loopback port: %v", err)
		}
		port := first.Addr().(*net.TCPAddr).Port
		if port < 65535 {
			if second, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback, Port: port + 1}); err == nil {
				_ = second.Close()
				_ = first.Close()
				return port
			}
		}
		_ = first.Close()
	}
	t.Fatal("no two adjacent free loopback ports")
	return 0
}

// waitForSwtpmPorts waits until the process pid listens on 127.0.0.1:port
// and 127.0.0.1:port+1: the listening socket on each port, read from
// /proc/net/tcp, must be one of the process's own descriptors, so a port
// another process holds is never taken for swtpm's. It fails when the
// process exits first, as swtpm does when it cannot bind a port.
func waitForSwtpmPorts(pid, port int, exited <-chan error) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-exited:
			return fmt.Errorf("swtpm exited before it listened: %v", err)
		default:
		}
		owned, err := processListensOn(pid, port, port+1)
		if err != nil {
			return err
		}
		if owned {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("swtpm did not listen on ports %d and %d", port, port+1)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// processListensOn reports whether pid holds the listening socket of every
// one of ports on 127.0.0.1.
func processListensOn(pid int, ports ...int) (bool, error) {
	table, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false, err
	}
	listening := map[string]string{} // local address -> socket inode
	for _, line := range strings.Split(string(table), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[3] == "0A" {
			listening[fields[1]] = fields[9]
		}
	}
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return false, err
	}
	sockets := map[string]bool{}
	for _, fd := range fds {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name())); err == nil {
			sockets[link] = true
		}
	}
	for _, port := range ports {
		inode, ok := listening[fmt.Sprintf("0100007F:%04X", port)]
		if !ok || !sockets["socket:["+inode+"]"] {
			return false, nil
		}
	}
	return true, nil
}

// provisionTCPSwtpm provisions the swtpm at address as a fresh dev TPM is,
// with the Platform SRK the TPM policy service parents its objects under.
// The swtpm may answer TPM_RC_RETRY right after it starts, so a failed
// attempt is retried for a few seconds.
func provisionTCPSwtpm(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := provisionTCPSwtpmOnce(t, address)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("provision the swtpm at %s: %v", address, err)
		}
		t.Logf("provision the swtpm at %s, retrying: %v", address, err)
		time.Sleep(250 * time.Millisecond)
	}
}

func provisionTCPSwtpmOnce(t *testing.T, address string) error {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	factory, err := xkms.NewTPMStorageFactory(logger, t.TempDir())
	if err != nil {
		return err
	}
	cfg := xkms.DefaultTPMConfig
	cfg.UseSimulator = false
	cfg.CommandAddress = address
	tpm, err := xkms.NewTPM2(&xkms.TPMParams{Logger: logger, Config: &cfg, Backend: factory.KeyBackend()})
	if err != nil && !errors.Is(err, xkms.ErrTPMNotInitialized) {
		return errors.Join(err, factory.Close())
	}
	// Provision creates only what is missing (EK, Shared SRK, IAK); the
	// policy service parents its objects under the Platform SRK.
	err = tpm.Provision(nil)
	if err == nil {
		err = xkmstest.EnrollPlatformSRK(tpm, &cfg)
	}
	return errors.Join(err, tpm.Close(), factory.Close())
}
