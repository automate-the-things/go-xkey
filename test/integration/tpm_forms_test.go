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

//go:build integration && linux && tpm_simulator

package xkey

// CLI coverage for the three forms a software TPM is named by: the Unix
// socket of a swtpm, its tcp://host:port address, and the device path of a
// kernel vTPM (vtpm-proxy) that swtpm serves. Every test runs its own swtpm
// on temporary state and ends it in cleanup.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// softwareTPMTypeLine is the type line `xkey tpm info` prints for a swtpm.
var softwareTPMTypeLine = regexp.MustCompile(`(?m)^\s*Type:\s+Software \(as the TPM reports itself, not verified\)$`)

// vtpmProxyDevice matches the line swtpm prints when the kernel has made the
// device of its --vtpm-proxy.
var vtpmProxyDevice = regexp.MustCompile(`New TPM device: (/dev/tpm[0-9]+) `)

// TestTPMForms_Socket opens a swtpm by the path of its Unix socket.
func TestTPMForms_Socket(t *testing.T) {
	stateDir := newSwtpmState(t)
	device := filepath.Join(stateDir, "swtpm.sock")
	startSwtpm(t, "socket", "--tpm2",
		"--tpmstate", "dir="+stateDir,
		"--server", "type=unixio,path="+device,
		"--ctrl", "type=unixio,path="+device+".ctrl",
		"--flags", "startup-clear,not-need-init")
	waitForSwtpm(t, "the swtpm socket", func() bool {
		_, err := os.Stat(device)
		return err == nil
	})
	if err := provisionSwtpm(device); err != nil {
		t.Fatal(err)
	}

	requireSoftwareTPMInfo(t, device)
	requireBarrierOnTPM(t, device)
}

// TestTPMForms_Address opens a swtpm by its tcp://host:port address.
func TestTPMForms_Address(t *testing.T) {
	address := startTCPSwtpm(t)
	provisionTCPSwtpm(t, address)
	device := "tcp://" + address

	requireSoftwareTPMInfo(t, device)
	requireBarrierOnTPM(t, device)
}

// TestTPMForms_DevicePath opens a swtpm by the device path of a kernel vTPM.
// It needs the vtpm-proxy driver and the right to open /dev/vtpmx.
func TestTPMForms_DevicePath(t *testing.T) {
	vtpmx, err := os.OpenFile("/dev/vtpmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no kernel vTPM on this host: /dev/vtpmx cannot be opened: %v", err)
	}
	if err := vtpmx.Close(); err != nil {
		t.Fatal(err)
	}

	device := startVTPMProxySwtpm(t)
	if device == "/dev/tpm0" {
		// The kernel gives the lowest free number, which is 0 on a host
		// without a TPM. No test opens /dev/tpm0, so this vTPM keeps the
		// number and a second one is used.
		device = startVTPMProxySwtpm(t)
	}
	if device == "/dev/tpm0" {
		t.Fatal("the kernel gave /dev/tpm0 to two vTPMs")
	}
	if err := provisionSwtpm(device); err != nil {
		t.Fatal(err)
	}

	requireSoftwareTPMInfo(t, device)
}

// requireSoftwareTPMInfo runs `xkey tpm info` on device and requires it to
// succeed, to name that device and to report a software TPM.
func requireSoftwareTPMInfo(t *testing.T, device string) {
	t.Helper()
	home := t.TempDir()
	env := []string{"HOME=" + home, "XKEY_HOME=" + home, "XKEY_DATA_DIR=" + filepath.Join(home, "data"), "XKMSD_URL="}
	out, code := runXKeyWithEnv(t, getOrBuildBinary(t), env, "tpm", "info", "--device", device)
	if code != 0 {
		t.Fatalf("xkey tpm info --device %s: exit %d\n%s", device, code, out)
	}
	if !softwareTPMTypeLine.MatchString(out) {
		t.Errorf("xkey tpm info --device %s does not report a software TPM:\n%s", device, out)
	}
	if !regexp.MustCompile(`(?m)^\s*Device Path:\s+` + regexp.QuoteMeta(device) + `$`).MatchString(out) {
		t.Errorf("xkey tpm info --device %s does not name the device it opened:\n%s", device, out)
	}
}

// requireBarrierOnTPM initializes a barrier with the tpm2 strategy on device
// and unseals it again.
func requireBarrierOnTPM(t *testing.T, device string) {
	t.Helper()
	const password = "tpm-forms-password!\n"
	binary := getOrBuildBinary(t)
	dataDir := SetupCleanEnvironment(t)

	out := RunXKeyExpectSuccess(t, binary, password+password,
		"barrier", "init", "--strategy", "tpm2", "--tpm-device", device, "--data-dir", dataDir)
	if !strings.Contains(out, "Barrier initialized successfully") {
		t.Errorf("barrier init on %s: %s", device, out)
	}
	out = RunXKeyExpectSuccess(t, binary, password,
		"barrier", "unseal", "--tpm-device", device, "--data-dir", dataDir)
	if !strings.Contains(out, "unsealed successfully") {
		t.Errorf("barrier unseal on %s: %s", device, out)
	}
}

// newSwtpmState returns a temporary directory with the state of a new TPM.
// It is short, not t.TempDir(), since a Unix socket path has a length limit.
func newSwtpmState(t *testing.T) string {
	t.Helper()
	stateDir, err := os.MkdirTemp("", "xkey-swtpm-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	if out, err := exec.Command("swtpm_setup", "--tpm2", "--tpmstate", stateDir, "--overwrite",
		"--pcr-banks", "sha256,sha384").CombinedOutput(); err != nil {
		t.Fatalf("swtpm_setup: %v\n%s", err, out)
	}
	return stateDir
}

// startSwtpm starts swtpm with args, ends it in cleanup, and returns the
// file its output goes to.
func startSwtpm(t *testing.T, args ...string) string {
	t.Helper()
	outputPath := filepath.Join(t.TempDir(), "swtpm.out")
	output, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("swtpm", args...)
	cmd.Stdout, cmd.Stderr = output, output
	startErr := cmd.Start()
	if err := output.Close(); err != nil {
		t.Error(err)
	}
	if startErr != nil {
		t.Fatalf("start swtpm: %v", startErr)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if contents, err := os.ReadFile(outputPath); err == nil && t.Failed() {
			t.Logf("swtpm output:\n%s", contents)
		}
	})
	return outputPath
}

// startVTPMProxySwtpm starts a swtpm behind a new kernel vTPM and returns
// the device path the kernel gave it, taken from swtpm's own output so that
// no other TPM of the host is ever used.
func startVTPMProxySwtpm(t *testing.T) string {
	t.Helper()
	outputPath := startSwtpm(t, "chardev", "--tpm2", "--vtpm-proxy", "--tpmstate", "dir="+newSwtpmState(t))
	var device string
	waitForSwtpm(t, "the vTPM device", func() bool {
		output, err := os.ReadFile(outputPath)
		if err != nil {
			return false
		}
		match := vtpmProxyDevice.FindSubmatch(bytes.TrimSpace(output))
		if match == nil {
			return false
		}
		device = string(match[1])
		_, err = os.Stat(device)
		return err == nil
	})
	return device
}

// waitForSwtpm waits up to ten seconds for ready.
func waitForSwtpm(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
