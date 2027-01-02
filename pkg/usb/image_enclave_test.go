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

package usb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	enclaveTestPassphrase = "correct-horse-battery-staple"

	// enclaveWriteChildEnv tells the re-executed test binary to do the writes.
	enclaveWriteChildEnv = "XKEY_TEST_ENCLAVE_WRITE_CHILD"

	unfrozenWriteAccepted = "child: the unfrozen enclave accepted the write"
	frozenWriteAccepted   = "child: the frozen copy accepted the write"
	frozenWriteAddress    = "child: writing to the frozen copy at "

	// goFatalExitCode is the status the Go runtime exits with on a fatal error.
	goFatalExitCode = 2
)

var frozenWriteAddressPattern = regexp.MustCompile(regexp.QuoteMeta(frozenWriteAddress) + `(0x[0-9a-f]+)\n`)

// TestAdmitPassphraseCopy_CopyIsReadOnly proves that the copy holds the
// passphrase, that a write to it faults, and that the source is untouched.
// A refused write is a memory fault that ends the process, so the write runs
// in a child: this test, run again by the same binary.
func TestAdmitPassphraseCopy_CopyIsReadOnly(t *testing.T) {
	if os.Getenv(enclaveWriteChildEnv) != "" {
		writeToEnclaves(t)
		return
	}

	buf, pass := admitTestPassphrase(t)
	requireSourceHoldsPassphrase(t, buf)
	// Destroy wipes the copy, which would show in a source that shares its memory.
	if err := pass.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	requireSourceHoldsPassphrase(t, buf)

	out, err := runEnclaveWriteChild(t)
	if !strings.Contains(out, unfrozenWriteAccepted) {
		t.Fatalf("the child did not write to the unfrozen enclave: %v\n%s", err, out)
	}
	if strings.Contains(out, frozenWriteAccepted) {
		t.Fatalf("the passphrase copy is writable: %v\n%s", err, out)
	}
	address := frozenWriteAddressPattern.FindStringSubmatch(out)
	if address == nil {
		t.Fatalf("the child did not reach the write to the frozen copy: %v\n%s", err, out)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != goFatalExitCode {
		t.Fatalf("child ended with %v; want exit status %d from a fault\n%s", err, goFatalExitCode, out)
	}
	for _, want := range []string{"unexpected fault address " + address[1] + "\n", "fatal error: fault\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("child output lacks %q\n%s", want, out)
		}
	}
}

// admitTestPassphrase returns a source buffer that holds the test passphrase
// and its admitted copy, checked to be equal to the passphrase.
func admitTestPassphrase(t *testing.T) (*secure.Buffer, enclave.ByteAccess) {
	t.Helper()
	buf, err := secure.NewBufferFromBytes([]byte(enclaveTestPassphrase))
	if err != nil {
		t.Fatalf("NewBufferFromBytes: %v", err)
	}
	t.Cleanup(buf.Destroy)
	pass, err := admitPassphraseCopy(buf)
	if err != nil {
		t.Fatalf("admitPassphraseCopy: %v", err)
	}
	t.Cleanup(func() {
		if err := pass.Destroy(); err != nil {
			t.Errorf("Destroy: %v", err)
		}
	})
	equal, err := pass.EqualTo([]byte(enclaveTestPassphrase))
	if err != nil || !equal {
		t.Fatalf("EqualTo = %v, %v; want the passphrase", equal, err)
	}
	return buf, pass
}

func requireSourceHoldsPassphrase(t *testing.T, buf *secure.Buffer) {
	t.Helper()
	err := buf.WithBytes(func(src []byte) error {
		if !bytes.Equal(src, []byte(enclaveTestPassphrase)) {
			return errors.New("the contents changed")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("source buffer: %v", err)
	}
}

// runEnclaveWriteChild runs the test again as the writing child and returns
// its combined output and how it ended.
func runEnclaveWriteChild(t *testing.T) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		enclaveWriteChildEnv+"=1",
		"GOTRACEBACK=single",
		// The fault skips the child's own cleanup, so its files go where this
		// test removes them.
		"TMPDIR="+t.TempDir(),
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// writeToEnclaves is the child: it makes the same write to an unfrozen enclave
// and to the passphrase copy, both from the process allocator. The second
// write is expected to end the process.
func writeToEnclaves(t *testing.T) {
	t.Helper()
	_, pass := admitTestPassphrase(t)

	alloc, err := enclave.ProcessAllocator()
	if err != nil {
		t.Fatalf("ProcessAllocator: %v", err)
	}
	unfrozen, err := alloc.NewSized(len(enclaveTestPassphrase))
	if err != nil {
		t.Fatalf("NewSized: %v", err)
	}
	t.Cleanup(func() {
		if err := unfrozen.Destroy(); err != nil {
			t.Errorf("Destroy: %v", err)
		}
	})

	if err := flipFirstByte(unfrozen, func([]byte) {}); err != nil {
		t.Fatalf("write to the unfrozen enclave: %v", err)
	}
	fmt.Println(unfrozenWriteAccepted)

	err = flipFirstByte(pass, func(data []byte) {
		fmt.Printf("%s%p\n", frozenWriteAddress, data)
	})
	if err != nil {
		t.Fatalf("write to the frozen copy: %v", err)
	}
	t.Fatal(frozenWriteAccepted)
}

// flipFirstByte inverts the first byte of the enclave and checks that the
// enclave then holds the new value. It reads the byte before it calls
// beforeWrite, so a fault after that call is the write's.
func flipFirstByte(e enclave.ByteAccess, beforeWrite func([]byte)) error {
	return e.WithBytes(func(data []byte) error {
		flipped := ^data[0]
		beforeWrite(data)
		data[0] = flipped
		if data[0] != flipped {
			return errors.New("the write did not change the enclave")
		}
		return nil
	})
}
