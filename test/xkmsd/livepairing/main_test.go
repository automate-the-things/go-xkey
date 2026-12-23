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

//go:build integration

// Package livepairing is the live-pairing suite: TestMain starts a real
// xkmsd through xkmsdtest, the tests log in with the real xkey (a PIV login
// through SoftHSM, so the suite needs no uhid), restart that xkmsd on the
// same data directory and address, and prove that xkey can use the server
// again. Run it with XKMS_SRC=<go-xkms checkout> make
// integration-test-xkmsd-live-pairing.
//
// Unlike the other suites under test/xkmsd, this one never skips: a missing
// XKMS_SRC, SoftHSM or binary, a failed unseal, and the upstream
// ErrBarrierUninitialized fault of go-xkms v0.67.0-alpha all fail it, with
// the reason.
package livepairing

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// softHSMLibrary is the PKCS#11 module xkey's PIV backend loads.
const softHSMLibrary = "/usr/lib/softhsm/libsofthsm2.so"

// suite is the running xkmsd and the binaries the tests drive against it.
var suite struct {
	// server is the xkmsd the suite started and restarts.
	server *daemon
	// xkey and xkmsctl are the binaries built for the suite.
	xkey    string
	xkmsctl string
	// admin is an HTTPS client presenting the first-boot admin credential.
	admin *http.Client
}

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL xkmsd live-pairing integration:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// run checks the prerequisites, builds the binaries, starts xkmsd, runs the
// suite, and stops whichever xkmsd process is running at the end.
func run(m *testing.M) (code int, err error) {
	root := os.Getenv("XKMS_SRC")
	if root == "" {
		return 0, errors.New("XKMS_SRC is not set: name a go-xkms checkout (at the version go-xkey's go.mod requires) to build xkmsd and xkmsctl from")
	}
	if _, err := exec.LookPath("softhsm2-util"); err != nil {
		return 0, fmt.Errorf("SoftHSM is missing: the PIV login keeps its key on a SoftHSM token: %w", err)
	}
	if _, err := os.Stat(softHSMLibrary); err != nil {
		return 0, fmt.Errorf("SoftHSM is missing: xkey's PIV backend loads %s: %w", softHSMLibrary, err)
	}
	xkeyRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		return 0, err
	}

	work, err := os.MkdirTemp("", "xkmsd-live-pairing-it-")
	if err != nil {
		return 0, err
	}
	defer func() {
		if rmErr := os.RemoveAll(work); rmErr != nil {
			fmt.Fprintln(os.Stderr, "cleanup:", rmErr)
		}
	}()

	bin := filepath.Join(work, "bin")
	xkmsd := filepath.Join(bin, "xkmsd")
	suite.xkmsctl = filepath.Join(bin, "xkmsctl")
	suite.xkey = filepath.Join(bin, "xkey")
	const tags = "codec_cbor codec_json codec_msgpack"
	for _, b := range []struct{ dir, tags, out, pkg string }{
		{root, tags, xkmsd, "./cmd/xkmsd"},
		{root, tags, suite.xkmsctl, "./cmd/xkmsctl"},
		// pkcs11: the login holds its PIV key on a SoftHSM token.
		{xkeyRoot, tags + " pkcs11", suite.xkey, "./cmd/xkey"},
	} {
		if err := xkmsdtest.Build(b.dir, b.tags, b.out, b.pkg); err != nil {
			return 0, err
		}
		if _, err := os.Stat(b.out); err != nil {
			return 0, fmt.Errorf("the build of %s left no binary: %w", b.pkg, err)
		}
	}

	// xkmsd keeps sign-up closed by default: go-xkms pkg/config
	// WebAuthnConfig.AllowPublicRegistration unset means false, so the server
	// refuses to register an unknown email (403 registration_refused), and the
	// config xkmsdtest writes does not set it. This suite signs up its own user with `xkey auth register`; the
	// restarts start xkmsd from this process too and inherit the setting, so open
	// registration for this test daemon only, through the XKMS_ override
	// xkmsd's config loader reads from the environment it inherits from this
	// process.
	if err := os.Setenv("XKMS_WEBAUTHN_ALLOW_PUBLIC_REGISTRATION", "true"); err != nil {
		return 0, err
	}

	server, err := startDaemon(xkmsd, filepath.Join(work, "xkmsd"))
	if err != nil {
		if errors.Is(err, xkmsdtest.ErrBarrierUninitialized) {
			return 0, fmt.Errorf("%s: %w", upstreamUnsealFault, err)
		}
		return 0, err
	}
	suite.server = server
	defer func() {
		if closeErr := server.Close(); closeErr != nil {
			fmt.Fprintln(os.Stderr, "stop xkmsd:", closeErr)
		}
	}()
	if suite.admin, err = server.AdminClient(); err != nil {
		return 0, &xkmsdtest.StepError{Step: "build the first-boot admin client", Err: err, Log: server.LogTail(40)}
	}

	code = m.Run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, "xkmsd log tail:\n"+server.LogTail(60))
	}
	return code, nil
}

// upstreamUnsealFault names the known go-xkms v0.67.0-alpha fault the suite
// fails on, where the other suites skip: xkmsd's sealed window answers
// barrier status with "initialized":true but no "initialized_at", so
// xkmsdtest.OpenBarrier reports ErrBarrierUninitialized and xkmsdtest.Start
// fails before any test runs. row/18-pin-bump moves go.mod to a go-xkms
// expected to fix it.
const upstreamUnsealFault = "upstream go-xkms fault (v0.67.0-alpha): the sealed window reports barrier status without initialized_at, so xkmsdtest cannot unseal xkmsd; this suite fails on it and never skips"
