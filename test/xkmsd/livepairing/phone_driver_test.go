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

//go:build integration

package livepairing

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// phoneDriver is the phone the live-pairing flow pairs with, signs on and
// restarts: the software phone of attesttest now (phone_software_test.go),
// the xkey Android app on a handset over adb later (phone_real_test.go).
// The flow (live_pairing_test.go) knows nothing else about the phone, so the
// real app takes the flow's place without a rewrite.
type phoneDriver interface {
	// Kind names the phone in logs and in the result line: "software" or
	// "real".
	Kind() string
	// XKey is the xkey binary this phone needs: the `softphone` build for
	// the software phone, the release binary for a handset.
	XKey(t *testing.T) string
	// Name is what the phone advertises; `xkey device pair --device` and
	// `xkey fido2 --phone-device` select it by this name.
	Name() string
	// PackageName and SigningDigest are the allow-list entry devices.yaml
	// gets: the app's package and the hex SHA-256 digest of the certificate
	// it is signed with.
	PackageName() string
	SigningDigest(t *testing.T) string
	// TrustRoots are the PEM files `xkey trust add --purpose
	// android-hardware` installs: the roots the phone's attestation chains
	// to.
	TrustRoots(t *testing.T) []string
	// Env is what xkey needs in its environment to reach the phone, read
	// after Start, since a start may move the phone.
	Env() []string

	// Start brings the phone up: for the first time, or again after Stop.
	Start(t *testing.T)
	// Restart stops the phone and starts it again from the state it kept.
	Restart(t *testing.T)
	// Stop stops the phone.
	Stop(t *testing.T)
	// Wipe stops the phone, empties its state, and starts it again: it then
	// no longer knows the desktop it paired with.
	Wipe(t *testing.T)
	// ApprovePairing gives the approval a pairing needs on the phone. The
	// flow calls it while `xkey device pair` runs.
	ApprovePairing(ctx context.Context, t *testing.T)
	// Pairings is the number of pairings the phone has confirmed so far.
	Pairings(t *testing.T) int

	// OtherSigner is a phone running the same app signed with another
	// certificate, which the allow-list does not name.
	OtherSigner(t *testing.T) phoneDriver
}

// requireEnv returns the value of the environment variable name, and fails the test
// with what it is for when it is unset.
func requireEnv(t *testing.T, name, what string) string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		t.Fatalf("%s is not set: it names %s", name, what)
	}
	return v
}

// requireFile fails the test when path is not a regular file.
func requireFile(t *testing.T, path, what string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("%s: %s is not a regular file", what, path)
	}
}

// goBuild builds pkg of this module with tags into out.
func goBuild(t *testing.T, tags, out, pkg string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-buildvcs=false", "-tags", tags, "-o", out, pkg)
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s with tags %q: %v\n%s", pkg, tags, err, output)
	}
}
