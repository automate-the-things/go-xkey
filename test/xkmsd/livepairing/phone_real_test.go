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

//go:build integration && realphone

package livepairing

// The real phone: the xkey Android app on a handset over adb, paired with
// the release xkey over Bluetooth. Run it with
// make integration-test-xkmsd-live-pairing-real. Every input comes from the
// environment and a missing one fails the test; no digest is written here.

import (
	"context"
	"debug/buildinfo"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The real phone's inputs.
const (
	realSerialEnv       = "XKEY_REAL_PHONE_SERIAL"
	realNameEnv         = "XKEY_REAL_PHONE_NAME"
	realPackageEnv      = "XKEY_REAL_PHONE_PACKAGE"
	realAPKEnv          = "XKEY_REAL_PHONE_APK"
	realDigestEnv       = "XKEY_REAL_PHONE_SIGNING_DIGEST"
	realOtherAPKEnv     = "XKEY_REAL_PHONE_OTHER_SIGNER_APK"
	realRootsEnv        = "XKEY_REAL_PHONE_ATTESTATION_ROOTS"
	realXKeyEnv         = "XKEY_REAL_PHONE_XKEY"
	realApprovalTimeout = 2 * time.Minute
)

// realPhone is the app installed from apk on the handset serial.
type realPhone struct {
	serial  string
	name    string
	pkg     string
	apk     string
	digest  string
	roots   []string
	xkey    string
	other   string
	release sync.Once

	// approvals counts the accepted pairings approved on the handset: the
	// app confirms a pairing only after one, so a pairing nobody approved
	// cannot complete. A pairing with the app signed otherwise is refused
	// by the allow-list and is not counted (otherSignedRealPhone).
	approvals int
}

// newRealPhone reads and checks every input, and fails on the first one
// missing.
func newRealPhone(t *testing.T) *realPhone {
	t.Helper()
	p := &realPhone{
		serial: requireEnv(t, realSerialEnv, "the adb serial of the handset"),
		name:   requireEnv(t, realNameEnv, "the name the app advertises over Bluetooth"),
		pkg:    requireEnv(t, realPackageEnv, "the package name of the xkey Android app"),
		apk:    requireEnv(t, realAPKEnv, "the xkey Android app to install, signed with the certificate "+realDigestEnv+" names"),
		digest: strings.ToLower(requireEnv(t, realDigestEnv, "the hex SHA-256 digest of the app's signing certificate")),
		other:  requireEnv(t, realOtherAPKEnv, "the same app signed with another certificate"),
		xkey:   requireEnv(t, realXKeyEnv, "the xkey release binary"),
	}
	for _, root := range strings.Split(requireEnv(t, realRootsEnv, "the PEM files of the roots the handset's attestation chains to, separated by commas"), ",") {
		root = strings.TrimSpace(root)
		requireFile(t, root, realRootsEnv)
		p.roots = append(p.roots, root)
	}
	digest, err := hex.DecodeString(p.digest)
	require.NoError(t, err, "%s is not hex", realDigestEnv)
	require.Len(t, digest, 32, "%s is a SHA-256 digest", realDigestEnv)
	requireFile(t, p.apk, realAPKEnv)
	requireFile(t, p.other, realOtherAPKEnv)
	requireFile(t, p.xkey, realXKeyEnv)

	_, err = exec.LookPath("adb")
	require.NoError(t, err, "adb is missing")
	state, err := p.adb(t, "get-state")
	require.NoError(t, err, "the handset %s is not reachable over adb: %s", p.serial, state)
	require.Equal(t, "device", strings.TrimSpace(state), "the handset %s is not ready", p.serial)
	return p
}

func (p *realPhone) Kind() string { return "real" }

// XKey is the release binary, and it is refused when it was built with the
// softphone tag: that build has no Bluetooth link to a handset.
func (p *realPhone) XKey(t *testing.T) string {
	t.Helper()
	p.release.Do(func() {
		info, err := buildinfo.ReadFile(p.xkey)
		require.NoError(t, err, "%s: read the build settings of %s", realXKeyEnv, p.xkey)
		for _, s := range info.Settings {
			if s.Key == "-tags" {
				for _, tag := range strings.Split(s.Value, ",") {
					require.NotEqual(t, "softphone", strings.TrimSpace(tag),
						"%s is a softphone build (tags %q): the real-phone test needs the release binary", p.xkey, s.Value)
				}
			}
		}
	})
	return p.xkey
}

func (p *realPhone) Name() string                       { return p.name }
func (p *realPhone) PackageName() string                { return p.pkg }
func (p *realPhone) SigningDigest(*testing.T) string    { return p.digest }
func (p *realPhone) TrustRoots(*testing.T) []string     { return p.roots }
func (p *realPhone) Env() []string                      { return nil }
func (p *realPhone) Pairings(*testing.T) int            { return p.approvals }
func (p *realPhone) OtherSigner(*testing.T) phoneDriver { return &otherSignedRealPhone{p} }

// Start installs the app, replacing any build signed otherwise, and
// launches it.
func (p *realPhone) Start(t *testing.T) {
	t.Helper()
	p.install(t, p.apk)
	p.launch(t)
}

func (p *realPhone) Stop(t *testing.T) {
	t.Helper()
	out, err := p.adb(t, "shell", "am", "force-stop", p.pkg)
	require.NoError(t, err, out)
}

func (p *realPhone) Restart(t *testing.T) {
	t.Helper()
	p.Stop(t)
	p.launch(t)
}

// Wipe clears the app's data, its keys and pairing with them, and launches
// it again.
func (p *realPhone) Wipe(t *testing.T) {
	t.Helper()
	p.Stop(t)
	out, err := p.adb(t, "shell", "pm", "clear", p.pkg)
	require.NoError(t, err, out)
	p.launch(t)
}

// ApprovePairing waits for the approval on the handset: the person running
// the test approves the pairing in the app.
func (p *realPhone) ApprovePairing(_ context.Context, t *testing.T) {
	t.Logf("APPROVE the pairing request on the handset %s within %s", p.serial, realApprovalTimeout)
	p.approvals++
}

func (p *realPhone) install(t *testing.T, apk string) {
	t.Helper()
	out, err := p.adb(t, "uninstall", p.pkg)
	t.Logf("adb uninstall %s: %v %s", p.pkg, err, strings.TrimSpace(out))
	out, err = p.adb(t, "install", apk)
	require.NoError(t, err, "adb install %s: %s", apk, out)
}

func (p *realPhone) launch(t *testing.T) {
	t.Helper()
	out, err := p.adb(t, "shell", "monkey", "-p", p.pkg, "-c", "android.intent.category.LAUNCHER", "1")
	require.NoError(t, err, "launch %s: %s", p.pkg, out)
}

func (p *realPhone) adb(t *testing.T, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "adb", append([]string{"-s", p.serial}, args...)...).CombinedOutput()
	return string(out), err
}

// otherSignedRealPhone is the handset running the app signed with the other
// certificate. Its starts install that build in place of the right one.
type otherSignedRealPhone struct{ *realPhone }

func (p *otherSignedRealPhone) Start(t *testing.T) {
	t.Helper()
	p.install(t, p.other)
	p.launch(t)
}

// ApprovePairing asks for the approval as for the right build, but does not
// count it: xkey refuses a pairing with this build, so the phone confirms
// none, and Pairings stays the number of accepted pairings.
func (p *otherSignedRealPhone) ApprovePairing(_ context.Context, t *testing.T) {
	t.Logf("APPROVE the pairing request on the handset %s within %s (xkey must refuse it)", p.serial, realApprovalTimeout)
}

// TestLivePairing_RealPhone runs the live-pairing flow with the xkey app on
// a handset and the release xkey binary.
func TestLivePairing_RealPhone(t *testing.T) {
	livePairingFlow(t, newRealPhone(t))
	os.Stdout.WriteString("real phone: RAN\n")
}
