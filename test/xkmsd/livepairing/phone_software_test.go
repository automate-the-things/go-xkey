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
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// softphoneName is what the `softphone` build's discovery reports.
const softphoneName = "xkey-softphone"

var (
	softphoneXKeyOnce sync.Once
	softphoneXKeyPath string
)

// softwarePhone is attesttest's stored software phone on loopback TCP. The
// phone runs inside the test process; xkey reaches it through the
// `softphone` build's link, at XKEY_SOFTPHONE_ADDR.
type softwarePhone struct {
	ctx    context.Context
	ca     *attesttest.CA
	digest []byte
	dak    *attesttest.DAK
	dir    string

	phone    *attesttest.Phone
	listener *attesttest.Listener
	addr     string
	// fresh is set until the first start, and again after a wipe: the next
	// start makes a new phone instead of loading the stored one.
	fresh bool

	// lastDesktop and pairings count confirmed pairings: a pairing is a
	// desktop key the phone had not recorded before.
	lastDesktop []byte
	pairings    int
}

// newSoftwarePhone is a software phone whose attested app is the fixture
// package signed by digest, attested under ca.
func newSoftwarePhone(t *testing.T, ca *attesttest.CA, digest []byte) *softwarePhone {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	claims := attesttest.DeviceKeyClaims()
	claims.RootOfTrust = attesttest.AttestedBootState()
	claims.ApplicationID.SignatureDigests = [][]byte{digest}
	return &softwarePhone{
		ctx:    ctx,
		ca:     ca,
		digest: digest,
		dak:    attesttest.NewDAKWithClaims(t, ca, attesttest.GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, claims),
		dir:    filepath.Join(t.TempDir(), "phone"),
		fresh:  true,
	}
}

func (p *softwarePhone) Kind() string { return "software" }

// XKey builds, once per run, xkey with the `softphone` tag: the only build
// that can reach a phone over loopback TCP.
func (p *softwarePhone) XKey(t *testing.T) string {
	t.Helper()
	softphoneXKeyOnce.Do(func() {
		dir, err := os.MkdirTemp("", "xkey-softphone-")
		require.NoError(t, err)
		out := filepath.Join(dir, "xkey-softphone")
		goBuild(t, "ble codec_json softphone", out, "./cmd/xkey")
		softphoneXKeyPath = out
	})
	require.NotEmpty(t, softphoneXKeyPath, "the softphone build of xkey failed earlier in this run")
	return softphoneXKeyPath
}

func (p *softwarePhone) Name() string        { return softphoneName }
func (p *softwarePhone) PackageName() string { return attesttest.AppPackage }

// SigningDigest is the digest the allow-list names: the fixture app's own,
// whichever signer this phone's app has.
func (p *softwarePhone) SigningDigest(*testing.T) string {
	return hex.EncodeToString(attesttest.AppSigningDigest())
}

func (p *softwarePhone) TrustRoots(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "software-phone-root.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Cert.Raw}), 0o600))
	return []string{path}
}

func (p *softwarePhone) Env() []string { return []string{"XKEY_SOFTPHONE_ADDR=" + p.addr} }

// Start loads the stored phone, or makes a new one on the first start and
// after a wipe, and serves it on the address the desktop already has.
func (p *softwarePhone) Start(t *testing.T) {
	t.Helper()
	require.Nil(t, p.listener, "the software phone is already running")
	if p.fresh {
		p.phone = attesttest.NewStoredPhone(t, p.dir, p.dak)
		p.fresh = false
	} else {
		p.phone = attesttest.LoadPhone(t, p.dir)
	}
	p.phone.Name = softphoneName
	if p.addr == "" {
		p.listener = p.phone.Listen(p.ctx, t)
		p.addr = p.listener.Addr()
	} else {
		p.listener = p.phone.ListenOn(p.ctx, t, p.addr)
	}
}

func (p *softwarePhone) Stop(t *testing.T) {
	t.Helper()
	if p.listener == nil {
		return
	}
	p.Pairings(t)
	p.listener.Stop()
	p.listener = nil
}

func (p *softwarePhone) Restart(t *testing.T) {
	t.Helper()
	p.Stop(t)
	p.Start(t)
}

func (p *softwarePhone) Wipe(t *testing.T) {
	t.Helper()
	p.Stop(t)
	require.NoError(t, os.RemoveAll(p.dir))
	p.fresh = true
	p.Start(t)
}

// ApprovePairing has nothing to do: the software phone confirms a pairing
// by itself.
func (p *softwarePhone) ApprovePairing(context.Context, *testing.T) {}

func (p *softwarePhone) Pairings(t *testing.T) int {
	t.Helper()
	require.NotNil(t, p.phone, "the software phone never started")
	current := p.phone.PairedDesktop()
	if current != nil && !bytes.Equal(current, p.lastDesktop) {
		p.pairings++
		p.lastDesktop = current
	}
	return p.pairings
}

// OtherSigner is a software phone under the same root whose app is signed
// by a certificate the allow-list does not name.
func (p *softwarePhone) OtherSigner(t *testing.T) phoneDriver {
	t.Helper()
	other := newSoftwarePhone(t, p.ca, attesttest.FixedBytes(0xa5, 32))
	require.NotEqual(t, p.SigningDigest(t), hex.EncodeToString(other.digest))
	return other
}
