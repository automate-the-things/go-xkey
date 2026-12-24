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
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-xkms/test/integration/xkeytest"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// livePairingEmail is the login key of the WebAuthn account the flow
// registers: a plain email address under the reserved example.com domain,
// as `xkey auth register --email` requires.
const livePairingEmail = "live-pairing@example.com"

// livePairingFlow pairs xkey with the phone d drives, registers the phone as
// a security key with xkmsd and logs in, then restarts the desktop, the
// phone and xkmsd in turn and logs in again after each restart, with no new
// pairing. Before that, the app signed with another certificate is refused
// at pairing and nothing is written; after it, the phone whose state was
// emptied can no longer sign.
//
// The signing path is the product's: `xkey fido2 --backend phone` offers the
// phone's keys as a security key over uhid, and `xkey auth register` and
// `xkey auth login` make the phone sign for xkmsd. It needs uhid and root,
// and fails, with the reason, without them.
func livePairingFlow(t *testing.T, d phoneDriver) {
	_, err := os.Stat("/dev/uhid")
	require.NoError(t, err, "the flow offers the phone as a security key over uhid: /dev/uhid is missing")
	require.Equal(t, 0, os.Geteuid(), "the security key needs uhid and mknod: run the flow as root (the Make target uses sudo)")

	srv := suite.server
	require.True(t, srv.Running(), "xkmsd runs before the flow")
	f := &flow{t: t, d: d, bin: d.XKey(t), home: t.TempDir()}
	f.configure()

	// Another signer: refused at pairing, and no record is written.
	other := d.OtherSigner(t)
	other.Start(t)
	out, err := f.pair(other)
	require.Error(t, err, "a phone app signed with another certificate must not pair:\n%s", out)
	require.Contains(t, out, "attested application is not allowed", "the refusal is the allow-list's:\n%s", out)
	require.Empty(t, f.devices().Devices, "the refused pairing writes no record")
	other.Stop(t)

	// Pair once.
	d.Start(t)
	out, err = f.pair(d)
	require.NoError(t, err, "xkey device pair:\n%s", out)
	paired := f.devices().Devices
	require.Len(t, paired, 1)
	require.Equal(t, 1, d.Pairings(t), "the phone confirmed one pairing")

	// Register the phone's key with xkmsd and log in.
	f.startAuthenticator()
	cert, err := srv.ServerCert()
	require.NoError(t, err)
	out, err = f.xkey("auth", "register", "--server", srv.URL, "--spki-pin", spkipin.ComputeSPKIPin(cert), "--email", livePairingEmail)
	require.NoError(t, err, "xkey auth register:\n%s", out)
	f.login("after the pairing")

	steps := []struct {
		what    string
		restart func()
	}{
		{"the desktop", func() { f.stopAuthenticator(); f.startAuthenticator() }},
		// The desktop's authenticator keeps running across the phone
		// restart. Its session ended with the old phone process, so the
		// first sign on it may fail; that request is not sent again, since
		// it may have reached the phone. The login after it reconnects with
		// the same pairing and signs.
		{"the phone", func() {
			auth := f.auth
			d.Restart(t)
			if out, err := f.xkey("auth", "login", "--server", srv.URL, "--email", livePairingEmail); err != nil {
				t.Logf("first login after restarting the phone failed on the lost session:\n%s", out)
			}
			require.Same(t, auth, f.auth, "the desktop's authenticator was not restarted")
		}},
		{"xkmsd", func() { require.NoError(t, srv.Restart(), "restart xkmsd") }},
	}
	for _, step := range steps {
		step.restart()
		f.login("after restarting " + step.what)
		require.Equal(t, 1, d.Pairings(t), "no new pairing after restarting %s", step.what)
	}
	after := f.devices().Devices
	require.Len(t, after, 1)
	require.Equal(t, paired[0].NoisePublicKey, after[0].NoisePublicKey, "the desktop holds the same pairing")
	require.True(t, paired[0].PairedAt.Equal(after[0].PairedAt), "the desktop did not pair again")

	// A phone that lost its state cannot sign for the pairing: the security
	// key does not come up.
	f.stopAuthenticator()
	d.Wipe(t)
	out, err = f.fido2Once()
	require.Error(t, err, "the phone whose state was emptied must not reconnect:\n%s", out)
	t.Logf("RESULT: %s phone: paired once, logged in to xkmsd after restarting the desktop, the phone and xkmsd", d.Kind())
}

// flow is the desktop side of one run: xkey's home, and the security key
// it runs.
type flow struct {
	t    *testing.T
	d    phoneDriver
	bin  string
	home string
	auth *xkeytest.Authenticator
}

// env is xkey's environment: the home, no credential but what the flow
// stores, the server's CA, and what reaches the phone. SUDO_USER is cleared
// so xkey under sudo keeps to this home.
func (f *flow) env() []string {
	vars := append(xkeyHome(f.home), "SUDO_USER=", "XKMSD_TOKEN=", "XKMSD_TLS_CERT=", "XKMSD_TLS_KEY=",
		"XKMSD_TLS_CA="+suite.server.CAFile, "XKMSD_URL="+suite.server.URL)
	return append(vars, f.d.Env()...)
}

// xkey runs the flow's xkey in its home.
func (f *flow) xkey(args ...string) (string, error) {
	f.t.Helper()
	return f.run(f.env(), args...)
}

// xkeyLocal runs the flow's xkey with no xkmsd endpoint, so commands that
// follow XKMSD_URL act on the local stores. The empty values come last and
// win over any set before them.
func (f *flow) xkeyLocal(args ...string) (string, error) {
	f.t.Helper()
	return f.run(append(f.env(), "XKMSD_URL=", "XKEY_XKMSD_URL="), args...)
}

// run runs the flow's xkey in its home with env added to the process's.
func (f *flow) run(env []string, args ...string) (string, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.bin, args...)
	cmd.Dir = f.home
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// configure trusts the phone's attestation roots, points the revocation
// check at an offline status list, and writes the allow-list.
func (f *flow) configure() {
	t := f.t
	t.Helper()
	for _, root := range f.d.TrustRoots(t) {
		// The roots go to the local trust store `device pair` reads, so no
		// xkmsd endpoint may route the import to the server.
		out, err := f.xkeyLocal("trust", "add", root, "--purpose", "android-hardware")
		require.NoError(t, err, "xkey trust add %s:\n%s", root, out)
	}
	status := filepath.Join(f.home, "attestation-status.json")
	require.NoError(t, os.WriteFile(status, []byte(`{"entries":{}}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(f.home, "config.yaml"),
		[]byte("phone:\n  attestation_status_file: "+status+"\n"), 0o600))
	policy := fmt.Sprintf("attestation_policy:\n  allowed_applications:\n    - package_name: %s\n      signing_digests:\n        - %s\n",
		f.d.PackageName(), f.d.SigningDigest(t))
	require.NoError(t, os.WriteFile(filepath.Join(f.home, "devices.yaml"), []byte(policy), 0o600))
}

// devicesFile is the part of devices.yaml the flow reads.
type devicesFile struct {
	Devices []struct {
		Name           string    `yaml:"name"`
		NoisePublicKey string    `yaml:"noise_public_key"`
		PairedAt       time.Time `yaml:"paired_at"`
	} `yaml:"devices"`
}

func (f *flow) devices() devicesFile {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.home, "devices.yaml"))
	require.NoError(f.t, err)
	var cfg devicesFile
	require.NoError(f.t, yaml.Unmarshal(data, &cfg))
	return cfg
}

// pair runs `xkey device pair` for p while p approves it.
func (f *flow) pair(p phoneDriver) (string, error) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.ApprovePairing(ctx, f.t)
	return f.xkey("device", "pair", "--device", p.Name())
}

// fido2Args is the security key over the phone: its credentials' metadata
// on disk, so they outlive the process like the phone's keys do.
func (f *flow) fido2Args() []string {
	return []string{"fido2", "--require-touch=false", "--pin=false", "--backend", "phone",
		"--phone-device", f.d.Name(), "--storage", "file", "--storage-path", filepath.Join(f.home, "fido2")}
}

// startAuthenticator starts the security key. xkeytest runs it with this
// process's environment, so what reaches the phone is set here.
func (f *flow) startAuthenticator() {
	f.t.Helper()
	for _, kv := range f.env() {
		k, v, _ := strings.Cut(kv, "=")
		f.t.Setenv(k, v)
	}
	f.auth = xkeytest.StartAuthenticator(f.t, f.bin, f.home, f.fido2Args(), "")
}

func (f *flow) stopAuthenticator() {
	if f.auth != nil {
		f.auth.Stop()
		f.auth = nil
	}
}

// fido2Once runs the security key until it exits or a minute passes, for a
// phone it must fail to reach.
func (f *flow) fido2Once() (string, error) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.bin, f.fido2Args()...)
	cmd.Dir = f.home
	cmd.Env = append(os.Environ(), f.env()...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), nil
	}
	return string(out), err
}

// login logs in with the phone's key, and xkmsd accepts the token it
// issues.
func (f *flow) login(when string) {
	t := f.t
	t.Helper()
	srv := suite.server
	out, err := f.xkey("auth", "login", "--server", srv.URL, "--email", livePairingEmail)
	require.NoError(t, err, "xkey auth login %s:\n%s", when, out)
	token, err := f.xkey("auth", "token", "--server", srv.URL)
	require.NoError(t, err, "xkey auth token %s:\n%s", when, token)
	token = strings.TrimSpace(token)
	require.NotEmpty(t, token, "auth login %s stored no token", when)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/auth/me", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	client, err := caClient(srv.CAFile)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode, "xkmsd accepts the login %s", when)
	t.Logf("login %s: accepted", when)
}

// moduleRoot is go-xkey's checkout.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	return root
}

// TestLivePairing_SoftwarePhone runs the flow with attesttest's software
// phone and the `softphone` build of xkey.
func TestLivePairing_SoftwarePhone(t *testing.T) {
	ca := attesttest.NewCA(t, "Live Pairing Attestation Root")
	livePairingFlow(t, newSoftwarePhone(t, ca, attesttest.AppSigningDigest()))
}

// caClient is an HTTPS client that trusts the CA bundle in caFile.
func caClient(caFile string) (*http.Client, error) {
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificate in %s", caFile)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}, nil
}
