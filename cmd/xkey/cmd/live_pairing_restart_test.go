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

//go:build ble

package cmd

// The live-pairing restart test without uhid and without xkmsd (#70): pair
// the desktop with a software phone on loopback TCP, sign, restart the
// desktop, sign, restart the phone, sign, with no new pairing.
//
// The desktop is a separate process every time: the test binary runs itself
// again (TestLivePairingRestartDesktop) for each desktop step, so nothing
// carries over between two desktop steps but the files on disk -- the
// devices file with the pairing record, the trust store, the status list.
// The phone is attesttest's stored phone, restarted from its directory. Only
// the link differs from a release build: the phone-link seam dials loopback
// TCP instead of Bluetooth; pairing, the Noise identity checks, the live
// attestation and the signer allow-list are the product's own.
// test/xkmsd/livepairing is the same flow with the real binary over uhid and
// against a real xkmsd.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

const (
	// lpStepEnv names the desktop step a re-run of the test binary performs;
	// it is unset in an ordinary test run.
	lpStepEnv = "XKEY_LIVE_PAIRING_STEP"
	// lpStateEnv is the desktop's state directory: the only thing two
	// desktop processes share.
	lpStateEnv = "XKEY_LIVE_PAIRING_STATE"
	// lpPhoneEnv is the software phone's loopback host:port.
	lpPhoneEnv = "XKEY_LIVE_PAIRING_PHONE"
	// lpDataEnv is the hex data the sign step signs.
	lpDataEnv = "XKEY_LIVE_PAIRING_DATA"
	// lpGenerateEnv makes the sign step create the credential key first.
	lpGenerateEnv = "XKEY_LIVE_PAIRING_GENERATE"

	// lpPhoneName is what discovery reports; pairCommand selects it.
	lpPhoneName = "Test Pixel"
	// lpResultFile is where a desktop step writes what it saw.
	lpResultFile = "result.json"
)

// lpCredentialID is the credential the flow creates once and signs with
// after every restart.
var lpCredentialID = []byte("live-pairing-restart-credential")

// lpResult is what one desktop process reports back to the test.
type lpResult struct {
	// Stage is where Err happened: "pair", "connect", "generate", "load"
	// or "sign".
	Stage string `json:"stage,omitempty"`
	Err   string `json:"err,omitempty"`
	// Denied reports that Err wraps pairing.ErrApplicationDenied.
	Denied bool `json:"denied,omitempty"`
	// Devices is the number of paired devices in the devices file after
	// the step, and Record the one pairing record, if there is one.
	Devices int                   `json:"devices"`
	Record  *pairing.PairedDevice `json:"record,omitempty"`
	// PublicKey is the COSE key the generate returned; Signature the
	// signature over the step's data.
	PublicKey []byte `json:"public_key,omitempty"`
	Signature []byte `json:"signature,omitempty"`
}

// TestLivePairingRestartDesktop is the desktop process. In an ordinary run
// lpStepEnv is unset and it does nothing; the restart tests below run the
// test binary again with only this test selected and the step set.
func TestLivePairingRestartDesktop(t *testing.T) {
	step := os.Getenv(lpStepEnv)
	if step == "" {
		return
	}
	state := os.Getenv(lpStateEnv)
	require.NotEmpty(t, state, lpStateEnv)
	addr := os.Getenv(lpPhoneEnv)
	require.NotEmpty(t, addr, lpPhoneEnv)
	lpDesktopEnvironment(t, state, addr)

	var res lpResult
	switch step {
	case "setup":
		lpDesktopSetup(t, state)
	case "show":
		// Only the devices file is read, below.
	case "pair":
		if err := runDevicePair(pairCommand(t), nil); err != nil {
			res.Stage, res.Err = "pair", err.Error()
			res.Denied = errors.Is(err, pairing.ErrApplicationDenied)
		}
	case "sign":
		data, err := hex.DecodeString(os.Getenv(lpDataEnv))
		require.NoError(t, err, lpDataEnv)
		lpDesktopSign(t, data, os.Getenv(lpGenerateEnv) != "", &res)
	default:
		t.Fatalf("unknown desktop step %q", step)
	}

	devices, err := loadDevicesConfig()
	require.NoError(t, err, "the devices file after step %s", step)
	res.Devices = len(devices.Devices)
	if res.Devices == 1 {
		res.Record = &devices.Devices[0]
	}
	out, err := json.Marshal(&res)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(state, lpResultFile), out, 0o600))
}

// lpDesktopEnvironment points this process at the state directory and opens
// the phone link over loopback TCP. HOME and XKEY_HOME come from the
// environment the test set.
func lpDesktopEnvironment(t *testing.T, state, addr string) {
	t.Helper()
	xkeyconfig.SetConfigDir(filepath.Join(state, "enterprise"))
	t.Cleanup(xkeyconfig.ResetConfigDir)
	cfg := xkeyconfig.DefaultConfig()
	cfg.Phone.AttestationStatusFile = filepath.Join(state, "status.json")
	withLoadedConfig(t, cfg)
	viper.Set("trust.store_path", filepath.Join(state, "trust"))
	t.Cleanup(func() { viper.Set("trust.store_path", "") })

	// The legacy plaintext key form: this host has no barrier to seal the
	// Noise key under, as a fresh host without one.
	previous := pairSeams
	t.Cleanup(func() { pairSeams = previous })
	pairSeams.openBarrier = func(*cobra.Command) (pairing.NoiseKeyBarrier, func(), error) {
		return nil, func() {}, nil
	}

	dial := func(cfg *pairing.TCPTransportConfig) *pairing.TCPTransport {
		cfg.Address, cfg.TCPEnabled, cfg.Logger = addr, true, discardLogger()
		tcp, err := pairing.NewTCPTransport(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tcp.Close() })
		return tcp
	}
	withPhoneLink(t, phoneLinkOpeners{
		transport: func(*phone.BLETransportConfig) (pairingTransport, error) {
			return &lpLink{TCPTransport: dial(&pairing.TCPTransportConfig{ConnectTimeout: 5 * time.Second, OperationTimeout: 20 * time.Second}), addr: addr}, nil
		},
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			tcp := dial(&pairing.TCPTransportConfig{ConnectTimeout: 5 * time.Second, OperationTimeout: 20 * time.Second})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := tcp.Connect(ctx); err != nil {
				return nil, err
			}
			return phone.NewPhoneKeyBackendWithTransport(cfg, tcp)
		},
	})
}

// lpDesktopSetup trusts the phone's attestation root and writes the
// allow-list into devices.yaml, as `xkey trust add` and an operator do.
func lpDesktopSetup(t *testing.T, state string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(state, "ca.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	store, err := openTrustStore()
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, store.AddCertificateWithOptions(cert,
		&truststore.AddCertificateOptions{Purpose: truststore.PurposeAndroidHardware}))
	require.NoError(t, store.Close())
	require.NoError(t, os.WriteFile(filepath.Join(state, "status.json"), []byte(`{"entries":{}}`), 0o600))
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))
}

// lpDesktopSign opens the FIDO2 phone backend for the paired phone, which
// reconnects and re-attests it, and signs data with the credential key.
func lpDesktopSign(t *testing.T, data []byte, generate bool, res *lpResult) {
	t.Helper()
	backend, err := createFIDO2PhoneKeyBackend(&FIDO2Config{PhoneDevice: lpPhoneName}, discardLogger())
	if err != nil {
		res.Stage, res.Err = "connect", err.Error()
		return
	}
	defer func() { _ = backend.Close() }()

	stage := "load"
	var handle keybackend.KeyHandle
	if generate {
		stage = "generate"
		h, cose, genErr := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, lpCredentialID)
		handle, err, res.PublicKey = h, genErr, cose
	} else {
		handle, err = backend.LoadKey(lpCredentialID, pairingproto.COSEAlgES256)
	}
	if err != nil {
		res.Stage, res.Err = stage, err.Error()
		return
	}
	sig, err := backend.Sign(handle, pairingproto.COSEAlgES256, data)
	if err != nil {
		res.Stage, res.Err = "sign", err.Error()
		return
	}
	res.Signature = sig
}

// lpLink is the desktop end of the loopback link in the shape pairing uses:
// discovery reports the one software phone, and Connect dials it.
type lpLink struct {
	*pairing.TCPTransport
	addr string
}

func (l *lpLink) Scan(context.Context) ([]phone.ScanResult, error) {
	return []phone.ScanResult{{Address: l.addr, LocalName: lpPhoneName}}, nil
}

func (l *lpLink) ScanAll(ctx context.Context) ([]phone.ScanResult, error) { return l.Scan(ctx) }

func (l *lpLink) Connect(ctx context.Context, _ string) error { return l.TCPTransport.Connect(ctx) }

// livePairing is one run of the flow: the software phone, its listener, the
// desktop's state directory, and the pairings the phone has confirmed.
type livePairing struct {
	ctx      context.Context
	dak      *attesttest.DAK
	phoneDir string
	phone    *attesttest.Phone
	listener *attesttest.Listener
	addr     string
	state    string
	home     string

	// lastDesktop and pairings count the pairings the phone confirmed: a
	// pairing is a desktop key the phone had not recorded before.
	lastDesktop []byte
	pairings    int
}

// newLivePairing starts a stored software phone whose attested application
// is signed by digest, and prepares a desktop that trusts its root and
// allow-lists the fixture application.
func newLivePairing(t *testing.T, digest []byte) *livePairing {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ca := attesttest.NewCA(t, "Live Pairing Attestation Root")
	root := t.TempDir()
	lp := &livePairing{
		ctx:      ctx,
		dak:      attesttest.NewDAKWithClaims(t, ca, attesttest.GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, signerClaims(digest)),
		phoneDir: filepath.Join(root, "phone"),
		state:    filepath.Join(root, "desktop"),
		home:     filepath.Join(root, "desktop", "home"),
	}
	require.NoError(t, os.MkdirAll(lp.home, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(lp.state, "ca.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}), 0o600))

	lp.phone = attesttest.NewStoredPhone(t, lp.phoneDir, lp.dak)
	lp.listener = lp.phone.Listen(ctx, t)
	lp.addr = lp.listener.Addr()

	lp.desktop(t, "setup")
	return lp
}

// desktop runs one desktop step as a new process and returns its result.
func (lp *livePairing) desktop(t *testing.T, step string, vars ...string) lpResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(lp.ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLivePairingRestartDesktop$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		lpStepEnv+"="+step, lpStateEnv+"="+lp.state, lpPhoneEnv+"="+lp.addr,
		"HOME="+lp.home, "XKEY_HOME="+lp.home, "SUDO_USER=")
	cmd.Env = append(cmd.Env, vars...)
	result := filepath.Join(lp.state, lpResultFile)
	require.NoError(t, os.RemoveAll(result))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "desktop process, step %s:\n%s", step, out)
	data, err := os.ReadFile(result)
	require.NoError(t, err, "desktop step %s wrote no result:\n%s", step, out)
	var res lpResult
	require.NoError(t, json.Unmarshal(data, &res))
	return res
}

// sign runs a desktop sign step over fresh random data and returns the
// result with the data it signed.
func (lp *livePairing) sign(t *testing.T, generate bool) (lpResult, []byte) {
	t.Helper()
	data := []byte("live pairing " + t.Name() + " " + time.Now().String())
	vars := []string{lpDataEnv + "=" + hex.EncodeToString(data)}
	if generate {
		vars = append(vars, lpGenerateEnv+"=1")
	}
	return lp.desktop(t, "sign", vars...), data
}

// signs checks that a sign step succeeded and that its signature verifies
// with the public key from registration.
func (lp *livePairing) signs(t *testing.T, cose []byte, what string) {
	t.Helper()
	res, data := lp.sign(t, false)
	require.Empty(t, res.Err, "%s: the sign failed at %s", what, res.Stage)
	require.NoError(t, attesttest.VerifyCredentialSignature(cose, data, res.Signature),
		"%s: the signature verifies with the registered public key", what)
}

// countPairings samples the phone's paired desktop and returns how many
// pairings it has confirmed so far.
func (lp *livePairing) countPairings() int {
	current := lp.phone.PairedDesktop()
	if current != nil && !bytes.Equal(current, lp.lastDesktop) {
		lp.pairings++
		lp.lastDesktop = current
	}
	return lp.pairings
}

// restartPhone stops the phone and starts it again from its directory, on
// the address the desktop has.
func (lp *livePairing) restartPhone(t *testing.T) {
	t.Helper()
	require.NoError(t, lp.listener.Err(), "the phone served every session before its restart")
	lp.listener.Stop()
	lp.phone = attesttest.LoadPhone(t, lp.phoneDir)
	lp.listener = lp.phone.ListenOn(lp.ctx, t, lp.addr)
}

// pairAndRegister pairs and creates the credential key, and returns its
// public key and the pairing record.
func (lp *livePairing) pairAndRegister(t *testing.T) ([]byte, *pairing.PairedDevice) {
	t.Helper()
	res := lp.desktop(t, "pair")
	require.Empty(t, res.Err, "pairing failed")
	require.Equal(t, 1, res.Devices)
	require.Equal(t, 1, lp.countPairings(), "the phone confirmed one pairing")

	res, data := lp.sign(t, true)
	require.Empty(t, res.Err, "the first sign failed at %s", res.Stage)
	require.NotEmpty(t, res.PublicKey)
	require.NoError(t, attesttest.VerifyCredentialSignature(res.PublicKey, data, res.Signature))
	return res.PublicKey, res.Record
}

// TestLivePairingRestart_SignsAfterEveryRestartWithoutANewPairing: pair,
// sign, restart the desktop, sign, restart the phone, sign. Each signature
// verifies with the key from registration, the phone confirms one pairing
// throughout, and the desktop's pairing record never changes.
func TestLivePairingRestart_SignsAfterEveryRestartWithoutANewPairing(t *testing.T) {
	lp := newLivePairing(t, attesttest.AppSigningDigest())
	cose, record := lp.pairAndRegister(t)

	// Every desktop step is a new process: this one is the desktop restart.
	lp.signs(t, cose, "after the desktop restart")
	require.Equal(t, 1, lp.countPairings(), "no new pairing after the desktop restart")

	lp.restartPhone(t)
	lp.signs(t, cose, "after the phone restart")
	require.Equal(t, 1, lp.countPairings(), "no new pairing after the phone restart")

	lp.signs(t, cose, "after the desktop restart that follows the phone restart")
	require.Equal(t, 1, lp.countPairings())
	require.NoError(t, lp.listener.Err())

	res := lp.desktop(t, "show")
	require.Equal(t, 1, res.Devices)
	require.Equal(t, record.NoisePublicKey, res.Record.NoisePublicKey, "the desktop holds the same pairing")
	require.True(t, record.PairedAt.Equal(res.Record.PairedAt), "the desktop did not pair again")
}

// TestLivePairingRestart_RefusesAPhoneSignedByAnotherSigner: a phone app
// signed with a certificate the allow-list does not name is refused at
// pairing, and the desktop writes no record.
func TestLivePairingRestart_RefusesAPhoneSignedByAnotherSigner(t *testing.T) {
	lp := newLivePairing(t, otherSignerDigest())

	res := lp.desktop(t, "pair")

	require.Equal(t, "pair", res.Stage)
	require.True(t, res.Denied, "the pairing is refused for the signer: %s", res.Err)
	require.Equal(t, 0, res.Devices, "no pairing record is written")
	require.Nil(t, res.Record)
}

// TestLivePairingRestart_AnEmptiedPhoneCannotSign proves the flow can fail:
// a phone whose state directory is emptied before its restart comes back as
// a phone the desktop never paired, and the sign after it fails at the
// reconnect.
func TestLivePairingRestart_AnEmptiedPhoneCannotSign(t *testing.T) {
	lp := newLivePairing(t, attesttest.AppSigningDigest())
	cose, _ := lp.pairAndRegister(t)
	lp.signs(t, cose, "before the phone's state is emptied")

	lp.listener.Stop()
	require.NoError(t, os.RemoveAll(lp.phoneDir))
	lp.phone = attesttest.NewStoredPhone(t, lp.phoneDir, lp.dak)
	lp.listener = lp.phone.ListenOn(lp.ctx, t, lp.addr)

	res, _ := lp.sign(t, false)
	require.NotEmpty(t, res.Err, "a phone that lost its state must not sign for the pairing")
	require.Equal(t, "connect", res.Stage, "the reconnect refuses it: %s", res.Err)
	require.Empty(t, res.Signature)
	require.Equal(t, 1, res.Devices, "the desktop keeps its pairing record")
}
