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

package livepairing

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
	"github.com/stretchr/testify/require"
)

// commandTimeout bounds one xkey or xkmsctl run.
const commandTimeout = 2 * time.Minute

// authenticatedCall is the xkey call that needs a login: it lists the
// server's OIDC providers, which an unauthenticated caller is refused.
var authenticatedCall = []string{"oidc", "providers", "list"}

// TestLoginSurvivesXKMSDRestart logs in with `xkey auth login --piv`, makes
// an authenticated call, restarts xkmsd on the same data directory and
// address, and makes the call again. The restarted server has a new process
// id and the same URL and server certificate, and a call while it is stopped
// fails. Whether the stored login survives the restart is logged as a
// RESULT line; when it does not, the test logs in again, says so, and the
// call must then succeed.
func TestLoginSurvivesXKMSDRestart(t *testing.T) {
	srv := suite.server
	require.True(t, srv.Running(), "xkmsd runs before the test")

	login := pivLogin(t)
	out, err := login.call(t)
	require.NoError(t, err, "the stored login authenticates xkey before the restart:\n%s", out)

	pidBefore, err := srv.PID()
	require.NoError(t, err)
	certBefore, err := srv.ServerCert()
	require.NoError(t, err)
	urlBefore := srv.URL

	require.NoError(t, srv.Stop(), "stop xkmsd")
	out, err = login.call(t)
	require.Error(t, err, "a call while xkmsd is stopped fails:\n%s", out)

	require.NoError(t, srv.Start(), "start xkmsd again on the same data and address")
	pidAfter, err := srv.PID()
	require.NoError(t, err)
	require.NotEqual(t, pidBefore, pidAfter, "the restart runs a new xkmsd process")
	require.Equal(t, urlBefore, srv.URL, "the restarted xkmsd serves the same URL")
	certAfter, err := srv.ServerCert()
	require.NoError(t, err, "the restarted server's certificate verifies against the CA fetched before the restart")
	require.True(t, certBefore.Equal(certAfter),
		"the restarted xkmsd presents the same server certificate (before: serial %s, after: serial %s)",
		certBefore.SerialNumber, certAfter.SerialNumber)

	out, err = login.call(t)
	if err == nil {
		t.Logf("RESULT: the stored login survives the xkmsd restart (pid %d -> %d)", pidBefore, pidAfter)
	} else {
		t.Logf("RESULT: the stored login does NOT survive the xkmsd restart (pid %d -> %d); logging in again. The refused call:\n%s",
			pidBefore, pidAfter, out)
		login.login(t)
		out, err = login.call(t)
		require.NoError(t, err, "a new login authenticates xkey after the restart:\n%s", out)
	}

	vars := append(xkeyHome(t.TempDir()), "XKMSD_TOKEN=", "XKMSD_TLS_CERT=", "XKMSD_TLS_KEY=",
		"XKMSD_TLS_CA="+srv.CAFile, "XKMSD_URL="+srv.URL)
	out, err = runXKey(t, vars, authenticatedCall...)
	require.Error(t, err, "after the restart a call without a login is still refused:\n%s", out)
}

// xkeyLogin is an xkey home holding a PIV credential bound to the
// first-boot admin, and the environment that runs xkey from it.
type xkeyLogin struct {
	home string
	// vars is xkey's environment: the home, the SoftHSM token, the server's
	// CA and no other credential, so the stored login is the only one a
	// call carries.
	vars []string
}

// pivLogin sets up a PIV credential on a SoftHSM token, issued by the
// server's CA and bound to the admin user, and logs xkey in with it over
// REST.
func pivLogin(t *testing.T) *xkeyLogin {
	t.Helper()
	srv := suite.server
	home := t.TempDir()
	vars := append(xkeyHome(home), "XKMSD_TOKEN=", "XKMSD_TLS_CERT=", "XKMSD_TLS_KEY=", "XKMSD_TLS_CA="+srv.CAFile)
	vars = append(vars, pivToken(t, home)...)
	l := &xkeyLogin{home: home, vars: vars}

	out, err := runXKey(t, vars, "piv", "generate", "9a", "--subject", "admin-piv", "--pin-policy", "never")
	require.NoError(t, err, out)
	csr := filepath.Join(home, "piv.csr")
	out, err = runXKey(t, vars, "piv", "csr", "9a", "--cn", "admin-piv", "--output", csr)
	require.NoError(t, err, out)
	certFile := filepath.Join(home, "piv.pem")
	out, err = xkmsctl(t, "ca", "sign-csr", "--csr", csr, "--profile", "client", "--output", certFile)
	require.NoError(t, err, out)
	out, err = runXKey(t, vars, "piv", "import", "9a", certFile)
	require.NoError(t, err, out)
	require.NoError(t, bindAdminCert(suite.admin, srv.URL, readCert(t, certFile)))

	l.login(t)
	return l
}

// login runs `xkey auth login --piv` against the server's REST URL.
func (l *xkeyLogin) login(t *testing.T) {
	t.Helper()
	srv := suite.server
	out, err := runXKey(t, l.vars, "auth", "login", "--piv", "--server", srv.URL,
		"--tls-ca", srv.CAFile, "--backend", "pkcs11")
	require.NoError(t, err, "xkey auth login --piv:\n%s", out)
}

// call makes the authenticated call with the stored login only.
func (l *xkeyLogin) call(t *testing.T) (string, error) {
	t.Helper()
	vars := append(append([]string{}, l.vars...), "XKMSD_URL="+suite.server.URL, "XKMSD_SERVER_NAME="+xkmsdtest.RelyingParty)
	return runXKey(t, vars, authenticatedCall...)
}

// xkeyHome is the environment that makes home xkey's whole home.
func xkeyHome(home string) []string {
	return []string{"HOME=" + home, "XKEY_HOME=" + home, "XKEY_DATA_DIR=" + filepath.Join(home, "data")}
}

// runXKey runs the suite's xkey with vars added to the environment.
func runXKey(t *testing.T, vars []string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, suite.xkey, args...)
	cmd.Env = append(os.Environ(), vars...)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// xkmsctl runs the suite's xkmsctl against the REST URL as the first-boot
// admin.
func xkmsctl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	srv := suite.server
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	full := append([]string{"--server", srv.URL, "--tls-ca", srv.CAFile,
		"--tls-cert", srv.AdminCert, "--tls-key", srv.AdminKey}, args...)
	out, err := exec.CommandContext(ctx, suite.xkmsctl, full...).CombinedOutput()
	return string(out), err
}

// pivToken initializes a SoftHSM token private to the test and points
// xkey's PIV at it through home's xkey config, so the PIV key outlives each
// xkey process, as test/xkmsd/oidccredentials does. It returns the
// environment xkey needs to reach the token.
func pivToken(t *testing.T, home string) []string {
	t.Helper()
	tokens := filepath.Join(home, "tokens")
	require.NoError(t, os.MkdirAll(tokens, 0o700))
	conf := filepath.Join(home, "softhsm2.conf")
	require.NoError(t, os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600))
	vars := []string{"SOFTHSM2_CONF=" + conf, "XKEY_PIV_PKCS11_PIN=123456", "XKEY_PIV_PKCS11_SO_PIN=12345678"}

	cmd := exec.Command("softhsm2-util", "--init-token", "--free", "--label", "xkey-piv", "--pin", "123456", "--so-pin", "12345678")
	cmd.Env = append(os.Environ(), vars...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	config := "piv:\n  backend: pkcs11\n  pkcs11_library: " + softHSMLibrary + "\n  pkcs11_token: xkey-piv\n"
	require.NoError(t, os.WriteFile(filepath.Join(home, "config.yaml"), []byte(config), 0o600))
	return vars
}

// bindAdminCert binds cert to the admin user, so a login with it is the
// admin's (as test/xkmsd/oidccredentials/harness_test.go does).
func bindAdminCert(client *http.Client, restURL string, cert *x509.Certificate) error {
	body, err := json.Marshal(map[string]string{"thumbprint": qrdbsdk.ComputeSPKIThumbprint(cert)})
	if err != nil {
		return err
	}
	resp, err := client.Post(restURL+"/api/v1/users/admin/cert-bindings", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	respBody, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &xkmsdtest.StatusError{URL: resp.Request.URL.String(), Code: resp.StatusCode, Body: string(respBody)}
	}
	return nil
}

// readCert parses the PEM certificate in path.
func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block, "no PEM in %s", path)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}
