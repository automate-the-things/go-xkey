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

//go:build tpm_simulator

package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// sharedAWSTPM is a TPM that stays open when its user closes it.
type sharedAWSTPM struct{ *localtpm.Device }

func (sharedAWSTPM) Close() error { return nil }

// useBareAWSTPM gives the test a new data directory and one simulated TPM that
// has its keys but no Platform SRK. Every use of the TPM by the AWS login
// reaches this one.
func useBareAWSTPM(t *testing.T) *localtpm.Device {
	t.Helper()
	useTPMSimulator(t)
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", dataDir)
	device, err := openTPMWithKeyStore(slog.New(slog.NewTextHandler(io.Discard, nil)), dataDir, "")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, device.Close()) })
	require.NoError(t, device.TPM().Provision(nil))

	previous := openAWSTPMDevice
	openAWSTPMDevice = func(*slog.Logger, string) (awsTPMDevice, error) { return sharedAWSTPM{device}, nil }
	t.Cleanup(func() { openAWSTPMDevice = previous })
	return device
}

// useAWSTPM is useBareAWSTPM with a Platform SRK.
func useAWSTPM(t *testing.T) *localtpm.Device {
	t.Helper()
	device := useBareAWSTPM(t)
	enrollAWSTPM(t, device)
	return device
}

func enrollAWSTPM(t *testing.T, device *localtpm.Device) {
	t.Helper()
	cfg := xkms.DefaultTPMConfig
	require.NoError(t, xkmstest.EnrollPlatformSRK(device.TPM(), &cfg))
}

// loginWithTPMKey completes `xkey oidc aws --dpop-key tpm` and returns the
// session it stored in store.
func loginWithTPMKey(t *testing.T, h *awsLoginHarness, store string) AWSStoredSession {
	t.Helper()
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})
	require.NoError(t, finishAWSLogin(t, h, cmd))
	assert.Regexp(t, `DPoP key: +tpm`, out.String())
	assert.NotContains(t, out.String(), "Warning")
	session, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	require.Equal(t, "tpm", session.DPoPKeyKind)
	return *session
}

// refreshWithSession refreshes once with the key that session names, as a
// worker does.
func refreshWithSession(t *testing.T, session AWSStoredSession) error {
	t.Helper()
	key, err := awsSessionProofKey(&cobra.Command{}, &session)
	if err != nil {
		return err
	}
	client, err := newAWSRefreshClient(&aws.ClientConfig{Region: session.Region}, key)
	require.NoError(t, err)
	_, _, err = aws.RefreshCredentials(context.Background(), client, session.RefreshToken)
	return err
}

// awsRefreshClientFor returns the client a running refresh loop of session has.
func awsRefreshClientFor(t *testing.T, session AWSStoredSession) *aws.Client {
	t.Helper()
	key, err := awsSessionProofKey(&cobra.Command{}, &session)
	require.NoError(t, err)
	client, err := newAWSRefreshClient(&aws.ClientConfig{Region: session.Region}, key)
	require.NoError(t, err)
	return client
}

// requireAWSTPMRefreshFails requires that client's refresh fails typed with
// want, that the refresh loop reports it, and that provider sees no request.
func requireAWSTPMRefreshFails(t *testing.T, provider *awstest.Provider, client *aws.Client, session AWSStoredSession, want error) {
	t.Helper()
	before := len(provider.Requests())

	_, _, err := aws.RefreshCredentials(context.Background(), client, session.RefreshToken)
	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, want)

	failed := newEventLog(func(log string) bool { return strings.Contains(log, "Error refreshing: ") })
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- runAWSAutoRefreshWithWriter(client, session.RefreshToken, "us-east-1", "dev", "", "none", "",
			filepath.Join(t.TempDir(), "session"), "", 50*time.Millisecond, failed, stop)
	}()
	select {
	case <-failed.reached:
	case <-time.After(20 * time.Second):
		t.Error("the refresh loop reported no error")
	}
	close(stop)
	require.NoError(t, <-done)
	assert.Contains(t, failed.String(), want.Error())
	assert.NotContains(t, failed.String(), "Credentials refreshed")
	assert.Len(t, provider.Requests(), before, "no request, and so no proof by another key")
}

// The extensions under which the TPM backend stores the two halves of a key.
const (
	awsTPMPrivateBlob = xkms.FSExtension(".blob")
	awsTPMPublicBlob  = xkms.FSExtension(".pub")
)

// awsTPMKeyExists reports whether the key store of device has a key under name.
func awsTPMKeyExists(t *testing.T, device *localtpm.Device, name string) bool {
	t.Helper()
	found := 0
	for _, extension := range []xkms.FSExtension{awsTPMPrivateBlob, awsTPMPublicBlob} {
		if _, err := device.Keys().Get(awsTPMKeyAttrs(name), extension); err == nil {
			found++
		}
	}
	require.NotEqual(t, 1, found, "half a key is left")
	return found == 2
}

// awsTPMLoginNotes returns the names of the keys that no session holds yet.
func awsTPMLoginNotes(t *testing.T) []string {
	t.Helper()
	dataDir, err := resolveDataDir("")
	require.NoError(t, err)
	entries, err := os.ReadDir(filepath.Join(dataDir, awsTPMLoginsDir))
	if !errors.Is(err, os.ErrNotExist) {
		require.NoError(t, err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestRunAWSLogin_TPMKey_LoginAndRefreshVerifiedByTheProvider(t *testing.T) {
	device := useAWSTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	store := filepath.Join(t.TempDir(), "session")
	stop := make(chan struct{})
	previous := refreshLoopStop
	refreshLoopStop = stop
	defer func() { refreshLoopStop = previous }()
	cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store, "auto-refresh": "1"})

	done := make(chan error, 1)
	go func() { done <- finishAWSLogin(t, h, cmd) }()
	assert.Eventually(t, func() bool { return acceptedRequests(provider) >= 2 }, 20*time.Second, 10*time.Millisecond)
	close(stop)
	require.NoError(t, <-done)

	session, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	var accepted []string
	for _, request := range provider.Requests() {
		assert.Equal(t, session.DPoPKeyThumbprint, request.Thumbprint)
		if request.Accepted() {
			accepted = append(accepted, request.GrantType)
		}
	}
	require.GreaterOrEqual(t, len(accepted), 2)
	assert.Equal(t, []string{"authorization_code", "refresh_token"}, accepted[:2])
	assert.True(t, awsTPMKeyExists(t, device, session.DPoPKeyRef))
	assert.Empty(t, awsTPMLoginNotes(t))
}

func TestAWSTPMKey_IsNonExportableP256(t *testing.T) {
	device := useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	session := loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "session"))
	attrs := awsTPMKeyAttrs(session.DPoPKeyRef)

	keys, err := newAWSTPMKeys()
	require.NoError(t, err)
	backend, err := keys.awsTPMBackend(sharedAWSTPM{device})
	require.NoError(t, err)
	custody, err := backend.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	assert.Equal(t, "software-non-exportable", custody.String(), "the TPM of this test is a simulator")

	// The TPM refuses to load a key whose public area was changed.
	blob, err := device.Keys().Get(attrs, awsTPMPublicBlob)
	require.NoError(t, err)
	public, err := gotpm2.Unmarshal[gotpm2.TPMTPublic](blob)
	require.NoError(t, err)
	assert.Equal(t, gotpm2.TPMAlgECC, public.Type)
	ecc, err := public.Parameters.ECCDetail()
	require.NoError(t, err)
	assert.Equal(t, gotpm2.TPMECCNistP256, ecc.CurveID)
	assert.True(t, public.ObjectAttributes.SignEncrypt)
	assert.False(t, public.ObjectAttributes.Decrypt)
	assert.False(t, public.ObjectAttributes.Restricted)
	assert.True(t, public.ObjectAttributes.FixedTPM)
	assert.True(t, public.ObjectAttributes.FixedParent)
	assert.True(t, public.ObjectAttributes.SensitiveDataOrigin)
	assert.NotEmpty(t, public.AuthPolicy.Buffer, "the key is bound to the platform policy")
}

func TestRunAWSLogin_TPMKey_SessionHoldsNoPrivateKey(t *testing.T) {
	useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	store := filepath.Join(t.TempDir(), "session")
	loginWithTPMKey(t, h, store)

	backend, err := xkms.NewFileStorageBackend(store)
	require.NoError(t, err)
	raw, err := backend.Get(context.Background(), awsSessionStoreKey)
	require.NoError(t, err)

	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	assert.Equal(t, "tpm", members["dpop_key_kind"])
	assert.NotContains(t, members, "dpop_key_pem")
	ref, _ := members["dpop_key_ref"].(string)
	assert.True(t, aws.IsTPMKeyName(ref), "%q", ref)
	assert.NotContains(t, string(raw), "PRIVATE KEY")
	for name, member := range members {
		text, _ := member.(string)
		block, _ := pem.Decode([]byte(text))
		assert.Nil(t, block, name)
	}
}

func TestRunAWSAutoRefresh_TPMKey_TPMGoneAtRefresh(t *testing.T) {
	useAWSTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	session := loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "session"))
	client := awsRefreshClientFor(t, session)

	openAWSTPMDevice = func(*slog.Logger, string) (awsTPMDevice, error) { return nil, errTestNoTPM }

	requireAWSTPMRefreshFails(t, provider, client, session, errTestNoTPM)
	require.ErrorIs(t, refreshWithSession(t, session), aws.ErrDPoPKeyUnavailable)
}

// TestRunAWSAutoRefresh_TPMKey_ChangedBootStateEndsTheSession also shows what
// brings the login back: no key can be made until the Platform SRK is enrolled
// again, and the key of the old session stays unusable after it.
func TestRunAWSAutoRefresh_TPMKey_ChangedBootStateEndsTheSession(t *testing.T) {
	for name, pcr := range map[string]int{"Secure Boot state, PCR 7": 7, "kernel, PCR 11": 11} {
		t.Run(name, func(t *testing.T) {
			device := useAWSTPM(t)
			provider := awstest.NewProvider(t)
			h := useAWSProvider(t, provider)
			store := filepath.Join(t.TempDir(), "session")
			session := loginWithTPMKey(t, h, store)
			client := awsRefreshClientFor(t, session)

			require.NoError(t, device.TPM().ExtendPCR(pcr, xkms.DefaultTPMConfig.PlatformPCRBank, []byte("an update")))

			requireAWSTPMRefreshFails(t, provider, client, session, ErrAWSTPMBootStateChanged)
			for _, step := range []string{"log in again", "xkey tpm clear", "xkey tpm install", "xkey tpm srk enroll"} {
				assert.Contains(t, ErrAWSTPMBootStateChanged.Error(), step)
			}

			// A login before the enrollment is refused before the browser step.
			before := len(provider.Requests())
			cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})
			err := runOIDCAWS(cmd, nil)
			require.ErrorIs(t, err, aws.ErrDPoPKeyUnavailable)
			require.ErrorIs(t, err, ErrAWSTPMBootStateChanged)
			assert.Empty(t, h.authURLs)
			assert.Len(t, provider.Requests(), before)
			assert.Empty(t, awsTPMLoginNotes(t))
			requireAWSSession(t, session, store)

			require.NoError(t, device.TPM().Clear(nil))
			require.NoError(t, device.TPM().Provision(nil))
			enrollAWSTPM(t, device)

			requireAWSTPMRefreshFails(t, provider, client, session, ErrAWSTPMKeyRefused)
			renewed := loginWithTPMKey(t, h, store)
			assert.NotEqual(t, session.DPoPKeyThumbprint, renewed.DPoPKeyThumbprint)
			require.NoError(t, refreshWithSession(t, renewed))
			assert.False(t, awsTPMKeyExists(t, device, session.DPoPKeyRef), "the replaced key is deleted")
		})
	}
}

func TestRunAWSLogin_TPMKey_NoPlatformSRK_RefusedBeforeTheBrowser(t *testing.T) {
	useBareAWSTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": filepath.Join(t.TempDir(), "session")})

	err := runOIDCAWS(cmd, nil)

	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, ErrAWSTPMNoPlatformSRK)
	assert.Contains(t, err.Error(), "xkey tpm srk enroll")
	assert.Empty(t, h.authURLs)
	assert.Empty(t, out.String())
	assert.Empty(t, provider.Requests())
	assert.Empty(t, awsTPMLoginNotes(t))
}

func TestRunOIDCLogin_AWSProviderWithATPMKey(t *testing.T) {
	useAWSTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	saved := awsDevProvider(t)
	saved.AWSDPoPKey = "tpm"

	out, err := awsProviderLogin(t, h, saved, nil)

	require.NoError(t, err)
	assert.Regexp(t, `DPoP key: +tpm`, out)
	session, err := loadAWSSession(&cobra.Command{}, saved.AWSSessionStore)
	require.NoError(t, err)
	assert.Equal(t, "tpm", session.DPoPKeyKind)
	assert.Equal(t, []string{session.DPoPKeyThumbprint}, provider.Thumbprints())
}

// TestRunAWSLogin_TPMKey_DefaultSessionStore logs in without --session-store.
// The session is then stored in the data directory, which also has the keys of
// the TPM. The storage engine takes that directory only when it was the first
// to write there; otherwise the login ends before the browser step.
func TestRunAWSLogin_TPMKey_DefaultSessionStore(t *testing.T) {
	useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	command := func() *cobra.Command {
		cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm"})
		cmd.Flags().Lookup("session-store").Value = &defaultFlagValue{value: filepath.Join(t.TempDir(), "aws-session")}
		return cmd
	}

	require.ErrorIs(t, runOIDCAWS(command(), nil), ErrAWSHardwareSessionNotStored)
	assert.Empty(t, h.authURLs)
	assert.Empty(t, awsTPMLoginNotes(t))

	t.Setenv("XKEY_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	cmd := command()
	require.NoError(t, finishAWSLogin(t, h, cmd))

	session, err := loadAWSSession(&cobra.Command{}, "")
	require.NoError(t, err)
	assert.Equal(t, "tpm", session.DPoPKeyKind)
	require.NoError(t, refreshWithSession(t, *session))
}

// defaultFlagValue is the value of a flag that was not set.
type defaultFlagValue struct{ value string }

func (v *defaultFlagValue) String() string         { return v.value }
func (v *defaultFlagValue) Set(value string) error { v.value = value; return nil }
func (v *defaultFlagValue) Type() string           { return "string" }

// TestRunAWSLogin_TPMKey_FailedLoginDeletesItsKey ends a login after its key was
// made: once in the browser and once when the session cannot be stored.
func TestRunAWSLogin_TPMKey_FailedLoginDeletesItsKey(t *testing.T) {
	made := func(t *testing.T) *string {
		name := new(string)
		login := awsLogin
		awsLogin = func(ctx context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
			return login(ctx, opts, func(authURL string) {
				if notes := awsTPMLoginNotes(t); assert.Len(t, notes, 1) {
					*name = notes[0]
				}
				onAuthURL(authURL)
			})
		}
		return name
	}

	t.Run("refused in the browser", func(t *testing.T) {
		device := useAWSTPM(t)
		h := useAWSProvider(t, awstest.NewProvider(t))
		name := made(t)
		cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": filepath.Join(t.TempDir(), "session")})
		done := make(chan error, 1)
		go func() { done <- runOIDCAWS(cmd, nil) }()
		h.redirect(t, map[string][]string{"error": {"access_denied"}})

		require.Error(t, <-done)
		require.True(t, aws.IsTPMKeyName(*name))
		assert.False(t, awsTPMKeyExists(t, device, *name))
		assert.Empty(t, awsTPMLoginNotes(t))
	})

	t.Run("session not stored", func(t *testing.T) {
		device := useAWSTPM(t)
		h := useAWSProvider(t, awstest.NewProvider(t))
		name := made(t)
		store := filepath.Join(t.TempDir(), "session")
		_, err := openAWSSessionStore(&cobra.Command{}, store)
		require.NoError(t, err)
		require.NoError(t, os.Mkdir(filepath.Join(store, "aws-session.lock"), 0o700))
		cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})

		require.ErrorIs(t, finishAWSLogin(t, h, cmd), ErrAWSHardwareSessionNotStored)
		require.True(t, aws.IsTPMKeyName(*name))
		assert.False(t, awsTPMKeyExists(t, device, *name))
		assert.Empty(t, awsTPMLoginNotes(t))
	})
}

// TestRunAWSLogin_TPMKey_ReplacedSessionKeyIsDeleted replaces a session with a
// TPM login and then with a software login.
func TestRunAWSLogin_TPMKey_ReplacedSessionKeyIsDeleted(t *testing.T) {
	device := useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	store := filepath.Join(t.TempDir(), "session")
	other := loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "other"))
	first := loginWithTPMKey(t, h, store)

	second := loginWithTPMKey(t, h, store)
	assert.False(t, awsTPMKeyExists(t, device, first.DPoPKeyRef))
	assert.True(t, awsTPMKeyExists(t, device, second.DPoPKeyRef))

	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software", "session-store": store})
	require.NoError(t, finishAWSLogin(t, h, cmd))
	assert.NotContains(t, out.String(), "Warning")
	assert.False(t, awsTPMKeyExists(t, device, second.DPoPKeyRef))

	assert.True(t, awsTPMKeyExists(t, device, other.DPoPKeyRef), "the key of a session in another store")
}

// TestRunAWSLogin_TPMKey_DeletesKeysOfKilledLogins leaves two keys without a
// session: one of a login that was killed and one of a login that still runs.
func TestRunAWSLogin_TPMKey_DeletesKeysOfKilledLogins(t *testing.T) {
	device := useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	unfinished := func(pid int) string {
		keys, err := newAWSTPMKeys()
		require.NoError(t, err)
		_, name, err := aws.NewTPMKeyHolder(keys).LoginKey(context.Background())
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(keys.dataDir, awsTPMLoginsDir, name), []byte(strconv.Itoa(pid)), 0o600))
		return name
	}
	ended := exec.Command("true")
	require.NoError(t, ended.Run())
	killed, running := unfinished(ended.Process.Pid), unfinished(os.Getpid())

	loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "session"))

	assert.False(t, awsTPMKeyExists(t, device, killed))
	assert.True(t, awsTPMKeyExists(t, device, running))
	assert.Equal(t, []string{running}, awsTPMLoginNotes(t))
}

// keepingAWSTPM is an open TPM whose key store deletes nothing.
type keepingAWSTPM struct{ sharedAWSTPM }

func (d keepingAWSTPM) Keys() xkms.TPMKeyBackend { return keepingAWSTPMKeys{d.sharedAWSTPM.Keys()} }

type keepingAWSTPMKeys struct{ xkms.TPMKeyBackend }

var errTestKeyNotDeleted = errors.New("test: the key store deletes nothing")

func (keepingAWSTPMKeys) Delete(*xkms.KeyAttributes) error { return errTestKeyNotDeleted }

// failAWSTPMDeletions makes each deletion of a key in device fail, until the
// returned function is called.
func failAWSTPMDeletions(t *testing.T, device *localtpm.Device) (restore func()) {
	t.Helper()
	previous := openAWSTPMDevice
	restore = func() { openAWSTPMDevice = previous }
	openAWSTPMDevice = func(*slog.Logger, string) (awsTPMDevice, error) {
		return keepingAWSTPM{sharedAWSTPM{device}}, nil
	}
	t.Cleanup(restore)
	return restore
}

// noteEndedAWSLogin writes the note of a login key as a process that has ended
// left it.
func noteEndedAWSLogin(t *testing.T, name string) {
	t.Helper()
	ended := exec.Command("true")
	require.NoError(t, ended.Run())
	dataDir, err := resolveDataDir("")
	require.NoError(t, err)
	dir := filepath.Join(dataDir, awsTPMLoginsDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(strconv.Itoa(ended.Process.Pid)), 0o600))
}

// requireNoAWSTPMLoginsDir checks that no login left its directory of notes.
func requireNoAWSTPMLoginsDir(t *testing.T) {
	t.Helper()
	dataDir, err := resolveDataDir("")
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(dataDir, awsTPMLoginsDir))
}

// TestRunAWSLogin_TPMKey_UnstoredSessionKeyNotDeletedIsTriedAgain fails to store
// the session and then to delete its key. The next login deletes the key.
func TestRunAWSLogin_TPMKey_UnstoredSessionKeyNotDeletedIsTriedAgain(t *testing.T) {
	device := useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	store := filepath.Join(t.TempDir(), "session")
	_, err := openAWSSessionStore(&cobra.Command{}, store)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(store, "aws-session.lock"), 0o700))
	restore := failAWSTPMDeletions(t, device)
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})

	require.ErrorIs(t, finishAWSLogin(t, h, cmd), ErrAWSHardwareSessionNotStored)
	notes := awsTPMLoginNotes(t)
	require.Len(t, notes, 1)
	left := notes[0]
	assert.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+left)
	require.True(t, awsTPMKeyExists(t, device, left))

	restore()
	noteEndedAWSLogin(t, left)
	loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "next"))
	assert.False(t, awsTPMKeyExists(t, device, left))
	requireNoAWSTPMLoginsDir(t)
}

// TestAWSLoginKey_Save_ReportsANoteThatCannotBeWrittenAgain has a data directory
// in which no note can be made.
// TestRunAWSLogin_TPMKey_KeyOfAFailedLoginIsDeletedWhileItsProcessRuns fails to
// store the session and then to delete its key. The process of that login is
// this one, so it still runs when the next login deletes the key.
func TestRunAWSLogin_TPMKey_KeyOfAFailedLoginIsDeletedWhileItsProcessRuns(t *testing.T) {
	for _, next := range []string{"tpm", "software"} {
		t.Run("next "+next, func(t *testing.T) {
			device := useAWSTPM(t)
			h := useAWSProvider(t, awstest.NewProvider(t))
			store := filepath.Join(t.TempDir(), "session")
			_, err := openAWSSessionStore(&cobra.Command{}, store)
			require.NoError(t, err)
			require.NoError(t, os.Mkdir(filepath.Join(store, "aws-session.lock"), 0o700))
			restore := failAWSTPMDeletions(t, device)
			cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})
			require.ErrorIs(t, finishAWSLogin(t, h, cmd), ErrAWSHardwareSessionNotStored)
			notes := awsTPMLoginNotes(t)
			require.Len(t, notes, 1)
			require.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+notes[0])
			require.True(t, awsTPMKeyExists(t, device, notes[0]))

			restore()
			cmd, out = awsKeyLoginCmd(t, h, map[string]string{"dpop-key": next, "session-store": filepath.Join(t.TempDir(), "next")})
			require.NoError(t, finishAWSLogin(t, h, cmd))
			assert.NotContains(t, out.String(), "Warning")
			assert.False(t, awsTPMKeyExists(t, device, notes[0]))
			requireNoAWSTPMLoginsDir(t)
		})
	}
}

func TestAWSLoginKey_Save_ReportsANoteThatCannotBeWrittenAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session")
	store, err := openAWSSessionStore(&cobra.Command{}, path)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(path, "aws-session.lock"), 0o700))
	saveErr := store.Save(AWSStoredSession{})
	require.Error(t, saveErr)
	dataDir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "absent"), dataDir))
	login := &awsLoginKey{keys: &awsTPMKeys{dataDir: dataDir, unsaved: "key"}, warnings: io.Discard}

	err = login.save(store, AWSStoredSession{})
	require.ErrorContains(t, err, saveErr.Error())
	require.ErrorIs(t, err, os.ErrExist)
	assert.Equal(t, "key", login.keys.unsaved)
}

// TestRunAWSLogin_TPMKey_ReplacedKeyNotDeletedIsTriedAgain fails to delete the
// key of the replaced session. The next login deletes that key only.
func TestRunAWSLogin_TPMKey_ReplacedKeyNotDeletedIsTriedAgain(t *testing.T) {
	for _, kind := range []string{"tpm", "software"} {
		t.Run("replaced by "+kind, func(t *testing.T) {
			device := useAWSTPM(t)
			h := useAWSProvider(t, awstest.NewProvider(t))
			store := filepath.Join(t.TempDir(), "session")
			replaced := loginWithTPMKey(t, h, store).DPoPKeyRef
			restore := failAWSTPMDeletions(t, device)
			cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": kind, "session-store": store})

			require.NoError(t, finishAWSLogin(t, h, cmd))
			assert.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+replaced)
			require.Equal(t, []string{replaced}, awsTPMLoginNotes(t))
			require.True(t, awsTPMKeyExists(t, device, replaced))

			restore()
			noteEndedAWSLogin(t, replaced)
			loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "next"))
			assert.False(t, awsTPMKeyExists(t, device, replaced))
			requireNoAWSTPMLoginsDir(t)
			stored, err := loadAWSSession(&cobra.Command{}, store)
			require.NoError(t, err)
			require.NotEqual(t, replaced, stored.DPoPKeyRef)
			if kind == "tpm" {
				require.Equal(t, kind, stored.DPoPKeyKind)
				assert.True(t, awsTPMKeyExists(t, device, stored.DPoPKeyRef))
			}
		})
	}
}

// TestRunAWSLogin_TPMKey_ReplacedKeyIsDeletedWithoutANote has a file in the
// place of the directory of notes.
// TestRunAWSLogin_TPMKey_ReplacedKeyIsDeletedWhileItsLoginRuns fails to delete
// the key of the replaced session. The process that replaced it is this one, so
// it still runs when the next login deletes the key.
func TestRunAWSLogin_TPMKey_ReplacedKeyIsDeletedWhileItsLoginRuns(t *testing.T) {
	for _, kinds := range []struct{ replacing, next string }{
		{"tpm", "tpm"},
		{"software", "tpm"},
		{"tpm", "software"},
		{"software", "software"},
	} {
		t.Run("replaced by "+kinds.replacing+", next "+kinds.next, func(t *testing.T) {
			device := useAWSTPM(t)
			h := useAWSProvider(t, awstest.NewProvider(t))
			store := filepath.Join(t.TempDir(), "session")
			replaced := loginWithTPMKey(t, h, store).DPoPKeyRef
			restore := failAWSTPMDeletions(t, device)
			cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": kinds.replacing, "session-store": store})
			require.NoError(t, finishAWSLogin(t, h, cmd))
			require.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+replaced)
			require.True(t, awsTPMKeyExists(t, device, replaced))

			restore()
			next := filepath.Join(t.TempDir(), "next")
			cmd, out = awsKeyLoginCmd(t, h, map[string]string{"dpop-key": kinds.next, "session-store": next})
			require.NoError(t, finishAWSLogin(t, h, cmd))
			assert.NotContains(t, out.String(), "Warning")
			assert.False(t, awsTPMKeyExists(t, device, replaced))
			requireNoAWSTPMLoginsDir(t)
			for _, path := range []string{store, next} {
				stored, err := loadAWSSession(&cobra.Command{}, path)
				require.NoError(t, err)
				if stored.DPoPKeyKind == "tpm" {
					assert.True(t, awsTPMKeyExists(t, device, stored.DPoPKeyRef))
				}
			}
		})
	}
}

func TestRunAWSLogin_TPMKey_ReplacedKeyIsDeletedWithoutANote(t *testing.T) {
	for _, deleted := range []bool{true, false} {
		t.Run("deleted "+strconv.FormatBool(deleted), func(t *testing.T) {
			device := useAWSTPM(t)
			h := useAWSProvider(t, awstest.NewProvider(t))
			store := filepath.Join(t.TempDir(), "session")
			replaced := loginWithTPMKey(t, h, store).DPoPKeyRef
			dataDir, err := resolveDataDir("")
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dataDir, awsTPMLoginsDir), nil, 0o600))
			if !deleted {
				failAWSTPMDeletions(t, device)
			}
			cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software", "session-store": store})

			require.NoError(t, finishAWSLogin(t, h, cmd))
			assert.Equal(t, !deleted, awsTPMKeyExists(t, device, replaced))
			if deleted {
				assert.NotContains(t, out.String(), "Warning")
			} else {
				assert.Contains(t, out.String(), "Warning: failed to delete the DPoP key "+replaced)
			}
		})
	}
}

// TestRunAWSLogin_TPMKey_NoteOfADeletedKeyIsRemoved has the note of a login that
// ended after its key was deleted. loginWithTPMKey refuses a warning.
func TestRunAWSLogin_TPMKey_NoteOfADeletedKeyIsRemoved(t *testing.T) {
	device := useAWSTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	keys, err := newAWSTPMKeys()
	require.NoError(t, err)
	_, name, err := aws.NewTPMKeyHolder(keys).LoginKey(context.Background())
	require.NoError(t, err)
	require.NoError(t, keys.DeleteKey(context.Background(), name))
	require.False(t, awsTPMKeyExists(t, device, name))
	noteEndedAWSLogin(t, name)

	loginWithTPMKey(t, h, filepath.Join(t.TempDir(), "session"))
	requireNoAWSTPMLoginsDir(t)
}

// TestRunAWSBackgroundWorker_TPMKey_ReopensTheKeyFromTheSession restarts the TPM
// between the login and the worker, as a reboot does. Only what is on disk is
// left then: the state of the TPM, its key store and the session.
func TestRunAWSBackgroundWorker_TPMKey_ReopensTheKeyFromTheSession(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", dataDir)
	stateDir := t.TempDir()
	if out, err := exec.Command("swtpm_setup", "--tpm2", "--tpmstate", stateDir, "--overwrite",
		"--pcr-banks", "sha256,sha384").CombinedOutput(); err != nil {
		t.Fatalf("swtpm_setup: %v\n%s", err, out)
	}
	stopTPM := startAWSSwtpm(t, stateDir)
	// The swtpm may answer TPM_RC_RETRY right after it starts.
	provision := func() error {
		device, err := openTPMWithKeyStore(slog.New(slog.NewTextHandler(io.Discard, nil)), dataDir, "")
		if err != nil {
			return err
		}
		if err = device.TPM().Provision(nil); err == nil {
			cfg := xkms.DefaultTPMConfig
			err = xkmstest.EnrollPlatformSRK(device.TPM(), &cfg)
		}
		return errors.Join(err, device.Close())
	}
	var provisionErr error
	require.Eventually(t, func() bool {
		if provisionErr = provision(); provisionErr != nil {
			t.Logf("provision the swtpm: %v", provisionErr)
		}
		return provisionErr == nil
	}, 30*time.Second, 250*time.Millisecond)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	store := filepath.Join(t.TempDir(), "session")
	session := loginWithTPMKey(t, h, store)

	stopTPM()
	require.ErrorIs(t, refreshWithSession(t, session), aws.ErrDPoPKeyUnavailable, "the TPM is off")
	startAWSSwtpm(t, stateDir)

	log := runAWSWorkerForOneRefresh(t, provider, store)

	assert.Contains(t, log, "DPoP key: tpm")
	assert.Contains(t, log, "Credentials refreshed.")
	assert.Equal(t, []string{session.DPoPKeyThumbprint}, provider.Thumbprints())
}

// startAWSSwtpm starts a swtpm on the state in stateDir, serving 127.0.0.1, and
// makes it the TPM of the test. It returns a function that ends it, which the
// cleanup also does. A port that another process takes first ends swtpm, and a
// new pair is picked.
func startAWSSwtpm(t *testing.T, stateDir string) (stop func()) {
	t.Helper()
	for range 8 {
		port := freeAWSSwtpmPorts(t)
		var out bytes.Buffer
		cmd := exec.Command("swtpm", "socket", "--tpm2",
			"--tpmstate", "dir="+stateDir,
			"--server", fmt.Sprintf("type=tcp,port=%d,bindaddr=127.0.0.1", port),
			"--ctrl", fmt.Sprintf("type=tcp,port=%d,bindaddr=127.0.0.1", port+1),
			"--flags", "startup-clear,not-need-init")
		cmd.Stdout, cmd.Stderr = &out, &out
		require.NoError(t, cmd.Start())
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			_ = cmd.Wait()
		}()
		stop := func() {
			_ = cmd.Process.Kill()
			<-exited
		}
		if awsSwtpmListens(cmd.Process.Pid, port, exited) {
			t.Cleanup(stop)
			t.Setenv("TPM_DEVICE_PATH", fmt.Sprintf("tcp://127.0.0.1:%d", port))
			return stop
		}
		stop()
		t.Logf("swtpm did not listen on ports %d and %d:\n%s", port, port+1, out.String())
	}
	t.Fatal("swtpm never served two adjacent loopback ports")
	return nil
}

// freeAWSSwtpmPorts returns a loopback port that was free a moment ago together
// with the next one, which swtpm uses as its platform port.
func freeAWSSwtpmPorts(t *testing.T) int {
	t.Helper()
	for range 64 {
		first, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := first.Addr().(*net.TCPAddr).Port
		second, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port+1))
		if err == nil {
			err = second.Close()
		}
		require.NoError(t, first.Close())
		if err == nil {
			return port
		}
	}
	t.Fatal("no two adjacent free loopback ports")
	return 0
}

// awsSwtpmListens waits until the process pid itself listens on port and the
// next one, so that a port of another process is never taken for swtpm's.
func awsSwtpmListens(pid, port int, exited <-chan struct{}) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		select {
		case <-exited:
			return false
		default:
		}
		if processOwnsListener(pid, port) && processOwnsListener(pid, port+1) {
			return true
		}
	}
	return false
}

// processOwnsListener reports whether pid holds the socket that listens on port
// of 127.0.0.1.
func processOwnsListener(pid, port int) bool {
	table, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	descriptors, err := filepath.Glob(fmt.Sprintf("/proc/%d/fd/*", pid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(table), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "0A" || fields[1] != fmt.Sprintf("0100007F:%04X", port) {
			continue
		}
		for _, descriptor := range descriptors {
			if link, err := os.Readlink(descriptor); err == nil && link == "socket:["+fields[9]+"]" {
				return true
			}
		}
	}
	return false
}

// dpopProbeAttrs names a P-256 signing key as a login would make it.
func dpopProbeAttrs(cn string) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:                 cn,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
}

// TestTPMSimulator_PlatformPCRChangeStopsKeysUnderThePlatformSRK shows what
// guards a key of the SDK's TPM backend. docs/plans/124.md wants a DPoP key
// that survives a firmware or kernel update, which changes PCR 7 or PCR 11.
//
//   - The backend binds each key it makes to the platform policy.
//   - A key without a policy stops as well: the TPM loads it under the Platform
//     SRK, whose own policy covers the same PCRs.
//   - The same key under the Shared SRK, which has no policy, goes on signing,
//     so the cause is the parent and not the changed PCR as such.
func TestTPMSimulator_PlatformPCRChangeStopsKeysUnderThePlatformSRK(t *testing.T) {
	for _, pcr := range []int{7, 11} {
		t.Run(fmt.Sprintf("PCR%d", pcr), func(t *testing.T) {
			useTPMSimulator(t)
			ctx := context.Background()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			opened, err := openTPMWithKeyStore(logger, t.TempDir(), "")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, opened.Close()) })
			tpm := opened.TPM()
			require.NoError(t, tpm.Provision(nil))
			cfg := xkms.DefaultTPMConfig
			require.NoError(t, xkmstest.EnrollPlatformSRK(tpm, &cfg))
			openBackend := func() *xkms.TPM2Backend {
				backend, err := xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
					TPM:        tpm,
					KeyBackend: opened.Keys(),
					Logger:     logger,
				})
				require.NoError(t, err)
				return backend
			}

			_, err = openBackend().GenerateKey(ctx, dpopProbeAttrs("backend-key"))
			require.NoError(t, err)
			platformSRK, err := tpm.PlatformSRKAttributes()
			require.NoError(t, err)
			sharedSRK, err := tpm.SSRKAttributes()
			require.NoError(t, err)
			withoutPolicy := func(cn string, parent *xkms.KeyAttributes) *xkms.KeyAttributes {
				attrs := dpopProbeAttrs(cn)
				attrs.StoreType = xkms.StoreTPM2
				attrs.Parent = parent
				return attrs
			}
			underPlatformSRK := withoutPolicy("no-policy-platform-srk", platformSRK)
			underSharedSRK := withoutPolicy("no-policy-shared-srk", sharedSRK)
			for _, attrs := range []*xkms.KeyAttributes{underPlatformSRK, underSharedSRK} {
				_, err = tpm.CreateECDSA(attrs, opened.Keys(), false)
				require.NoError(t, err)
			}

			digest := sha256.Sum256([]byte("signing input"))
			signBackendKey := func() error {
				signer, err := openBackend().Signer(ctx, dpopProbeAttrs("backend-key"))
				if err != nil {
					return err
				}
				_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
				return err
			}
			sign := func(attrs *xkms.KeyAttributes) error {
				_, err := tpm.Sign(rand.Reader, digest[:], &xkms.TPMSignerOpts{
					KeyAttributes: attrs,
					Backend:       opened.Keys(),
				})
				return err
			}

			require.NoError(t, signBackendKey())
			require.NoError(t, sign(underPlatformSRK))
			require.NoError(t, sign(underSharedSRK))

			require.NoError(t, tpm.ExtendPCR(pcr, cfg.PlatformPCRBank, []byte("an update")))

			require.ErrorContains(t, signBackendKey(), "TPM_RC_POLICY_FAIL")
			require.ErrorContains(t, sign(underPlatformSRK), "TPM_RC_POLICY_FAIL")
			require.NoError(t, sign(underSharedSRK))
		})
	}
}
