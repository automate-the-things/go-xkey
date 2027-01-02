package gui

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wailsapp/wails/v2/pkg/options"
	"golang.org/x/crypto/ssh"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/sshstore"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// TestApp_InitializeSSHServices_UnopenableStoreDisablesSSH verifies that an
// SSH store that cannot be opened leaves SSH unavailable instead of half
// wired.
func TestApp_InitializeSSHServices_UnopenableStoreDisablesSSH(t *testing.T) {
	app := newWiredApp(t)
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	app.initializeSSHServices(notADir, nil)

	_, err := app.sshService.ListKeys()
	assert.ErrorIs(t, err, services.ErrSSHUnavailable)
}

// TestApp_SSHKeysMintOnXKMSBackends verifies that SSH keys are minted on the
// xkms backend the user picks, and that a backend xkms does not have is
// refused without storing a key.
func TestApp_SSHKeysMintOnXKMSBackends(t *testing.T) {
	app := newPIVReadyApp(t)

	key, err := app.sshService.GenerateKey(services.SSHGenerateParams{Name: "laptop", Backend: "software"})
	require.NoError(t, err)
	require.NotNil(t, key)

	_, err = app.sshService.GenerateKey(services.SSHGenerateParams{Name: "ghost", Backend: "no-such-backend"})
	require.Error(t, err)

	keys, err := app.sshService.ListKeys()
	require.NoError(t, err)
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k.Name)
	}
	assert.Equal(t, []string{"laptop"}, names)
}

// newSSHPublicKey returns the authorized_keys line of a new key and its
// fingerprint.
func newSSHPublicKey(t *testing.T) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, ssh.KeyAlgoED25519, key.Type())
	return string(ssh.MarshalAuthorizedKey(key)), ssh.FingerprintSHA256(key)
}

// pinHostKey pins a host key in the SSH store of app, as a connection does,
// and returns its fingerprint.
func pinHostKey(t *testing.T, app *App, host string) string {
	t.Helper()
	kind, err := app.storageEngineKind()
	require.NoError(t, err)
	backend, err := sshstore.ResolveBackend(app.dataDir, kind, app.barrierService.GetBackend())
	require.NoError(t, err)
	kv, err := xkmssdk.NewKVStoreAdapter(backend)
	require.NoError(t, err)
	stores, err := sshclient.NewStores(xkmssdk.NewStoreDAOFactory(kv))
	require.NoError(t, err)
	client, err := sshclient.NewEmbedded(sshclient.EmbeddedOptions{Stores: stores})
	require.NoError(t, err)

	line, fingerprint := newSSHPublicKey(t)
	require.NoError(t, client.KnownHosts().Add(context.Background(), sshclient.AddKnownHostRequest{
		Scope: "user", Owner: "local", Host: host,
		Fingerprint: fingerprint, Algorithm: ssh.KeyAlgoED25519, PublicKey: line, Source: "test",
	}))
	return fingerprint
}

// TestApp_BindsSSHPinAndAuthorizedKeyServices proves the window can call the
// host key and authorized key services: both are bound, give an error until the
// barrier opens, work on the SSH store of the app after it, record each change
// in the audit store of the app, and give an error again once it is sealed.
func TestApp_BindsSSHPinAndAuthorizedKeyServices(t *testing.T) {
	app := newWiredApp(t)
	t.Cleanup(xkmssdk.Reset)
	resetPIVManager(t)

	var hostKeys *services.SSHHostKeyService
	var authorizedKeys *services.SSHAuthorizedKeyService
	app.runWails = func(opts *options.App) error {
		for _, bound := range opts.Bind {
			switch svc := bound.(type) {
			case *services.SSHHostKeyService:
				hostKeys = svc
			case *services.SSHAuthorizedKeyService:
				authorizedKeys = svc
			}
		}
		return nil
	}
	require.NoError(t, app.Run())
	require.NotNil(t, hostKeys, "the host key service must be bound to the window")
	require.NotNil(t, authorizedKeys, "the authorized key service must be bound to the window")

	_, err := hostKeys.ListHostKeys()
	require.ErrorIs(t, err, services.ErrSSHUnavailable)
	_, err = authorizedKeys.ListAuthorizedKeys()
	require.ErrorIs(t, err, services.ErrSSHUnavailable)

	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))
	require.NoError(t, app.PostBarrierUnseal())

	hostFingerprint := pinHostKey(t, app, "bastion.example.com")
	pins, err := hostKeys.ListHostKeys()
	require.NoError(t, err)
	require.Len(t, pins, 1)
	assert.Equal(t, hostFingerprint, pins[0].Fingerprint)
	require.NoError(t, hostKeys.RemoveHostKey("bastion.example.com"))

	line, fingerprint := newSSHPublicKey(t)
	require.NoError(t, authorizedKeys.AddAuthorizedKey("ci-runner", line))
	entries, err := authorizedKeys.ListAuthorizedKeys()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, fingerprint, entries[0].Fingerprint)
	require.NoError(t, authorizedKeys.RemoveAuthorizedKey("ci-runner"))

	recorded, err := app.auditStore.Query(audit.QueryFilter{})
	require.NoError(t, err)
	changes := map[string]int{}
	for _, e := range recorded {
		if e.KeyID == "bastion.example.com" || e.KeyID == "ci-runner" {
			assert.True(t, e.Success)
			changes[e.KeyID+" "+string(e.Operation)]++
		}
	}
	assert.Equal(t, map[string]int{
		"bastion.example.com " + string(audit.OpKeyDeleted): 1,
		"ci-runner " + string(audit.OpKeyCreated):           1,
		"ci-runner " + string(audit.OpKeyDeleted):           1,
	}, changes)

	// The audit store is behind the barrier, so the seal can return the error
	// of its own audit entry. The state of the barrier is what counts here.
	sealErr := app.barrierService.Seal()
	require.True(t, app.barrierService.IsSealed(), "seal: %v", sealErr)
	_, err = hostKeys.ListHostKeys()
	require.Error(t, err)
	_, err = authorizedKeys.ListAuthorizedKeys()
	require.Error(t, err)
}
