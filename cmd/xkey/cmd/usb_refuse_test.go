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

package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

const usbTCPRoute = "a server URL of one of grpc://, grpcs://, http://, https://, mcp://, mcps://, quic://, unix://"

// errServerContact is what the stand-ins of forbidServerContact return.
var errServerContact = errors.New("the command went on to its server")

// usbOwnAddressRuns are the commands with a server address of their own, each
// with arguments that give it a usb URL.
var usbOwnAddressRuns = map[string][]string{
	"auth login":            {"--server", "usb://"},
	"auth logout":           {"--server", "usb://"},
	"auth refresh":          {"--server", "usb://"},
	"auth register":         {"--server", "usb://"},
	"auth status":           {"--server", "usb://"},
	"auth token":            {"--server", "usb://"},
	"cert request":          {"--server", "usb://", "--cn", "test"},
	"device connect":        {"usb://"},
	"device enroll":         {"--server", "usb://"},
	"trust fetch":           {"usb://"},
	"trust import-platform": {"usb://"},
}

// usbHostPortRuns are the commands that take host:port in place of a URL, each
// with the arguments before the address.
var usbHostPortRuns = map[string][]string{
	"device connect":        {},
	"device enroll":         {"--code", "unsupported", "--server"},
	"trust import-platform": {},
}

// usbPhoneBridgeVerbs read xkmsd.address for the bridge of the phone.
// dialXKMSd refuses a usb URL there, when the bridge is on
// (TestUSBRefusal_PhoneBridge).
var usbPhoneBridgeVerbs = []string{"device listen", "device relay", "device share", "fido2", "fido2 start"}

// usbNoAddressVerbs read no server address.
var usbNoAddressVerbs = map[string]string{ // group: commands
	"":                    "secret-service touch unlock version",
	"acme":                "endorse enroll renew revoke",
	"acme account":        "deactivate register update",
	"agent":               "status stop",
	"app-access":          "disable enable status",
	"backup":              "contents create from-device list restore to-device",
	"barrier":             "init seal status unseal",
	"browser":             "launch",
	"cert":                "export show",
	"config":              "init path show",
	"device":              "attest attest-device device-info import list pair scan status sync sync-pull sync-push sync-status unpair",
	"device share-policy": "list remove set",
	"extension":           "host install pair-status serve status uninstall unpair",
	"fido2":               "change-so-pin init-token status",
	"fido2 policy":        "delete get list set",
	"fido2 profile":       "set show",
	"git-signing":         "disable status",
	"luks2":               "import-data lock migrate seal unseal wipe",
	"oath":                "add generate list pull push remove scan sync",
	"oidc":                "aws status stop",
	"password":            "type",
	"pin":                 "change-so change-user reset-lockout set-so set-user status verify",
	"piv":                 "csr delete export generate import list phone-generate phone-list phone-pull-cert phone-push-cert show status store",
	"share":               "delete list request",
	"ssh local":           "hosts keys",
	"ssh profile":         "add list mv remove",
	"ssh sessions":        "list remove",
	"tpm":                 "clear info install pcrs provision quote status",
	"tpm ek":              "backup export restore show",
	"tpm iak":             "create csr export show",
	"tpm idevid":          "create csr export show",
	"tpm idevid cert":     "import",
	"tpm idevid csr":      "export",
	"tpm lak":             "create show",
	"tpm lak cert":        "export import",
	"tpm srk":             "enroll",
	"uhid":                "setup",
	"usb":                 "create status update",
	"usb device":          "start status stop",
}

// usbBLEOnlyVerbs exist only in a build with the ble tag.
var usbBLEOnlyVerbs = []string{"device attest-device", "device enroll-phone"}

// forbidServerContact makes every way to a server fail the test.
func forbidServerContact(t *testing.T) {
	t.Helper()
	probe, auth, password, seal := probeServerID, authClientFactory, passwordClientFactory, clientFactory
	ota, oidc, policy := otaImageClientFactory, oidcServerClientFactory, tpmPolicySessionFactory
	attestation, enroll, agent := connectAttestationCA, deviceEnrollCAFactory, newCLIAgentServiceFunc
	t.Cleanup(func() {
		probeServerID, authClientFactory, passwordClientFactory, clientFactory = probe, auth, password, seal
		otaImageClientFactory, oidcServerClientFactory, tpmPolicySessionFactory = ota, oidc, policy
		connectAttestationCA, deviceEnrollCAFactory, newCLIAgentServiceFunc = attestation, enroll, agent
	})
	reached := func(what string) error {
		t.Errorf("%s was called", what)
		return errServerContact
	}

	probeServerID = func(context.Context, string, *tls.Config) (string, error) {
		return "", reached("probeServerID")
	}
	authClientFactory = func(authClientConfig) (AuthClientService, error) {
		return nil, reached("authClientFactory")
	}
	passwordClientFactory = func() (PasswordStoreClientService, error) {
		return nil, reached("passwordClientFactory")
	}
	clientFactory = func() (SealStoreService, error) {
		return nil, reached("clientFactory")
	}
	otaImageClientFactory = func(*cobra.Command) (transport.Client, error) {
		return nil, reached("otaImageClientFactory")
	}
	oidcServerClientFactory = func(*cobra.Command) (transport.Client, error) {
		return nil, reached("oidcServerClientFactory")
	}
	tpmPolicySessionFactory = func(*cobra.Command) (*tpmPolicySession, error) {
		return nil, reached("tpmPolicySessionFactory")
	}
	connectAttestationCA = func(*cobra.Command) (attestationCA, error) {
		return nil, reached("connectAttestationCA")
	}
	deviceEnrollCAFactory = func(string, int) (deviceEnrollCA, error) {
		return nil, reached("deviceEnrollCAFactory")
	}
	newCLIAgentServiceFunc = func(*cobra.Command) (*services.AgentService, func(), error) {
		return nil, nil, reached("newCLIAgentServiceFunc")
	}
}

// isolateUSBRefusal gives the test a home of its own, no server address and no
// way to a server.
func isolateUSBRefusal(t *testing.T) {
	t.Helper()
	home := isolateProvisionEnv(t)
	t.Setenv(xhome.EnvHome, home)
	t.Setenv("TPM_DEVICE_PATH", filepath.Join(t.TempDir(), "tpmrm0"))
	isolateFIDO2ConfigDir(t)
	isolateXKMSdEndpoint(t)
	forbidServerContact(t)
}

// storeServerLogin stores a login, so the token step asks the server who it is.
func storeServerLogin(t *testing.T) {
	t.Helper()
	storeLogin(t, &tokenstore.TokenEntry{
		ServerURL: "https://login.example:1", ServerID: "server-1", ServerName: "login.example",
		Token: "stored.jwt", ExpiresAt: time.Now().Add(time.Hour),
	})
}

// commandForVerb returns the command at a path below the root command, or nil.
func commandForVerb(verb string) *cobra.Command {
	var found *cobra.Command
	walkCommands(RootCmd, func(cmd *cobra.Command) {
		if usbVerb(cmd) == verb {
			found = cmd
		}
	})
	return found
}

// runnableVerbs returns the path of every command that runs something. The
// help and completion commands of cobra are left out.
func runnableVerbs() []string {
	var verbs []string
	walkCommands(RootCmd, func(cmd *cobra.Command) {
		verb := usbVerb(cmd)
		if !cmd.Runnable() || verb == "" || verb == "help" || strings.HasPrefix(verb+" ", "completion ") ||
			strings.HasPrefix(verb, cobra.ShellCompRequestCmd) {
			return
		}
		verbs = append(verbs, verb)
	})
	return verbs
}

// argumentsFor returns as many arguments as cmd wants.
func argumentsFor(t *testing.T, cmd *cobra.Command) []string {
	t.Helper()
	for count := range 5 {
		args := slices.Repeat([]string{"1"}, count)
		if cmd.ValidateArgs(args) == nil {
			return args
		}
	}
	t.Fatalf("%s takes none of 0 to 4 arguments", cmd.CommandPath())
	return nil
}

// requireUSBRefusal checks that err is the refusal of verb with route, once,
// and that its text does not show the URL.
func requireUSBRefusal(t *testing.T, err error, verb, route string) {
	t.Helper()
	require.ErrorIs(t, err, ErrXKMSdUSBNotCarried)
	var refusal *USBRefusalError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, verb, refusal.Command)
	assert.Equal(t, route, refusal.Route)
	assert.Contains(t, err.Error(), route)
}

// usbRouteOf returns the route the refusal of verb names.
func usbRouteOf(verb string) string {
	if verb == "device enroll-phone" {
		return "the phone over Bluetooth (xkey device) with " + usbTCPRoute
	}
	return usbTCPRoute
}

func TestUSBRefusal_EveryRefusedVerb(t *testing.T) {
	for verb := range usbRefusedSharedVerbs {
		t.Run("shared address/"+verb, func(t *testing.T) {
			cmd := commandForVerb(verb)
			if cmd == nil && slices.Contains(usbBLEOnlyVerbs, verb) {
				return // TestRefuseUSBURL_PhoneRoute checks it without the command.
			}
			require.NotNil(t, cmd, "no such command")
			isolateUSBRefusal(t)
			t.Setenv(envXKMSdURL, "usb://")

			args := argumentsFor(t, cmd)
			if verb == "ssh connect" || verb == "ssh console" {
				args = []string{"127.0.0.1", "--key", "k"} // Without a key they use no server.
			}
			err := executeRoot(t, append(strings.Fields(verb), args...)...)
			requireUSBRefusal(t, err, verb, usbRouteOf(verb))
		})
	}
	for verb, args := range usbOwnAddressRuns {
		t.Run("own address/"+verb, func(t *testing.T) {
			isolateUSBRefusal(t)
			route := usbTCPRoute
			if usbHostPortRuns[verb] != nil {
				route = "a host:port address"
			}

			err := executeRoot(t, append(strings.Fields(verb), args...)...)
			requireUSBRefusal(t, err, verb, route)
		})
	}
}

func TestUSBRefusal_TableCoversCommandTree(t *testing.T) {
	kinds := map[string][]string{}
	put := func(kind, verb string) { kinds[verb] = append(kinds[verb], kind) }
	for verb := range usbCarriedVerbs {
		put("carried", verb)
	}
	for verb := range usbRefusedSharedVerbs {
		put("refused", verb)
	}
	for verb := range usbOwnAddressRuns {
		if !usbRefusedSharedVerbs[verb] {
			put("refused with its own address", verb)
		}
	}
	for _, verb := range usbPhoneBridgeVerbs {
		put("phone bridge", verb)
	}
	for group, verbs := range usbNoAddressVerbs {
		for _, verb := range strings.Fields(verbs) {
			put("no address", strings.TrimSpace(group+" "+verb))
		}
	}

	for _, verb := range runnableVerbs() {
		assert.Len(t, kinds[verb], 1, "%s must be of one kind, has %v", verb, kinds[verb])
	}
	for verb := range kinds {
		if !slices.Contains(usbBLEOnlyVerbs, verb) {
			assert.NotNil(t, commandForVerb(verb), "%s is no command", verb)
		}
	}
}

func TestUSBRefusal_EverySource(t *testing.T) {
	tests := []struct {
		name   string
		set    func(t *testing.T)
		config string
		args   []string
	}{
		{name: "flag", args: []string{"--xkmsd-url", "usb://"}},
		{name: "flag in upper case with space", args: []string{"--xkmsd-url", " USB://1:4 "}},
		{name: "flag with a malformed URL", args: []string{"--xkmsd-url", "usb:nonsense"}},
		{name: "XKMSD_URL", set: func(t *testing.T) { t.Setenv("XKMSD_URL", "usb://") }},
		{name: "XKEY_XKMSD_URL", set: func(t *testing.T) { t.Setenv("XKEY_XKMSD_URL", "usb://") }},
		{name: "viper key", set: func(*testing.T) { viper.Set(cfgKeyXKMSdURL, "usb://") }},
		{name: "xkmsd.address", config: "xkmsd:\n  address: usb://\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateUSBRefusal(t)
			if tt.set != nil {
				tt.set(t)
			}
			args := append([]string{"ca", "info"}, tt.args...)
			if tt.config != "" {
				path := filepath.Join(t.TempDir(), "xkey.yaml")
				require.NoError(t, os.WriteFile(path, []byte(tt.config), 0o600))
				args = append(args, "--config", path)
			}

			err := executeRoot(t, args...)
			requireUSBRefusal(t, err, "ca info", usbTCPRoute)
			assert.NotContains(t, err.Error(), "1:4")
			assert.NotContains(t, err.Error(), "nonsense")
		})
	}
}

// TestUSBRefusal_BeforeTokenProbe has a stored login, for which the token step
// asks the server who it is.
func TestUSBRefusal_BeforeTokenProbe(t *testing.T) {
	setup := func(t *testing.T) *cobra.Command {
		isolateUSBRefusal(t)
		storeServerLogin(t)
		cmd := commandForVerb("ca info")
		require.NotNil(t, cmd)
		return cmd
	}

	t.Run("command", func(t *testing.T) {
		setup(t)
		t.Setenv(envXKMSdURL, "usb://")
		requireUSBRefusal(t, executeRoot(t, "ca", "info"), "ca info", usbTCPRoute)
	})
	t.Run("endpoint", func(t *testing.T) {
		cmd := setup(t)
		t.Setenv(envXKMSdURL, "usb://")
		_, err := resolveXKMSdEndpointContext(t.Context(), cmd)
		requireUSBRefusal(t, err, "ca info", usbTCPRoute)
	})
	t.Run("endpoint without a command", func(t *testing.T) {
		setup(t)
		t.Setenv(envXKMSdURL, "usb://")
		_, err := resolveXKMSdEndpointContext(t.Context(), nil)
		requireUSBRefusal(t, err, "", usbTCPRoute)
	})
	t.Run("the login leads to the probe", func(t *testing.T) {
		cmd := setup(t)
		probed := false
		probeServerID = func(context.Context, string, *tls.Config) (string, error) {
			probed = true
			return "", errServerContact
		}
		t.Setenv(envXKMSdURL, "https://127.0.0.1:1")
		_, err := resolveXKMSdEndpointContext(t.Context(), cmd)
		require.ErrorIs(t, err, errServerContact)
		assert.True(t, probed)
	})
}

func TestUSBRefusal_SSHServerFlag(t *testing.T) {
	t.Run("the flag has a usb URL", func(t *testing.T) {
		isolateUSBRefusal(t)
		storeServerLogin(t)
		t.Setenv(envXKMSdURL, "https://127.0.0.1:1")

		err := executeRoot(t, "ssh", "keys", "list", "--server", " usb://1:4")
		requireUSBRefusal(t, err, "ssh keys list", usbTCPRoute)
	})
	t.Run("the endpoint checks the flag too", func(t *testing.T) {
		isolateUSBRefusal(t)
		storeServerLogin(t)
		store := gitSigningStoreCmd(t.Context())
		require.NoError(t, store.Flags().Set("server", "usb://"))

		_, _, err := sshServerEndpoint(store)
		requireUSBRefusal(t, err, "", usbTCPRoute)
	})
	t.Run("the flag wins over a shared usb URL", func(t *testing.T) {
		isolateUSBRefusal(t)
		t.Setenv(envXKMSdURL, "usb://")

		err := executeRoot(t, "ssh", "keys", "list", "--server", "http://127.0.0.1:1")
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrXKMSdUSBNotCarried)
	})
	t.Run("--local reads no server address", func(t *testing.T) {
		isolateUSBRefusal(t)
		t.Setenv(envXKMSdURL, "usb://")

		assert.NoError(t, executeRoot(t, "ssh", "keys", "list", "--local"))
	})
}

// TestUSBRefusal_SSHSessionKeySource has the ways to a local identity, which
// needs no server, and the ways to a key of the server. A stored login makes
// the token step contact the server.
func TestUSBRefusal_SSHSessionKeySource(t *testing.T) {
	setup := func(t *testing.T) {
		isolateUSBRefusal(t)
		storeServerLogin(t)
		t.Setenv("SSH_AUTH_SOCK", "")
		add := []string{"ssh", "profile", "add", "--host", "127.0.0.1", "--key", "k", "--name"}
		require.NoError(t, executeRoot(t, slices.Concat(add, []string{"server-profile"})...))
		require.NoError(t, executeRoot(t, slices.Concat(add, []string{"local-profile", "--key-source", "local"})...))
	}
	tests := []struct {
		name    string
		shared  string
		args    []string
		refused bool
	}{
		{name: "--identity", shared: "usb://", args: []string{"127.0.0.1", "--key", "k", "--identity", "/no/such/key"}},
		{name: "--local", shared: "usb://", args: []string{"127.0.0.1", "--key", "k", "--local"}},
		{name: "profile with a local key", shared: "usb://", args: []string{"local-profile"}},
		{name: "no key", shared: "usb://", args: []string{"127.0.0.1"}},
		{name: "--key", shared: "usb://", args: []string{"127.0.0.1", "--key", "k"}, refused: true},
		{name: "profile with a server key", shared: "usb://", args: []string{"server-profile"}, refused: true},
		{name: "--server", args: []string{"127.0.0.1", "--key", "k", "--server", "usb://"}, refused: true},
	}
	for _, tt := range tests {
		t.Run("ssh connect/"+tt.name, func(t *testing.T) {
			setup(t)
			t.Setenv(envXKMSdURL, tt.shared)
			runs := recordSSHClientRuns(t)

			err := executeRoot(t, append([]string{"ssh", "connect"}, tt.args...)...)
			if tt.refused {
				requireUSBRefusal(t, err, "ssh connect", usbTCPRoute)
				assert.Empty(t, *runs)
				return
			}
			require.NoError(t, err)
			assert.Len(t, *runs, 1)
		})
		t.Run("ssh console/"+tt.name, func(t *testing.T) {
			setup(t)
			t.Setenv(envXKMSdURL, tt.shared)

			err := executeRoot(t, append([]string{"ssh", "console"}, tt.args...)...)
			if tt.refused {
				requireUSBRefusal(t, err, "ssh console", usbTCPRoute)
				return
			}
			var noIdentity *sshsdk.NoUsableLocalIdentityError
			require.ErrorAs(t, err, &noIdentity, "the command looks for a local identity")
		})
	}
}

// TestUSBRefusal_GitSigningEnable has the flags of git-signing enable that
// decide which store holds the key. Its --local is the repository.
func TestUSBRefusal_GitSigningEnable(t *testing.T) {
	tests := []struct {
		name    string
		shared  string
		args    []string
		refused bool
	}{
		{name: "--local is not the local store", shared: "usb://", args: []string{"--local"}, refused: true},
		{name: "--global", shared: "usb://", args: []string{"--global"}, refused: true},
		{name: "--server", args: []string{"--server", " usb://1:4"}, refused: true},
		{name: "--server wins over --local-store", args: []string{"--server", "usb://", "--local-store"}, refused: true},
		{name: "--server wins over the shared address", shared: "usb://", args: []string{"--server", "http://127.0.0.1:1"}},
		{name: "--local-store reads no server address", shared: "usb://", args: []string{"--local-store"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateUSBRefusal(t)
			t.Setenv(envXKMSdURL, tt.shared)

			err := executeRoot(t, append([]string{"git-signing", "enable", "--key", "none", "--dry-run"}, tt.args...)...)
			if tt.refused {
				requireUSBRefusal(t, err, "git-signing enable", usbTCPRoute)
				return
			}
			require.Error(t, err, "there is no such key")
			assert.NotErrorIs(t, err, ErrXKMSdUSBNotCarried)
		})
	}
}

// TestUSBRefusal_TrustFetchBeforeFetch has a server with a valid bundle and the
// pin of that server, so that only the refusal keeps the command from it.
func TestUSBRefusal_TrustFetchBeforeFetch(t *testing.T) {
	_, bundle := makeFetchCA(t)
	for name, shared := range map[string]string{"usb address": "usb://", "no shared address": ""} {
		t.Run(name, func(t *testing.T) {
			isolateUSBRefusal(t)
			configureTrustStorePath(t)
			srv, requests := startCountingFetchServer(t, bundle)
			t.Setenv(envXKMSdURL, shared)

			err := executeRoot(t, "trust", "fetch", srv.URL+xkms.TrustFetcherDefaultBundlePath,
				"--spki-pin", tlsServerPin(t, srv))
			if shared == "" {
				require.NoError(t, err)
				assert.Equal(t, int32(1), requests.Load())
				return
			}
			requireUSBRefusal(t, err, "trust fetch", usbTCPRoute)
			assert.Zero(t, requests.Load(), "the server got a request")
		})
	}
}

func TestUSBRefusal_AccessMode(t *testing.T) {
	isolateUSBRefusal(t)
	t.Setenv(envXKMSdURL, "usb://")
	cmd := commandForVerb("password access-mode")
	require.NotNil(t, cmd)
	resetCommandFlagsForTest(t, RootCmd)
	require.NoError(t, cmd.Flags().Set("mode", AccessModeSessionBased))

	var err error
	shown := capturedErrors(t, cmd, func() { err = runPasswordAccessMode(cmd, nil) })
	requireUSBRefusal(t, err, "password access-mode", usbTCPRoute)
	assert.Empty(t, shown, "the command asked for something")
}

// TestUSBRefusal_HostPort has a host with the name usb. Each command stops at
// its next check, before it contacts that host.
func TestUSBRefusal_HostPort(t *testing.T) {
	next := map[string]error{
		"device connect":        ErrAgentConnectFailed,
		"device enroll":         ErrDeviceEnrollCodeUnsupported,
		"trust import-platform": ErrTrustFetchInvalidArgs, // no --spki-pin
	}
	for verb, args := range usbHostPortRuns {
		run := func(t *testing.T, address string) error {
			isolateUSBRefusal(t)
			return executeRoot(t, slices.Concat(strings.Fields(verb), args, []string{address})...)
		}
		for _, address := range []string{"usb:9443", "USB:1"} {
			t.Run(verb+"/"+address, func(t *testing.T) {
				err := run(t, address)
				require.ErrorIs(t, err, next[verb])
				assert.NotErrorIs(t, err, ErrXKMSdUSBNotCarried)
			})
		}
		for _, address := range []string{"usb:", "usb:/", "usb://", "usb://9443", "usb://1:4", "usb:99999", "usb:serial"} {
			t.Run(verb+"/"+address, func(t *testing.T) {
				requireUSBRefusal(t, run(t, address), verb, "a host:port address")
			})
		}
	}
	t.Run("trust import-platform/with a scheme and a slash", func(t *testing.T) {
		isolateUSBRefusal(t)
		err := executeRoot(t, "trust", "import-platform", "https://usb:9443/")
		require.ErrorIs(t, err, ErrTrustFetchInvalidArgs)
		assert.NotErrorIs(t, err, ErrXKMSdUSBNotCarried)
	})
}

// TestUSBRefusal_OIDCImportLocal names a token file that does not exist: a
// command that reads it first returns the file error.
func TestUSBRefusal_OIDCImportLocal(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "auth.json")
	for name, args := range map[string][]string{"with --local": {"--local"}, "without": nil} {
		t.Run(name, func(t *testing.T) {
			isolateUSBRefusal(t)
			t.Setenv(envXKMSdURL, "usb://")

			err := executeRoot(t, append([]string{"oidc", "import", "codex", "--codex-auth", missing}, args...)...)
			requireUSBRefusal(t, err, "oidc import", usbTCPRoute)
			assert.NotErrorIs(t, err, os.ErrNotExist)
		})
	}
}

// TestUSBRefusal_PhoneBridge has the shared dial and the bridge of device
// listen and device relay. The ble build has the other users of the dial:
// TestUSBRefusal_PhoneBridgeUsers.
func TestUSBRefusal_PhoneBridge(t *testing.T) {
	t.Run("dialXKMSd", func(t *testing.T) {
		requireBridgeRefusesUSB(t, func(logger *slog.Logger) error {
			_, err := dialXKMSd(loadXKMSdBridgeConfig(), logger)
			return err
		})
	})
	t.Run("device listen and relay", func(t *testing.T) {
		requireBridgeRefusesUSB(t, listenBridgeError)
	})
	t.Run("bridge not enabled", func(t *testing.T) {
		requireBridgeOffIgnoresUSB(t, listenBridgeError)
	})
}

// listenBridgeError connects the bridge of device listen and device relay.
func listenBridgeError(logger *slog.Logger) error {
	_, _, _, err := connectListenBridge(&cobra.Command{}, logger, testListenDevice, nil, nil, nil)
	return err
}

// requireBridgeRefusesUSB asserts that run refuses a usb xkmsd.address
// before the log line of a dial.
func requireBridgeRefusesUSB(t *testing.T, run func(logger *slog.Logger) error) {
	t.Helper()
	for _, address := range []string{"usb://", " USB://1:4", "usb://serial/abc"} {
		t.Run(address, func(t *testing.T) {
			isolateUSBRefusal(t)
			resetViperForTest(t)
			viper.Set("xkmsd.enabled", true)
			viper.Set("xkmsd.address", address)
			log := &bytes.Buffer{}

			err := run(slog.New(slog.NewTextHandler(log, nil)))
			requireUSBRefusal(t, err, "", "a Unix socket path in xkmsd.address")
			assert.NotErrorIs(t, err, ErrXKMSdConnectionFailed)
			assert.Empty(t, log.String())
		})
	}
}

// requireBridgeOffIgnoresUSB asserts that run does not refuse a usb
// xkmsd.address when the bridge is not enabled.
func requireBridgeOffIgnoresUSB(t *testing.T, run func(logger *slog.Logger) error) {
	t.Helper()
	isolateUSBRefusal(t)
	resetViperForTest(t)
	viper.Set("xkmsd.enabled", false)
	viper.Set("xkmsd.address", "usb://")

	assert.NoError(t, run(discardLogger()))
}

func TestRefuseUSBURL_PhoneRoute(t *testing.T) {
	root := &cobra.Command{Use: "xkey"}
	device := &cobra.Command{Use: "device"}
	enroll := &cobra.Command{Use: "enroll-phone"}
	root.AddCommand(device)
	device.AddCommand(enroll)

	requireUSBRefusal(t, refuseUSBURL(enroll, "usb://"), "device enroll-phone", usbRouteOf("device enroll-phone"))
	assert.NoError(t, refuseUSBURL(enroll, "https://127.0.0.1:1"))
}

func TestRefuseUSBURL_CarriedVerbsReachTheSchemeTable(t *testing.T) {
	for verb := range usbCarriedVerbs {
		t.Run(verb, func(t *testing.T) {
			isolateUSBRefusal(t)
			t.Setenv(envXKMSdURL, "usb://1:4")
			cmd := commandForVerb(verb)
			require.NotNil(t, cmd)

			require.NoError(t, refuseSharedUSBURL(cmd))
			endpoint, err := resolveXKMSdEndpointContext(t.Context(), cmd)
			require.NoError(t, err)
			_, err = endpoint.Client()
			require.ErrorIs(t, err, ErrXKMSdUnsupportedScheme)
		})
	}
}

func TestUSBRefusal_VerbWithoutAddressRuns(t *testing.T) {
	isolateUSBRefusal(t)
	t.Setenv(envXKMSdURL, "usb://")
	assert.NoError(t, executeRoot(t, "version"))
}

// TestPasswordLocalVerbs_IgnoreOtherSchemes runs the verbs on the store of the
// home, with a server address that no server listens on.
func TestPasswordLocalVerbs_IgnoreOtherSchemes(t *testing.T) {
	isolateUSBRefusal(t)
	t.Setenv(envXKMSdURL, "grpc://127.0.0.1:1")
	t.Setenv(passwordValueSource.envVar, "")
	storePath, err := passwordStorePath(passwordAddCmd)
	require.NoError(t, err)

	run := func(args ...string) string {
		var out bytes.Buffer
		RootCmd.SetOut(&out)
		require.NoError(t, executeRoot(t, args...))
		return out.String()
	}

	run("password", "add", "--name", "DatabaseProd", "--generate")
	entries := storedPasswords(t, storePath)
	require.Len(t, entries, 1)
	assert.Equal(t, "DatabaseProd", entries[0].Name)

	assert.Contains(t, run("password", "list"), "DatabaseProd")
	assert.Contains(t, run("password", "get", "DatabaseProd"), entries[0].Password)
	run("password", "remove", "DatabaseProd", "--force")
	assert.Empty(t, storedPasswords(t, storePath))
}
