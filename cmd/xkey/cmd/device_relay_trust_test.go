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

package cmd

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

// Round 4 finding: the relay verifies the sealed policy once at startup --
// here with the SO PIN from --so-pin-stdin and a home config whose policy
// section differs from the sealed XDG one -- and its live attestation must
// use that verified policy. Re-reading GetConfig() and XKEY_SO_PIN (unset
// under --so-pin-stdin) refuses every phone of a relay that started; the
// session trust loader the relay passes accepts it with the sealed
// allow-list.
func TestRelayLiveAttestation_UsesThePolicyVerifiedAtStartup(t *testing.T) {
	isolatePairingTrust(t)
	t.Setenv("SUDO_UID", "")
	t.Setenv(soPINEnvVar, "")
	t.Setenv("XKEY_HOME", t.TempDir()) // an unsealed xkey home of its own
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))

	// The sealed XDG config: a policy section that differs from the home
	// config's. (Its pairing allow-list is left empty: a list does not
	// survive the xkey.yaml round trip today, which is a separate finding.)
	xdg := t.TempDir()
	xkeyconfig.SetConfigDir(xdg)
	t.Cleanup(xkeyconfig.ResetConfigDir)
	sealed := xkeyconfig.DefaultConfig()
	sealed.Phone.TCPTransportEnabled = true
	sealed.Policy.OrganizationName = "SealedOrg"
	sealed.Policy.PhoneAllowTCPTransport = true
	require.NoError(t, xkeyconfig.SaveToPath(sealed, filepath.Join(xdg, "xkey.yaml")))
	require.NoError(t, xkeyconfig.WritePolicyHMAC(&sealed.Policy, testSOPIN, xkeyconfig.PolicyHMACPath(xdg)))

	// The loaded (home) config: TCP on, the default policy section.
	homeCfg := xkeyconfig.DefaultConfig()
	homeCfg.Phone.TCPTransportEnabled = true
	withLoadedConfig(t, homeCfg)

	relay := &cobra.Command{Use: "relay"}
	addSOPINFlags(relay)
	require.NoError(t, relay.Flags().Set(soPINFlagStdin, "true"))
	relay.SetIn(strings.NewReader(testSOPIN + "\n"))

	inputs, err := resolveRelayTCPInputs(relay, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	require.NotNil(t, inputs.Policy)
	require.Equal(t, xkeyconfig.PolicySealedVerified, inputs.Policy.State)
	optIn, err := resolvePhoneTCPTransport("xkey device relay", inputs.KeyEnabled, true, inputs.Policy, nil)
	require.NoError(t, err)
	require.True(t, optIn.Issued())

	// The pre-fix path: GetConfig() and the environment PIN refuse.
	trust, err := loadPairingAttestationTrust()
	require.ErrorIs(t, err, attestation.ErrApplicationPolicyUnverifiable)
	require.Nil(t, trust)

	// The relay's path: the verified policy accepts, resolved against the
	// sealed section.
	trust, err = sessionAttestationTrust(inputs.Policy)()
	require.NoError(t, err)
	require.NotNil(t, trust)
	assert.Equal(t, "SealedOrg", inputs.Policy.Policy.OrganizationName, "the sealed section, not the home config's")
	assert.Equal(t, attestation.ResolveApplicationPolicy(attesttest.Applications(), &sealed.Policy), trust.Applications)
}

// The session trust loader: nil (sealed, not verified) refuses, and an
// unsealed policy leaves devices.yaml governing.
func TestSessionAttestationTrust_States(t *testing.T) {
	isolatePairingTrust(t)
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))

	trust, err := sessionAttestationTrust(nil)()
	require.ErrorIs(t, err, attestation.ErrApplicationPolicyUnverifiable)
	require.ErrorIs(t, err, xkeyconfig.ErrPolicySOPINRequired)
	require.Nil(t, trust)

	trust, err = sessionAttestationTrust(&xkeyconfig.VerifiedPolicy{State: xkeyconfig.PolicyUnsealed})()
	require.NoError(t, err)
	assert.Equal(t, attesttest.Applications(), trust.Applications)
}
