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

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// SPEC row phone-tcp-opt-in: the policy matrix every TCP caller shares.
func TestResolveTCPTransport_PolicyMatrix(t *testing.T) {
	policy := func(state PolicyState, allow, lock bool) *VerifiedPolicy {
		vp := &VerifiedPolicy{State: state}
		vp.Policy.PhoneAllowTCPTransport = allow
		vp.Policy.LockPhoneTransportPolicy = lock
		return vp
	}
	policies := map[string]struct {
		policy     *VerifiedPolicy
		locked     bool // locked and not allowed: refused whatever the key/flag say
		unverified bool // sealed, not verified: an enable is refused
		allows     bool // no warning when enabled
	}{
		"sealed, not verified (no SO PIN)": {policy: nil, unverified: true},
		"unsealed, not allowed":            {policy: policy(PolicyUnsealed, false, false)},
		"unsealed, lock ignored":           {policy: policy(PolicyUnsealed, false, true)},
		"unsealed, allowed":                {policy: policy(PolicyUnsealed, true, false), allows: true},
		"sealed unlocked, not allowed":     {policy: policy(PolicySealedVerified, false, false)},
		"sealed unlocked, allowed":         {policy: policy(PolicySealedVerified, true, false), allows: true},
		"sealed locked, not allowed":       {policy: policy(PolicySealedVerified, false, true), locked: true},
		"sealed locked, allowed":           {policy: policy(PolicySealedVerified, true, true), allows: true},
	}
	optIns := []struct {
		key, flag bool
		source    string
	}{
		{false, false, ""},
		{true, false, pairing.TCPOptInSourceConfigKey},
		{false, true, pairing.TCPOptInSourceFlag},
		{true, true, pairing.TCPOptInSourceFlag},
	}

	for name, p := range policies {
		for _, o := range optIns {
			t.Run(fmt.Sprintf("%s/key=%t,flag=%t", name, o.key, o.flag), func(t *testing.T) {
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&logs, nil))
				auditLogger := audit.NewWriterLogger(io.Discard)

				optIn, err := ResolveTCPTransport(o.key, o.flag, p.policy, "test", auditLogger, logger)

				reason := func() pairing.TCPRefusalReason {
					t.Helper()
					require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
					require.Nil(t, optIn)
					var typed *pairing.TCPTransportDisabledError
					require.True(t, errors.As(err, &typed))
					return typed.Reason
				}
				switch {
				case p.locked:
					assert.Equal(t, pairing.TCPPolicyLocked, reason())
					assert.Contains(t, err.Error(), "lock_phone_transport_policy: true")
					assert.Contains(t, err.Error(), "phone_allow_tcp_transport: false")
				case !o.key && !o.flag:
					// Allowed never enables TCP by itself.
					assert.Equal(t, pairing.TCPNotEnabled, reason())
				case p.unverified:
					// Review finding: a sealed policy that was not verified
					// is not read as unlocked.
					assert.Equal(t, pairing.TCPPolicyUnverified, reason())
					assert.Contains(t, err.Error(), "SO PIN")
				default:
					require.NoError(t, err)
					require.NotNil(t, optIn)
					assert.Equal(t, o.source, optIn.Source)
					assert.Equal(t, "test", optIn.Command)
					assert.Same(t, auditLogger, optIn.Audit)
					assert.Equal(t, p.policy.State.String(), optIn.PolicyState)
					assert.Equal(t, p.allows, optIn.PolicyAllows)
					if p.allows {
						assert.NotContains(t, logs.String(), "level=WARN")
					} else {
						assert.Contains(t, logs.String(), "level=WARN", "the key or flag decides, with a warning when the policy says no")
					}
				}
			})
		}
	}
}

// sealConfigDirForTest marks dir as sealed (enterprise mode) the way
// IsEnterpriseMode detects it: an HMAC file is present.
func sealConfigDirForTest(t *testing.T, dir string) {
	t.Helper()
	path := PolicyHMACPath(dir)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("not-a-real-hmac"), 0o600))
}

func TestPolicyForUnattended(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.PhoneAllowTCPTransport = true

	unsealed := t.TempDir()
	vp, err := PolicyForUnattended(cfg, unsealed)
	require.NoError(t, err)
	require.NotNil(t, vp)
	assert.Equal(t, PolicyUnsealed, vp.State)
	assert.True(t, vp.Policy.PhoneAllowTCPTransport)

	sealed := t.TempDir()
	sealConfigDirForTest(t, sealed)
	vp, err = PolicyForUnattended(cfg, sealed)
	require.NoError(t, err)
	assert.Nil(t, vp, "a sealed policy is not verified without the SO PIN")

	// And the resolver refuses an enable against it.
	_, err = ResolveTCPTransport(true, true, vp, "test", audit.NewWriterLogger(io.Discard), nil)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
}

// Review finding: every TCP caller reads the opt-in from the same file.
// With conflicting values in the XDG config and the xkey home config, the
// resolved home wins, as it does for the relay.
func TestLoadResolved_HomeWinsOverXDG(t *testing.T) {
	xdg := t.TempDir()
	SetConfigDir(xdg)
	t.Cleanup(ResetConfigDir)
	require.NoError(t, os.WriteFile(filepath.Join(xdg, "xkey.yaml"),
		[]byte("phone:\n  tcp_transport_enabled: true\n"), 0o600))

	home := &xhome.Home{Root: t.TempDir()}
	require.NoError(t, os.MkdirAll(filepath.Dir(home.ConfigPath()), 0o700))
	require.NoError(t, os.WriteFile(home.ConfigPath(),
		[]byte("phone:\n  tcp_transport_enabled: false\n"), 0o600))

	cfg, err := LoadResolved("", home)
	require.NoError(t, err)
	assert.False(t, cfg.Phone.TCPTransportEnabled, "the xkey home config, not the XDG one")

	cfg, err = LoadResolved("", nil)
	require.NoError(t, err)
	assert.True(t, cfg.Phone.TCPTransportEnabled, "without a home, the XDG search")

	explicit := filepath.Join(t.TempDir(), "explicit.yaml")
	require.NoError(t, os.WriteFile(explicit, []byte("phone:\n  tcp_transport_enabled: true\n"), 0o600))
	cfg, err = LoadResolved(explicit, home)
	require.NoError(t, err)
	assert.True(t, cfg.Phone.TCPTransportEnabled, "an explicit path wins")
}


// Round 2 finding: a seal lookup that fails for any reason but "does not
// exist" is never personal mode. configDir is a regular file here, so the
// seal's lookup fails with ENOTDIR; every entry point refuses.
func TestSealLookupError_Refuses(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "config-is-a-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))
	cfg := DefaultConfig()
	cfg.Phone.TCPTransportEnabled = true

	sealed, err := PolicySealed(notADir)
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)
	assert.False(t, sealed)
	assert.True(t, IsEnterpriseMode(notADir), "the boolean helper fails closed")

	_, err = LoadVerifiedPolicy(cfg, notADir, "")
	require.ErrorIs(t, err, ErrPolicyUnverifiable)
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)

	vp, err := PolicyForUnattended(cfg, notADir)
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)
	assert.Nil(t, vp)

	in, err := LoadTCPTransportInputs("", nil, notADir, "")
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)
	assert.Nil(t, in)

	// A confirmed missing seal is still personal mode.
	sealed, err = PolicySealed(t.TempDir())
	require.NoError(t, err)
	assert.False(t, sealed)
}

// The policy states the resolver hands the pairing gate are the ones the
// gate recognizes.
func TestPolicyStateStrings_MatchTheGate(t *testing.T) {
	assert.Equal(t, pairing.TCPPolicyStateUnsealed, PolicyUnsealed.String())
	assert.Equal(t, pairing.TCPPolicyStateSealedVerified, PolicySealedVerified.String())
}

// Round 2 finding: `xkey config init` writes the XDG xkey.yaml
// (ConfigPath), so with an xkey home that has no config.yaml, the key set
// there enables TCP for every TCP caller.
func TestLoadTCPTransportInputs_ConfigInitFile(t *testing.T) {
	xdg := t.TempDir()
	SetConfigDir(xdg)
	t.Cleanup(ResetConfigDir)
	cfg := DefaultConfig()
	cfg.Phone.TCPTransportEnabled = true
	require.NoError(t, SaveToPath(cfg, ConfigPath())) // what runConfigInit does, after an edit

	home := &xhome.Home{Root: t.TempDir()} // no config.yaml
	in, err := LoadTCPTransportInputs("", home, xdg, "")
	require.NoError(t, err)
	assert.True(t, in.KeyEnabled, "the generated XDG file is read")
	require.NotNil(t, in.Policy)
	assert.Equal(t, PolicyUnsealed, in.Policy.State)

	loaded, err := LoadResolved("", home)
	require.NoError(t, err)
	assert.True(t, loaded.Phone.TCPTransportEnabled, "the CLI's loader agrees")
}

// sealOnDisk writes cfg as configDir's xkey.yaml and seals the section as
// it reads back from disk (the canonical form the verifier sees: a nil
// list in memory reads back empty).
func sealOnDisk(t *testing.T, cfg *Config, configDir, soPIN string) {
	t.Helper()
	path := filepath.Join(configDir, configFileName)
	require.NoError(t, SaveToPath(cfg, path))
	onDisk, err := LoadFromPath(path)
	require.NoError(t, err)
	require.NoError(t, WritePolicyHMAC(&onDisk.Policy, soPIN, PolicyHMACPath(configDir)))
}

// Round 2 finding: SO provisioning writes and seals the XDG xkey.yaml. The
// policy verified is that sealed section -- not the home config's, which
// would not match the seal and reject a correct SO PIN.
func TestLoadTCPTransportInputs_ProvisionedSeal(t *testing.T) {
	const soPIN = "123456"
	xdg := t.TempDir()
	SetConfigDir(xdg)
	t.Cleanup(ResetConfigDir)

	provisioned := DefaultConfig()
	provisioned.Policy.PhoneAllowTCPTransport = true
	provisioned.Policy.LockPhoneTransportPolicy = true
	sealOnDisk(t, provisioned, xdg, soPIN)

	// The user's home config enables the key and carries the default
	// (different) policy section.
	home := &xhome.Home{Root: t.TempDir()}
	homeCfg := DefaultConfig()
	homeCfg.Phone.TCPTransportEnabled = true
	require.NoError(t, SaveToPath(homeCfg, home.ConfigPath()))

	in, err := LoadTCPTransportInputs("", home, xdg, soPIN)
	require.NoError(t, err, "a correct SO PIN verifies the section that was sealed")
	assert.True(t, in.KeyEnabled)
	require.NotNil(t, in.Policy)
	assert.Equal(t, PolicySealedVerified, in.Policy.State)
	assert.True(t, in.Policy.Policy.PhoneAllowTCPTransport)
	assert.True(t, in.Policy.Policy.LockPhoneTransportPolicy)

	in, err = LoadTCPTransportInputs("", home, xdg, "")
	require.NoError(t, err)
	assert.Nil(t, in.Policy, "no SO PIN: sealed and not verified")

	_, err = LoadTCPTransportInputs("", home, xdg, "654321")
	require.ErrorIs(t, err, ErrPolicyUnverifiable)

	// A sealed denial applies to the key the home config sets.
	denied := DefaultConfig()
	denied.Policy.PhoneAllowTCPTransport = false
	denied.Policy.LockPhoneTransportPolicy = true
	sealOnDisk(t, denied, xdg, soPIN)
	in, err = LoadTCPTransportInputs("", home, xdg, soPIN)
	require.NoError(t, err)
	_, err = ResolveTCPTransport(in.KeyEnabled, true, in.Policy, "test", audit.NewWriterLogger(io.Discard), nil)
	var typed *pairing.TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, pairing.TCPPolicyLocked, typed.Reason)
}
