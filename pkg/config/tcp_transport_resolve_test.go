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
					assert.True(t, optIn.Issued())
					assert.Equal(t, o.source, optIn.Source())
					assert.Equal(t, "test", optIn.Command())
					assert.Equal(t, auditLogger, optIn.Audit())
					assert.Equal(t, p.policy.State.String(), optIn.PolicyState())
					assert.Equal(t, p.allows, optIn.PolicyAllows())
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

// Round 3 finding: the TCP opt-in loads config exactly as every other
// command does on main. With an xkey home, its config.yaml (then the system
// config) is read and the XDG xkey.yaml is not; without a home, Load() reads
// the XDG xkey.yaml.
func TestLoadTCPTransportInputs_MainPrecedence(t *testing.T) {
	xdg := t.TempDir()
	SetConfigDir(xdg)
	t.Cleanup(ResetConfigDir)
	cfg := DefaultConfig()
	cfg.Phone.TCPTransportEnabled = true
	require.NoError(t, SaveToPath(cfg, ConfigPath()))

	home := &xhome.Home{Root: t.TempDir()} // no config.yaml
	in, err := LoadTCPTransportInputs("", home, xdg, "")
	require.NoError(t, err)
	assert.False(t, in.KeyEnabled, "with a home, the XDG file is not consulted")

	loaded, err := LoadFromHome(home)
	require.NoError(t, err)
	assert.Equal(t, loaded.Phone.TCPTransportEnabled, in.KeyEnabled, "the CLI's loader agrees")

	in, err = LoadTCPTransportInputs("", nil, xdg, "")
	require.NoError(t, err)
	assert.True(t, in.KeyEnabled, "without a home, Load() reads the XDG file")
	require.NotNil(t, in.Policy)
	assert.Equal(t, PolicyUnsealed, in.Policy.State)
}

// sealOnDisk is the production save-and-seal sequence ApplySOProvisioning
// runs: save cfg as configDir's xkey.yaml, then seal the in-memory policy
// section. The verifier reads the section back from YAML, so the two must
// agree on the canonical form.
func sealOnDisk(t *testing.T, cfg *Config, configDir, soPIN string) {
	t.Helper()
	require.NoError(t, SaveToPath(cfg, filepath.Join(configDir, configFileName)))
	require.NoError(t, WritePolicyHMAC(&cfg.Policy, soPIN, PolicyHMACPath(configDir)))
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
	// Round 3 finding: the wizard seals its in-memory section, where a list
	// may be nil or empty; YAML reads either back the same way.
	provisioned.Policy.AllowedBackends = nil
	provisioned.Policy.ExtensionAllowedDomains = []string{}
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

// Round 4 finding: a seal in the xkey home (which holds devices.yaml and the
// barrier) governs TCP wherever XDG_CONFIG_HOME points. Moving the config
// search path to an empty directory keeps a locked denial; only a
// confirmed absence in both locations is unsealed.
func TestTCPTransportInputs_HomeSealSurvivesXDGMove(t *testing.T) {
	const soPIN = "123456"
	home := &xhome.Home{Root: t.TempDir()}
	denied := DefaultConfig()
	denied.Phone.TCPTransportEnabled = true
	denied.Policy.PhoneAllowTCPTransport = false
	denied.Policy.LockPhoneTransportPolicy = true
	sealOnDisk(t, denied, home.Root, soPIN)

	for _, xdg := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		t.Setenv("XDG_CONFIG_HOME", xdg)
		SetConfigDir(filepath.Join(xdg, "xkey"))
		t.Cleanup(ResetConfigDir)

		in, err := LoadTCPTransportInputs("", home, ConfigDir(), soPIN)
		require.NoError(t, err)
		require.NotNil(t, in.Policy)
		assert.Equal(t, PolicySealedVerified, in.Policy.State)
		_, err = ResolveTCPTransport(in.KeyEnabled, true, in.Policy, "test", audit.NewWriterLogger(io.Discard), nil)
		var typed *pairing.TCPTransportDisabledError
		require.True(t, errors.As(err, &typed))
		assert.Equal(t, pairing.TCPPolicyLocked, typed.Reason, "the home seal still locks TCP off")

		in, err = LoadTCPTransportInputs("", home, ConfigDir(), "")
		require.NoError(t, err)
		assert.Nil(t, in.Policy, "no SO PIN: the home is sealed and not verified")
		_, err = ResolveTCPTransport(in.KeyEnabled, true, in.Policy, "test", audit.NewWriterLogger(io.Discard), nil)
		require.True(t, errors.As(err, &typed))
		assert.Equal(t, pairing.TCPPolicyUnverified, typed.Reason)

		_, err = LoadTCPTransportInputs("", home, ConfigDir(), "654321")
		require.ErrorIs(t, err, ErrPolicyUnverifiable, "a wrong PIN does not verify the home seal")
	}

	// The relay's path (TCPTransportInputsFor with the loaded config) agrees.
	in, err := TCPTransportInputsFor(DefaultConfig(), home.Root, t.TempDir(), soPIN)
	require.NoError(t, err)
	assert.True(t, lockedTCPDenial(in.Policy))
}

// Round 4 finding: with seals in both locations, a locked denial in either
// governs, so a second seal never widens TCP.
func TestTCPTransportInputs_EitherSealsLockedDenialGoverns(t *testing.T) {
	const soPIN = "123456"
	allowing := DefaultConfig()
	allowing.Policy.PhoneAllowTCPTransport = true
	denied := DefaultConfig()
	denied.Policy.LockPhoneTransportPolicy = true

	for name, c := range map[string]struct{ home, xdg *Config }{
		"home denies": {denied, allowing},
		"xdg denies":  {allowing, denied},
	} {
		t.Run(name, func(t *testing.T) {
			home, xdg := t.TempDir(), t.TempDir()
			sealOnDisk(t, c.home, home, soPIN)
			sealOnDisk(t, c.xdg, xdg, soPIN)
			in, err := TCPTransportInputsFor(DefaultConfig(), home, xdg, soPIN)
			require.NoError(t, err)
			assert.True(t, lockedTCPDenial(in.Policy))
		})
	}
}

// Round 4 finding: a home seal that cannot be looked up refuses, even when
// the XDG directory has confirmed no seal.
func TestTCPTransportInputs_HomeSealLookupErrorRefuses(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "home-is-a-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))

	_, err := LoadTCPTransportInputs("", &xhome.Home{Root: notADir}, t.TempDir(), "123456")
	require.ErrorIs(t, err, ErrPolicyUnverifiable)
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)
	_, err = TCPTransportInputsFor(DefaultConfig(), notADir, t.TempDir(), "")
	require.ErrorIs(t, err, ErrPolicySealLookupFailed)
}

// Round 4 finding: a readable home another account owns (the /etc/xkey
// fallback) is not refused; only sudo as another account is.
func TestCheckTCPIdentity_OtherOwnedHomeAllowed(t *testing.T) {
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	require.NoError(t, CheckTCPIdentity())
	if os.Geteuid() == 0 {
		t.Skip("needs a directory another account owns")
	}
	// "/" belongs to root: an unsealed, readable home there resolves.
	in, err := TCPTransportInputsFor(DefaultConfig(), "/", t.TempDir(), "")
	require.NoError(t, err)
	require.NotNil(t, in.Policy)
	assert.Equal(t, PolicyUnsealed, in.Policy.State)
}

// Round 3 finding: PolicyCanonicalJSON gives nil and empty lists the same
// bytes, so the seal the wizard writes from memory verifies against the
// section read back from YAML.
func TestPolicyCanonicalJSON_NilAndEmptyAgree(t *testing.T) {
	a := DefaultPolicy()
	b := DefaultPolicy()
	a.AllowedBackends, b.AllowedBackends = nil, []string{}
	a.ExtensionBlockedDomains, b.ExtensionBlockedDomains = []string{}, nil
	ja, err := PolicyCanonicalJSON(a)
	require.NoError(t, err)
	jb, err := PolicyCanonicalJSON(b)
	require.NoError(t, err)
	assert.Equal(t, string(ja), string(jb))

	b.AllowedBackends = []string{"pkcs11"}
	jb, err = PolicyCanonicalJSON(b)
	require.NoError(t, err)
	assert.NotEqual(t, string(ja), string(jb), "a non-empty list still counts")
}

// Round 3 finding: a dangling seal link is a seal that cannot be read, not
// personal mode.
func TestPolicySealed_DanglingLinkRefuses(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing-target"), PolicyHMACPath(dir)))
	cfg := DefaultConfig()
	require.NoError(t, SaveToPath(cfg, filepath.Join(dir, configFileName)))

	sealed, err := PolicySealed(dir)
	require.NoError(t, err)
	assert.True(t, sealed)
	assert.True(t, IsEnterpriseMode(dir))

	in, err := LoadTCPTransportInputs(filepath.Join(dir, configFileName), nil, dir, "")
	require.NoError(t, err)
	assert.Nil(t, in.Policy, "no SO PIN: sealed and not verified")
	_, err = ResolveTCPTransport(true, true, in.Policy, "test", audit.NewWriterLogger(io.Discard), nil)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)

	_, err = LoadTCPTransportInputs(filepath.Join(dir, configFileName), nil, dir, "123456")
	require.ErrorIs(t, err, ErrPolicyUnverifiable)
}

// Round 3 finding: the sealed section is read only from the sealed
// directory's xkey.yaml; without it a PIN cannot verify anything.
func TestTCPTransportInputsFor_MissingSealedFileRefuses(t *testing.T) {
	dir := t.TempDir()
	sealConfigDirForTest(t, dir)
	_, err := TCPTransportInputsFor(DefaultConfig(), "", dir, "123456")
	require.ErrorIs(t, err, ErrPolicyUnverifiable)
}

// Round 3 findings 1-3: the TCP opt-in refuses under sudo as another
// account, naming the config key and the flag.
func TestCheckTCPIdentity(t *testing.T) {
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	require.NoError(t, CheckTCPIdentity())

	t.Setenv("SUDO_USER", "someone")
	t.Setenv("SUDO_UID", fmt.Sprint(os.Geteuid()+1))
	err := CheckTCPIdentity()
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var typed *pairing.TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, pairing.TCPIdentityMismatch, typed.Reason)
	assert.Contains(t, err.Error(), pairing.TCPTransportConfigKey)
	assert.Contains(t, err.Error(), pairing.TCPTransportFlag)
	assert.Contains(t, err.Error(), "sudo")

	// sudo to the same account is not a different identity.
	t.Setenv("SUDO_UID", fmt.Sprint(os.Geteuid()))
	require.NoError(t, CheckTCPIdentity())
}
