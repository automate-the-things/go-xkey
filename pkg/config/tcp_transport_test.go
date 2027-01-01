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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// tcpOptIns are the ways an operator can opt in to TCP, with the source each
// one resolves to when the policy lets it through.
var tcpOptIns = []struct {
	name      string
	key, flag bool
	source    TCPTransportSource
}{
	{"neither", false, false, TCPTransportSourceNone},
	{"key", true, false, TCPTransportSourceKey},
	{"flag", false, true, TCPTransportSourceFlag},
	{"key and flag", true, true, TCPTransportSourceFlag},
}

// SPEC row phone-tcp-opt-in: the policy matrix. A verified policy that locks
// TCP off refuses it whatever the operator set; no policy ever enables it.
func TestResolveTCPTransport_PolicyMatrix(t *testing.T) {
	for _, locked := range []bool{false, true} {
		for _, allowed := range []bool{false, true} {
			for _, opt := range tcpOptIns {
				t.Run(fmt.Sprintf("locked=%t/allowed=%t/%s", locked, allowed, opt.name), func(t *testing.T) {
					var logs bytes.Buffer
					policy := &VerifiedPolicy{State: PolicySealedVerified, Policy: PolicySection{
						PhoneAllowTCPTransport: allowed, LockPhoneTransportPolicy: locked,
					}}

					source, err := ResolveTCPTransport(opt.key, opt.flag, policy, slog.New(slog.NewTextHandler(&logs, nil)))

					if locked && !allowed {
						var refused *TCPTransportPolicyError
						require.ErrorAs(t, err, &refused)
						assert.Equal(t, "lock_phone_transport_policy", refused.Policy)
						assert.Contains(t, err.Error(), "lock_phone_transport_policy")
						assert.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
						assert.False(t, source.Enabled())
						assert.Empty(t, logs.String())
						return
					}
					require.NoError(t, err)
					assert.Equal(t, opt.source, source)
					assert.Equal(t, opt.key || opt.flag, source.Enabled())

					wantWarnings := 0
					if !allowed && source.Enabled() {
						wantWarnings = 1
					}
					assert.Equal(t, wantWarnings, strings.Count(logs.String(), "level=WARN"))
				})
			}
		}
	}
}

// A sealed policy that was not verified (nil) refuses every opt-in: it may lock
// TCP off. The error names the sealed policy and the ways to supply the SO PIN.
func TestResolveTCPTransport_SealedUnverifiedPolicyRefuses(t *testing.T) {
	for _, opt := range tcpOptIns {
		t.Run(opt.name, func(t *testing.T) {
			source, err := ResolveTCPTransport(opt.key, opt.flag, nil, slog.New(slog.DiscardHandler))
			assert.False(t, source.Enabled())
			if !opt.key && !opt.flag {
				require.NoError(t, err, "with no opt-in there is nothing to refuse")
				return
			}
			var refused *TCPTransportPolicyUnverifiedError
			require.ErrorAs(t, err, &refused)
			require.NoError(t, refused.Cause)
			require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			for _, want := range []string{"enterprise policy is sealed", "XKEY_SO_PIN", "--so-pin-stdin"} {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// The refusal after a failed check keeps the cause reachable.
func TestTCPTransportPolicyUnverifiedError_KeepsTheCause(t *testing.T) {
	err := error(&TCPTransportPolicyUnverifiedError{Cause: ErrPolicyHMACMismatch})
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	require.ErrorIs(t, err, ErrPolicyHMACMismatch)
	for _, want := range []string{"sealed enterprise policy", ErrPolicyHMACMismatch.Error(), "XKEY_SO_PIN", "--so-pin-stdin"} {
		assert.Contains(t, err.Error(), want)
	}
}

// An unsealed policy is the user's own file and has no say in either
// direction: it neither enables TCP nor refuses it.
func TestResolveTCPTransport_UnverifiedPolicyDoesNotCount(t *testing.T) {
	policies := map[string]*VerifiedPolicy{
		"unsealed, locked off": {State: PolicyUnsealed, Policy: PolicySection{
			LockPhoneTransportPolicy: true,
		}},
		"unsealed, locked and allowed": {State: PolicyUnsealed, Policy: PolicySection{
			PhoneAllowTCPTransport: true, LockPhoneTransportPolicy: true,
		}},
	}
	for name, policy := range policies {
		for _, opt := range tcpOptIns {
			t.Run(name+"/"+opt.name, func(t *testing.T) {
				source, err := ResolveTCPTransport(opt.key, opt.flag, policy, slog.New(slog.DiscardHandler))
				require.NoError(t, err)
				assert.Equal(t, opt.source, source)
			})
		}
	}
}

// SPEC row phone-tcp-opt-in: phone.tcp_transport_enabled defaults to false.
func TestDefaultConfig_TCPTransportOffByDefault(t *testing.T) {
	cfg := DefaultConfig()
	assert.False(t, cfg.Phone.TCPTransportEnabled, "the TCP transport is opt-in")
}

// TestLoadFromPath_TCPTransportEnabled_FileThenEnvironment proves the key is
// read from the file and from XKEY_PHONE_TCP_TRANSPORT_ENABLED, and that an
// omitted key keeps the default (off).
func TestLoadFromPath_TCPTransportEnabled_FileThenEnvironment(t *testing.T) {
	dir := t.TempDir()

	omitted := filepath.Join(dir, "omitted.yaml")
	require.NoError(t, os.WriteFile(omitted, []byte("phone:\n  relay_listen_address: 127.0.0.1:8444\n"), 0600))
	fromDefault, err := LoadFromPath(omitted)
	require.NoError(t, err)
	assert.False(t, fromDefault.Phone.TCPTransportEnabled)

	enabled := filepath.Join(dir, "enabled.yaml")
	require.NoError(t, os.WriteFile(enabled, []byte("phone:\n  tcp_transport_enabled: true\n"), 0600))
	fromFile, err := LoadFromPath(enabled)
	require.NoError(t, err)
	assert.True(t, fromFile.Phone.TCPTransportEnabled)

	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "true")
	fromEnv, err := LoadFromPath(omitted)
	require.NoError(t, err)
	assert.True(t, fromEnv.Phone.TCPTransportEnabled)
}

// A non-boolean phone.tcp_transport_enabled is refused at load, before the
// weakly typed decoder could read a nonzero number as true, from the file the
// relay and the probe read (LoadFromHome) and from an explicit path alike.
func TestLoad_TCPTransportEnabled_RejectsANonBoolean(t *testing.T) {
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "")
	for _, value := range []string{"8444", "1", "0", "1.5", "yes", "[true]"} {
		t.Run(value, func(t *testing.T) {
			home := &xhome.Home{Root: t.TempDir()}
			yaml := []byte("phone:\n  tcp_transport_enabled: " + value + "\n")
			require.NoError(t, os.WriteFile(home.ConfigPath(), yaml, 0600))

			cfg, err := LoadFromHome(home)
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), "phone.tcp_transport_enabled must be true or false")

			cfg, err = LoadFromPath(home.ConfigPath())
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, cfg)
		})
	}
}

// The environment value is a string: one that does not parse as a boolean is
// refused rather than decoded.
func TestLoad_TCPTransportEnabled_RejectsANonBooleanEnvironmentValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte("phone: {}\n"), 0600))
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "8444")
	cfg, err := LoadFromPath(path)
	require.ErrorIs(t, err, ErrConfigInvalid)
	assert.Nil(t, cfg)
}
