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

package main

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

const (
	testProbeSOPIN = "so-pin-12345678"

	policyLockedOff     = "policy:\n  lock_phone_transport_policy: true\n"
	policyLockedAllowed = "policy:\n  lock_phone_transport_policy: true\n  phone_allow_tcp_transport: true\n"
)

// sealActivePolicy seals the policy of the active home's configuration, as
// the SO does, in the config directory probeHomes isolated.
func sealActivePolicy(t *testing.T) {
	t.Helper()
	cfg, err := xkeyconfig.LoadFromPath((&xhome.Home{Root: os.Getenv(xhome.EnvHome)}).ConfigPath())
	require.NoError(t, err)
	require.NoError(t, xkeyconfig.WritePolicyHMAC(&cfg.Policy, testProbeSOPIN,
		xkeyconfig.PolicyHMACPath(xkeyconfig.ConfigDir())))
}

// quietListener is a loopback listener nothing accepts from, and a check that
// nothing connected to it: a completed connect would wait in its backlog.
func quietListener(t *testing.T) (addr string, requireNoDial func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String(), func() {
		t.Helper()
		require.NoError(t, l.(*net.TCPListener).SetDeadline(time.Now().Add(100*time.Millisecond)))
		_, err := l.Accept()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded, "the probe must dial nothing")
	}
}

// SPEC row phone-tcp-opt-in: a sealed policy that locks TCP off refuses the
// probe, by the key and by the flag, before the static key and the dial.
func TestSetupProbe_LockedPolicyDialsNothing(t *testing.T) {
	cases := map[string]struct {
		yaml string
		argv []string
	}{
		"key":          {tcpOn, nil},
		"flag":         {tcpOff, []string{tcpoptin.Flag}},
		"key and flag": {tcpOn, []string{tcpoptin.Flag}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			probeHomes(t, tc.yaml+policyLockedOff, "")
			sealActivePolicy(t)
			t.Setenv(soPINEnvVar, testProbeSOPIN)
			addr, requireNoDial := quietListener(t)

			out, err := setupForTest(t, append(tc.argv, addr)...)
			var refused *xkeyconfig.TCPTransportPolicyError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), "lock_phone_transport_policy")
			assert.Empty(t, out, "the static key must not be loaded before the refusal")
			requireNoDial()
		})
	}
}

// A policy that allows TCP does not enable it: the key or the flag does.
func TestSetupProbe_AllowingPolicyStillNeedsTheOptIn(t *testing.T) {
	probeHomes(t, tcpOff+policyLockedAllowed, "")
	sealActivePolicy(t)
	t.Setenv(soPINEnvVar, testProbeSOPIN)

	addr, requireNoDial := quietListener(t)
	_, err := setupForTest(t, addr)
	var plain *pairing.TCPTransportDisabledError
	require.ErrorAs(t, err, &plain)
	requireNoDial()

	out, err := setupForTest(t, tcpoptin.Flag, acceptingListener(t))
	requireConnected(t, out, err)
}

// A sealed policy and no SO PIN refuses every opt-in, before the static key
// and the dial: the policy may lock TCP off. What it says does not matter.
func TestSetupProbe_SealedUnverifiedPolicyRefuses(t *testing.T) {
	cases := map[string]struct {
		yaml string
		argv []string
	}{
		"key":          {tcpOn, nil},
		"flag":         {tcpOff, []string{tcpoptin.Flag}},
		"key and flag": {tcpOn, []string{tcpoptin.Flag}},
	}
	for policyName, policy := range map[string]string{"locked off": policyLockedOff, "allowed": policyLockedAllowed} {
		for name, tc := range cases {
			t.Run(policyName+"/"+name, func(t *testing.T) {
				probeHomes(t, tc.yaml+policy, "")
				sealActivePolicy(t)
				addr, requireNoDial := quietListener(t)

				out, err := setupForTest(t, append(tc.argv, addr)...)
				var refused *xkeyconfig.TCPTransportPolicyUnverifiedError
				require.ErrorAs(t, err, &refused)
				require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
				assert.Contains(t, err.Error(), soPINEnvVar)
				assert.Empty(t, out, "the static key must not be loaded before the refusal")
				requireNoDial()
			})
		}
	}
}

// An unsealed policy is the user's own file: the opt-in decides.
func TestSetupProbe_UnsealedPolicyDoesNotCount(t *testing.T) {
	probeHomes(t, tcpOn+policyLockedOff, "")
	out, err := setupForTest(t, acceptingListener(t))
	requireConnected(t, out, err)
}

// A sealed section that was checked and failed refuses the run, whatever it
// says, and one that was not checked does not enable TCP.
func TestSetupProbe_UnverifiedPolicy(t *testing.T) {
	t.Run("wrong SO PIN refuses", func(t *testing.T) {
		probeHomes(t, tcpOn+policyLockedAllowed, "")
		sealActivePolicy(t)
		t.Setenv(soPINEnvVar, "not-the-so-pin")
		addr, requireNoDial := quietListener(t)

		out, err := setupForTest(t, tcpoptin.Flag, addr)
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		require.ErrorIs(t, err, xkeyconfig.ErrPolicyUnverifiable)
		require.ErrorIs(t, err, xkeyconfig.ErrPolicyHMACMismatch)
		assert.Empty(t, out)
		requireNoDial()
	})
	t.Run("no SO PIN never enables", func(t *testing.T) {
		probeHomes(t, tcpOff+policyLockedAllowed, "")
		sealActivePolicy(t)
		addr, requireNoDial := quietListener(t)

		_, err := setupForTest(t, addr)
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		requireNoDial()
	})
}
