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

package config

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func TestDeviceSharePolicy_FromSealedVerifiedPolicy(t *testing.T) {
	vp := &VerifiedPolicy{
		State: PolicySealedVerified,
		Policy: PolicySection{
			PairingAllowUnattestableDevices: true,
			PairingAllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestA}},
			},
			PairingAllowUnpinnedSignatures: true,
			PhoneSyncAllowSecretExport:     true,
		},
	}

	got, ok := vp.DeviceSharePolicy()
	require.True(t, ok)
	assert.True(t, got.AllowUnattestableDevices)
	assert.True(t, got.AllowUnpinnedSignatures)
	assert.True(t, got.AllowSecretExport)
	require.Len(t, got.AllowedApplications, 1)
	assert.Equal(t, "com.example.app", got.AllowedApplications[0].PackageName)
	assert.Equal(t, []string{digestA}, got.AllowedApplications[0].SigningDigests)

	// The result is a deep copy: mutating it leaves the section untouched.
	got.AllowedApplications[0].PackageName = "com.example.other"
	got.AllowedApplications[0].SigningDigests[0] = digestB
	assert.Equal(t, "com.example.app", vp.Policy.PairingAllowedApplications[0].PackageName)
	assert.Equal(t, digestA, vp.Policy.PairingAllowedApplications[0].SigningDigests[0])
}

func TestDeviceSharePolicy_NoSOPolicyWithoutASealedSection(t *testing.T) {
	var nilPolicy *VerifiedPolicy
	got, ok := nilPolicy.DeviceSharePolicy()
	assert.False(t, ok)
	assert.Equal(t, DeviceSharePolicy{}, got)

	unsealed := &VerifiedPolicy{
		State: PolicyUnsealed,
		Policy: PolicySection{
			PairingAllowUnattestableDevices: true,
			PairingAllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app"},
			},
			PairingAllowUnpinnedSignatures: true,
			PhoneSyncAllowSecretExport:     true,
		},
	}
	got, ok = unsealed.DeviceSharePolicy()
	assert.False(t, ok)
	assert.Equal(t, DeviceSharePolicy{}, got)
}

func TestDeviceSharePolicy_StricterTakesTheNarrowerAnswer(t *testing.T) {
	allowAll := DeviceSharePolicy{
		AllowUnattestableDevices: true,
		AllowedApplications: []pairing.AllowedApplication{
			{PackageName: "com.example.app"},
		},
		AllowUnpinnedSignatures: true,
		AllowSecretExport:       true,
	}

	tests := []struct {
		name string
		p, q DeviceSharePolicy
		want DeviceSharePolicy
	}{
		{
			name: "both allow every bool",
			p:    DeviceSharePolicy{AllowUnattestableDevices: true, AllowUnpinnedSignatures: true, AllowSecretExport: true},
			q:    DeviceSharePolicy{AllowUnattestableDevices: true, AllowUnpinnedSignatures: true, AllowSecretExport: true},
			want: DeviceSharePolicy{AllowUnattestableDevices: true, AllowUnpinnedSignatures: true, AllowSecretExport: true},
		},
		{
			name: "one side denies each bool",
			p:    DeviceSharePolicy{AllowUnattestableDevices: true, AllowUnpinnedSignatures: false, AllowSecretExport: true},
			q:    DeviceSharePolicy{AllowUnattestableDevices: false, AllowUnpinnedSignatures: true, AllowSecretExport: true},
			want: DeviceSharePolicy{AllowSecretExport: true},
		},
		{
			name: "only packages on both sides are kept",
			p: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app"}, {PackageName: "com.example.left"},
			}, AllowUnpinnedSignatures: true},
			q: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.right"}, {PackageName: "com.example.app"},
			}, AllowUnpinnedSignatures: true},
			want: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app"},
			}, AllowUnpinnedSignatures: true},
		},
		{
			name: "package names compare exactly",
			p: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app"},
			}},
			q: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.App"},
			}},
			want: DeviceSharePolicy{},
		},
		{
			name: "both pinned keeps the digest intersection, case-insensitive",
			p: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestA, digestB}},
			}},
			q: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{" " + strings.ToUpper(digestB), digestC}},
			}},
			want: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestB}},
			}},
		},
		{
			name: "both pinned with no common digest drops the package",
			p: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestA}},
				{PackageName: "com.example.kept"},
			}, AllowUnpinnedSignatures: true},
			q: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestC}},
				{PackageName: "com.example.kept"},
			}, AllowUnpinnedSignatures: true},
			want: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.kept"},
			}, AllowUnpinnedSignatures: true},
		},
		{
			name: "one side pinned gives that side's digests",
			p: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app"},
			}, AllowUnpinnedSignatures: true},
			q: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestA, digestC}},
			}},
			want: DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.example.app", SigningDigests: []string{digestA, digestC}},
			}},
		},
		{
			name: "neither pinned gives no digests",
			p:    allowAll,
			q:    allowAll,
			want: allowAll,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.p.Stricter(tc.q)
			assertSamePolicy(t, tc.want, got)

			swapped := tc.q.Stricter(tc.p)
			assertSamePolicy(t, got, swapped)
		})
	}

	t.Run("zero value merged with anything allows nothing", func(t *testing.T) {
		for _, other := range []DeviceSharePolicy{{}, allowAll, tests[4].p} {
			for _, got := range []DeviceSharePolicy{
				DeviceSharePolicy{}.Stricter(other),
				other.Stricter(DeviceSharePolicy{}),
			} {
				assert.False(t, got.AllowUnattestableDevices)
				assert.False(t, got.AllowUnpinnedSignatures)
				assert.False(t, got.AllowSecretExport)
				assert.Empty(t, got.AllowedApplications)
			}
		}
	})

	t.Run("never aliases either input", func(t *testing.T) {
		p := DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
			{PackageName: "com.example.app", SigningDigests: []string{digestA}},
		}}
		q := DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
			{PackageName: "com.example.app"},
		}, AllowUnpinnedSignatures: true}
		got := p.Stricter(q)
		require.Len(t, got.AllowedApplications, 1)
		require.Len(t, got.AllowedApplications[0].SigningDigests, 1)
		got.AllowedApplications[0].PackageName = "com.example.other"
		got.AllowedApplications[0].SigningDigests[0] = digestC
		assert.Equal(t, "com.example.app", p.AllowedApplications[0].PackageName)
		assert.Equal(t, digestA, p.AllowedApplications[0].SigningDigests[0])
		assert.Equal(t, "com.example.app", q.AllowedApplications[0].PackageName)
	})
}

// acceptsApp reports whether policy p lets the pairing gate admit package pkg
// signed by the hex digest, deciding it exactly as the host does.
func acceptsApp(t *testing.T, p DeviceSharePolicy, pkg, digest string) bool {
	t.Helper()
	raw, err := hex.DecodeString(digest)
	require.NoError(t, err)
	_, _, err = pairing.ApplicationPolicy{
		AllowedApplications:     p.AllowedApplications,
		AllowUnpinnedSignatures: p.AllowUnpinnedSignatures,
	}.Match(&xkms.AndroidAttestationApplicationID{
		Packages:         []xkms.AndroidAttestationPackageInfo{{Name: pkg, Version: 1}},
		SignatureDigests: [][]byte{raw},
	})
	return err == nil
}

func TestDeviceSharePolicy_StricterNeverAllowsWhatEitherSideRefuses(t *testing.T) {
	const app = "com.example.app"
	digests := []string{digestA, digestB, digestC}

	t.Run("one side allows nothing for the app", func(t *testing.T) {
		nothing := map[string]DeviceSharePolicy{
			"zero value": {},
			"empty list": {AllowedApplications: []pairing.AllowedApplication{}, AllowUnpinnedSignatures: true},
			"entry pinned to no digest": {AllowedApplications: []pairing.AllowedApplication{
				{PackageName: app, SigningDigests: []string{" "}},
			}, AllowUnpinnedSignatures: true},
			"unpinned entry with unpinned signatures off": {AllowedApplications: []pairing.AllowedApplication{
				{PackageName: app},
			}},
		}
		allows := map[string]DeviceSharePolicy{
			"pinned": {AllowedApplications: []pairing.AllowedApplication{
				{PackageName: app, SigningDigests: []string{digestA, digestB}},
			}},
			"unpinned": {AllowedApplications: []pairing.AllowedApplication{
				{PackageName: app},
			}, AllowUnpinnedSignatures: true},
		}
		for nName, n := range nothing {
			for aName, a := range allows {
				for _, d := range digests {
					require.False(t, acceptsApp(t, n, app, d), "%s must refuse on its own", nName)
					assert.False(t, acceptsApp(t, n.Stricter(a), app, d), "%s.Stricter(%s) accepts %s", nName, aName, d[:4])
					assert.False(t, acceptsApp(t, a.Stricter(n), app, d), "%s.Stricter(%s) accepts %s", aName, nName, d[:4])
				}
			}
		}
	})

	t.Run("accepts only what both sides accept, commutatively", func(t *testing.T) {
		entries := [][]pairing.AllowedApplication{
			nil,
			{{PackageName: app}},
			{{PackageName: app, SigningDigests: []string{digestA}}},
			{{PackageName: app, SigningDigests: []string{strings.ToUpper(digestB)}}},
			{{PackageName: app, SigningDigests: []string{digestA, digestB}}},
			{{PackageName: app, SigningDigests: []string{""}}},
			{{PackageName: app, SigningDigests: []string{digestC}}, {PackageName: app}},
			{{PackageName: app, SigningDigests: []string{digestA}}, {PackageName: app, SigningDigests: []string{digestC}}},
			{{PackageName: "com.example.other"}},
		}
		var policies []DeviceSharePolicy
		for _, e := range entries {
			for _, unpinned := range []bool{false, true} {
				policies = append(policies, DeviceSharePolicy{AllowedApplications: e, AllowUnpinnedSignatures: unpinned})
			}
		}
		for i, p := range policies {
			for j, q := range policies {
				got := p.Stricter(q)
				assertSamePolicy(t, got, q.Stricter(p))
				for _, pkg := range []string{app, "com.example.other"} {
					for _, d := range digests {
						want := acceptsApp(t, p, pkg, d) && acceptsApp(t, q, pkg, d)
						assert.Equal(t, want, acceptsApp(t, got, pkg, d),
							"policies[%d].Stricter(policies[%d]) for %s signed %s", i, j, pkg, d[:4])
					}
				}
			}
		}
	})
}

// assertSamePolicy compares two policies, treating nil and empty slices as
// the same.
func assertSamePolicy(t *testing.T, want, got DeviceSharePolicy) {
	t.Helper()
	assert.Equal(t, want.AllowUnattestableDevices, got.AllowUnattestableDevices, "AllowUnattestableDevices")
	assert.Equal(t, want.AllowUnpinnedSignatures, got.AllowUnpinnedSignatures, "AllowUnpinnedSignatures")
	assert.Equal(t, want.AllowSecretExport, got.AllowSecretExport, "AllowSecretExport")
	require.Len(t, got.AllowedApplications, len(want.AllowedApplications), "AllowedApplications")
	for i, w := range want.AllowedApplications {
		g := got.AllowedApplications[i]
		assert.Equal(t, w.PackageName, g.PackageName)
		if len(w.SigningDigests) == 0 {
			assert.Empty(t, g.SigningDigests, w.PackageName)
			continue
		}
		assert.Equal(t, w.SigningDigests, g.SigningDigests, w.PackageName)
	}
}
