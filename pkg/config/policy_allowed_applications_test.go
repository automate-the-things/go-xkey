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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

const (
	allowListDigestA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	allowListDigestB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	allowListDigestC = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// allowListConfig returns a config whose policy carries a
// pairing_allowed_applications list with every AllowedApplication field set.
func allowListConfig() *Config {
	cfg := DefaultConfig()
	cfg.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.automatethethings.xkey", SigningDigests: []string{allowListDigestA, allowListDigestB}},
		{PackageName: "com.example.Other", SigningDigests: []string{allowListDigestC}},
	}
	cfg.Policy.LockPairingApplicationPolicy = true
	return cfg
}

// saveAndReload writes cfg to xkey.yaml in a fresh directory and loads it
// back through the production load path (viper + mapstructure).
func saveAndReload(t *testing.T, cfg *Config) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, SaveToPath(cfg, path))
	loaded, err := LoadFromPath(path)
	require.NoError(t, err)
	return loaded
}

// TestPairingAllowedApplications_SurviveSaveAndLoad is #45: every field of
// every allow-list entry must come back from xkey.yaml unchanged.
func TestPairingAllowedApplications_SurviveSaveAndLoad(t *testing.T) {
	cfg := allowListConfig()
	want := cfg.Policy.PairingAllowedApplications

	loaded := saveAndReload(t, cfg)
	assert.Equal(t, want, loaded.Policy.PairingAllowedApplications)
	assert.True(t, loaded.Policy.LockPairingApplicationPolicy)

	// The reloaded entries round-trip through YAML and JSON unchanged too.
	y, err := yaml.Marshal(loaded.Policy.PairingAllowedApplications)
	require.NoError(t, err)
	var fromYAML []pairing.AllowedApplication
	require.NoError(t, yaml.Unmarshal(y, &fromYAML))
	assert.Equal(t, want, fromYAML)

	j, err := json.Marshal(loaded.Policy.PairingAllowedApplications)
	require.NoError(t, err)
	var fromJSON []pairing.AllowedApplication
	require.NoError(t, json.Unmarshal(j, &fromJSON))
	assert.Equal(t, want, fromJSON)

	// The canonical JSON the seal covers is byte-identical after the trip.
	before, err := PolicyCanonicalJSON(&cfg.Policy)
	require.NoError(t, err)
	after, err := PolicyCanonicalJSON(&loaded.Policy)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after))
	assert.Equal(t, string(before), string(after))
}

// TestPairingAllowedApplications_SealedPolicyVerifiesAfterSaveAndLoad: a
// policy sealed with an allow-list still verifies once xkey.yaml has been
// saved and loaded again, including an entry with no pinned digests.
func TestPairingAllowedApplications_SealedPolicyVerifiesAfterSaveAndLoad(t *testing.T) {
	cfg := allowListConfig()
	cfg.Policy.PairingAllowedApplications = append(cfg.Policy.PairingAllowedApplications,
		pairing.AllowedApplication{PackageName: "com.example.unpinned"})
	cfg.Policy.PairingAllowUnpinnedSignatures = true
	configDir := sealPolicy(t, cfg, testSOPIN)

	loaded := saveAndReload(t, cfg)

	vp, err := LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.NoError(t, err)
	assert.Equal(t, PolicySealedVerified, vp.State)
	require.Len(t, vp.Policy.PairingAllowedApplications, 3)
	assert.Equal(t, "com.automatethethings.xkey", vp.Policy.PairingAllowedApplications[0].PackageName)
	assert.Equal(t, []string{allowListDigestA, allowListDigestB}, vp.Policy.PairingAllowedApplications[0].SigningDigests)
	assert.Equal(t, "com.example.unpinned", vp.Policy.PairingAllowedApplications[2].PackageName)
	assert.Nil(t, vp.Policy.PairingAllowedApplications[2].SigningDigests)
}

// TestPolicySection_NilAndEmptySlicesSurviveSaveAndLoad: the canonical JSON
// the seal covers tells a nil slice (null) from an empty one ([]), so
// xkey.yaml must give each back as it was saved.
func TestPolicySection_NilAndEmptySlicesSurviveSaveAndLoad(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.AllowedBackends = []string{}
	cfg.Policy.ExtensionAllowedDomains = nil
	cfg.Policy.PairingAllowedApplications = nil

	loaded := saveAndReload(t, cfg)

	require.NotNil(t, loaded.Policy.AllowedBackends)
	assert.Empty(t, loaded.Policy.AllowedBackends)
	assert.Nil(t, loaded.Policy.ExtensionAllowedDomains)
	assert.Nil(t, loaded.Policy.ExtensionBlockedDomains)
	assert.Nil(t, loaded.Policy.PairingAllowedApplications)

	before, err := PolicyCanonicalJSON(&cfg.Policy)
	require.NoError(t, err)
	after, err := PolicyCanonicalJSON(&loaded.Policy)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

// TestPairingAllowedApplications_NilAndEmptyDigestsSurviveSaveAndLoad: an
// unpinned entry's nil digest list reloads as nil and an explicitly empty one
// as empty, so the whole allow-list value survives xkey.yaml unchanged.
func TestPairingAllowedApplications_NilAndEmptyDigestsSurviveSaveAndLoad(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.example.nil"},
		{PackageName: "com.example.empty", SigningDigests: []string{}},
		{PackageName: "com.example.pinned", SigningDigests: []string{allowListDigestA}},
	}
	cfg.Policy.PairingAllowUnpinnedSignatures = true

	loaded := saveAndReload(t, cfg)

	got := loaded.Policy.PairingAllowedApplications
	require.Len(t, got, 3)
	assert.Nil(t, got[0].SigningDigests)
	require.NotNil(t, got[1].SigningDigests)
	assert.Empty(t, got[1].SigningDigests)
	assert.Equal(t, cfg.Policy.PairingAllowedApplications, got)
}

// TestPairingAllowedApplications_LegacyKeysVerifyOriginalSeal is the upgrade
// path: an xkey.yaml whose allow-list entries spell their keys PackageName and
// SigningDigests, which loaded before AllowedApplication carried mapstructure
// tags, still loads every entry and verifies the seal made over it.
func TestPairingAllowedApplications_LegacyKeysVerifyOriginalSeal(t *testing.T) {
	cfg := allowListConfig()
	cfg.Policy.PairingAllowedApplications = append(cfg.Policy.PairingAllowedApplications,
		pairing.AllowedApplication{PackageName: "com.example.unpinned"})
	cfg.Policy.PairingAllowUnpinnedSignatures = true
	configDir := sealPolicy(t, cfg, testSOPIN)

	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, SaveToPath(cfg, path))
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	legacy := strings.ReplaceAll(string(saved), "package_name:", "PackageName:")
	legacy = strings.ReplaceAll(legacy, "signing_digests:", "SigningDigests:")
	require.NotEqual(t, string(saved), legacy)
	require.NoError(t, os.WriteFile(path, []byte(legacy), 0o600))

	loaded, err := LoadFromPath(path)
	require.NoError(t, err)
	assert.Equal(t, cfg.Policy.PairingAllowedApplications, loaded.Policy.PairingAllowedApplications)

	vp, err := LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.NoError(t, err)
	assert.Equal(t, PolicySealedVerified, vp.State)
}

// TestPairingAllowedApplications_TamperedLegacyEntryFailsSeal: accepting the
// legacy key spelling does not loosen the seal; a digest changed in a legacy
// file is still refused.
func TestPairingAllowedApplications_TamperedLegacyEntryFailsSeal(t *testing.T) {
	cfg := allowListConfig()
	configDir := sealPolicy(t, cfg, testSOPIN)

	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, SaveToPath(cfg, path))
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	legacy := strings.ReplaceAll(string(saved), "package_name:", "PackageName:")
	legacy = strings.ReplaceAll(legacy, allowListDigestC, allowListDigestA)
	require.NoError(t, os.WriteFile(path, []byte(legacy), 0o600))

	loaded, err := LoadFromPath(path)
	require.NoError(t, err)
	_, err = LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.Error(t, err)
}
