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
// entry's nil signing-digest list loads back nil and an explicitly empty one
// loads back empty and non-nil.
func TestPairingAllowedApplications_NilAndEmptyDigestsSurviveSaveAndLoad(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.example.nil"},
		{PackageName: "com.example.empty", SigningDigests: []string{}},
	}
	cfg.Policy.PairingAllowUnpinnedSignatures = true

	loaded := saveAndReload(t, cfg)

	require.Len(t, loaded.Policy.PairingAllowedApplications, 2)
	assert.Equal(t, cfg.Policy.PairingAllowedApplications, loaded.Policy.PairingAllowedApplications)
	assert.Nil(t, loaded.Policy.PairingAllowedApplications[0].SigningDigests)
	require.NotNil(t, loaded.Policy.PairingAllowedApplications[1].SigningDigests)
	assert.Empty(t, loaded.Policy.PairingAllowedApplications[1].SigningDigests)

	// And once more: the reloaded list saves and loads unchanged.
	again := saveAndReload(t, loaded)
	assert.Nil(t, again.Policy.PairingAllowedApplications[0].SigningDigests)
	require.NotNil(t, again.Policy.PairingAllowedApplications[1].SigningDigests)
}

// TestPairingAllowedApplications_LegacyKeysVerifyOriginalSeal: an allow-list
// hand-written with the Go field names, which decoded before the
// mapstructure tags were added, still decodes in full and verifies the seal
// written over it, in any case and alongside the tagged spellings. Where an
// entry carries both spellings of a field, the seal is over the value the
// earlier decoder read, the Go field name's.
func TestPairingAllowedApplications_LegacyKeysVerifyOriginalSeal(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.automatethethings.xkey", SigningDigests: []string{allowListDigestA, allowListDigestB}},
		{PackageName: "com.example.Mixed", SigningDigests: []string{allowListDigestC}},
		{PackageName: "com.example.Both", SigningDigests: []string{allowListDigestA}},
	}
	configDir := sealPolicy(t, cfg, testSOPIN)

	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`policy:
  pairing_allowed_applications:
    - PackageName: com.automatethethings.xkey
      SigningDigests:
        - `+allowListDigestA+`
        - `+allowListDigestB+`
    - packageName: com.example.Mixed
      signingdigests: [`+allowListDigestC+`]
    - package_name: com.example.Ignored
      PackageName: com.example.Both
      signing_digests: [`+allowListDigestC+`]
      SigningDigests: [`+allowListDigestA+`]
`), 0o600))
	loaded, err := LoadFromPath(path)
	require.NoError(t, err)
	assert.Equal(t, cfg.Policy.PairingAllowedApplications, loaded.Policy.PairingAllowedApplications)

	vp, err := LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.NoError(t, err)
	assert.Equal(t, PolicySealedVerified, vp.State)
	assert.Equal(t, cfg.Policy.PairingAllowedApplications, vp.Policy.PairingAllowedApplications)
}
