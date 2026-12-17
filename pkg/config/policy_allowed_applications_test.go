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
// written over it, in any case and alongside the tagged spellings when both
// spellings of a field carry the same value.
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
    - package_name: com.example.Both
      PackageName: com.example.Both
      signing_digests: [`+allowListDigestA+`]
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

// TestPairingAllowedApplications_MisspelledDigestKeyIsRefused tells an
// entry that omits signing_digests, which loads unpinned, from one that
// misspells it, which must not be applied: mapstructure ignores an unknown
// key, so the misspelled entry would load with its package name and no pins,
// and AllowUnpinnedSignatures, set for another entry, would accept any
// signer. The load itself succeeds, so a command that never reads the
// allow-list still starts; the policy can be neither sealed nor verified.
func TestPairingAllowedApplications_MisspelledDigestKeyIsRefused(t *testing.T) {
	write := func(t *testing.T, entry string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "xkey.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`policy:
  pairing_allow_unpinned_signatures: true
  pairing_allowed_applications:
    - package_name: com.example.debug
    - package_name: com.automatethethings.xkey
`+entry), 0o600))
		return path
	}

	t.Run("omitted digest list loads unpinned", func(t *testing.T) {
		loaded, err := LoadFromPath(write(t, ""))
		require.NoError(t, err)
		require.Len(t, loaded.Policy.PairingAllowedApplications, 2)
		assert.Equal(t, "com.automatethethings.xkey", loaded.Policy.PairingAllowedApplications[1].PackageName)
		assert.Nil(t, loaded.Policy.PairingAllowedApplications[1].SigningDigests)
		_, err = PolicyCanonicalJSON(&loaded.Policy)
		require.NoError(t, err)
	})

	for _, key := range []string{"signing_digest", "signingdigest", "signing-digests", "SigningDigest", "comment"} {
		t.Run("misspelled "+key+" is refused at use", func(t *testing.T) {
			loaded, err := LoadFromPath(write(t, "      "+key+": ["+allowListDigestA+"]\n"))
			require.NoError(t, err, "an allow-list fault must not fail the load")
			// viper lower-cases the keys of a list entry before the hook sees them.
			requireAllowListRefused(t, loaded, strings.ToLower(key))
		})
	}
}

// requireAllowListRefused asserts that the loaded policy can be neither
// sealed nor verified, naming want.
func requireAllowListRefused(t *testing.T, loaded *Config, want string) {
	t.Helper()
	_, err := PolicyCanonicalJSON(&loaded.Policy)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConfigInvalid)
	assert.Contains(t, err.Error(), want)

	_, err = ComputePolicyHMAC(&loaded.Policy, testSOPIN, []byte("0123456789abcdef"))
	require.Error(t, err, "sealing must refuse the allow-list")

	configDir := sealPolicy(t, DefaultConfig(), testSOPIN)
	vp, err := LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.Error(t, err, "verification must refuse the allow-list")
	assert.Nil(t, vp)
	assert.ErrorIs(t, err, ErrPolicyUnverifiable)
}

// TestPairingAllowedApplications_ConflictingSpellingsAreRefused: an entry
// that gives one field two different values under two spellings is refused
// rather than resolved, so a legacy empty SigningDigests cannot discard a
// populated signing_digests pin, nor the reverse. Identical values load.
func TestPairingAllowedApplications_ConflictingSpellingsAreRefused(t *testing.T) {
	for name, entry := range map[string]string{
		"empty legacy digests beside pinned": "    - package_name: com.automatethethings.xkey\n" +
			"      signing_digests: [" + allowListDigestA + "]\n      SigningDigests: []\n",
		"pinned legacy digests beside empty": "    - package_name: com.automatethethings.xkey\n" +
			"      signing_digests: []\n      SigningDigests: [" + allowListDigestA + "]\n",
		"different digests": "    - package_name: com.automatethethings.xkey\n" +
			"      signing_digests: [" + allowListDigestA + "]\n      signingDigests: [" + allowListDigestB + "]\n",
		"different package names": "    - package_name: com.automatethethings.xkey\n" +
			"      PackageName: com.example.other\n      signing_digests: [" + allowListDigestA + "]\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkey.yaml")
			require.NoError(t, os.WriteFile(path, []byte("policy:\n"+
				"  pairing_allow_unpinned_signatures: true\n"+
				"  pairing_allowed_applications:\n"+entry), 0o600))
			loaded, err := LoadFromPath(path)
			require.NoError(t, err)
			requireAllowListRefused(t, loaded, "two different values")
		})
	}
}

// TestPairingAllowedApplications_EmptyScalarDigestsAreRefused tells an
// explicit empty list, which is an unpinned rule, from an empty scalar, which
// the weak decoder would also turn into one: a template that left
// signing_digests blank must not authorize any signer.
func TestPairingAllowedApplications_EmptyScalarDigestsAreRefused(t *testing.T) {
	load := func(t *testing.T, value string) *Config {
		t.Helper()
		path := filepath.Join(t.TempDir(), "xkey.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`policy:
  pairing_allow_unpinned_signatures: true
  pairing_allowed_applications:
    - package_name: com.automatethethings.xkey
      signing_digests: `+value+"\n"), 0o600))
		loaded, err := LoadFromPath(path)
		require.NoError(t, err)
		return loaded
	}

	t.Run("explicit empty list loads", func(t *testing.T) {
		loaded := load(t, "[]")
		require.Len(t, loaded.Policy.PairingAllowedApplications, 1)
		require.NotNil(t, loaded.Policy.PairingAllowedApplications[0].SigningDigests)
		assert.Empty(t, loaded.Policy.PairingAllowedApplications[0].SigningDigests)
		_, err := PolicyCanonicalJSON(&loaded.Policy)
		require.NoError(t, err)
	})
	for name, value := range map[string]string{
		"empty string": `""`,
		"null":         "",
		"digest":       allowListDigestA,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			requireAllowListRefused(t, load(t, value), "want a list")
		})
	}
}

// TestPairingAllowedApplications_FaultySaveKeepsWhatWasWritten: saving a
// config whose allow-list was refused writes the list back as written, so a
// save of an unrelated setting neither repairs nor drops it; a caller that
// replaces the list clears the fault.
func TestPairingAllowedApplications_FaultySaveKeepsWhatWasWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`policy:
  pairing_allowed_applications:
    - package_name: com.automatethethings.xkey
      signing_digests: [`+allowListDigestA+`]
      note: kept
`), 0o600))
	loaded, err := LoadFromPath(path)
	require.NoError(t, err)

	again := saveAndReload(t, loaded)
	requireAllowListRefused(t, again, `"note"`)

	again.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.automatethethings.xkey", SigningDigests: []string{allowListDigestA}},
	}
	_, err = PolicyCanonicalJSON(&again.Policy)
	require.NoError(t, err)
	fixed := saveAndReload(t, again)
	assert.Equal(t, again.Policy.PairingAllowedApplications, fixed.Policy.PairingAllowedApplications)
	_, err = PolicyCanonicalJSON(&fixed.Policy)
	require.NoError(t, err)
}

// TestPairingAllowedApplications_MixedSpellingUpgradeFailsClosed is the
// upgrade fixture for an entry sealed with PackageName beside
// signing_digests. The earlier decoder read the package name and ignored the
// digest list, so the seal was written over an unpinned entry; this decoder
// reads both, the canonical JSON differs, and the old seal must be refused,
// never honoured with either reading. The SO reviews and reseals such a
// policy after the upgrade (CHANGELOG.md).
func TestPairingAllowedApplications_MixedSpellingUpgradeFailsClosed(t *testing.T) {
	asSealed := DefaultConfig()
	asSealed.Policy.PairingAllowedApplications = []pairing.AllowedApplication{
		{PackageName: "com.automatethethings.xkey"},
	}
	configDir := sealPolicy(t, asSealed, testSOPIN)

	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`policy:
  pairing_allowed_applications:
    - PackageName: com.automatethethings.xkey
      signing_digests: [`+allowListDigestA+`]
`), 0o600))
	loaded, err := LoadFromPath(path)
	require.NoError(t, err)
	assert.Equal(t, []pairing.AllowedApplication{
		{PackageName: "com.automatethethings.xkey", SigningDigests: []string{allowListDigestA}},
	}, loaded.Policy.PairingAllowedApplications)

	vp, err := LoadVerifiedPolicy(loaded, configDir, testSOPIN)
	require.Error(t, err)
	assert.Nil(t, vp)
	assert.ErrorIs(t, err, ErrPolicyUnverifiable)
	assert.ErrorIs(t, err, ErrPolicyHMACMismatch)
}
