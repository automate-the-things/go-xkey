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
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// PolicySection holds organization-level security policy that governs
// backend selection, PIN requirements, platform binding, and user
// permissions. Fields are exported with deterministic JSON struct tags
// so that json.Marshal produces a canonical byte representation suitable
// for HMAC integrity verification.
type PolicySection struct {
	MinPINLength               int      `yaml:"min_pin_length" json:"min_pin_length" mapstructure:"min_pin_length"`
	PINMaxAttempts             int      `yaml:"pin_max_attempts" json:"pin_max_attempts" mapstructure:"pin_max_attempts"`
	RequireSOPIN               bool     `yaml:"require_so_pin" json:"require_so_pin" mapstructure:"require_so_pin"`
	RequireUserPIN             bool     `yaml:"require_user_pin" json:"require_user_pin" mapstructure:"require_user_pin"`
	RequireEncryptedStorage    bool     `yaml:"require_encrypted_storage" json:"require_encrypted_storage" mapstructure:"require_encrypted_storage"`
	StorageType                string   `yaml:"storage_type" json:"storage_type" mapstructure:"storage_type"`
	RequireTPM                 bool     `yaml:"require_tpm" json:"require_tpm" mapstructure:"require_tpm"`
	AllowedBackends            []string `yaml:"allowed_backends" json:"allowed_backends" mapstructure:"allowed_backends"`
	DefaultBackend             string   `yaml:"default_backend" json:"default_backend" mapstructure:"default_backend"`
	FIDO2AlwaysUV              bool     `yaml:"fido2_always_uv" json:"fido2_always_uv" mapstructure:"fido2_always_uv"`
	FIDO2RequireUserPresence   bool     `yaml:"fido2_require_user_presence" json:"fido2_require_user_presence" mapstructure:"fido2_require_user_presence"`
	FIDO2UserIntentCheck       bool     `yaml:"fido2_user_intent_check" json:"fido2_user_intent_check" mapstructure:"fido2_user_intent_check"`
	AttestationMode            string   `yaml:"attestation_mode" json:"attestation_mode" mapstructure:"attestation_mode"`
	AllowAutoUnseal            bool     `yaml:"allow_auto_unseal" json:"allow_auto_unseal" mapstructure:"allow_auto_unseal"`
	UserCanConfigureAutoUnseal bool     `yaml:"user_can_configure_auto_unseal" json:"user_can_configure_auto_unseal" mapstructure:"user_can_configure_auto_unseal"`
	UserCanConfigureTheme      bool     `yaml:"user_can_configure_theme" json:"user_can_configure_theme" mapstructure:"user_can_configure_theme"`
	UserCanManageTrustStore    bool     `yaml:"user_can_manage_trust_store" json:"user_can_manage_trust_store" mapstructure:"user_can_manage_trust_store"`
	UserCanViewAuditLog        bool     `yaml:"user_can_view_audit_log" json:"user_can_view_audit_log" mapstructure:"user_can_view_audit_log"`
	UserCanManageSealedData    bool     `yaml:"user_can_manage_sealed_data" json:"user_can_manage_sealed_data" mapstructure:"user_can_manage_sealed_data"`
	UserCanChangeOwnPIN        bool     `yaml:"user_can_change_own_pin" json:"user_can_change_own_pin" mapstructure:"user_can_change_own_pin"`
	APIExplorerEnabled         bool     `yaml:"api_explorer_enabled" json:"api_explorer_enabled" mapstructure:"api_explorer_enabled"`
	APIExplorerSandboxPolicy   string   `yaml:"api_explorer_sandbox_policy" json:"api_explorer_sandbox_policy" mapstructure:"api_explorer_sandbox_policy"`
	DeveloperToolsEnabled      bool     `yaml:"developer_tools_enabled" json:"developer_tools_enabled" mapstructure:"developer_tools_enabled"`
	UserCanToggleDevTools      bool     `yaml:"user_can_toggle_dev_tools" json:"user_can_toggle_dev_tools" mapstructure:"user_can_toggle_dev_tools"`

	// Browser extension enterprise policy.
	ExtensionEnabled               bool     `yaml:"extension_enabled" json:"extension_enabled" mapstructure:"extension_enabled"`
	ExtensionRequireAuthentication bool     `yaml:"extension_require_authentication" json:"extension_require_authentication" mapstructure:"extension_require_authentication"`
	ExtensionRequirePairing        bool     `yaml:"extension_require_pairing" json:"extension_require_pairing" mapstructure:"extension_require_pairing"`
	ExtensionForceAudit            bool     `yaml:"extension_force_audit" json:"extension_force_audit" mapstructure:"extension_force_audit"`
	ExtensionAllowedDomains        []string `yaml:"extension_allowed_domains" json:"extension_allowed_domains" mapstructure:"extension_allowed_domains"`
	ExtensionBlockedDomains        []string `yaml:"extension_blocked_domains" json:"extension_blocked_domains" mapstructure:"extension_blocked_domains"`
	ExtensionMaxFillsPerMinute     int      `yaml:"extension_max_fills_per_minute" json:"extension_max_fills_per_minute" mapstructure:"extension_max_fills_per_minute"`
	UserCanConfigureExtension      bool     `yaml:"user_can_configure_extension" json:"user_can_configure_extension" mapstructure:"user_can_configure_extension"`

	// Phone-as-HSM pairing policy.
	//
	// PairingAllowUnattestableDevices is the enterprise/SO answer to "what
	// should `xkey device pair` do when the phone's hardware attestation
	// cannot be verified?". LockPairingAttestationPolicy decides whether it is
	// the answer that counts: while it is false the user's own setting in
	// devices.yaml governs, and while it is true this section does and the
	// user's setting is ignored. Owner ruling 2026-08-23 on #95.
	//
	// Both zero values are the safe ones, and that is deliberate rather than
	// incidental. This section's defaults do NOT survive a config file that
	// carries a partial `policy:` block -- measured: a file setting only
	// min_pin_length resolves require_user_pin, require_encrypted_storage and
	// every user_can_* field to false, because viper does not merge a struct
	// default key by key (filed as #114). A field whose secure state depended
	// on DefaultPolicy() would therefore be insecure for exactly those
	// deployments. Unset here means: not locked, and not allowed.
	PairingAllowUnattestableDevices bool `yaml:"pairing_allow_unattestable_devices" json:"pairing_allow_unattestable_devices" mapstructure:"pairing_allow_unattestable_devices"`
	LockPairingAttestationPolicy    bool `yaml:"lock_pairing_attestation_policy" json:"lock_pairing_attestation_policy" mapstructure:"lock_pairing_attestation_policy"`

	// PairingAllowedApplications and PairingAllowUnpinnedSignatures are the
	// enterprise/SO answer to which xkey-android builds' attestation pairing
	// and every re-attestation accept -- the same allow-list devices.yaml's
	// attestation_policy configures on the user plane (pairing.ApplicationPolicy,
	// #1305). LockPairingApplicationPolicy decides whether they are the answer
	// that counts: while false the user's devices.yaml governs, and while true
	// this section does, IN FULL -- attestation.ResolveApplicationPolicy
	// returns it outright rather than merging it with the user's entries, so a
	// locked deployment cannot be widened by appending an entry to
	// devices.yaml. Owner ruling 2026-09-29 on #1305, the enterprise half of
	// the same mechanism PairingAllowUnattestableDevices/
	// LockPairingAttestationPolicy already establishes above.
	//
	// Both zero values are the safe ones, for the reason documented on
	// PairingAllowUnattestableDevices: unset here means not locked (the user's
	// devices.yaml governs) and nothing enterprise-allowed, never a wider
	// default a partial policy file could fall into by omission.
	PairingAllowedApplications     []pairing.AllowedApplication `yaml:"pairing_allowed_applications" json:"pairing_allowed_applications" mapstructure:"pairing_allowed_applications"`
	PairingAllowUnpinnedSignatures bool                         `yaml:"pairing_allow_unpinned_signatures" json:"pairing_allow_unpinned_signatures" mapstructure:"pairing_allow_unpinned_signatures"`
	LockPairingApplicationPolicy   bool                         `yaml:"lock_pairing_application_policy" json:"lock_pairing_application_policy" mapstructure:"lock_pairing_application_policy"`

	// Phone sync export policy (go-xkms#1306).
	//
	// PhoneSyncAllowSecretExport is the enterprise/SO answer to "may `xkey
	// device listen`/`relay` serve remote.syncPasswords, remote.syncOATH and
	// remote.syncAll -- the bridge methods that export this host's password
	// vault or OATH secrets to the phone -- at all?". LockPhoneSyncPolicy
	// decides whether it is the answer that counts: while it is false the
	// operator's own --allow-sync flag for that session governs, and while
	// it is true this section does and --allow-sync is ignored. Mirrors
	// LockPairingAttestationPolicy's precedent above (owner ruling
	// 2026-08-23 on #95).
	//
	// Both zero values are the safe ones, for the same reason
	// PairingAllowUnattestableDevices's are: unset here means not locked,
	// and not allowed.
	PhoneSyncAllowSecretExport bool `yaml:"phone_sync_allow_secret_export" json:"phone_sync_allow_secret_export" mapstructure:"phone_sync_allow_secret_export"`
	LockPhoneSyncPolicy        bool `yaml:"lock_phone_sync_policy" json:"lock_phone_sync_policy" mapstructure:"lock_phone_sync_policy"`

	// PhoneAllowTCPTransport permits the TCP phone transport to be enabled in
	// enterprise mode. It never enables TCP by itself: the operator still opts
	// in with the config key phone.tcp_transport_enabled or the --enable-tcp
	// flag. Default false. When LockPhoneTransportPolicy is true, a false value
	// refuses TCP even with the key or the flag; when it is not locked, a false
	// value only logs a warning.
	//
	// LockPhoneTransportPolicy makes PhoneAllowTCPTransport binding on the key
	// and the flag. Like every lock here, it counts only from a sealed and
	// verified policy section. A sealed section that the run cannot verify
	// refuses TCP, because it may hold this lock (ResolveTCPTransport).
	PhoneAllowTCPTransport   bool `yaml:"phone_allow_tcp_transport" json:"phone_allow_tcp_transport" mapstructure:"phone_allow_tcp_transport"`
	LockPhoneTransportPolicy bool `yaml:"lock_phone_transport_policy" json:"lock_phone_transport_policy" mapstructure:"lock_phone_transport_policy"`

	OrganizationName string `yaml:"organization_name" json:"organization_name" mapstructure:"organization_name"`
	PolicyVersion    int    `yaml:"policy_version" json:"policy_version" mapstructure:"policy_version"`

	// allowList is set by the load when a pairing_allowed_applications entry
	// could not be decoded faithfully (#45). Unexported, it is in neither the
	// canonical JSON nor xkey.yaml. Only a load of the corrected file clears it.
	allowList *allowListIssue
}

// allowListIssue is a pairing_allowed_applications fault found at load: the
// error, the list as xkey.yaml wrote it (nil when the load could not tell how
// it was written), and the list it decoded to.
type allowListIssue struct {
	err     error
	raw     any
	decoded []pairing.AllowedApplication
}

// pendingAllowList returns the load's allow-list fault, or nil. The fault
// stays with the section, whatever is done to PairingAllowedApplications: a
// faulty entry decodes as an empty placeholder, which an edit elsewhere in the
// list does not repair. It is cleared by correcting the config file and loading
// it again; a new PolicySection value carries none.
func (p *PolicySection) pendingAllowList() *allowListIssue {
	if p == nil {
		return nil
	}
	return p.allowList
}

// DefaultPolicy returns a PolicySection populated with secure defaults
// suitable for standalone desktop use.
func DefaultPolicy() *PolicySection {
	return &PolicySection{
		MinPINLength:                   6,
		PINMaxAttempts:                 5,
		RequireSOPIN:                   true,
		RequireUserPIN:                 true,
		RequireEncryptedStorage:        true,
		StorageType:                    "barrier",
		UserCanConfigureAutoUnseal:     true,
		UserCanConfigureTheme:          true,
		UserCanManageTrustStore:        true,
		UserCanViewAuditLog:            true,
		UserCanManageSealedData:        true,
		UserCanChangeOwnPIN:            true,
		APIExplorerEnabled:             true,
		DeveloperToolsEnabled:          true,
		UserCanToggleDevTools:          true,
		FIDO2RequireUserPresence:       true,
		FIDO2UserIntentCheck:           true,
		ExtensionEnabled:               true,
		ExtensionRequireAuthentication: true,
		ExtensionRequirePairing:        true,
		ExtensionForceAudit:            true,
		UserCanConfigureExtension:      true,
		PolicyVersion:                  1,
	}
}

// PolicyCanonicalJSON returns the deterministic JSON encoding of the
// PolicySection. Because encoding/json marshals struct fields in the
// order they are declared, the output is stable and suitable for HMAC
// computation without requiring sorted-key canonicalization.
//
// The corollary, which every change to the struct above inherits: adding,
// removing or reordering a field changes this encoding, so an enterprise
// deployment must RE-SEAL its policy (ComputePolicyHMAC) after upgrading to a
// build with a different field set. An unsealed upgrade reads as tampered,
// which is the correct direction to fail but is a migration step, not a bug.
//
// A policy whose pairing_allowed_applications entries could not be decoded
// faithfully has no canonical encoding: it can be neither sealed nor
// verified, so the allow-list is never applied (#45).
func PolicyCanonicalJSON(p *PolicySection) ([]byte, error) {
	if issue := p.pendingAllowList(); issue != nil {
		return nil, issue.err
	}
	return json.Marshal(p)
}

// policySectionYAML is PolicySection without its MarshalYAML method, so
// MarshalYAML can encode the section's fields without recursing.
type policySectionYAML PolicySection

// MarshalYAML writes the section with every nil slice field omitted, so that
// xkey.yaml loads back exactly the section that was saved.
//
// The seal covers PolicyCanonicalJSON, where a nil slice is `null` and an
// empty one is `[]`. yaml.v3 writes both as `[]`, and viper decodes `[]` as
// an empty, non-nil slice, so a policy sealed with a nil slice (every
// DefaultPolicy-derived section: allowed_backends, extension_*_domains,
// pairing_allowed_applications) failed verification once xkey.yaml had been
// saved and loaded again (#45). An omitted key decodes onto DefaultConfig's
// value, which is nil for every slice field, while an empty non-nil slice
// is still written as `[]` and loads back as one.
//
// A refused allow-list is written back as xkey.yaml wrote it, or the save
// fails; see refusedAllowListYAML.
func (p PolicySection) MarshalYAML() (interface{}, error) {
	// Before anything is left out: a refused list set to nil is an edit too.
	refused, err := p.refusedAllowListYAML()
	if err != nil {
		return nil, err
	}

	var node yaml.Node
	if err := node.Encode(policySectionYAML(p)); err != nil {
		return nil, err
	}

	omit := make(map[string]bool)
	v := reflect.ValueOf(p)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Slice || !f.IsNil() {
			continue
		}
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name != "" && name != "-" {
			omit[name] = true
		}
	}

	kept := node.Content[:0]
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Value == "pairing_allowed_applications" && refused != nil {
			kept = append(kept, key, refused)
			continue
		}
		if omit[key.Value] {
			continue
		}
		if key.Value == "pairing_allowed_applications" {
			omitNilSigningDigests(value, p.PairingAllowedApplications)
		}
		kept = append(kept, key, value)
	}
	node.Content = kept
	return &node, nil
}

// refusedAllowListYAML returns the refused allow-list as xkey.yaml wrote it, so
// that saving an unrelated setting neither repairs nor loses it, or nil when
// the load refused no list.
//
// An edit to the list cannot be saved over it: the edit would either be lost or
// overwrite the faulty entries' original data. A list the load could not find
// as written cannot be saved either: only viper's copy of it is left, which the
// next load would accept.
func (p *PolicySection) refusedAllowListYAML() (*yaml.Node, error) {
	issue := p.pendingAllowList()
	if issue == nil {
		return nil, nil
	}
	if !reflect.DeepEqual(issue.decoded, p.PairingAllowedApplications) {
		return nil, fmt.Errorf("pairing_allowed_applications was edited while the list loaded from xkey.yaml "+
			"is refused; correct the list in the file and load it again: %w", issue.err)
	}
	if issue.raw == nil {
		return nil, fmt.Errorf("pairing_allowed_applications cannot be written back as xkey.yaml gives it; "+
			"correct the list in the file and load it again: %w", issue.err)
	}
	var raw yaml.Node
	if err := raw.Encode(issue.raw); err != nil {
		return nil, err
	}
	return &raw, nil
}

// omitNilSigningDigests drops signing_digests from each encoded allow-list
// entry whose SigningDigests is nil, and only from those: yaml.v3 writes a
// nil list as [], which loads back as an empty, non-nil slice, while an
// omitted key loads back nil, so the saved allow-list loads back exactly
// (#45). An explicitly empty list is still written as [] and loads back
// empty. This is done here, not in a pairing.AllowedApplication marshaler,
// so devices.yaml, which marshals the same type, keeps its format.
func omitNilSigningDigests(list *yaml.Node, apps []pairing.AllowedApplication) {
	if list.Kind != yaml.SequenceNode {
		return
	}
	for j, entry := range list.Content {
		if j >= len(apps) || apps[j].SigningDigests != nil || entry.Kind != yaml.MappingNode {
			continue
		}
		kept := entry.Content[:0]
		for k := 0; k+1 < len(entry.Content); k += 2 {
			if entry.Content[k].Value == "signing_digests" {
				continue
			}
			kept = append(kept, entry.Content[k], entry.Content[k+1])
		}
		entry.Content = kept
	}
}
