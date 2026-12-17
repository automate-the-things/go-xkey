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

package pairing

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// Attested-application refusals, shared by every decision that reads the
// attestationApplicationId: pairing, re-attestation and LDevID enrollment.
var (
	// ErrApplicationDenied means the attested application is not on the
	// allow-list, by package name or by signing certificate digest, or the
	// attestation names no application at all.
	ErrApplicationDenied = errors.New("pairing: attested application is not allowed")

	// ErrApplicationPolicyUnconfigured means no application is allow-listed,
	// so there is nothing to judge the attested application against and every
	// device is refused until an operator lists the builds it trusts.
	ErrApplicationPolicyUnconfigured = errors.New(
		"pairing: no application is allow-listed for device attestation - " +
			"configure allowed_applications (package_name and signing_digests)")
)

// AllowedApplication pins one application build.
//
// The package name alone is not an identity: anybody can build an APK claiming
// any package name. What makes it an identity is the signing certificate
// digest, which changes the moment the APK is rebuilt with a different key. So
// a rule with no digests is accepted only when the policy explicitly says
// unpinned builds are allowed.
type AllowedApplication struct {
	// PackageName is the Android package, e.g. com.automatethethings.xkey.
	// Compared exactly: Android package names are case-sensitive.
	//
	// Every field carries a mapstructure tag as well as json and yaml: viper
	// decodes xkey.yaml's policy.pairing_allowed_applications through
	// mapstructure, which without the tag matches neither package_name nor
	// signing_digests, so each entry came back empty and a sealed allow-list
	// no longer verified (#45). Before those tags, mapstructure matched the
	// Go field names case-insensitively, so a file may still spell the keys
	// PackageName and SigningDigests: DecodeAllowedApplicationKeys maps
	// those spellings onto the tagged keys at load.
	PackageName string `json:"package_name" yaml:"package_name" mapstructure:"package_name"`

	// SigningDigests are hex SHA-256 digests of acceptable signing
	// certificates. Empty means any signature, which is only honoured when
	// ApplicationPolicy.AllowUnpinnedSignatures is set.
	// MarshalYAML leaves the key out when the list is nil, so that a nil list
	// reloads as nil and an empty one as empty.
	SigningDigests []string `json:"signing_digests,omitempty" yaml:"signing_digests" mapstructure:"signing_digests"`
}

// allowedApplicationKeys maps each decoding key of AllowedApplication,
// lower-cased with underscores removed, to the key it is decoded from. It
// covers the snake_case tags and the Go field names an xkey.yaml written
// before the mapstructure tags may still carry.
var allowedApplicationKeys = map[string]string{
	"packagename":    "package_name",
	"signingdigests": "signing_digests",
}

// DecodeAllowedApplicationKeys returns a copy of raw, one allow-list entry as
// a config loader decoded it from YAML, with every spelling of a field's key
// renamed to the field's snake_case key: PackageName and package_name (in any
// case) both become package_name. When raw spells one field twice, the
// snake_case spelling wins. Keys naming no field are kept as they are.
func DecodeAllowedApplicationKeys(raw map[string]any) map[string]any {
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		canonical, ok := allowedApplicationKeys[strings.ToLower(strings.ReplaceAll(k, "_", ""))]
		if !ok {
			out[k] = v
			continue
		}
		if _, set := out[canonical]; set && !strings.EqualFold(k, canonical) {
			continue
		}
		out[canonical] = v
	}
	return out
}

// MarshalYAML writes the entry with its tagged keys, leaving signing_digests
// out when SigningDigests is nil. A nil list written as [] would reload as an
// empty, non-nil one; written as nothing, it reloads as nil.
func (a AllowedApplication) MarshalYAML() (interface{}, error) {
	if a.SigningDigests == nil {
		return struct {
			PackageName string `yaml:"package_name"`
		}{a.PackageName}, nil
	}
	type plain AllowedApplication
	return plain(a), nil
}

// ApplicationPolicy is the allow-list of application builds whose hardware
// attestation is accepted.
//
// Without it, a verified chain proves only that SOME application on a locked,
// verified-boot handset generated the key -- any app the handset runs could
// have produced the evidence. The attestationApplicationId, written by the
// Keystore daemon rather than by the calling app, is what narrows that to this
// application signed by this key.
//
// The zero value allow-lists nothing and refuses every device.
type ApplicationPolicy struct {
	// AllowedApplications lists the application builds that are accepted.
	AllowedApplications []AllowedApplication `json:"allowed_applications" yaml:"allowed_applications,omitempty"`

	// AllowUnpinnedSignatures honours allow-list entries that carry no signing
	// digests. Useful while developing against a debug build; leaving it on in
	// production means any APK claiming the package name is accepted.
	AllowUnpinnedSignatures bool `json:"allow_unpinned_signatures" yaml:"allow_unpinned_signatures,omitempty"`
}

// Configured reports whether any application is allow-listed.
func (p ApplicationPolicy) Configured() bool {
	return len(p.AllowedApplications) > 0
}

// Match checks the attested application against the allow-list and returns
// the package name and hex signing digest that matched.
//
// It refuses with ErrApplicationPolicyUnconfigured when nothing is
// allow-listed, and with ErrApplicationDenied when the attestation names no
// application or none of the named packages is allow-listed under one of its
// signing digests.
func (p ApplicationPolicy) Match(appID *xkms.AndroidAttestationApplicationID) (string, string, error) {
	if !p.Configured() {
		return "", "", ErrApplicationPolicyUnconfigured
	}
	if appID == nil || len(appID.Packages) == 0 {
		return "", "", &pairingproto.DetailError{Err: ErrApplicationDenied, Detail: ": the attestation names no application"}
	}

	digests := make([]string, 0, len(appID.SignatureDigests))
	for _, d := range appID.SignatureDigests {
		digests = append(digests, hex.EncodeToString(d))
	}

	unpinnedRefused := false
	names := make([]string, 0, len(appID.Packages))
	for _, pkg := range appID.Packages {
		names = append(names, pkg.Name)
		for _, allowed := range p.AllowedApplications {
			if pkg.Name != allowed.PackageName {
				continue
			}
			if len(allowed.SigningDigests) == 0 && !p.AllowUnpinnedSignatures {
				unpinnedRefused = true
				continue
			}
			if digest, ok := signerAllowed(allowed, digests); ok {
				return pkg.Name, digest, nil
			}
		}
	}

	detail := fmt.Sprintf(": packages %v signed by %v", names, digests)
	if unpinnedRefused {
		detail += " (an allow-listed entry carries no signing digest and allow_unpinned_signatures is off)"
	}
	return "", "", &pairingproto.DetailError{Err: ErrApplicationDenied, Detail: detail}
}

// signerAllowed reports whether one of the attested signing digests satisfies
// the entry, and which. An unpinned entry -- the caller has already checked it
// is permitted -- accepts any signer.
func signerAllowed(allowed AllowedApplication, digests []string) (string, bool) {
	if len(allowed.SigningDigests) == 0 {
		if len(digests) == 0 {
			return "", true
		}
		return digests[0], true
	}
	for _, want := range allowed.SigningDigests {
		for _, got := range digests {
			if strings.EqualFold(strings.TrimSpace(want), got) {
				return got, true
			}
		}
	}
	return "", false
}
