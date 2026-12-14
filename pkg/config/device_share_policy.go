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
	"sort"
	"strings"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// DeviceSharePolicy is the set of device-share decisions: whether a phone
// whose hardware attestation cannot be verified may pair, which attested
// application builds may pair, whether an unpinned signature is accepted,
// and whether the password vault or OATH secrets may be exported to a
// phone. The host gets it as one value from its SO-sealed local policy and
// from the go-xkms backend. The zero value allows nothing.
type DeviceSharePolicy struct {
	AllowUnattestableDevices bool                         `json:"allow_unattestable_devices"`
	AllowedApplications      []pairing.AllowedApplication `json:"allowed_applications"`
	AllowUnpinnedSignatures  bool                         `json:"allow_unpinned_signatures"`
	AllowSecretExport        bool                         `json:"allow_secret_export"`
}

// DeviceSharePolicy returns the device-share fields of a sealed, verified
// policy section, deep-copied, and true. A nil policy or an unsealed section
// returns the zero value and false: an unsealed section is not the Security
// Officer's policy.
//
// The lock flags are not part of the value: they stay with the local
// two-plane decisions between the user's settings and the sealed section
// (xkey/cmd/xkey/cmd/device_pairing_policy_shared.go:203, :230).
func (vp *VerifiedPolicy) DeviceSharePolicy() (DeviceSharePolicy, bool) {
	if vp == nil || vp.State != PolicySealedVerified {
		return DeviceSharePolicy{}, false
	}
	return DeviceSharePolicy{
		AllowUnattestableDevices: vp.Policy.PairingAllowUnattestableDevices,
		AllowedApplications:      copyApplications(vp.Policy.PairingAllowedApplications),
		AllowUnpinnedSignatures:  vp.Policy.PairingAllowUnpinnedSignatures,
		AllowSecretExport:        vp.Policy.PhoneSyncAllowSecretExport,
	}, true
}

// Stricter returns the narrower of p and q: the host applies the stricter of
// its SO-sealed local policy and the go-xkms policy (row
// device-policy-source). It never allows what either side refuses: every
// permission is allowed only when both sides allow it, and an application or
// signing digest survives only when both sides accept it. A side accepts a
// package only through its entries for it, judged as the pairing gate judges
// them: an entry with no digest accepts any signature only when that side
// allows unpinned signatures (otherwise it accepts nothing), and a blank
// digest matches no signer. So a package is dropped when either side does not
// list it or accepts no digest for it, or when both pin digests and none is
// common (compared case-insensitively); when one side accepts any signature
// it keeps the other side's digests, and when both do it keeps none. Stricter
// is commutative: applications are sorted by package name and digests are
// lower-cased and sorted. The result never aliases p's or q's slices.
func (p DeviceSharePolicy) Stricter(q DeviceSharePolicy) DeviceSharePolicy {
	return DeviceSharePolicy{
		AllowUnattestableDevices: p.AllowUnattestableDevices && q.AllowUnattestableDevices,
		AllowedApplications:      intersectApplications(p.AllowedApplications, q.AllowedApplications, p.AllowUnpinnedSignatures, q.AllowUnpinnedSignatures),
		AllowUnpinnedSignatures:  p.AllowUnpinnedSignatures && q.AllowUnpinnedSignatures,
		AllowSecretExport:        p.AllowSecretExport && q.AllowSecretExport,
	}
}

// copyApplications deep-copies an allow-list, including each digest list.
func copyApplications(apps []pairing.AllowedApplication) []pairing.AllowedApplication {
	if apps == nil {
		return nil
	}
	out := make([]pairing.AllowedApplication, len(apps))
	for i, app := range apps {
		out[i] = pairing.AllowedApplication{PackageName: app.PackageName}
		if app.SigningDigests != nil {
			out[i].SigningDigests = append([]string(nil), app.SigningDigests...)
		}
	}
	return out
}

// pinnedDigests is one side's answer for a package: unpinned when any entry
// for it accepts any signature, otherwise the set of lower-cased digests its
// entries pin.
type pinnedDigests struct {
	unpinned bool
	digests  map[string]struct{}
}

// indexApplications folds an allow-list by package name into what the side
// actually accepts, judged as pairing.ApplicationPolicy.Match judges it. An
// entry matches on its own, so a package listed twice accepts what either
// entry accepts. An entry with no digest accepts any signature only when
// allowUnpinned is set and accepts nothing otherwise; a blank digest matches
// no signer. A package whose entries accept nothing is left out.
func indexApplications(apps []pairing.AllowedApplication, allowUnpinned bool) map[string]*pinnedDigests {
	index := make(map[string]*pinnedDigests, len(apps))
	for _, app := range apps {
		entry, ok := index[app.PackageName]
		if !ok {
			entry = &pinnedDigests{digests: map[string]struct{}{}}
		}
		if len(app.SigningDigests) == 0 && allowUnpinned {
			entry.unpinned = true
		}
		for _, d := range app.SigningDigests {
			if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
				entry.digests[d] = struct{}{}
			}
		}
		if !ok && (entry.unpinned || len(entry.digests) > 0) {
			index[app.PackageName] = entry
		}
	}
	return index
}

// intersectApplications keeps the packages both sides accept, with the
// narrower signing-digest answer for each: a package or digest survives only
// when both sides accept it. aUnpinned and bUnpinned are each side's
// AllowUnpinnedSignatures.
func intersectApplications(a, b []pairing.AllowedApplication, aUnpinned, bUnpinned bool) []pairing.AllowedApplication {
	left, right := indexApplications(a, aUnpinned), indexApplications(b, bUnpinned)
	var out []pairing.AllowedApplication
	for name, l := range left {
		r, ok := right[name]
		if !ok {
			continue
		}
		var digests []string
		switch {
		case l.unpinned && r.unpinned:
		case l.unpinned:
			digests = sortedDigests(r.digests, nil)
		case r.unpinned:
			digests = sortedDigests(l.digests, nil)
		default:
			digests = sortedDigests(l.digests, r.digests)
			if len(digests) == 0 {
				continue
			}
		}
		out = append(out, pairing.AllowedApplication{PackageName: name, SigningDigests: digests})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PackageName < out[j].PackageName })
	return out
}

// sortedDigests returns the digests of set, restricted to also when also is
// not nil, in sorted order.
func sortedDigests(set, also map[string]struct{}) []string {
	var out []string
	for d := range set {
		if also != nil {
			if _, ok := also[d]; !ok {
				continue
			}
		}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
