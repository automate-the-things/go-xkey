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

package frontend

import (
	"io/fs"
	"strings"
	"testing"
)

// TestAssets_ShipThirdPartyNotices proves the embedded frontend carries the
// license text of the code it bundles: the minifier drops license comments,
// and the xterm.js MIT license requires its copyright and permission notice
// in every copy. Each check reads the xterm section alone, so another
// package's MIT text cannot satisfy it.
func TestAssets_ShipThirdPartyNotices(t *testing.T) {
	data, err := fs.ReadFile(Assets, "dist/THIRD-PARTY-NOTICES.md")
	if err != nil {
		t.Fatalf("embedded dist has no third-party notices: %v", err)
	}
	notices := string(data)

	license := noticeSection(t, notices, "## @xterm/xterm ")
	for _, want := range []string{
		"Copyright (c) 2017-2019, The xterm.js authors",
		"The above copyright notice and this permission notice shall be included in",
	} {
		if !strings.Contains(license, want) {
			t.Errorf("@xterm/xterm license section lacks %q", want)
		}
	}

	// The copyright headers the minifier strips from the xterm.js asset.
	headers := noticeSection(t, notices, "### @xterm/xterm ")
	for _, want := range []string{
		"Copyright (c) 2014-2024 The xterm.js authors",
		"Copyright (c) 2012-2013, Christopher Jeffrey",
		"Copyright (c) 2011 Fabrice Bellard",
		"Copyright (c) Microsoft Corporation",
	} {
		if !strings.Contains(headers, want) {
			t.Errorf("@xterm/xterm source header section lacks %q", want)
		}
	}
}

// noticeSection returns the notices section whose heading line starts with
// heading, up to the next heading of the same or a higher level.
func noticeSection(t *testing.T, notices, heading string) string {
	t.Helper()
	level := strings.Index(heading, " ")
	var section []string
	in := false
	for _, line := range strings.Split(notices, "\n") {
		if in {
			hashes := len(line) - len(strings.TrimLeft(line, "#"))
			if hashes > 0 && hashes <= level && strings.HasPrefix(line[hashes:], " ") {
				break
			}
			section = append(section, line)
			continue
		}
		in = strings.HasPrefix(line, heading)
	}
	if !in {
		t.Fatalf("third-party notices have no section %q", strings.TrimSpace(heading))
	}
	return strings.Join(section, "\n")
}
