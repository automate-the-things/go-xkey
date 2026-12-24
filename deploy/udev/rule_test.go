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

package udev

import (
	"embed"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//go:embed *-xkey-aoa.rules
var aoaRuleFiles embed.FS

// udevToken is one `KEY{attr}<op>"value"` part of a udev rule line.
var udevToken = regexp.MustCompile(`^([A-Z]+(?:\{[^{}]+\})?)(==|!=|\+=|-=|:=|=)"([^"]*)"$`)

type token struct{ key, op, value string }

func (tok token) isMatch() bool { return tok.op == "==" || tok.op == "!=" }

type rule []token

// parseRule parses one rule line and fails the test on anything it does not
// understand, a continuation line included.
func parseRule(t *testing.T, line string) rule {
	t.Helper()
	var r rule
	for _, part := range strings.Split(line, ",") {
		m := udevToken.FindStringSubmatch(strings.TrimSpace(part))
		require.NotNil(t, m, "not a udev token: %q in %q", part, line)
		r = append(r, token{key: m[1], op: m[2], value: m[3]})
	}
	return r
}

// matches reports whether every match token of r accepts a USB device with
// the given IDs. A value is a list of glob patterns separated by "|".
func (r rule) matches(t *testing.T, vendor, product string) bool {
	t.Helper()
	device := map[string]string{
		"SUBSYSTEM":       "usb",
		"ATTR{idVendor}":  vendor,
		"ATTR{idProduct}": product,
	}
	for _, tok := range r {
		if !tok.isMatch() {
			continue
		}
		got, known := device[tok.key]
		require.True(t, known, "the test does not know the match key %s", tok.key)
		hit := false
		for _, pattern := range strings.Split(tok.value, "|") {
			ok, err := path.Match(pattern, got)
			require.NoError(t, err)
			hit = hit || ok
		}
		if hit != (tok.op == "==") {
			return false
		}
	}
	return true
}

func (r rule) conditions() []token {
	var out []token
	for _, tok := range r {
		if tok.isMatch() {
			out = append(out, tok)
		}
	}
	return out
}

func (r rule) assignments() []token {
	var out []token
	for _, tok := range r {
		if !tok.isMatch() {
			out = append(out, tok)
		}
	}
	return out
}

// aoaRule returns the shipped file's name, its text, its rules, and the rules
// it holds as comments for an administrator to enable.
func aoaRule(t *testing.T) (name, text string, active, commented []rule) {
	t.Helper()
	files, err := aoaRuleFiles.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, files, 1, "one AOA rule file is shipped")
	name = files[0].Name()
	data, err := aoaRuleFiles.ReadFile(name)
	require.NoError(t, err)
	text = string(data)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "#SUBSYSTEM"):
			commented = append(commented, parseRule(t, strings.TrimPrefix(line, "#")))
		case line == "" || strings.HasPrefix(line, "#"):
		default:
			active = append(active, parseRule(t, line))
		}
	}
	require.NotEmpty(t, active, "the file has a rule")
	return name, text, active, commented
}

func TestAOARule_MatchesTheAccessoryIDs(t *testing.T) {
	_, _, active, commented := aoaRule(t)
	require.Len(t, commented, 3)
	variants := []struct {
		name  string
		rules []rule
	}{
		{"active", active},
		{"group variant", commented[1:2]},
	}
	cases := []struct {
		vendor, product string
		want            bool
	}{
		{"18d1", "2d00", true},
		{"18d1", "2d01", true},
		{"18d1", "2d02", true},
		{"18d1", "2d03", true},
		{"18d1", "2d04", true},
		{"18d1", "2d05", true},
		{"18d1", "2cff", false},
		{"18d1", "2d06", false},
		{"18d1", "4ee7", false}, // a Pixel outside accessory mode
		{"04e8", "6860", false}, // a maker's own ID
		{"04e8", "2d00", false}, // another vendor with an accessory product ID
	}
	for _, variant := range variants {
		for _, tc := range cases {
			t.Run(variant.name+"/"+tc.vendor+":"+tc.product, func(t *testing.T) {
				got := false
				for _, r := range variant.rules {
					got = got || r.matches(t, tc.vendor, tc.product)
				}
				assert.Equal(t, tc.want, got)
			})
		}
	}
}

// The templates for the phone's normal ID name both IDs, so an administrator
// who fills them in grants access to that phone only.
func TestAOARule_NormalIDTemplatesNameBothIDs(t *testing.T) {
	_, _, _, commented := aoaRule(t)
	require.Len(t, commented, 3)
	want := []token{
		{"SUBSYSTEM", "==", "usb"},
		{"ATTR{idVendor}", "==", "<vendor>"},
		{"ATTR{idProduct}", "==", "<product>"},
	}
	assert.Equal(t, want, commented[0].conditions(), "the uaccess template")
	assert.Equal(t, want, commented[2].conditions(), "the group template")
}

func TestAOARule_GrantsAccessThroughUaccessOnly(t *testing.T) {
	_, text, active, commented := aoaRule(t)
	uaccess := []token{{"TAG", "+=", "uaccess"}}
	for _, r := range active {
		assert.Equal(t, uaccess, r.assignments(), "the only assignment is the uaccess tag")
	}

	// The rules an administrator can enable: the phone's normal ID, and the
	// group variant for a host without a seat, for the accessory IDs and for
	// the phone's normal ID.
	require.Len(t, commented, 3)
	assert.Equal(t, uaccess, commented[0].assignments())
	group := []token{{"GROUP", "=", "<group>"}, {"MODE", "=", "0660"}}
	assert.Equal(t, group, commented[1].assignments())
	assert.True(t, commented[1].matches(t, "18d1", "2d00"))
	assert.Equal(t, group, commented[2].assignments())

	assert.NotContains(t, text, "0666", "no world-writable mode, in a comment either")
}

func TestAOARule_SortsBeforeTheSeatRules(t *testing.T) {
	name, _, _, _ := aoaRule(t)
	// udev reads the rule files of all directories in the order of their names.
	assert.Regexp(t, `^[0-9]{2}-`, name)
	assert.Less(t, name, "73-seat-late.rules")
}
