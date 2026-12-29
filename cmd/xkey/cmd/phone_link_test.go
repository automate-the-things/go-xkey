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

//go:build ble

package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/phone"
)

// repoRoot is the module root, three levels above this package.
const repoRoot = "../../.."

var (
	makeAssignment = regexp.MustCompile(`^\s*(?:export\s+|override\s+)?([A-Za-z0-9_]+)\s*(?::=|::=|\?=|\+=|=)(.*)$`)
	makeReference  = regexp.MustCompile(`\$[({]([A-Za-z0-9_]+)[)}]`)
)

// makeVariables reads every assignment in the Makefile and the make
// fragments it includes, keeping every alternative a conditional offers.
func makeVariables(t *testing.T) map[string][]string {
	t.Helper()
	files := []string{filepath.Join(repoRoot, "Makefile")}
	fragments, err := filepath.Glob(filepath.Join(repoRoot, "scripts", "*.mk"))
	require.NoError(t, err)
	files = append(files, fragments...)

	vars := map[string][]string{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, line := range strings.Split(string(data), "\n") {
			if m := makeAssignment.FindStringSubmatch(line); m != nil {
				vars[m[1]] = append(vars[m[1]], m[2])
			}
		}
	}
	return vars
}

// expandMake returns the text of every value name can take, with every
// variable it references expanded the same way.
func expandMake(vars map[string][]string, name string, seen map[string]bool) string {
	if seen[name] {
		return ""
	}
	seen[name] = true
	var out strings.Builder
	for _, value := range vars[name] {
		out.WriteString(value)
		out.WriteString(" ")
		for _, ref := range makeReference.FindAllStringSubmatch(value, -1) {
			out.WriteString(expandMake(vars, ref[1], seen))
		}
	}
	return out.String()
}

// TestShippedTagSetsDoNotHoldSoftphone: the software-phone link is a test
// build only. No tag set a release, development or CLI build composes --
// the Makefile's BUILD_TAGS, DEV_TAGS and CLI_TAGS, with every variable they
// reference, and the release workflow's tags -- may hold `softphone`.
func TestShippedTagSetsDoNotHoldSoftphone(t *testing.T) {
	vars := makeVariables(t)
	for _, name := range []string{"BUILD_TAGS", "DEV_TAGS", "CLI_TAGS"} {
		require.NotEmpty(t, vars[name], "the Makefile no longer assigns %s; update this test", name)
		expanded := expandMake(vars, name, map[string]bool{})
		assert.NotContains(t, expanded, "softphone", "Makefile %s must not hold the softphone tag", name)
	}

	release, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	require.NoError(t, err)
	releaseTags := regexp.MustCompile(`(?m)^\s*XKEY_RELEASE_TAGS:\s*(.*)$`).FindSubmatch(release)
	require.NotNil(t, releaseTags, "release.yml no longer sets XKEY_RELEASE_TAGS; update this test")
	assert.NotContains(t, string(releaseTags[1]), "softphone")
	assert.NotContains(t, string(release), "softphone", "the release workflow must not name the softphone tag anywhere")
}

// TestPairingOpensItsLinkThroughThePhoneLinkSeam: pairing's default
// transport is the phone-link seam, not a link of its own.
func TestPairingOpensItsLinkThroughThePhoneLinkSeam(t *testing.T) {
	sentinel := errors.New("phone link opened")
	var got *phone.BLETransportConfig
	withPhoneLink(t, phoneLinkOpeners{
		transport: func(cfg *phone.BLETransportConfig) (pairingTransport, error) {
			got = cfg
			return nil, sentinel
		},
	})

	cfg := &phone.BLETransportConfig{}
	_, err := pairSeams.newTransport(cfg)

	require.ErrorIs(t, err, sentinel)
	assert.Same(t, cfg, got)
}
