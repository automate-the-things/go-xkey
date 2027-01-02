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

//go:build !darwin && !windows

package cmd

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePSLine(t *testing.T) {
	started := time.Date(2027, time.January, 2, 3, 4, 5, 0, time.UTC)
	worker := []string{"/bin/xkey", "oidc", "login", "--background-worker", "--provider-name", "corp"}
	for name, test := range map[string]struct {
		line string
		want processInfo
	}{
		"worker": {
			line: "Ss   Sat Jan  2 03:04:05 2027 /bin/xkey oidc login --background-worker --provider-name corp",
			want: processInfo{program: "/bin/xkey", args: worker, started: started},
		},
		"just started": {
			line: "R    Sat Jan  2 03:04:05 2027 [xkey]",
			want: processInfo{program: "xkey", started: started},
		},
		"ended": {
			line: "Z    Sat Jan  2 03:04:05 2027 [xkey] <defunct>",
			want: processInfo{started: started, ended: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			process, err := parsePSLine(test.line)
			require.NoError(t, err)
			assert.Equal(t, test.want, process)
		})
	}
}

func TestParsePSLine_RefusesAnythingElse(t *testing.T) {
	for name, line := range map[string]string{
		"empty":           "",
		"no time":         "S /bin/xkey oidc login --background-worker",
		"no such month":   "S Sat Foo  2 03:04:05 2027 /bin/xkey oidc login --background-worker",
		"another program": "S Sat Jan  2 03:04:05 2027 /bin/sleep 5",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parsePSLine(line)
			assert.ErrorIs(t, err, errProcessNotIdentified)
		})
	}
}
