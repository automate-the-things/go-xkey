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

package cmd

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// processArguments returns what macOS tells of a process.
func processArguments(count uint32, text string) []byte {
	return append(binary.NativeEndian.AppendUint32(nil, count), text...)
}

func TestParseProcessArguments(t *testing.T) {
	program, args, err := parseProcessArguments(processArguments(4,
		"/opt/my tools/xkey\x00\x00\x00\x00xkey\x00oidc\x00\x00--exec a\x00HOME=/home\x00"))
	require.NoError(t, err)
	assert.Equal(t, "/opt/my tools/xkey", program)
	assert.Equal(t, []string{"xkey", "oidc", "", "--exec a"}, args)
}

func TestParseProcessArguments_RefusesACutValue(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":              nil,
		"no program":         processArguments(1, ""),
		"empty program":      processArguments(1, "\x00xkey\x00"),
		"fewer arguments":    processArguments(3, "/bin/xkey\x00xkey\x00oidc\x00"),
		"argument not ended": processArguments(2, "/bin/xkey\x00xkey\x00oidc"),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := parseProcessArguments(data)
			assert.ErrorIs(t, err, errProcessNotIdentified)
		})
	}
}

func TestSplitWorkerCommandLine(t *testing.T) {
	installed := filepath.Join(t.TempDir(), "my tools", "xkey")
	require.NoError(t, os.MkdirAll(filepath.Dir(installed), 0700))
	require.NoError(t, os.WriteFile(installed, nil, 0600))
	for name, test := range map[string]struct {
		line string
		want []string
	}{
		"login": {
			line: "/bin/xkey oidc login --background-worker --provider-name my work --token-store /a dir/tokens --exec run --background-worker",
			want: []string{"/bin/xkey", "oidc", "login", "--background-worker", "--provider-name", "my work", "--token-store", "/a dir/tokens"},
		},
		"aws": {
			line: "/bin/xkey oidc aws --background-worker --region us-east-1 --provider-name work",
			want: []string{"/bin/xkey", "oidc", "aws", "--background-worker", "--region", "us-east-1", "--provider-name", "work"},
		},
		"empty value": {
			line: "/bin/xkey oidc login --background-worker --provider-name  --token-store /tokens --token-encoding json",
			want: []string{"/bin/xkey", "oidc", "login", "--background-worker", "--provider-name", "", "--token-store", "/tokens"},
		},
		"no more flags": {
			line: "/bin/xkey oidc login --background-worker",
			want: []string{"/bin/xkey", "oidc", "login", "--background-worker"},
		},
		"program in a directory with a space": {
			line: installed + " oidc login --background-worker",
			want: []string{installed, "oidc", "login", "--background-worker"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			args, err := splitWorkerCommandLine(test.line)
			require.NoError(t, err)
			assert.Equal(t, test.want, args)
		})
	}
}

// TestSplitWorkerCommandLine_RefusesWhatIsNotClear proves that a line which is
// not surely the one of a background worker is not taken for one.
func TestSplitWorkerCommandLine_RefusesWhatIsNotClear(t *testing.T) {
	const worker = "/bin/xkey oidc login --background-worker "
	for name, line := range map[string]string{
		"empty":                     "",
		"another command":           "/bin/xkey oidc status --background-worker",
		"a login in the foreground": "/bin/xkey oidc login --exec run --background-worker",
		"another program before it": "/usr/bin/sudo " + worker,
		"a flag twice":              worker + "--provider-name a --provider-name b",
		"a store after the command": worker + "--provider-name a --exec run --token-store /tokens",
		"a word that is no flag":    worker + "corp --provider-name a",
		"a character not shown":     worker + "--provider-name a --token-store /caf??",
		"an escaped character":      worker + "--provider-name a\\nb",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := splitWorkerCommandLine(line)
			assert.ErrorIs(t, err, errProcessNotIdentified)
		})
	}
}

// TestReadWorker_RefusesAnotherProgramWithoutProc proves that a process which
// runs, but is no worker, is not taken for one where /proc is not read.
func TestReadWorker_RefusesAnotherProgramWithoutProc(t *testing.T) {
	withoutProcReader(t)
	_, ok := readWorker(os.Getpid())
	assert.False(t, ok)
}
