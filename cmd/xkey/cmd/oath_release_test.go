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

package cmd

import (
	"os"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/qrscan"
)

// requireReleasesMemory checks that run gives back all the protected memory it
// takes.
func requireReleasesMemory(t *testing.T, run func()) {
	t.Helper()
	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)
	before := alloc.InUse()
	run()
	assert.Equal(t, before, alloc.InUse(), "protected memory in use after the command")
}

// mixedOATHStore returns the path of a store with a TOTP account (GitHub), an
// HOTP account (Bank) and an account that can make no code (Broken).
func mixedOATHStore(t *testing.T) string {
	t.Helper()
	path := oathStorePath(t)
	const account = `","type":"totp","algorithm":"SHA256","period":30,"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",`
	require.NoError(t, os.WriteFile(path, []byte(`{"credentials":[`+
		`{"id":"broken","name":"Broken`+account+`"digits":3}]}`), 0600))
	hotp := totpCredential("Bank")
	hotp.Type = oath.TypeHOTP
	addTestCredential(t, path, hotp)
	addTestCredential(t, path, totpCredential("GitHub"))
	return path
}

func TestOATHCommands_ReleaseTheirCredentials(t *testing.T) {
	path := mixedOATHStore(t)

	t.Run("list", func(t *testing.T) {
		requireReleasesMemory(t, func() {
			cmd, buf := newOATHCmd(t, oathListCmd, path)
			require.NoError(t, runOATHList(cmd, nil))
			assert.Contains(t, buf.String(), "OATH Credentials (3)")
		})
	})
	t.Run("generate all", func(t *testing.T) {
		requireReleasesMemory(t, func() {
			stdout, stderr := runOATHGenerateCaptured(t, path, true)
			assert.Contains(t, stdout, "GitHub")
			assert.Contains(t, stderr, "Broken")
		})
	})
	t.Run("generate by name", func(t *testing.T) {
		requireReleasesMemory(t, func() {
			stdout, stderr := runOATHGenerateCaptured(t, path, false, "GitHub", "Bank", "Broken")
			assert.Len(t, sixDigits.FindAllString(stdout, -1), 2)
			assert.Contains(t, stderr, "Broken")
		})
	})
	t.Run("add", func(t *testing.T) {
		requireReleasesMemory(t, func() {
			cmd, _ := newOATHCmd(t, oathAddCmd, path)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "uri", scanTOTPURI))
			require.NoError(t, runOATHAdd(cmd, nil))
		})
	})
	t.Run("scan", func(t *testing.T) {
		withScreen(t, 1, []*qrscan.ScanResult{{URI: scanHOTPURI}}, nil)
		requireReleasesMemory(t, func() {
			cmd, _ := newOATHCmd(t, oathScanCmd, oathStorePath(t))
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "yes", "true"))
			require.NoError(t, runOATHScan(cmd, nil))
		})
	})
	t.Run("scan finds two", func(t *testing.T) {
		withScreen(t, 1, []*qrscan.ScanResult{{URI: scanHOTPURI}, {URI: scanTOTPURI}}, nil)
		requireReleasesMemory(t, func() {
			cmd, _ := newOATHCmd(t, oathScanCmd, oathStorePath(t))
			require.ErrorIs(t, runOATHScan(cmd, nil), ErrOATHMultipleQRFound)
		})
	})
	t.Run("remove", func(t *testing.T) {
		requireReleasesMemory(t, func() {
			cmd, _ := newOATHCmd(t, oathRemoveCmd, path)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
			require.NoError(t, runOATHRemove(cmd, []string{"GitHub"}))
		})
	})
}

func TestRunOATHGenerate_SameHOTPAccountTwice(t *testing.T) {
	stdout, _ := runOATHGenerateCaptured(t, mixedOATHStore(t), false, "Bank", "bank")

	codes := sixDigits.FindAllString(stdout, -1)
	require.Len(t, codes, 2)
	assert.NotEqual(t, codes[0], codes[1], "each code has its own counter")
}
