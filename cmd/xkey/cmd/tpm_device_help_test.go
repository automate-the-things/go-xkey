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
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
)

// TestTPMDeviceHelp_SameOnEveryCommand walks every command that defines
// --tpm-device and verifies that its help is the shared text. A command whose
// help differs must be listed here with its exact text and the reason.
func TestTPMDeviceHelp_SameOnEveryCommand(t *testing.T) {
	const (
		shared     = "TPM device path, swtpm socket path (*.sock) or tcp://host:port address"
		envDefault = " (default: $TPM_DEVICE_PATH or /dev/tpmrm0)"
	)
	differs := map[string]struct{ usage, reason string }{
		"xkey barrier": {
			shared + " for the tpm2 strategy" + envDefault,
			"only the tpm2 strategy opens the TPM, and the default is resolved at run time",
		},
		"xkey secret-service": {
			shared + " for the tpm2 strategy" + envDefault,
			"only the tpm2 strategy opens the TPM, and the default is resolved at run time",
		},
		"xkey extension serve": {
			shared + " for the tpm2 barrier strategy" + envDefault,
			"only the tpm2 barrier strategy opens the TPM, and the default is resolved at run time",
		},
		"xkey pin": {
			shared + " probed when the governing PIN strategy is tpm2" + envDefault,
			"the TPM is only probed for the tpm2 PIN strategy, and the default is resolved at run time",
		},
		"xkey piv": {
			"TPM device path for tpm2 backend/storage",
			"only the tpm2 backend and storage open the TPM; the other forms are not verified for it",
		},
		"xkey device listen": {
			"TPM2 device path (default: /dev/tpmrm0)",
			"opens the TPM for attestation and enrollment; the tcp:// form is not verified for it",
		},
		"xkey device relay": {
			"TPM2 device path (default: /dev/tpmrm0)",
			"opens the TPM for attestation and enrollment; the tcp:// form is not verified for it",
		},
	}

	found := map[string]bool{}
	seen := map[*pflag.Flag]bool{}
	walkCommands(RootCmd, func(c *cobra.Command) {
		// A parent is visited before its children, so a persistent flag that
		// was merged into a child is checked once, on the command that owns it.
		for _, flags := range []*pflag.FlagSet{c.PersistentFlags(), c.Flags()} {
			flag := flags.Lookup("tpm-device")
			if flag == nil || seen[flag] {
				continue
			}
			seen[flag] = true
			path := c.CommandPath()
			found[path] = true
			want := shared
			if d, ok := differs[path]; ok {
				want = d.usage
				assert.NotEmpty(t, d.reason, "%q is listed without a reason", path)
				assert.NotEqual(t, shared, d.usage, "%q has the shared help: remove it from the list", path)
			}
			assert.Equal(t, want, flag.Usage, "help of --tpm-device of %q", path)
		}
	})

	for path := range differs {
		assert.True(t, found[path], "%q is listed but defines no --tpm-device", path)
	}
	for _, path := range []string{"xkey acme endorse", "xkey acme enroll", "xkey fido2"} {
		assert.True(t, found[path], "%q was not checked", path)
	}
}
