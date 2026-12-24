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
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tpmparams"
)

// TestTPMEnrollerParams_PinsHostConfiguration checks that the enrollment TPM
// is opened with the host configuration for the same device, hash and bank.
func TestTPMEnrollerParams_PinsHostConfiguration(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	for name, tt := range map[string]struct{ hash, bank string }{
		"default bank":    {DefaultTPMEnrollerHash, ""},
		"configured bank": {"SHA-384", "sha384"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tpmEnrollerParams("/dev/tpm-pinned", tt.hash, tt.bank, logger)

			assert.Equal(t, tpmparams.Host("/dev/tpm-pinned", tt.hash, tt.bank, logger), got)
			require.NotNil(t, got.Config)
			assert.Equal(t, "/dev/tpm-pinned", got.Config.Device)
			assert.Equal(t, tt.hash, got.Config.Hash)
			if tt.bank != "" {
				assert.Equal(t, tt.bank, got.Config.PlatformPCRBank)
			}
		})
	}
}
