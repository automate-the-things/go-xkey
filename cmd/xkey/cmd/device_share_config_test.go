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
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadSharedKeyMaterial_UsesConfiguredRequestTimeout(t *testing.T) {
	address, _ := startTestXKMSd(t)
	loadTestConfigFile(t, xkmsdConnectionYAML(address)+"  request_timeout: 1ns\n")

	_, err := loadSharedKeyMaterial("software", "my-key", false, discardLogger())
	require.ErrorIs(t, err, ErrShareKeyLoadFailed)
	require.ErrorContains(t, err, context.DeadlineExceeded.Error())
}

// A backend the sharing settings keep from the phone is refused before xkmsd
// is dialled: nothing listens at the configured address.
func TestLoadSharedKeyMaterial_HonorsSharingSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		sharing string
		want    error
	}{
		"denied":            {"{denied_backends: [software]}", ErrSharePolicyDenied},
		"not allowed":       {"{allowed_backends: [tpm2]}", ErrSharePolicyDenied},
		"allowed":           {"{allowed_backends: [software]}", ErrXKMSdConnectionFailed},
		"another is denied": {"{denied_backends: [tpm2]}", ErrXKMSdConnectionFailed},
		"denied wins":       {"{allowed_backends: [software], denied_backends: [software]}", ErrSharePolicyDenied},
	} {
		t.Run(name, func(t *testing.T) {
			loadTestConfigFile(t, "xkmsd:\n  address: "+filepath.Join(privateTempDir(t), "absent.sock")+
				"\n  connect_timeout: 1s\n  sharing: "+tc.sharing+"\n")

			_, err := loadSharedKeyMaterial("software", "my-key", false, discardLogger())
			require.ErrorIs(t, err, tc.want)
		})
	}
}
