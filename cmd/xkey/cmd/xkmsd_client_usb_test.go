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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestXKMSdEndpoint_Client_USBScheme(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"first accessory", "usb://", ErrXKMSdUnsupportedScheme},
		{"bus and address", "usb://001:004", ErrXKMSdUnsupportedScheme},
		{"serial", "usb://serial/AB%2FCD", ErrXKMSdUnsupportedScheme},
		{"upper case", "USB://SERIAL/AbC", ErrXKMSdUnsupportedScheme},
		{"surrounding space", "  usb://1:4\n", ErrXKMSdUnsupportedScheme},
		{"no slashes", "usb:", ErrXKMSdURLInvalid},
		{"path", "usb:///", ErrXKMSdURLInvalid},
		{"address that is no port", "usb://1:x", ErrXKMSdURLInvalid},
		{"address out of range", "usb://1:128", ErrXKMSdURLInvalid},
		{"no serial", "usb://serial/", ErrXKMSdURLInvalid},
		{"user information", "usb://me:hunter2@1:4", ErrXKMSdURLInvalid},
		{"user information, address that is no port", "usb://me:hunter2@1:x", ErrXKMSdURLInvalid},
		{"upper case, other host", "USB://phone", ErrXKMSdURLInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := XKMSdEndpoint{URL: tt.raw, Token: "token"}.Client()
			assert.Nil(t, client)

			var detail *DetailError
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, tt.want, detail.Err)
			assert.NotContains(t, err.Error(), "hunter2")
		})
	}
}
