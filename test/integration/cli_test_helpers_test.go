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

//go:build integration && linux

package xkey

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestClearXKeyEnv verifies that clearXKeyEnv removes the variables with
// either prefix for the time of the test only, and leaves the variable of
// the test harness and unrelated variables as they are.
func TestClearXKeyEnv(t *testing.T) {
	removed := map[string]string{
		"XKEY_TRUST_STORE_PATH":     "/caller/trust",
		"XKEY_KEY_THAT_IS_NOT_REAL": "a=b",
		"XKEY_EMPTY_FOR_THIS_TEST":  "",
		"XKMSD_TOKEN":               "caller-token",
	}
	kept := map[string]string{
		cliBuildTagsEnv:               "codec_json",
		"NOT_XKEY_CLEARED_BY_FIXTURE": "caller",
	}
	for name, value := range removed {
		t.Setenv(name, value)
	}
	for name, value := range kept {
		t.Setenv(name, value)
	}

	t.Run("cleared", func(t *testing.T) {
		clearXKeyEnv(t)

		for name := range removed {
			_, found := os.LookupEnv(name)
			assert.False(t, found, "%s is still set", name)
		}
		for name, value := range kept {
			assert.Equal(t, value, os.Getenv(name), "%s changed", name)
		}
	})

	for name, value := range removed {
		got, found := os.LookupEnv(name)
		assert.True(t, found, "%s was not restored", name)
		assert.Equal(t, value, got, "%s was not restored", name)
	}
}
