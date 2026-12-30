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

package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestConfig_NoSimulatorField verifies no field Config reaches is named after
// the TPM simulator, by its Go name or its tags, so no setting can select it.
func TestConfig_NoSimulatorField(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(typ reflect.Type, path string)
	walk = func(typ reflect.Type, path string) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Map:
			walk(typ.Key(), path)
			walk(typ.Elem(), path)
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(typ.Elem(), path)
		case reflect.Struct:
			for i := range typ.NumField() {
				field := typ.Field(i)
				fieldPath := path + "." + field.Name
				assert.NotContains(t, strings.ToLower(field.Name), "simulator", "field %s", fieldPath)
				assert.NotContains(t, strings.ToLower(string(field.Tag)), "simulator", "tag of %s", fieldPath)
				walk(field.Type, fieldPath)
			}
		}
	}
	walk(reflect.TypeFor[Config](), "Config")

	// The two sections that carried the key are among the types walked.
	assert.True(t, seen[reflect.TypeFor[TPM2SubConfig]()], "backend.tpm2 is walked")
	assert.True(t, seen[reflect.TypeFor[TPM2BackendConfig]()], "backends.local[] is walked")
}
