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
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestACMEEABFlags: --eab-kid and --eab-hmac-key-file reach the client
// options as the key ID and the decoded HMAC key; one without the other is
// refused before a client is built, and the key never reaches the output.
func TestACMEEABFlags(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	zeroed := func(b []byte) bool { return len(b) > 0 && bytes.Equal(b, make([]byte, len(b))) }
	encoded := base64.RawURLEncoding.EncodeToString(key)
	keyFile := filepath.Join(t.TempDir(), "eab.key")
	if err := os.WriteFile(keyFile, []byte(encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := newACMETestEnv(t)
	args := append([]string{"account", "register", "--eab-kid", "kid-1", "--eab-hmac-key-file", keyFile}, env.common()...)
	out, err := env.run(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	if env.opts.EABKeyID != "kid-1" || !bytes.Equal(env.eabKey, key) {
		t.Fatalf("EAB options = %q / %d-byte key", env.opts.EABKeyID, len(env.eabKey))
	}
	if !zeroed(env.opts.EABHMACKey) {
		t.Fatal("the EAB HMAC key is not zeroed after account register returned")
	}
	if strings.Contains(out, encoded) {
		t.Fatal("the EAB HMAC key reached the output")
	}

	failing := newACMETestEnv(t)
	failing.fake.err = errors.New("server said no")
	if _, err := failing.run(t, append([]string{"account", "register", "--eab-kid", "kid-1", "--eab-hmac-key-file", keyFile}, failing.common()...)...); err == nil {
		t.Fatal("account register succeeded although the server refused")
	}
	if !bytes.Equal(failing.eabKey, key) {
		t.Fatalf("EAB options carried a %d-byte key", len(failing.eabKey))
	}
	if !zeroed(failing.opts.EABHMACKey) {
		t.Fatal("the EAB HMAC key is not zeroed after account register failed")
	}

	for _, half := range [][]string{{"--eab-kid", "kid-1"}, {"--eab-hmac-key-file", keyFile}} {
		env := newACMETestEnv(t)
		env.fake.registered = false
		_, err := env.run(t, append(append([]string{"account", "register"}, half...), env.common()...)...)
		if err == nil || !strings.Contains(err.Error(), "--eab-kid") || !strings.Contains(err.Error(), "--eab-hmac-key-file") {
			t.Fatalf("%v: err = %v, want both flags named", half, err)
		}
		if strings.Contains(err.Error(), encoded) {
			t.Fatal("the EAB HMAC key reached the error")
		}
		if env.fake.registered {
			t.Fatal("RegisterAccount called with half an EAB")
		}
	}
}
