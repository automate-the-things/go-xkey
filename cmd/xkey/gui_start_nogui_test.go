// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

//go:build nogui

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNoGUIBuildReportsNoGUISupport(t *testing.T) {
	if guiBuildTagPresent {
		t.Fatal("a nogui build must not report GUI support")
	}
	var stderr bytes.Buffer
	if code := startGUI(&stderr); code != 2 {
		t.Fatalf("startGUI exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "built without GUI support") {
		t.Fatalf("startGUI output = %q, want the build help", stderr.String())
	}
}

func TestNoGUIBuildRefusesForcedGUI(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"xkey", "--gui"}, &stderr); code != 2 {
		t.Fatalf("run --gui exit code = %d, want 2", code)
	}
}
