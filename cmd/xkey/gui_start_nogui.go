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

import "io"

// startGUI is never reached in a CLI-only (nogui) build: guiBuildTagPresent
// is false there, so run() prints the build help instead. It links neither
// Wails nor the embedded frontend.
func startGUI(stderr io.Writer) int {
	printGUIBuildHelp(stderr)
	return 2
}
