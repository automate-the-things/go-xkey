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

//go:build !nogui

package main

import (
	"fmt"
	"io"
	"io/fs"

	"github.com/automate-the-things/go-xkey/cmd/xkey/cmd"
	"github.com/automate-the-things/go-xkey/frontend"
	"github.com/automate-the-things/go-xkey/pkg/gui"
)

// guiRun starts the Wails GUI. It is a variable so tests can exercise the
// GUI dispatch branch of run() without opening a window.
var guiRun = gui.Run

// startGUI publishes the embedded frontend assets and the firmware version
// to the GUI package and runs the GUI, returning the process exit code.
func startGUI(stderr io.Writer) int {
	subFS, err := fs.Sub(frontend.Assets, "dist")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to load frontend assets: %v\n", err)
		return 1
	}
	gui.Assets = subFS
	gui.FirmwareVersion = gui.ParseFirmwareVersion(cmd.Version)

	if err := guiRun(); err != nil {
		_, _ = fmt.Fprintf(stderr, "GUI error: %v\n", err)
		return 1
	}
	return 0
}
