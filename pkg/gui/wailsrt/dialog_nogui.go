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

// Package wailsrt is the slice of the Wails runtime the GUI services use (the
// native file dialogs). The default build forwards to Wails; the CLI-only
// build (the nogui tag, make build-cli) links no Wails and its dialogs fail
// with ErrNoGUI, since that binary never runs the GUI.
package wailsrt

import (
	"context"
	"errors"
)

// ErrNoGUI is the error of a file dialog in the CLI-only build.
var ErrNoGUI = errors.New("wailsrt: this binary was built without the GUI (nogui)")

// FileFilter mirrors the Wails file dialog filter.
type FileFilter struct {
	DisplayName string
	Pattern     string
}

// OpenDialogOptions mirrors the Wails open dialog options.
type OpenDialogOptions struct {
	DefaultDirectory           string
	DefaultFilename            string
	Title                      string
	Filters                    []FileFilter
	ShowHiddenFiles            bool
	CanCreateDirectories       bool
	ResolvesAliases            bool
	TreatPackagesAsDirectories bool
}

// SaveDialogOptions mirrors the Wails save dialog options.
type SaveDialogOptions struct {
	DefaultDirectory           string
	DefaultFilename            string
	Title                      string
	Filters                    []FileFilter
	ShowHiddenFiles            bool
	CanCreateDirectories       bool
	TreatPackagesAsDirectories bool
}

// OpenFileDialog fails with ErrNoGUI: there is no GUI to show it in.
func OpenFileDialog(context.Context, OpenDialogOptions) (string, error) {
	return "", ErrNoGUI
}

// SaveFileDialog fails with ErrNoGUI: there is no GUI to show it in.
func SaveFileDialog(context.Context, SaveDialogOptions) (string, error) {
	return "", ErrNoGUI
}
