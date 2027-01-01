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

// Package wailsrt is the slice of the Wails runtime the GUI services use (the
// native file dialogs). The default build forwards to Wails; the CLI-only
// build (the nogui tag, make build-cli) links no Wails and its dialogs fail
// with ErrNoGUI, since that binary never runs the GUI.
package wailsrt

import wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

// FileFilter, OpenDialogOptions and SaveDialogOptions are the Wails types.
type (
	FileFilter        = wailsruntime.FileFilter
	OpenDialogOptions = wailsruntime.OpenDialogOptions
	SaveDialogOptions = wailsruntime.SaveDialogOptions
)

// OpenFileDialog and SaveFileDialog are the Wails native file dialogs.
var (
	OpenFileDialog = wailsruntime.OpenFileDialog
	SaveFileDialog = wailsruntime.SaveFileDialog
)
