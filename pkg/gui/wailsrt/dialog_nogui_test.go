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

package wailsrt

import (
	"context"
	"errors"
	"testing"
)

func TestDialogsFailWithoutGUI(t *testing.T) {
	if _, err := OpenFileDialog(context.Background(), OpenDialogOptions{Title: "open"}); !errors.Is(err, ErrNoGUI) {
		t.Fatalf("OpenFileDialog error = %v, want ErrNoGUI", err)
	}
	if _, err := SaveFileDialog(context.Background(), SaveDialogOptions{Title: "save"}); !errors.Is(err, ErrNoGUI) {
		t.Fatalf("SaveFileDialog error = %v, want ErrNoGUI", err)
	}
}
