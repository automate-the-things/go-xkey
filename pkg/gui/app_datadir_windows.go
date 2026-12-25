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

//go:build !nogui && windows

package gui

import (
	"errors"
	"os"
)

// requireWritable returns an error when the user cannot make and remove files
// in dir. Windows has no access call that answers this, so it makes a file and
// removes it: the barrier takes only an empty directory.
func requireWritable(dir string) error {
	file, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return err
	}
	return errors.Join(file.Close(), os.Remove(file.Name()))
}

// fileDevice returns the same number for every path: an encrypted volume
// (LUKS) exists on Linux only.
func fileDevice(string) (uint64, error) {
	return 0, nil
}
