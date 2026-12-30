// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkey.
//
// go-xkey is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build !linux

package services

import "os"

// dirIdentity is what os.SameFile compares. This system is asked for nothing that
// tells a directory from a later one with the same number.
type dirIdentity struct{ info os.FileInfo }

// identifyDir returns the identity of the directory open as dir.
func identifyDir(dir *os.File) (dirIdentity, error) {
	info, err := dir.Stat()
	return dirIdentity{info: info}, err
}

// same reports whether both are the identity of one directory.
func (id dirIdentity) same(other dirIdentity) bool { return os.SameFile(id.info, other.info) }

// certainlySame reports whether it is proven that both are one directory on one
// mount, which the numbers alone do not prove.
func (id dirIdentity) certainlySame(dirIdentity) bool { return false }
