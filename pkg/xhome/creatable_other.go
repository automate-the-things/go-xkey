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

//go:build !unix

package xhome

// canCreateDir reports whether os.MkdirAll(path) would succeed, without
// creating anything. Without access(2), the nearest existing ancestor of
// path being a directory is taken as creatable.
func canCreateDir(path string) bool {
	_, ok := nearestExistingDir(path)
	return ok
}
