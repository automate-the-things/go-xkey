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

//go:build !unix && !windows

package truststore

// lockFile does nothing on platforms without flock(2) or LockFileEx: there is
// no portable lock between processes, and Update serialises this one itself.
func lockFile(string) (func() error, error) {
	return func() error { return nil }, nil
}
