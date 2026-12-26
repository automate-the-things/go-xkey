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

import "errors"

// lockFile fails on platforms without flock(2) or LockFileEx: without a lock
// between processes a write could undo what another process changed.
func lockFile(string) (func() error, error) {
	return nil, errors.ErrUnsupported
}
