//go:build !unix && !windows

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

package stdio

import (
	"errors"
	"os"
)

// readFlags open the log for reading.
const readFlags = os.O_RDONLY

// tryLock reports that this system has no lock for an open file.
func tryLock(_, _ *os.File) error { return errors.ErrUnsupported }

// unlock has nothing to release.
func unlock(_, _ *os.File) {}
