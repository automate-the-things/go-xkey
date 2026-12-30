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

//go:build !unix

package datadir

import "os"

// There are no encrypted volumes on these systems, so nothing moves a data
// directory into one.

func lockShared(*os.File) error { return nil }

func tryLockExclusive(*os.File) error { return nil }

func lockExclusive(*os.File) error { return nil }
