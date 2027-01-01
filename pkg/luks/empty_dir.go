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

package luks

import (
	"errors"
	"fmt"
	"os"

	"github.com/automate-the-things/go-xkey/internal/datadir"
)

// EmptyDirExcept removes what is in the directory dir and keeps the directory
// itself, so that a lock on it stays a lock on the directory at the path. What
// the path of the LUKS container needs stays too, as RemoveDirExcept says. It
// removes nothing when it cannot find the container, and returns a
// *DataLeftError when something else is left. A directory that is gone is an
// error: what the caller locked is then not at the path.
//
// locked is the directory that the caller locked. When another one is at the
// path, EmptyDirExcept removes nothing and returns datadir.ErrReplaced. It
// removes only through the directory that it opened and compared, so a later
// replacement keeps its files. It does not report one: the caller looks at the
// path again, see datadir.CheckPath.
func EmptyDirExcept(dir, container string, locked *os.File) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	want, err := locked.Stat()
	if err != nil {
		return err
	}
	opened, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(want, opened) {
		return fmt.Errorf("%w: %s", datadir.ErrReplaced, dir)
	}
	keep, err := findContainer(container)
	if err != nil {
		return err
	}
	var left DataLeftError
	removeTree(root, ".", keep, &left)
	return left.orNil()
}
