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

package cmd

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// xkeyModulePath is the module whose tree the guard walks.
const xkeyModulePath = "github.com/automate-the-things/go-xkey"

// findModuleRoot walks up from the working directory to the nearest go.mod
// and checks that it declares xkeyModulePath, so the guard walks the go-xkey
// module whatever its checkout folder is named.
func findModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, rerr := os.ReadFile(filepath.Join(dir, "go.mod"))
		if rerr == nil {
			for _, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[0] == "module" {
					if fields[1] != xkeyModulePath {
						t.Fatalf("module root %q declares %q, want %q", dir, fields[1], xkeyModulePath)
					}
					return dir
				}
			}
			t.Fatalf("%s/go.mod has no module line", dir)
		}
		if !os.IsNotExist(rerr) {
			t.Fatal(rerr)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's working directory")
		}
		dir = parent
	}
}

// TestXKey_NoRootInternalImports guards SPEC row xkey-sdk-only: xkey reaches
// go-xkms through sdk/go only, so no non-test file in the module imports
// go-xkms's root pkg/ or internal/ packages.
func TestXKey_NoRootInternalImports(t *testing.T) {
	forbidden := []string{
		"github.com/jeremyhahn/go-xkms/internal/",
		"github.com/jeremyhahn/go-xkms/pkg/",
	}
	root := findModuleRoot(t)
	fset := token.NewFileSet()
	walked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		walked++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, prefix := range forbidden {
				if strings.HasPrefix(p, prefix) {
					rel, _ := filepath.Rel(root, path)
					t.Errorf("%s imports %s: xkey reaches go-xkms through sdk/go only", rel, p)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if walked == 0 {
		t.Fatal("walked no Go files")
	}
}
