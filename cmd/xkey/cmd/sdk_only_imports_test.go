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
	"slices"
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

// xkmsImport is one forbidden import: the file that holds it, relative to the
// scanned root, and the import path.
type xkmsImport struct {
	File   string
	Import string
}

// scanXKMSImports reads the imports of every Go file under root, whatever its
// build tags, and returns those that match a forbidden entry and the number of
// files it read. It skips testdata, vendor and dot-directories below
// root, and reads _test.go files only when withTests is set.
func scanXKMSImports(root string, forbidden []string, withTests bool) ([]xkmsImport, int, error) {
	var found []xkmsImport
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
		if !strings.HasSuffix(path, ".go") || (!withTests && strings.HasSuffix(path, "_test.go")) {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		walked++
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		for _, imp := range f.Imports {
			p, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				return uerr
			}
			for _, entry := range forbidden {
				if matchesXKMSImport(p, entry) {
					found = append(found, xkmsImport{File: filepath.ToSlash(rel), Import: p})
				}
			}
		}
		return nil
	})
	return found, walked, err
}

// matchesXKMSImport reports whether entry names the import path. An entry that
// ends in a slash names that package and every package below it; any other
// entry names one package only.
func matchesXKMSImport(path, entry string) bool {
	tree, isTree := strings.CutSuffix(entry, "/")
	return path == tree || (isTree && strings.HasPrefix(path, entry))
}

// forbiddenXKMSImports are the go-xkms imports the guard refuses, as entries
// of matchesXKMSImport.
func forbiddenXKMSImports() []string {
	return []string{
		"github.com/jeremyhahn/go-xkms",
		"github.com/jeremyhahn/go-xkms/internal/",
		"github.com/jeremyhahn/go-xkms/pkg/",
	}
}

// TestXKey_NoRootInternalImports guards SPEC row xkey-sdk-only: xkey reaches
// go-xkms through sdk/go only, so no non-test file in the module imports
// go-xkms's root pkg/ or internal/ packages.
func TestXKey_NoRootInternalImports(t *testing.T) {
	root := findModuleRoot(t)
	found, walked, err := scanXKMSImports(root, forbiddenXKMSImports(), false)
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for _, f := range found {
		t.Errorf("%s imports %s: xkey reaches go-xkms through sdk/go only", f.File, f.Import)
	}
	if walked == 0 {
		t.Fatal("walked no Go files")
	}
	t.Logf("read %d Go files", walked)
}

// TestScanXKMSImports_RefusesARawImport proves that the scan the guard runs
// reports a raw go-xkms import by file and import path. Every tree also holds
// a file that imports sdk/go, which must pass.
func TestScanXKMSImports_RefusesARawImport(t *testing.T) {
	const (
		internalImport = "github.com/jeremyhahn/go-xkms/internal/server"
		pkgImport      = "github.com/jeremyhahn/go-xkms/pkg/storage"
		sdkImport      = "github.com/jeremyhahn/go-xkms/sdk/go/storage"
	)
	tests := []struct {
		name       string
		file       string
		constraint string
		imp        string
		withTests  bool
		refused    bool
		walked     int
	}{
		{name: "internal", file: "a/raw.go", imp: internalImport, refused: true, walked: 2},
		{name: "pkg", file: "a/raw.go", imp: pkgImport, refused: true, walked: 2},
		{name: "internal behind a build tag", file: "a/raw.go", constraint: "//go:build ble\n\n", imp: internalImport, refused: true, walked: 2},
		{name: "pkg behind a build tag", file: "a/raw.go", constraint: "//go:build ble\n\n", imp: pkgImport, refused: true, walked: 2},
		{name: "testdata is skipped", file: "a/testdata/raw.go", imp: pkgImport, walked: 1},
		{name: "vendor is skipped", file: "vendor/a/raw.go", imp: pkgImport, walked: 1},
		{name: "dot-directory is skipped", file: ".cache/raw.go", imp: pkgImport, walked: 1},
		{name: "test file with tests", file: "a/raw_test.go", imp: pkgImport, withTests: true, refused: true, walked: 2},
		{name: "test file without tests", file: "a/raw_test.go", imp: pkgImport, walked: 1},
		{name: "module root itself", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms", refused: true, walked: 2},
		{name: "pkg itself", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms/pkg", refused: true, walked: 2},
		{name: "internal itself", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms/internal", refused: true, walked: 2},
		{name: "sdk/go itself", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms/sdk/go", walked: 2},
		{name: "module with the same first letters", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms-tools/pkg/storage", walked: 2},
		{name: "pkg with the same first letters", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms/pkgs", walked: 2},
		{name: "internal with the same first letters", file: "a/raw.go", imp: "github.com/jeremyhahn/go-xkms/internals", walked: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, constraint, imp string) {
				t.Helper()
				path := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				src := constraint + "package a\n\nimport _ " + strconv.Quote(imp) + "\n"
				if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("a/sdk.go", "", sdkImport)
			write(tt.file, tt.constraint, tt.imp)

			found, walked, err := scanXKMSImports(root, forbiddenXKMSImports(), tt.withTests)
			if err != nil {
				t.Fatal(err)
			}
			var want []xkmsImport
			if tt.refused {
				want = []xkmsImport{{File: tt.file, Import: tt.imp}}
			}
			if !slices.Equal(found, want) {
				t.Errorf("found %v, want %v", found, want)
			}
			if walked != tt.walked {
				t.Errorf("read %d files, want %d", walked, tt.walked)
			}
		})
	}
}
