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

package secretservice

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestPathMapper_CollectionPathRoundTrip(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	tests := []struct {
		name       string
		folderPath string
	}{
		{
			name:       "root folder",
			folderPath: "",
		},
		{
			name:       "simple folder",
			folderPath: "Work",
		},
		{
			name:       "nested folder",
			folderPath: "Work/Email",
		},
		{
			name:       "deeply nested",
			folderPath: "Work/Email/Projects/2025",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := mapper.CollectionPathFromFolder(tt.folderPath)
			recovered := mapper.FolderFromCollectionPath(path)

			// Root folder maps to default collection, which maps back to default folder
			expectedFolder := tt.folderPath
			if tt.folderPath == "" {
				expectedFolder = mapper.config.DefaultCollectionFolder
			}

			if recovered != expectedFolder {
				t.Errorf("round-trip failed: %q -> %q -> %q, want %q",
					tt.folderPath, path, recovered, expectedFolder)
			}
		})
	}
}

// TestPathMapper_CollectionPathEncoding proves that every folder name gets a
// path godbus accepts, that no two names share one, and that the path leads
// back to the exact name.
func TestPathMapper_CollectionPathEncoding(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CollectionFolderMap["team"] = "Work/Team"
	cfg.CollectionFolderMap["a_2db"] = "Elsewhere"
	cfg.CollectionFolderMap["not-a-path"] = "Plain"
	cfg.CollectionFolderMap["_2d"] = "Mapped"
	cfg.CollectionFolderMap["_"] = "Underscore"
	mapper := NewPathMapper(cfg)
	conn, _ := newLoopbackBus(t)

	folders := []string{
		"", "Work", "Work Passwords", "my-folder", "my.folder", "my/folder", "my_folder", "my%2ffolder",
		"my_2ffolder", "Größe", "日本語", "_", "__", " ", "\xff",
		"default", "login", "_64efault", "ssh", "wifi", "team", "Work/Team", "a-b", "Plain",
		"-", "_2d", "Mapped", "Underscore", "A B", "A_20B", "_/_41", "__41", "bad_", "a_2db", "a_2d",
	}
	seen := make(map[dbus.ObjectPath]string, len(folders))
	for _, folder := range folders {
		t.Run(folder, func(t *testing.T) {
			path := mapper.CollectionPathFromFolder(folder)
			assert.True(t, path.IsValid(), "%q is not a valid object path", path)
			require.NoError(t, conn.Export(&collectionObject{}, path, CollectionInterface))
			assert.Equal(t, folder, mapper.FolderFromCollectionPath(path))

			other, taken := seen[path]
			assert.False(t, taken, "%q and %q share the path %q", folder, other, path)
			seen[path] = folder
		})
	}
}

// TestPathMapper_CollectionPathFixedNames pins the paths that must not move:
// the default collection and the names of CollectionFolderMap.
func TestPathMapper_CollectionPathFixedNames(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CollectionFolderMap["work"] = "Work/Team"
	cfg.CollectionFolderMap["zwork"] = "Work/Team"
	mapper := NewPathMapper(cfg)

	for folder, name := range map[string]string{
		"": DefaultCollection, "ssh": "ssh", "wifi": "wifi", "Work/Team": "work", "Work": "Work",
		// Valid path elements: these keep the path they always had.
		"A_20B": "A_20B", "_": "_", "my_folder": "my_folder", "bad_2": "bad_2",
	} {
		assert.Equal(t, dbus.ObjectPath(CollectionPathPrefix+name), mapper.CollectionPathFromFolder(folder))
	}
}

// TestPathMapper_ConfiguredDefaultFolder covers a default collection that is
// not the root folder: the root folder then needs a path of its own.
func TestPathMapper_ConfiguredDefaultFolder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DefaultCollectionFolder = "Vault"
	mapper := NewPathMapper(cfg)

	assert.Equal(t, dbus.ObjectPath(CollectionPathPrefix+DefaultCollection), mapper.CollectionPathFromFolder("Vault"))
	root := mapper.CollectionPathFromFolder("")
	assert.True(t, root.IsValid())
	assert.NotEqual(t, mapper.CollectionPathFromFolder("Vault"), root)
	folder, ok := mapper.folderForCollectionPath(root)
	assert.True(t, ok)
	assert.Empty(t, folder)
}

// TestPathMapper_FolderForCollectionPath_Refused covers paths that address no
// collection.
func TestPathMapper_FolderForCollectionPath_Refused(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	for _, path := range []dbus.ObjectPath{
		"/",
		"/org/freedesktop/secrets/session/1",
		CollectionPathPrefix,
		CollectionPathPrefix + "Work/6162",
		encodedPathPrefix + "bad_",
		encodedPathPrefix + "bad_2",
		encodedPathPrefix + "bad_zz",
		encodedPathPrefix + "a_2Db",  // upper-case hex
		encodedPathPrefix + "_57ork", // "Work", escaped without need
		encodedPathPrefix + "Work",   // "Work", encoded without need
		CollectionPathPrefix + "_/a_20b",
		CollectionPathPrefix + "a-b",
		AliasPathPrefix,
		AliasPathPrefix + "a-b",
	} {
		_, ok := mapper.folderForCollectionPath(path)
		assert.False(t, ok, "%q", path)
	}
}

func TestPathMapper_ItemPathRoundTrip(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	tests := []struct {
		name       string
		folderPath string
		passwordID string
	}{
		{
			name:       "root item",
			folderPath: "",
			passwordID: "gmail",
		},
		{
			name:       "nested item",
			folderPath: "Work",
			passwordID: "work/slack",
		},
		{
			name:       "item with special chars",
			folderPath: "Personal",
			passwordID: "user@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collPath := mapper.CollectionPathFromFolder(tt.folderPath)
			itemPath := mapper.ItemPathFromPassword(collPath, tt.passwordID)

			recoveredColl, recoveredID, err := mapper.PasswordIDFromItemPath(itemPath)
			if err != nil {
				t.Fatalf("PasswordIDFromItemPath() error = %v", err)
			}

			if recoveredColl != collPath {
				t.Errorf("collection path: got %q, want %q", recoveredColl, collPath)
			}
			if recoveredID != tt.passwordID {
				t.Errorf("password ID: got %q, want %q", recoveredID, tt.passwordID)
			}
		})
	}
}

func TestPathMapper_FolderFromAlias(t *testing.T) {
	config := DefaultConfig()
	config.CollectionFolderMap["custom"] = "Custom/Folder"
	mapper := NewPathMapper(config)

	tests := []struct {
		alias      string
		wantFolder string
	}{
		{"default", ""},
		{"login", ""},
		{"ssh", "ssh"},
		{"wifi", "wifi"},
		{"custom", "Custom/Folder"},
		{"unknown", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.alias, func(t *testing.T) {
			got := mapper.FolderFromAlias(tt.alias)
			if got != tt.wantFolder {
				t.Errorf("FolderFromAlias(%q) = %q, want %q", tt.alias, got, tt.wantFolder)
			}
		})
	}
}

func TestPathMapper_IsDefaultCollection(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	tests := []struct {
		path dbus.ObjectPath
		want bool
	}{
		{dbus.ObjectPath(CollectionPathPrefix + "default"), true},
		{dbus.ObjectPath(CollectionPathPrefix + "login"), true},
		{dbus.ObjectPath(CollectionPathPrefix + "Work"), false},
		{dbus.ObjectPath(AliasPathPrefix + "default"), true},
		{dbus.ObjectPath(AliasPathPrefix + "login"), true},
	}

	for _, tt := range tests {
		t.Run(string(tt.path), func(t *testing.T) {
			got := mapper.IsDefaultCollection(tt.path)
			if got != tt.want {
				t.Errorf("IsDefaultCollection(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestItemAttributesFromPassword(t *testing.T) {
	attrs := ItemAttributesFromPassword(&xkms.StaticPassword{
		Name:     "GitHub",
		Username: "user@example.com",
		URL:      "https://github.com",
	})

	if attrs["service"] != "GitHub" {
		t.Errorf("service = %q, want %q", attrs["service"], "GitHub")
	}
	if attrs["username"] != "user@example.com" {
		t.Errorf("username = %q, want %q", attrs["username"], "user@example.com")
	}
	if attrs["url"] != "https://github.com" {
		t.Errorf("url = %q, want %q", attrs["url"], "https://github.com")
	}
	if attrs["xdg:schema"] != "org.freedesktop.Secret.Generic" {
		t.Errorf("xdg:schema = %q, want %q", attrs["xdg:schema"], "org.freedesktop.Secret.Generic")
	}
}

// TestItemAttributesFromPassword_ExplicitAttributesWin proves that
// attributes stored verbatim via CreateItem take precedence over the
// legacy derived ones, so a client that wrote "service": "custom-value"
// reads that value back rather than the password entry's Name.
func TestItemAttributesFromPassword_ExplicitAttributesWin(t *testing.T) {
	attrs := ItemAttributesFromPassword(&xkms.StaticPassword{
		Name: "GitHub",
		Attributes: map[string]string{
			"service":  "custom-value",
			"protocol": "https",
			"host":     "github.com",
		},
	})

	assert.Equal(t, "custom-value", attrs["service"])
	assert.Equal(t, "https", attrs["protocol"])
	assert.Equal(t, "github.com", attrs["host"])
}

func TestMatchAttributes(t *testing.T) {
	itemAttrs := ItemAttributes{
		"service":  "github",
		"username": "user@example.com",
		"url":      "https://github.com",
	}

	tests := []struct {
		name   string
		search ItemAttributes
		want   bool
	}{
		{
			name:   "empty search matches all",
			search: ItemAttributes{},
			want:   true,
		},
		{
			name:   "exact service match",
			search: ItemAttributes{"service": "github"},
			want:   true,
		},
		{
			name:   "multiple matches",
			search: ItemAttributes{"service": "github", "username": "user@example.com"},
			want:   true,
		},
		{
			name:   "no match - wrong value",
			search: ItemAttributes{"service": "gitlab"},
			want:   false,
		},
		{
			name:   "no match - missing key",
			search: ItemAttributes{"password": "secret"},
			want:   false,
		},
		{
			name:   "partial match fails",
			search: ItemAttributes{"service": "github", "password": "secret"},
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchAttributes(itemAttrs, tt.search)
			if got != tt.want {
				t.Errorf("MatchAttributes() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPathMapper_SessionPath(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	path := mapper.SessionPath("123")
	expected := dbus.ObjectPath(SessionPathPrefix + "123")
	if path != expected {
		t.Errorf("SessionPath() = %q, want %q", path, expected)
	}
}

func TestPathMapper_PromptPath(t *testing.T) {
	mapper := NewPathMapper(DefaultConfig())

	path := mapper.PromptPath("456")
	expected := dbus.ObjectPath(PromptPathPrefix + "456")
	if path != expected {
		t.Errorf("PromptPath() = %q, want %q", path, expected)
	}
}

// TestPathMapper_FolderFromCollectionPath_Variants covers the collection-path
// decoding branches a real libsecret client can exercise: alias paths,
// configured collection mappings, foreign paths, and malformed escapes.
func TestPathMapper_FolderFromCollectionPath_Variants(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CollectionFolderMap = map[string]string{"work": "Work/Team"}
	m := NewPathMapper(cfg)

	tests := []struct {
		name string
		path dbus.ObjectPath
		want string
	}{
		{
			name: "alias path resolves through the alias table",
			path: dbus.ObjectPath(AliasPathPrefix + DefaultCollection),
			want: cfg.DefaultCollectionFolder,
		},
		{
			name: "alias path for a configured collection",
			path: dbus.ObjectPath(AliasPathPrefix + "work"),
			want: "Work/Team",
		},
		{
			name: "foreign path yields no folder",
			path: dbus.ObjectPath("/org/freedesktop/secrets/session/1"),
			want: "",
		},
		{
			name: "login collection maps to the default folder",
			path: dbus.ObjectPath(CollectionPathPrefix + LoginCollection),
			want: cfg.DefaultCollectionFolder,
		},
		{
			name: "configured collection name maps to its folder",
			path: dbus.ObjectPath(CollectionPathPrefix + "work"),
			want: "Work/Team",
		},
		{
			name: "malformed percent escape is returned verbatim",
			path: dbus.ObjectPath(CollectionPathPrefix + "bad%zzescape"),
			want: "bad%zzescape",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, m.FolderFromCollectionPath(tt.path))
		})
	}
}

func TestPathMapper_PasswordIDFromItemPath_Invalid(t *testing.T) {
	m := NewPathMapper(DefaultConfig())

	tests := []struct {
		name string
		path dbus.ObjectPath
	}{
		{"no separator", "noslash"},
		{"trailing separator", "/org/freedesktop/secrets/collection/login/"},
		{"item segment is not hex", "/org/freedesktop/secrets/collection/login/zzzz"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collection, id, err := m.PasswordIDFromItemPath(tt.path)
			assert.ErrorIs(t, err, ErrItemNotFound)
			assert.Empty(t, collection)
			assert.Empty(t, id)
		})
	}
}

func TestPathMapper_CollectionNameFromPath_ForeignPath(t *testing.T) {
	m := NewPathMapper(DefaultConfig())

	assert.Equal(t, "", m.CollectionNameFromPath("/com/example/other"))
	assert.False(t, m.IsDefaultCollection("/com/example/other"))
}

// TestItemAttributesFromPassword_GitCredentialShape proves the merged
// attribute set can carry the exact keys git-credential-libsecret searches
// on (protocol/host/username), none of which collide with the legacy
// derived keys.
func TestItemAttributesFromPassword_GitCredentialShape(t *testing.T) {
	attrs := ItemAttributesFromPassword(&xkms.StaticPassword{
		Name: "git:https://github.com",
		Attributes: map[string]string{
			"protocol": "https",
			"host":     "github.com",
			"username": "octocat",
		},
	})

	assert.Equal(t, "https", attrs["protocol"])
	assert.Equal(t, "github.com", attrs["host"])
	assert.Equal(t, "octocat", attrs["username"])
}

func TestWrappedError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("export failed")
	err := &WrappedError{Msg: "failed to export Service", Err: cause}

	assert.Equal(t, "failed to export Service: export failed", err.Error())
	assert.ErrorIs(t, err, cause)
	assert.NotErrorIs(t, err, ErrDBusUnavailable)
}
