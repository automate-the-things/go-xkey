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
	"encoding/hex"
	"maps"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// PathMapper handles conversion between D-Bus object paths and go-xkms identifiers.
type PathMapper struct {
	config *ServiceConfig
}

// NewPathMapper creates a new PathMapper with the given configuration.
func NewPathMapper(config *ServiceConfig) *PathMapper {
	return &PathMapper{config: config}
}

// encodedPathPrefix starts the object path of a folder whose name cannot be
// used as it is: such a collection is collection/_/_<encoded name>. The extra
// path level keeps these paths apart from collection/<name>, whatever name
// is. The second "_" keeps them apart from the items of a folder that is
// itself called "_", whose last element is always plain hex.
const encodedPathPrefix = CollectionPathPrefix + "_/_"

// CollectionPathFromFolder returns the D-Bus object path for a folder. Two
// folders never share a path, whatever CollectionFolderMap holds:
//
//   - the folder of the default collection is collection/default;
//   - a folder named by CollectionFolderMap is collection/<name>;
//   - a folder whose own name is a valid path element is collection/<folder>,
//     unless one of the names above already takes that path;
//   - every other folder is encoded, below encodedPathPrefix.
func (m *PathMapper) CollectionPathFromFolder(folderPath string) dbus.ObjectPath {
	if folderPath == m.config.DefaultCollectionFolder {
		return dbus.ObjectPath(CollectionPathPrefix + DefaultCollection)
	}
	if name, ok := m.mappedName(folderPath); ok {
		return dbus.ObjectPath(CollectionPathPrefix + name)
	}
	if isPathElement(folderPath) && !m.isFixedName(folderPath) {
		return dbus.ObjectPath(CollectionPathPrefix + folderPath)
	}
	return dbus.ObjectPath(encodedPathPrefix + encodePathElement(folderPath))
}

// FolderFromCollectionPath returns the folder path for a collection D-Bus
// path; it is the inverse of CollectionPathFromFolder. A name that
// CollectionPathFromFolder never produces is returned verbatim, and a path
// that is no collection path at all yields the empty string; use
// folderForCollectionPath to tell those apart from a real folder.
func (m *PathMapper) FolderFromCollectionPath(path dbus.ObjectPath) string {
	if folder, ok := m.folderForCollectionPath(path); ok {
		return folder
	}
	if name, ok := strings.CutPrefix(string(path), CollectionPathPrefix); ok {
		return name
	}
	return ""
}

// folderForCollectionPath is FolderFromCollectionPath with an explicit
// answer to whether path can address a collection. It does not look whether
// the folder exists.
func (m *PathMapper) folderForCollectionPath(path dbus.ObjectPath) (string, bool) {
	if alias, ok := strings.CutPrefix(string(path), AliasPathPrefix); ok {
		return m.FolderFromAlias(alias), isPathElement(alias)
	}

	var folder string
	if encoded, ok := strings.CutPrefix(string(path), encodedPathPrefix); ok {
		if folder, ok = decodePathElement(encoded); !ok {
			return "", false
		}
	} else {
		name, ok := strings.CutPrefix(string(path), CollectionPathPrefix)
		if !ok || !isPathElement(name) {
			return "", false
		}
		if m.isFixedName(name) {
			return m.FolderFromAlias(name), true
		}
		folder = name
	}
	return folder, m.CollectionPathFromFolder(folder) == path
}

// isFixedName reports whether name is a collection path element with a fixed
// meaning: default, login, or a name in CollectionFolderMap.
func (m *PathMapper) isFixedName(name string) bool {
	if name == DefaultCollection || name == LoginCollection {
		return true
	}
	_, ok := m.config.CollectionFolderMap[name]
	return ok && isPathElement(name)
}

// mappedName returns the CollectionFolderMap name of folderPath, the first
// in lexical order when several names share the folder.
func (m *PathMapper) mappedName(folderPath string) (string, bool) {
	found := ""
	for name, folder := range m.config.CollectionFolderMap {
		if folder != folderPath || !isPathElement(name) || name == DefaultCollection || name == LoginCollection {
			continue
		}
		if found == "" || name < found {
			found = name
		}
	}
	return found, found != ""
}

// aliasPath returns the D-Bus object path of a collection alias. Clients
// build this path themselves by appending the alias to AliasPathPrefix, so
// it is never encoded: an alias that is not a valid path element has no
// object path, and ok is false.
func (m *PathMapper) aliasPath(alias string) (path dbus.ObjectPath, ok bool) {
	if !isPathElement(alias) {
		return "", false
	}
	return dbus.ObjectPath(AliasPathPrefix + alias), true
}

// isPathElementByte reports whether c is an ASCII letter or digit, the
// characters encodePathElement leaves as they are.
func isPathElementByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// isPathElement reports whether name can be used unencoded as one element of
// a D-Bus object path.
func isPathElement(name string) bool {
	for i := range len(name) {
		if !isPathElementByte(name[i]) && name[i] != '_' {
			return false
		}
	}
	return name != ""
}

// encodePathElement encodes name with the characters of a D-Bus object path
// element: ASCII letters and digits stand for themselves and every other
// byte, "_" included, becomes "_" and two lower-case hex digits.
func encodePathElement(name string) string {
	var b strings.Builder
	for i := range len(name) {
		if isPathElementByte(name[i]) {
			b.WriteByte(name[i])
			continue
		}
		b.WriteByte('_')
		b.WriteString(hex.EncodeToString([]byte{name[i]}))
	}
	return b.String()
}

// decodePathElement reverses encodePathElement. ok is false when encoded has
// an incomplete or invalid escape.
func decodePathElement(encoded string) (name string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(encoded); i++ {
		if isPathElementByte(encoded[i]) {
			b.WriteByte(encoded[i])
			continue
		}
		if encoded[i] != '_' || i+2 >= len(encoded) {
			return "", false
		}
		decoded, err := hex.DecodeString(encoded[i+1 : i+3])
		if err != nil {
			return "", false
		}
		b.Write(decoded)
		i += 2
	}
	return b.String(), true
}

// FolderFromAlias returns the folder path for a collection alias.
func (m *PathMapper) FolderFromAlias(alias string) string {
	if alias == DefaultCollection || alias == LoginCollection {
		return m.config.DefaultCollectionFolder
	}
	if folder, ok := m.config.CollectionFolderMap[alias]; ok {
		return folder
	}
	return alias
}

// ItemPathFromPassword returns the D-Bus object path for a password entry.
func (m *PathMapper) ItemPathFromPassword(collectionPath dbus.ObjectPath, passwordID string) dbus.ObjectPath {
	// Hex-encode the password ID for safe D-Bus path
	encoded := hex.EncodeToString([]byte(passwordID))
	return dbus.ObjectPath(string(collectionPath) + "/" + encoded)
}

// PasswordIDFromItemPath extracts the password ID from an item D-Bus path.
func (m *PathMapper) PasswordIDFromItemPath(path dbus.ObjectPath) (collectionPath dbus.ObjectPath, passwordID string, err error) {
	pathStr := string(path)

	// Find the last slash to split collection and item
	lastSlash := strings.LastIndex(pathStr, "/")
	if lastSlash == -1 || lastSlash == len(pathStr)-1 {
		return "", "", ErrItemNotFound
	}

	collectionPath = dbus.ObjectPath(pathStr[:lastSlash])
	encodedID := pathStr[lastSlash+1:]

	// Hex-decode the password ID
	decoded, err := hex.DecodeString(encodedID)
	if err != nil {
		return "", "", ErrItemNotFound
	}

	return collectionPath, string(decoded), nil
}

// SessionPath generates a D-Bus object path for a new session.
func (m *PathMapper) SessionPath(sessionID string) dbus.ObjectPath {
	return dbus.ObjectPath(SessionPathPrefix + sessionID)
}

// PromptPath generates a D-Bus object path for a new prompt.
func (m *PathMapper) PromptPath(promptID string) dbus.ObjectPath {
	return dbus.ObjectPath(PromptPathPrefix + promptID)
}

// CollectionNameFromPath extracts the collection name from a D-Bus path.
func (m *PathMapper) CollectionNameFromPath(path dbus.ObjectPath) string {
	pathStr := string(path)
	if strings.HasPrefix(pathStr, AliasPathPrefix) {
		return strings.TrimPrefix(pathStr, AliasPathPrefix)
	}
	if strings.HasPrefix(pathStr, CollectionPathPrefix) {
		return strings.TrimPrefix(pathStr, CollectionPathPrefix)
	}
	return ""
}

// IsDefaultCollection returns true if the path refers to the default collection.
func (m *PathMapper) IsDefaultCollection(path dbus.ObjectPath) bool {
	name := m.CollectionNameFromPath(path)
	return name == DefaultCollection || name == LoginCollection
}

// ItemAttributesFromPassword returns the searchable Secret Service
// attributes for pw. It starts from legacy derived attributes ("service",
// "username", "url", "xdg:schema") so entries created through the xkey
// password-manager GUI -- which predates this package and has no concept of
// Secret Service attributes -- stay discoverable by secret-tool and browser
// extensions without a migration. pw.Attributes, the attributes a Secret
// Service client stored verbatim via Collection.CreateItem or
// Item.SetSecret's sibling property Set, are then overlaid on top and win on
// key collision, since that is the exact dictionary the writing client
// expects a later SearchItems from itself to match against.
func ItemAttributesFromPassword(pw *xkms.StaticPassword) ItemAttributes {
	attrs := make(ItemAttributes, len(pw.Attributes)+4)
	if name := itemServiceName(pw); name != "" {
		attrs["service"] = name
	}
	if pw.Username != "" {
		attrs["username"] = pw.Username
	}
	if pw.URL != "" {
		attrs["url"] = pw.URL
	}
	attrs["xdg:schema"] = "org.freedesktop.Secret.Generic"
	maps.Copy(attrs, explicitAttributes(pw))
	return attrs
}

// serviceNameKey is the key in a stored entry's Attributes that holds the
// name itemServiceName returns, for an entry whose Name and Title no longer
// give it. D-Bus strings hold no NUL, so no client can set or see the key.
const serviceNameKey = "\x00service"

// explicitAttributes returns a copy of the attributes a client gave the
// entry, without the one the daemon keeps for itself.
func explicitAttributes(pw *xkms.StaticPassword) map[string]string {
	attrs := maps.Clone(pw.Attributes)
	delete(attrs, serviceNameKey)
	return attrs
}

// storedItemName returns the entry name CreateItem tries as its n-th choice
// for an item: the label itself, then "label (2)", "label (3)" and so on.
func storedItemName(label string, n int) string {
	if n == 1 {
		return label
	}
	return label + " (" + strconv.Itoa(n) + ")"
}

// itemServiceName returns the "service" attribute derived for pw: its name,
// without the number storedItemName added to it.
func itemServiceName(pw *xkms.StaticPassword) string {
	if name, ok := pw.Attributes[serviceNameKey]; ok {
		return name
	}
	if number, ok := strings.CutPrefix(pw.Name, pw.Title+" ("); ok && pw.Title != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(number, ")"))
		if err == nil && n > 1 && pw.Name == storedItemName(pw.Title, n) {
			return pw.Title
		}
	}
	return pw.Name
}

// MatchAttributes returns true if the item attributes match the search criteria.
// An empty search matches all items.
func MatchAttributes(itemAttrs, searchAttrs ItemAttributes) bool {
	if len(searchAttrs) == 0 {
		return true
	}

	for key, searchVal := range searchAttrs {
		itemVal, exists := itemAttrs[key]
		if !exists || itemVal != searchVal {
			return false
		}
	}
	return true
}
