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

package pwimport

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"os"
	"strings"
	"time"
)

// KeePass XML structures for parsing exported XML files.

// keePassFile is the root element of a KeePass XML export.
type keePassFile struct {
	XMLName xml.Name    `xml:"KeePassFile"`
	Meta    keePassMeta `xml:"Meta"`
	Root    keePassRoot `xml:"Root"`
}

type keePassMeta struct {
	Generator    string `xml:"Generator"`
	DatabaseName string `xml:"DatabaseName"`
}

type keePassRoot struct {
	Group          keePassGroup   `xml:"Group"`
	DeletedObjects keePassDeleted `xml:"DeletedObjects"`
}

type keePassDeleted struct {
	DeletedObject []keePassDeletedObject `xml:"DeletedObject"`
}

type keePassDeletedObject struct {
	UUID         string `xml:"UUID"`
	DeletionTime string `xml:"DeletionTime"`
}

type keePassGroup struct {
	UUID    string         `xml:"UUID"`
	Name    string         `xml:"Name"`
	Notes   string         `xml:"Notes"`
	IconID  int            `xml:"IconID"`
	Times   keePassTimes   `xml:"Times"`
	Groups  []keePassGroup `xml:"Group"`
	Entries []keePassEntry `xml:"Entry"`
}

type keePassEntry struct {
	UUID     string          `xml:"UUID"`
	IconID   int             `xml:"IconID"`
	Tags     string          `xml:"Tags"`
	Times    keePassTimes    `xml:"Times"`
	Strings  []keePassString `xml:"String"`
	AutoType keePassAutoType `xml:"AutoType"`
	History  keePassHistory  `xml:"History"`
}

type keePassTimes struct {
	LastModificationTime string `xml:"LastModificationTime"`
	CreationTime         string `xml:"CreationTime"`
	LastAccessTime       string `xml:"LastAccessTime"`
	ExpiryTime           string `xml:"ExpiryTime"`
	Expires              string `xml:"Expires"`
	UsageCount           int    `xml:"UsageCount"`
	LocationChanged      string `xml:"LocationChanged"`
}

type keePassString struct {
	Key   string       `xml:"Key"`
	Value keePassValue `xml:"Value"`
}

type keePassValue struct {
	Value           string `xml:",chardata"`
	ProtectInMemory string `xml:"ProtectInMemory,attr"`
}

type keePassAutoType struct {
	Enabled                 string `xml:"Enabled"`
	DataTransferObfuscation int    `xml:"DataTransferObfuscation"`
	DefaultSequence         string `xml:"DefaultSequence"`
}

type keePassHistory struct {
	Entries []keePassEntry `xml:"Entry"`
}

// XMLParser parses KeePass XML export files.
type XMLParser struct{}

// NewXMLParser creates a new XML parser.
func NewXMLParser() *XMLParser {
	return &XMLParser{}
}

// Format returns the format identifier.
func (p *XMLParser) Format() string {
	return FormatXML
}

// Parse reads and parses an XML file.
func (p *XMLParser) Parse(ctx context.Context, filePath string, opts *ImportOptions) ([]*ParsedEntry, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidFile, Cause: err}
	}

	var kpFile keePassFile
	if err := xml.Unmarshal(data, &kpFile); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrParseError, Cause: err}
	}

	// Validate structure.
	if kpFile.Root.Group.UUID == "" {
		return nil, &DetailError{Err: ErrInvalidXMLStructure, Detail: ": missing root group"}
	}

	entries := make([]*ParsedEntry, 0)
	if err := p.parseGroup(ctx, &kpFile.Root.Group, "", opts, &entries); err != nil {
		return nil, err
	}

	if len(entries) == 0 {
		return nil, ErrNoEntriesFound
	}

	return entries, stoppedParsing(ctx)
}

// parseGroup recursively parses a group and its subgroups.
func (p *XMLParser) parseGroup(ctx context.Context, group *keePassGroup, parentPath string, opts *ImportOptions, entries *[]*ParsedEntry) error {
	// Build current path.
	currentPath := parentPath
	if group.Name != "" && group.Name != "Root" {
		if currentPath != "" {
			currentPath = currentPath + "/" + group.Name
		} else {
			currentPath = group.Name
		}
	}

	// Parse entries in this group.
	for i := range group.Entries {
		entry, err := p.parseEntry(ctx, &group.Entries[i], currentPath, opts)
		if err != nil {
			return err
		}
		if entry != nil {
			*entries = append(*entries, entry)
		}
	}

	// Recursively parse subgroups.
	for i := range group.Groups {
		if err := p.parseGroup(ctx, &group.Groups[i], currentPath, opts, entries); err != nil {
			return err
		}
	}

	return nil
}

// parseEntry converts a KeePass entry to a ParsedEntry.
func (p *XMLParser) parseEntry(ctx context.Context, entry *keePassEntry, folderPath string, opts *ImportOptions) (*ParsedEntry, error) {
	// Build string map for easy access.
	stringMap := make(map[string]string)
	for _, s := range entry.Strings {
		stringMap[s.Key] = s.Value.Value
	}

	password := stringMap["Password"]
	if password == "" {
		return nil, nil // Skip entries without passwords
	}

	passwordSecret, err := newParsedPassword(ctx, password)
	if err != nil {
		return nil, err
	}

	parsed := &ParsedEntry{
		Title:    stringMap["Title"],
		Username: stringMap["UserName"],
		Password: passwordSecret,
		URL:      stringMap["URL"],
		Notes:    stringMap["Notes"],
		IconID:   entry.IconID,
	}

	// Check for TOTP (can be stored as "otp", "TOTP", or "OTP").
	for _, key := range []string{"otp", "TOTP", "OTP", "totp"} {
		if totpURL, ok := stringMap[key]; ok && totpURL != "" {
			parsed.TOTPURL = totpURL
			if strings.HasPrefix(totpURL, "otpauth://") {
				parsed.HasTOTP = true
			}
			break
		}
	}

	// Parse tags.
	if entry.Tags != "" {
		// Tags are comma-separated in KeePass.
		tags := strings.Split(entry.Tags, ",")
		for i, tag := range tags {
			tags[i] = strings.TrimSpace(tag)
		}
		parsed.Tags = tags
	}

	// Build folder path with target prefix.
	if opts != nil && opts.TargetFolder != "" {
		if folderPath != "" {
			parsed.FolderPath = opts.TargetFolder + "/" + folderPath
		} else {
			parsed.FolderPath = opts.TargetFolder
		}
	} else {
		parsed.FolderPath = folderPath
	}

	// Parse timestamps.
	parsed.CreatedAt = p.parseKeePassTime(entry.Times.CreationTime)
	parsed.UpdatedAt = p.parseKeePassTime(entry.Times.LastModificationTime)

	// Parse expiry if enabled.
	//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
	// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
	// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
	// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
	// which values compare equal, so the existing equivalence is kept deliberately.
	if strings.ToLower(entry.Times.Expires) == "true" {
		parsed.ExpiresAt = p.parseKeePassTime(entry.Times.ExpiryTime)
	}

	return parsed, nil
}

// parseKeePassTime parses KeePass base64-encoded timestamps.
// KeePass stores timestamps as base64-encoded 8-byte little-endian integers
// representing 100-nanosecond intervals since 0001-01-01 00:00:00 UTC.
func (p *XMLParser) parseKeePassTime(encoded string) time.Time {
	if encoded == "" {
		return time.Time{}
	}

	// Try decoding as base64.
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		// Try parsing as ISO 8601 format (some exports use this).
		if t, err := time.Parse(time.RFC3339, encoded); err == nil {
			return t
		}
		if t, err := time.Parse("2006-01-02T15:04:05Z", encoded); err == nil {
			return t
		}
		return time.Time{}
	}

	if len(decoded) < 8 {
		return time.Time{}
	}

	// Parse as 8-byte little-endian integer.
	ticks := binary.LittleEndian.Uint64(decoded)

	const (
		ticksPerSecond = 10_000_000
		nanosPerTick   = 100

		// ticksToUnixEpoch is 1970-01-01 00:00:00 UTC.
		ticksToUnixEpoch uint64 = 621355968000000000

		// maxTicks is the last date KeePass can hold, at the end of year 9999.
		maxTicks uint64 = 3155378975999999999
	)

	if ticks < ticksToUnixEpoch || ticks > maxTicks {
		return time.Time{}
	}

	// The nanoseconds since 1970 of a date after 2262 do not fit in an int64.
	// The result is in UTC because a local time could be in year 10000, which
	// JSON cannot hold.
	ticks -= ticksToUnixEpoch
	return time.Unix(int64(ticks/ticksPerSecond), int64(ticks%ticksPerSecond)*nanosPerTick).UTC()
}

// Ensure XMLParser implements Parser.
var _ Parser = (*XMLParser)(nil)
