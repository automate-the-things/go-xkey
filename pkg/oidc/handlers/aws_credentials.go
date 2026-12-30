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

package handlers

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

const (
	// DefaultAWSCredentialsPath is the default path for AWS credentials file.
	DefaultAWSCredentialsPath = "~/.aws/credentials"

	// DefaultAWSProfile is the default AWS profile name.
	DefaultAWSProfile = "default"

	// awsCredentialsFileMode is the permission set on the credentials file.
	awsCredentialsFileMode os.FileMode = 0600
)

// awsKeyOrder lists the keys the handler manages, in the order it adds them
// to a profile. A login replaces or removes these keys and no others.
var awsKeyOrder = []string{
	"aws_access_key_id",
	"aws_secret_access_key",
	"aws_session_token",
	"region",
	"aws_credential_expiration",
}

// awsValueRule constrains one value written to the credentials file. Every
// byte must satisfy allowed and the length must fall within [minLen, maxLen];
// a zero maxLen means unbounded.
type awsValueRule struct {
	sentinel error
	minLen   int
	maxLen   int
	allowed  func(c byte) bool
}

// The rules refuse, rather than sanitise, any value that could end its
// line or open a section: none of them admits a newline, carriage return,
// NUL or other control byte, and only the secret admits '[' or '='.
var (
	awsAccessKeyIDRule = awsValueRule{
		sentinel: ErrAWSInvalidAccessKeyID,
		minLen:   16,
		maxLen:   128,
		allowed:  func(c byte) bool { return isUpper(c) || isDigit(c) },
	}
	awsSecretAccessKeyRule = awsValueRule{
		sentinel: ErrAWSInvalidSecretAccessKey,
		minLen:   1,
		allowed:  func(c byte) bool { return c > ' ' && c < 0x7f },
	}
	awsSessionTokenRule = awsValueRule{
		sentinel: ErrAWSInvalidSessionToken,
		minLen:   1,
		allowed: func(c byte) bool {
			return isUpper(c) || isLower(c) || isDigit(c) || c == '+' || c == '/' || c == '='
		},
	}
	awsProfileRule = awsValueRule{
		sentinel: ErrAWSInvalidProfile,
		minLen:   1,
		allowed: func(c byte) bool {
			return isUpper(c) || isLower(c) || isDigit(c) || strings.IndexByte("._-@+:/", c) >= 0
		},
	}
	awsRegionRule = awsValueRule{
		sentinel: ErrAWSInvalidRegion,
		minLen:   1,
		allowed:  func(c byte) bool { return isLower(c) || isDigit(c) || c == '-' },
	}
)

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// check returns nil when value satisfies the rule. The error names the
// failing length or byte offset but never echoes the value, which may be
// a secret.
func (r awsValueRule) check(value string) error {
	if len(value) < r.minLen || (r.maxLen > 0 && len(value) > r.maxLen) {
		return &DetailError{Err: r.sentinel, Detail: ": length " + strconv.Itoa(len(value)) + " out of range"}
	}
	for i := range len(value) {
		if !r.allowed(value[i]) {
			return &DetailError{Err: r.sentinel, Detail: ": disallowed byte at offset " + strconv.Itoa(i)}
		}
	}
	return nil
}

// AWSCredentialsHandler writes AWS credentials to the credentials file.
type AWSCredentialsHandler struct {
	// CredentialsPath is the path to the credentials file.
	CredentialsPath string

	// Profile is the AWS profile name to write to.
	Profile string

	// Region is the region to set (optional).
	Region string

	// IncludeExpiration includes the expiration timestamp in the credentials file.
	IncludeExpiration bool
}

// NewAWSCredentialsHandler creates a new AWS credentials handler.
func NewAWSCredentialsHandler(profile string) *AWSCredentialsHandler {
	return &AWSCredentialsHandler{
		CredentialsPath:   DefaultAWSCredentialsPath,
		Profile:           profile,
		IncludeExpiration: true,
	}
}

// Handle writes AWS credentials to the credentials file. It changes
// only the keys of awsKeyOrder in the handler's profile and keeps every other
// byte of the file. Every value written is validated first; an invalid value
// is refused with a typed error and the file is left untouched.
func (h *AWSCredentialsHandler) Handle(ctx context.Context, data *TokenData) error {
	if err := ValidateTokenData(data); err != nil {
		return err
	}

	if data.AWSCredentials == nil {
		return ErrAWSResponseMissingCredentials
	}

	creds := data.AWSCredentials

	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return ErrAWSResponseMissingCredentials
	}

	profile := h.Profile
	if profile == "" {
		return ErrAWSProfileRequired
	}

	credPath := h.CredentialsPath
	if credPath == "" {
		return ErrAWSCredentialsPathRequired
	}

	if err := h.validate(creds); err != nil {
		return err
	}

	// Expand home directory
	credPath = expandPath(credPath)

	// Ensure directory exists
	dir := filepath.Dir(credPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSCredentialsWrite, Cause: err}
	}

	// Read existing credentials file
	content, err := os.ReadFile(credPath)
	if err != nil && !os.IsNotExist(err) {
		return &SentinelCauseError{Sentinel: ErrAWSCredentialsRead, Cause: err}
	}

	// Write it back with the profile updated or added
	content = setCredentialsProfile(content, profile, h.buildProfileSection(creds))
	if err := h.writeCredentialsFile(credPath, content); err != nil {
		return &SentinelCauseError{Sentinel: ErrAWSCredentialsWrite, Cause: err}
	}

	return nil
}

// Name returns the handler's identifier.
func (h *AWSCredentialsHandler) Name() string {
	return "aws-credentials"
}

// validate checks the profile name and every credential value that
// buildProfileSection would write.
func (h *AWSCredentialsHandler) validate(creds *AWSCredentials) error {
	if err := awsProfileRule.check(h.Profile); err != nil {
		return err
	}
	if err := awsAccessKeyIDRule.check(creds.AccessKeyID); err != nil {
		return err
	}
	if err := awsSecretAccessKeyRule.check(creds.SecretAccessKey); err != nil {
		return err
	}
	if creds.SessionToken != "" {
		if err := awsSessionTokenRule.check(creds.SessionToken); err != nil {
			return err
		}
	}
	if region := h.region(creds); region != "" {
		if err := awsRegionRule.check(region); err != nil {
			return err
		}
	}
	return nil
}

// region returns the configured region, falling back to the one in creds.
func (h *AWSCredentialsHandler) region(creds *AWSCredentials) string {
	if h.Region != "" {
		return h.Region
	}
	return creds.Region
}

// buildProfileSection returns the managed keys the profile must hold. A key of
// awsKeyOrder that is absent here is removed from the profile.
func (h *AWSCredentialsHandler) buildProfileSection(creds *AWSCredentials) map[string]string {
	section := map[string]string{
		"aws_access_key_id":     creds.AccessKeyID,
		"aws_secret_access_key": creds.SecretAccessKey,
	}

	if creds.SessionToken != "" {
		section["aws_session_token"] = creds.SessionToken
	}

	if region := h.region(creds); region != "" {
		section["region"] = region
	}

	if h.IncludeExpiration && !creds.Expiration.IsZero() {
		section["aws_credential_expiration"] = creds.Expiration.UTC().Format("2006-01-02T15:04:05Z")
	}

	return section
}

// setCredentialsProfile returns content with the managed keys of profile set
// to values; a managed key that values lacks is removed. Every other line is
// kept byte for byte, with two exceptions: an indented header directly after a
// section that got new keys loses its indentation, and a line that ends in a
// lone "\r" ends in "\r\n" when the removal of a key puts it before a blank
// line "\n". A last line without an ending gets one when a line is added after
// it. A profile that content lacks is added at the end.
//
// When content opens the same profile more than once, every copy gets the
// values: some readers merge the copies and others take one of them, and all
// of them must find the new credentials.
func setCredentialsProfile(content []byte, profile string, values map[string]string) []byte {
	e := &credentialsEditor{profile: profile, values: values, eol: "\n"}
	for i, line := range splitLines(string(content)) {
		if _, eol := cutLineEnding(line); i == 0 && eol != "" {
			e.eol = eol
		}
		e.line(line)
	}
	e.endSection()
	if !e.found {
		e.insert(len(e.out), "["+profile+"]")
		e.startSection(true)
		e.endSection()
	}
	return []byte(joinLines(e.out))
}

// joinLines puts the lines of an edited file together. When a removed line
// stood between a line that ends in a lone "\r" and a blank line "\n", the two
// would become one line ending, and the blank line would be gone: the first
// line then ends in "\r\n". splitLines never returns such a pair, so only an
// edit makes one.
func joinLines(lines []string) string {
	var b strings.Builder
	for i, line := range lines {
		b.WriteString(line)
		if strings.HasSuffix(line, "\r") && i+1 < len(lines) && lines[i+1] == "\n" {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// splitLines splits content into lines that keep their endings. Python ends a
// line of a text file at "\r\n", at "\n" and at a lone "\r".
func splitLines(content string) []string {
	var lines []string
	for content != "" {
		end := len(content)
		if i := strings.IndexAny(content, "\r\n"); i >= 0 {
			end = i + 1
			if strings.HasPrefix(content[i:], "\r\n") {
				end++
			}
		}
		lines = append(lines, content[:end])
		content = content[end:]
	}
	return lines
}

// cutLineEnding splits a line of splitLines into its text and its ending,
// which is empty for a last line without one.
func cutLineEnding(line string) (text, eol string) {
	text = strings.TrimRight(line, "\r\n")
	return text, line[len(text):]
}

// credentialsEditor copies the lines of a credentials file to out and edits
// the sections of one profile on the way.
type credentialsEditor struct {
	profile string
	values  map[string]string
	eol     string // line ending of the lines it adds
	out     []string
	found   bool // a section of profile was seen

	// State of the current section.
	inSection bool // false before the first header
	inProfile bool
	written   map[string]bool // managed keys already in the section
	insertAt  int             // index in out after the header or last kept key

	// State of the current key, in every section. A line indented deeper
	// than its key continues the value of that key, whatever it contains.
	hasKey   bool
	indent   int
	dropping bool // the old value of a managed key: continuations go too
}

// line handles one line, which includes its line ending.
func (e *credentialsEditor) line(line string) {
	text, eol := cutLineEnding(line)
	trimmed := strings.TrimFunc(text, isPythonSpace)
	if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
		e.out = append(e.out, line)
		return
	}

	// A continuation line comes first: in a value, "[name]" is no header.
	margin := indentation(text)
	indent := utf8.RuneCountInString(margin)
	if e.hasKey && indent > e.indent {
		if !e.dropping {
			e.keep(line)
		}
		return
	}

	if name, ok := sectionName(trimmed); ok {
		if e.endSection() {
			// The keys just added are not indented. A header that is
			// would continue the last of them.
			line = line[len(margin):]
		}
		e.out = append(e.out, line)
		e.startSection(name == e.profile)
		return
	}

	e.hasKey, e.indent = e.inSection, indent
	if e.inProfile {
		key := keyName(trimmed)
		e.dropping = slices.Contains(awsKeyOrder, key)
		// An indented key is not replaced in place: not every reader
		// accepts one. endSection adds it without the indentation.
		if value, ok := e.values[key]; ok && e.dropping && indent == 0 && !e.written[key] {
			e.written[key] = true
			e.keep(key + " = " + value + eol)
			return
		}
	}
	if !e.dropping {
		e.keep(line)
	}
}

// keep copies a line of the current section that new keys must follow.
func (e *credentialsEditor) keep(line string) {
	e.out = append(e.out, line)
	e.insertAt = len(e.out)
}

// startSection resets the state after a header was copied to out.
func (e *credentialsEditor) startSection(inProfile bool) {
	e.inSection, e.inProfile = true, inProfile
	e.found = e.found || inProfile
	e.written = make(map[string]bool, len(awsKeyOrder))
	e.insertAt = len(e.out)
	e.hasKey, e.dropping = false, false
}

// endSection adds the managed keys that the current section does not have yet
// after its last key, so that no indented line of the section can follow and
// continue them. It reports whether it added any.
func (e *credentialsEditor) endSection() bool {
	if !e.inProfile {
		return false
	}
	added := false
	for _, key := range awsKeyOrder {
		if value, ok := e.values[key]; ok && !e.written[key] {
			e.insert(e.insertAt, key+" = "+value)
			e.insertAt++
			added = true
		}
	}
	e.inProfile = false
	return added
}

// insert adds a line at index i of out, and ends the line before it when that
// is the last line of a file with no final line break.
func (e *credentialsEditor) insert(i int, text string) {
	if i > 0 {
		if _, eol := cutLineEnding(e.out[i-1]); eol == "" {
			e.out[i-1] += e.eol
		}
	}
	eol := e.eol
	if eol == "\r" && i < len(e.out) && e.out[i] == "\n" {
		// The two would become one line ending, and the blank line after
		// the new one would be gone.
		eol = "\n"
	}
	e.out = slices.Insert(e.out, i, text+eol)
}

// indentation returns the white space that text starts with. The AWS CLI reads
// the file with Python's configparser, whose rule this follows: every character
// that Python calls white space counts, and counts as one, whatever its width
// or its length in bytes.
func indentation(text string) string {
	rest := strings.TrimLeftFunc(text, isPythonSpace)
	return text[:len(text)-len(rest)]
}

// isPythonSpace reports whether Python's str.isspace holds for r. Go's
// unicode.IsSpace lacks the separators U+001C to U+001F.
func isPythonSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// sectionName reports whether a trimmed line opens a section, and its name.
// The name ends at the last closing bracket of the line, as it does for the
// AWS CLI: "[a]b]" opens "a]b". Text after that bracket is ignored. A line
// with no closing bracket opens a section with no name, so that the keys below
// it are never taken for keys of the profile above it.
func sectionName(trimmed string) (string, bool) {
	rest, ok := strings.CutPrefix(trimmed, "[")
	if !ok {
		return "", false
	}
	end := strings.LastIndexByte(rest, ']')
	if end < 0 {
		return "", true
	}
	return rest[:end], true
}

// keyName returns the key of a trimmed line in lower case. Readers of the file
// ignore the case of a key, and the AWS CLI also accepts ':' after it.
func keyName(trimmed string) string {
	if i := strings.IndexAny(trimmed, "=:"); i >= 0 {
		trimmed = trimmed[:i]
	}
	return strings.ToLower(strings.TrimFunc(trimmed, isPythonSpace))
}

// writeCredentialsFile replaces the credentials file atomically with mode
// awsCredentialsFileMode. A failure before the rename leaves the existing file
// untouched.
func (h *AWSCredentialsHandler) writeCredentialsFile(path string, content []byte) error {
	return fsutil.WriteFileAtomic(path, content, awsCredentialsFileMode)
}

// expandPath expands ~ to the home directory.
func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[2:])
	}
	return path
}

// WithPath sets the credentials file path.
func (h *AWSCredentialsHandler) WithPath(path string) *AWSCredentialsHandler {
	h.CredentialsPath = path
	return h
}

// WithRegion sets the region.
func (h *AWSCredentialsHandler) WithRegion(region string) *AWSCredentialsHandler {
	h.Region = region
	return h
}

// WithExpiration enables/disables expiration timestamp.
func (h *AWSCredentialsHandler) WithExpiration(include bool) *AWSCredentialsHandler {
	h.IncludeExpiration = include
	return h
}
