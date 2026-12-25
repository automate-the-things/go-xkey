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

package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// hmacFileName is the name of the policy HMAC file stored in the config directory.
	hmacFileName = "xkey_policy.hmac"

	// hmacAlgorithm is the algorithm identifier stored in the HMAC file metadata.
	hmacAlgorithm = "HMAC-SHA256"

	// hmacVersion is the current schema version for the HMAC file format.
	hmacVersion = 1

	// hmacSaltLen is the number of random bytes generated for each HMAC salt.
	hmacSaltLen = 16

	// hmacKeyLen is the derived HMAC key length in bytes.
	hmacKeyLen = 32

	// hkdfInfo is the context string used in HKDF expansion to domain-separate
	// the policy integrity key from other keys derived from the SO PIN.
	hkdfInfo = "xkey-policy-integrity"

	// Argon2id parameters matching pkg/pin/store.go for consistency.
	argon2Time    = 3
	argon2Memory  = 64 * 1024
	argon2Threads = 4
	argon2KeyLen  = 32
)

// PolicyHMAC is the on-disk representation of the policy integrity tag.
// It is stored as JSON at ~/.config/xkey/xkey_policy.hmac and contains the
// salt needed to re-derive the HMAC key plus the HMAC value itself.
type PolicyHMAC struct {
	Version    int    `json:"version"`
	Algorithm  string `json:"algorithm"`
	Salt       []byte `json:"salt"`
	HMAC       []byte `json:"hmac"`
	TPMNVIndex uint32 `json:"tpm_nv_index,omitempty"`
}

// IsEnterpriseMode returns true if the HMAC file exists in the config directory.
// Enterprise mode is detected by HMAC file existence, not a config flag.
// This allows the application to load policy without requiring the SO PIN
// at startup; tamper detection is deferred until the SO logs in.
func IsEnterpriseMode(configDir string) bool {
	_, err := os.Stat(PolicyHMACPath(configDir))
	return err == nil
}

// PolicySealExists looks for the HMAC file in the config directory. It
// returns (false, nil) only when the file is confirmed missing: the nearest
// directory above it that can be opened has no entry, link or not, for the
// next step of the path. A parent directory that was never created counts as
// missing. Any other lookup error is returned, that of a link with a missing
// target anywhere on the path included, and so is ErrPolicyDirChanged when that
// directory keeps being exchanged or written to: the directory may be sealed,
// and a caller that decides on trust must not take it for personal mode.
func PolicySealExists(configDir string) (bool, error) {
	return policySealExists(configDir, os.Stat, os.Lstat, openDirectory)
}

// statFunc looks up a path, as os.Stat and os.Lstat do.
type statFunc func(path string) (os.FileInfo, error)

// directory is an open directory. Its lookups stay in that directory when
// the path it was opened by comes to name another one.
type directory interface {
	// Lstat looks up an entry without following it when it is a link.
	Lstat(name string) (os.FileInfo, error)
	Close() error
}

// openDirFunc opens the directory a path names, following links.
type openDirFunc func(path string) (directory, error)

// openDirectory is the openDirFunc of the file system. os.Root looks entries up
// by path only on js and plan9, for which this package does not build.
func openDirectory(path string) (directory, error) {
	return os.OpenRoot(path)
}

// sealLookupAttempts is how often the seal is looked for while directories on
// its path keep being exchanged or written to.
const sealLookupAttempts = 3

// ErrPolicyDirChanged indicates a directory on the path of the policy seal was
// exchanged or written to during each attempt to look for the seal, so that it
// is not known whether the policy is sealed.
var ErrPolicyDirChanged = errors.New("config: the policy directory changed while looking for the policy seal")

// policySealExists is PolicySealExists with its lookups as parameters: stat
// follows links and lstat does not. It looks again when a directory changed
// under it, and gives up with ErrPolicyDirChanged.
func policySealExists(configDir string, stat, lstat statFunc, openDir openDirFunc) (bool, error) {
	sealPath := PolicyHMACPath(configDir)
	for range sealLookupAttempts {
		sealed, err := lookUpSeal(sealPath, stat, lstat, openDir)
		if !errors.Is(err, ErrPolicyDirChanged) {
			return sealed, err
		}
	}
	return false, ErrPolicyDirChanged
}

// lookUpSeal is one attempt of policySealExists.
func lookUpSeal(sealPath string, stat, lstat statFunc, openDir openDirFunc) (bool, error) {
	_, err := stat(sealPath)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	// stat follows links, so its "not exist" may be about a link's target.
	missing, err := confirmMissing(sealPath, stat, lstat, openDir)
	if err != nil || missing {
		return false, err
	}
	// The seal has an entry: a link without a target, or a file created
	// since the first look.
	if _, err := stat(sealPath); err != nil {
		return false, err
	}
	return true, nil
}

// confirmMissing reports whether path has no entry. It walks back to the
// nearest directory that can be opened and looks for the next step of the
// path in that open directory, so that a link whose target appears meanwhile
// cannot make two lookups disagree unnoticed. A step above path that could
// not be opened but has an entry is an error: what lies below it is unknown.
func confirmMissing(path string, stat, lstat statFunc, openDir openDirFunc) (bool, error) {
	var openErr error
	for entry := path; ; entry = filepath.Dir(entry) {
		parent := filepath.Dir(entry)
		dir, err := openDir(parent)
		if err == nil {
			exists, err := entryExists(dir, parent, filepath.Base(entry), stat, lstat)
			if err != nil {
				return false, err
			}
			// openErr is nil when the entry is path itself.
			if exists {
				return false, openErr
			}
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(parent) == parent {
			return false, err
		}
		openErr = err
	}
}

// entryExists reports whether dir, which was opened by dirPath, has an entry
// called name, without following it when it is a link, and closes dir. Any
// lookup error is returned.
//
// A missing entry is an answer about dirPath only when dir had no such entry
// at a moment at which dirPath named dir. So the entry is looked up in the open
// directory before and after dirPath is compared with it, and the directory
// must not have been written to from start to end. Otherwise the directory may
// have been away, without the entry, and back in between, and the error is
// ErrPolicyDirChanged.
// entryExists reports whether dir, which was opened by dirPath, has an entry
// called name, without following it when it is a link, and closes dir. Any
// lookup error is returned.
//
// A missing entry is an answer about dirPath only when dirPath names dir, and
// dir may be away during a lookup and back after it. So the entry must be
// missing in dir and also by its path, which finds the entry of any directory
// that has taken the place of dir, and dirPath must name dir before and after
// both lookups. Otherwise the error is ErrPolicyDirChanged.
//
// One window cannot be closed: dir is away and without the entry during the
// lookup in it, dirPath leads nowhere during the lookup by path, and dir is
// back for the last comparison. checkSameDirectory refuses that too when the
// time dir was last written to shows it, but equal times prove nothing.
func entryExists(dir directory, dirPath, name string, stat, lstat statFunc) (exists bool, err error) {
	// dir stays open during the comparisons, so its inode is not used again.
	defer func() { err = errors.Join(err, dir.Close()) }()

	opened, err := dir.Lstat(".")
	if err != nil {
		return false, err
	}
	if err := checkSameDirectory(opened, dirPath, stat); err != nil {
		return false, err
	}

	_, err = dir.Lstat(name)
	if !errors.Is(err, os.ErrNotExist) {
		return err == nil, err
	}
	if _, err = lstat(filepath.Join(dirPath, name)); err == nil {
		return false, ErrPolicyDirChanged
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	return false, checkSameDirectory(opened, dirPath, stat)
}

// checkSameDirectory returns ErrPolicyDirChanged when dirPath does not name the
// directory opened describes, or when that was written to since.
func checkSameDirectory(opened os.FileInfo, dirPath string, stat statFunc) error {
	current, err := stat(dirPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err != nil || !os.SameFile(opened, current) || !current.ModTime().Equal(opened.ModTime()) {
		return ErrPolicyDirChanged
	}
	return nil
}

// PolicyHMACPath returns the path to the HMAC file in the given config directory.
func PolicyHMACPath(configDir string) string {
	return filepath.Join(configDir, hmacFileName)
}

// ComputePolicyHMAC derives an HMAC key from the SO PIN and computes HMAC-SHA256
// over the canonical JSON representation of the policy section.
//
// Key derivation chain:
//
//	Argon2id(soPIN, salt) -> HKDF(derived, salt, "xkey-policy-integrity") -> 32-byte HMAC key
//	HMAC-SHA256(key, canonical_json) -> tag
func ComputePolicyHMAC(policy *PolicySection, soPIN string, salt []byte) ([]byte, error) {
	if policy == nil {
		return nil, errors.Join(ErrPolicyInvalid, errors.New("policy is nil"))
	}
	if soPIN == "" {
		return nil, ErrPolicySOPINRequired
	}
	if len(salt) == 0 {
		return nil, errors.Join(ErrPolicyKeyDerivationFailed, errors.New("salt is empty"))
	}

	canonical, err := PolicyCanonicalJSON(policy)
	if err != nil {
		return nil, errors.Join(ErrPolicyInvalid, err)
	}

	key, err := deriveHMACKey(soPIN, salt)
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	return mac.Sum(nil), nil
}

// VerifyPolicyHMAC verifies the HMAC of the policy section using the SO PIN.
// It returns (true, nil) if the HMAC matches, (false, nil) if the HMAC does
// not match, or (false, error) if the verification could not be performed.
func VerifyPolicyHMAC(policy *PolicySection, hmacPath string, soPIN string) (bool, error) {
	if policy == nil {
		return false, errors.Join(ErrPolicyInvalid, errors.New("policy is nil"))
	}
	if soPIN == "" {
		return false, ErrPolicySOPINRequired
	}

	stored, err := LoadPolicyHMAC(hmacPath)
	if err != nil {
		return false, err
	}

	computed, err := ComputePolicyHMAC(policy, soPIN, stored.Salt)
	if err != nil {
		return false, err
	}

	if !hmac.Equal(computed, stored.HMAC) {
		return false, nil
	}

	return true, nil
}

// WritePolicyHMAC computes and writes the HMAC file for the given policy.
// A fresh random salt is generated for each write. The file is written
// atomically using a temporary file and rename pattern for crash safety.
func WritePolicyHMAC(policy *PolicySection, soPIN string, hmacPath string) (err error) {
	if policy == nil {
		return errors.Join(ErrPolicyHMACSaveFailed, errors.New("policy is nil"))
	}
	if soPIN == "" {
		return ErrPolicySOPINRequired
	}

	salt := make([]byte, hmacSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return errors.Join(ErrPolicyHMACSaveFailed, err)
	}

	tag, err := ComputePolicyHMAC(policy, soPIN, salt)
	if err != nil {
		return errors.Join(ErrPolicyHMACSaveFailed, err)
	}

	record := &PolicyHMAC{
		Version:   hmacVersion,
		Algorithm: hmacAlgorithm,
		Salt:      salt,
		HMAC:      tag,
	}

	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return errors.Join(ErrPolicyHMACSaveFailed, err)
	}

	dir := filepath.Dir(hmacPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errors.Join(ErrPolicyHMACSaveFailed, err)
	}

	if err := fsutil.WriteFileAtomic(hmacPath, data, 0600); err != nil {
		return errors.Join(ErrPolicyHMACSaveFailed, err)
	}
	return nil
}

// LoadPolicyHMAC reads and deserializes the HMAC file from disk.
func LoadPolicyHMAC(hmacPath string) (*PolicyHMAC, error) {
	data, err := os.ReadFile(hmacPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.Join(ErrPolicyHMACMissing, err)
		}
		return nil, errors.Join(ErrPolicyHMACLoadFailed, err)
	}

	record := &PolicyHMAC{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, errors.Join(ErrPolicyHMACLoadFailed, err)
	}

	if record.Version == 0 {
		return nil, errors.Join(ErrPolicyHMACLoadFailed, errors.New("HMAC file has invalid version"))
	}
	if len(record.Salt) == 0 {
		return nil, errors.Join(ErrPolicyHMACLoadFailed, errors.New("HMAC file has empty salt"))
	}
	if len(record.HMAC) == 0 {
		return nil, errors.Join(ErrPolicyHMACLoadFailed, errors.New("HMAC file has empty HMAC"))
	}

	return record, nil
}

// deriveHMACKey derives the HMAC key from the SO PIN and salt using Argon2id
// for memory-hard password stretching followed by HKDF for domain separation.
//
// Argon2id(soPIN, salt, t=3, m=64MB, p=4, keyLen=32) -> intermediate
// HKDF-SHA256(intermediate, salt, "xkey-policy-integrity") -> 32-byte key
func deriveHMACKey(soPIN string, salt []byte) ([]byte, error) {
	if soPIN == "" {
		return nil, errors.Join(ErrPolicyKeyDerivationFailed, errors.New("SO PIN is empty"))
	}
	if len(salt) == 0 {
		return nil, errors.Join(ErrPolicyKeyDerivationFailed, errors.New("salt is empty"))
	}

	intermediate := argon2.IDKey(
		[]byte(soPIN),
		salt,
		argon2Time,
		argon2Memory,
		argon2Threads,
		argon2KeyLen,
	)

	hkdfReader := hkdf.New(sha256.New, intermediate, salt, []byte(hkdfInfo))

	key := make([]byte, hmacKeyLen)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, errors.Join(ErrPolicyKeyDerivationFailed, err)
	}

	return key, nil
}
